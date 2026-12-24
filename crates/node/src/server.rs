//! HTTPS endpoint of a CA (public, step-compatible paths).

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, Request, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ca_pki::{CaSigner, KeyPair, KeyType, LeafSpec, Sans, TlsUsage, pem};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use serde_json::json;
use tokio::task::JoinSet;
use tower::ServiceExt;

use crate::acme;
use crate::api::{self, Handle};
use crate::log::LogRing;
use crate::{R, internal};

/// Lifetime of a CA's TLS certificate.
pub const TLS_LIFETIME: i64 = 24 * 3600;

/// Public data served by the HTTPS endpoint.
#[derive(Debug, Default)]
pub struct Public {
    pub root: Vec<u8>,
    pub intermediate: Vec<u8>,
    pub crl: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct HttpState {
    pub public: Arc<RwLock<Public>>,
    pub log: Arc<LogRing>,
    pub ca: Handle,
}

/// Client certificate of the connection (DER); verified by rustls.
#[derive(Debug, Clone)]
pub struct PeerCert(pub Option<Vec<u8>>);

/// Provides the current TLS certificate; it is swapped on renewal.
#[derive(Debug)]
pub struct Resolver(RwLock<Arc<CertifiedKey>>);

impl Resolver {
    pub fn new(key: Arc<CertifiedKey>) -> Self {
        Self(RwLock::new(key))
    }

    pub fn set(&self, key: Arc<CertifiedKey>) {
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = key;
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.0
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
    }
}

/// Creates a TLS server certificate for the DNS names of the CA.
/// Returns the key with its chain and the end of the validity period.
pub fn tls_cert(signer: &CaSigner, dns_names: &[String], now: i64) -> R<(Arc<CertifiedKey>, i64)> {
    let key = KeyPair::generate(KeyType::EcP256).map_err(|e| internal(e.to_string()))?;
    let not_after = (now + TLS_LIFETIME).min(signer.cert().not_after());
    let der = ca_pki::create_leaf(
        signer,
        LeafSpec {
            common_name: dns_names.first().cloned().unwrap_or_default(),
            sans: Sans::parse(dns_names).map_err(|e| internal(e.to_string()))?,
            usage: TlsUsage::ServerAndClient,
            spki: key.spki().map_err(|e| internal(e.to_string()))?,
            not_before: now - 60,
            not_after,
            provisioner: None,
        },
    )
    .map_err(|e| internal(format!("TLS certificate: {e}")))?;
    let chain = vec![der, signer.cert().der().to_vec()];
    Ok((certified_key(chain, &key)?, not_after))
}

/// Certificate chain (DER) with its key for rustls.
pub fn certified_key(chain: Vec<Vec<u8>>, key: &KeyPair) -> R<Arc<CertifiedKey>> {
    let pkcs8 = key.to_pkcs8().map_err(|e| internal(e.to_string()))?;
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(pkcs8),
    ))
    .map_err(|e| internal(format!("TLS key: {e}")))?;
    let chain = chain.into_iter().map(CertificateDer::from).collect();
    Ok(Arc::new(CertifiedKey::new(chain, signing)))
}

/// A running HTTPS endpoint. It is shut down when dropped.
#[derive(Debug)]
pub struct Listener {
    task: tokio::task::JoinHandle<()>,
    pub resolver: Arc<Resolver>,
}

impl Listener {
    /// Shuts down the endpoint and waits (5 s at most) until the port is
    /// free. `abort` alone releases the socket only later; an immediate
    /// restart on the same port would then fail. Call only outside the
    /// async threads.
    pub fn close(self) {
        self.task.abort();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !self.task.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn bind(host: &str, port: u16) -> std::io::Result<std::net::TcpListener> {
    let l = if host.is_empty() {
        std::net::TcpListener::bind(("::", port))
            .or_else(|_| std::net::TcpListener::bind(("0.0.0.0", port)))?
    } else {
        std::net::TcpListener::bind((host, port))?
    };
    l.set_nonblocking(true)?;
    Ok(l)
}

/// Checks whether a port is free.
pub fn port_free(host: &str, port: u16) -> bool {
    bind(host, port).is_ok()
}

/// Starts the HTTPS endpoint.
pub fn spawn(
    rt: &tokio::runtime::Handle,
    host: &str,
    port: u16,
    tls13_only: bool,
    key: Arc<CertifiedKey>,
    state: HttpState,
) -> Result<Listener, String> {
    let std_listener =
        bind(host, port).map_err(|e| format!("Port {port} cannot be opened: {e}"))?;
    let listener = {
        let _guard = rt.enter();
        tokio::net::TcpListener::from_std(std_listener).map_err(|e| e.to_string())?
    };
    let resolver = Arc::new(Resolver::new(key));
    let versions: &[&rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS12, &rustls::version::TLS13]
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // Clients may identify themselves with a certificate from this CA (renewal).
    let mut roots = rustls::RootCertStore::empty();
    {
        let p = state
            .public
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        roots.add_parsable_certificates(
            [&p.root, &p.intermediate].map(|c| CertificateDer::from(c.clone())),
        );
    }
    let clients = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| e.to_string())?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(clients)
        .with_cert_resolver(resolver.clone());
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let app = router(state);
    let task = rt.spawn(serve(listener, acceptor, app));
    Ok(Listener { task, resolver })
}

async fn serve(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    app: Router,
) {
    // Connections belong to the JoinSet and end with it (when the CA is stopped).
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            res = listener.accept() => {
                let Ok((tcp, _)) = res else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let (acceptor, app) = (acceptor.clone(), app.clone());
                conns.spawn(async move {
                    let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await else {
                        return;
                    };
                    serve_conn(tls, app, true).await;
                });
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
}

/// Serves a TLS connection with HTTP/1.1.
pub async fn serve_conn(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    app: Router,
    keep_alive: bool,
) {
    let peer = PeerCert(
        tls.get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.to_vec()),
    );
    let svc = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
        req.extensions_mut().insert(peer.clone());
        app.clone().oneshot(req.map(Body::new))
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .keep_alive(keep_alive)
        .serve_connection(TokioIo::new(tls), svc)
        .await;
}

fn router(state: HttpState) -> Router {
    let step = api::routes().with_state(state.ca.clone());
    Router::new()
        .route(
            "/health",
            get(|| async { axum::Json(json!({ "status": "ok" })) }),
        )
        .route("/roots", get(roots))
        .route("/federation", get(roots))
        .route("/roots.pem", get(roots_pem))
        .route("/root/{sha}", get(root_by_fingerprint))
        .route("/intermediates", get(intermediates))
        .route("/intermediates.pem", get(intermediates_pem))
        .route("/crl", get(crl))
        .route("/1.0/crl", get(crl))
        .route("/1.0/roots", get(roots))
        .route("/1.0/federation", get(roots))
        .route("/1.0/intermediates", get(intermediates))
        .with_state(state.clone())
        .merge(acme::routes().with_state(state.ca.clone()))
        .merge(step.clone())
        .nest("/1.0", step)
        .fallback(|| async { error(StatusCode::NOT_FOUND, "not found") })
        .layer(axum::middleware::from_fn_with_state(state, log_requests))
}

async fn log_requests(
    State(st): State<HttpState>,
    req: Request<Body>,
    next: axum::middleware::Next,
) -> Response {
    let (method, path) = (req.method().to_string(), req.uri().path().to_string());
    let start = Instant::now();
    let res = next.run(req).await;
    let ms = start.elapsed().as_millis().to_string();
    st.log.info(
        "Request",
        &[
            ("method", &method),
            ("path", &path),
            ("status", res.status().as_str()),
            ("duration_ms", &ms),
        ],
    );
    res
}

pub fn error(status: StatusCode, msg: &str) -> Response {
    (
        status,
        axum::Json(json!({ "status": status.as_u16(), "message": msg })),
    )
        .into_response()
}

fn pem_response(body: String) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-pem-file"),
        )],
        body,
    )
        .into_response()
}

fn public(st: &HttpState) -> std::sync::RwLockReadGuard<'_, Public> {
    st.public
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn roots(State(st): State<HttpState>) -> Response {
    axum::Json(json!({ "crts": [pem::encode("CERTIFICATE", &public(&st).root)] })).into_response()
}

async fn roots_pem(State(st): State<HttpState>) -> Response {
    pem_response(pem::encode("CERTIFICATE", &public(&st).root))
}

async fn root_by_fingerprint(State(st): State<HttpState>, Path(sha): Path<String>) -> Response {
    let p = public(&st);
    let fp = ca_pki::hex(&ca_pki::sha256(&p.root));
    if !fp.eq_ignore_ascii_case(sha.trim()) {
        return error(StatusCode::NOT_FOUND, "root not found");
    }
    axum::Json(json!({ "ca": pem::encode("CERTIFICATE", &p.root) })).into_response()
}

async fn intermediates(State(st): State<HttpState>) -> Response {
    axum::Json(json!({ "crts": [pem::encode("CERTIFICATE", &public(&st).intermediate)] }))
        .into_response()
}

async fn intermediates_pem(State(st): State<HttpState>) -> Response {
    pem_response(pem::encode("CERTIFICATE", &public(&st).intermediate))
}

async fn crl(State(st): State<HttpState>, uri: Uri) -> Response {
    let Some(der) = public(&st).crl.clone() else {
        return error(
            StatusCode::NOT_FOUND,
            "CRL is not enabled or not yet generated",
        );
    };
    if uri
        .query()
        .is_some_and(|q| q.split('&').any(|p| p == "pem" || p.starts_with("pem=")))
    {
        return pem_response(pem::encode("X509 CRL", &der));
    }
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/pkix-crl"),
        )],
        der,
    )
        .into_response()
}
