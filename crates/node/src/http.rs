//! Outgoing HTTP calls (OIDC, webhooks, ACME checks, identity providers
//! of the manager): one connection per call, no redirects, no proxy.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, header};
use ca_pki::ParsedCert;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;

use crate::url::Url;
use crate::{R, internal};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 1 << 20;

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct HttpError {
    pub timeout: bool,
    pub message: String,
}

fn fail(message: impl Into<String>) -> HttpError {
    HttpError {
        timeout: false,
        message: message.into(),
    }
}

/// TLS settings that trust the system's certificates and `extra`.
pub fn tls_config(extra: &[ParsedCert]) -> R<Arc<ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    let system = rustls_native_certs::load_native_certs();
    for e in &system.errors {
        tracing::warn!(err = %e, "Some system certificates could not be read");
    }
    roots.add_parsable_certificates(system.certs);
    roots.add_parsable_certificates(extra.iter().map(|c| CertificateDer::from(c.der().to_vec())));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| internal(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// TLS settings that accept any certificate: for ACME checks and
/// providers for which verification is explicitly disabled.
pub fn tls_config_any(alpn: &[&[u8]]) -> R<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| internal(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(schemes)))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct AnyCert(Vec<SignatureScheme>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    // The rustls verification routines reject the critical extension of
    // `tls-alpn-01`; without a verified certificate the signature proves nothing.
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

/// HTTP client with fixed TLS settings.
#[derive(Debug, Clone)]
pub struct Client(Arc<ClientConfig>);

impl Client {
    pub fn new(tls: Arc<ClientConfig>) -> Self {
        Self(tls)
    }

    pub async fn get(&self, url: &Url) -> Result<Reply, HttpError> {
        self.send(Method::GET, url, &[], Vec::new()).await
    }

    pub async fn send(
        &self,
        method: Method,
        url: &Url,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
    ) -> Result<Reply, HttpError> {
        let call = async {
            let https = url.scheme == "https";
            let port = url.port.unwrap_or(if https { 443 } else { 80 });
            let tcp = TcpStream::connect((url.host.as_str(), port))
                .await
                .map_err(|e| fail(format!("Connection failed: {e}")))?;
            let tls = https.then_some(&self.0);
            exchange(tcp, tls, method, url, headers, body).await
        };
        tokio::time::timeout(TIMEOUT, call)
            .await
            .unwrap_or_else(|_| {
                Err(HttpError {
                    timeout: true,
                    message: "Timeout".into(),
                })
            })
    }
}

/// A request over an existing connection; `tls` for `https`.
pub async fn exchange(
    tcp: TcpStream,
    tls: Option<&Arc<ClientConfig>>,
    method: Method,
    url: &Url,
    headers: &[(&'static str, String)],
    body: Vec<u8>,
) -> Result<Reply, HttpError> {
    let target = match url.target.as_str() {
        "" => "/".to_string(),
        t if t.starts_with('?') => format!("/{t}"),
        t => t.to_string(),
    };
    let mut req = Request::builder()
        .method(method)
        .uri(target)
        .header(header::HOST, url.authority())
        .header(header::USER_AGENT, "ca-node");
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let req = req
        .body(Body::from(body))
        .map_err(|_| fail("Invalid request"))?;

    if let Some(cfg) = tls {
        let name = ServerName::try_from(url.host.clone()).map_err(|_| fail("Invalid hostname"))?;
        let tls = tokio_rustls::TlsConnector::from(cfg.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| fail(format!("TLS connection failed: {e}")))?;
        roundtrip(TokioIo::new(tls), req).await
    } else {
        roundtrip(TokioIo::new(tcp), req).await
    }
}

async fn roundtrip<T>(io: T, req: Request<Body>) -> Result<Reply, HttpError>
where
    T: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let err = |e: hyper::Error| fail(format!("No valid response: {e}"));
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(err)?;
    let task = tokio::spawn(conn);
    let res = async {
        let res = sender.send_request(req).await.map_err(err)?;
        let (parts, body) = res.into_parts();
        let body = axum::body::to_bytes(Body::new(body), MAX_BODY)
            .await
            .map_err(|_| fail("Response incomplete or too large"))?;
        Ok(Reply {
            status: parts.status.as_u16(),
            headers: parts.headers,
            body: body.to_vec(),
        })
    }
    .await;
    task.abort();
    res
}
