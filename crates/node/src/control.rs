//! Control port of a remote node: pairing with the manager and
//! calls over mTLS.
//!
//! The state is kept in two files in the data directory and is read again for
//! every connection. This way `ca-node pair` and `ca-node unpair` take effect
//! immediately, without the program having to talk to the running node:
//!
//! - `control.json`: paired – certificate, key and control CA. Only
//!   clients with a certificate from this CA get through the TLS handshake.
//! - `pairing.json`: a valid pairing code – self-signed certificate
//!   and hash of the secret.
//!
//! Without either, the port accepts no connections.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::routing::post;
use ca_pki::{
    KeyPair, KeyType, ParsedCert, Sans, SecretBox, build_name, constant_time_eq, hex, pem, sha256,
};
use ca_protocol::*;
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::{Node, R, internal, invalid, lock, now, open_dir, server};

/// Validity of a pairing code.
pub const PAIRING_TTL: i64 = 15 * 60;
/// Largest request (key import, configuration).
const MAX_BODY: usize = 4 << 20;
const MAX_CONNECTIONS: usize = 128;
const KEY_AAD: &[u8] = b"control:key";
const PAIRING_AAD: &[u8] = b"pairing:key";

/// Content of `control.json`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Paired {
    node_id: String,
    certificate: String,
    control_ca: String,
    /// Sealed with the node key.
    key: String,
    paired_at: Timestamp,
}

/// Content of `pairing.json`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pairing {
    secret_hash: String,
    certificate: String,
    key: String,
    expires_at: i64,
}

fn pki(e: ca_pki::Error) -> NodeError {
    internal(e.to_string())
}

fn control_path(dir: &Path) -> PathBuf {
    dir.join("control.json")
}

fn pairing_path(dir: &Path) -> PathBuf {
    dir.join("pairing.json")
}

fn read_json<T: DeserializeOwned>(path: &Path) -> R<Option<T>> {
    let text = match std::fs::read(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(internal(format!("Reading {}: {e}", path.display()))),
    };
    serde_json::from_slice(&text)
        .map(Some)
        .map_err(|e| internal(format!("{} is corrupted: {e}", path.display())))
}

/// Writes a file readable only by its owner, in a single step.
fn write_json<T: Serialize>(path: &Path, value: &T) -> R<()> {
    let tmp = path.with_extension("tmp");
    let io = |e: std::io::Error| internal(format!("Writing {}: {e}", path.display()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = private_file(&tmp).map_err(io)?;
    let text = serde_json::to_vec_pretty(value).map_err(|e| internal(e.to_string()))?;
    f.write_all(&text).and_then(|()| f.sync_all()).map_err(io)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(io)
}

/// Creates a new file that only the owner can read.
pub(crate) fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)
}

fn remove(path: &Path) -> R<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(internal(format!("Deleting {}: {e}", path.display()))),
    }
}

/// Is the node paired with a manager?
pub fn is_paired(dir: &Path) -> bool {
    control_path(dir).exists()
}

/// Generates a new pairing code; any earlier one becomes invalid.
pub fn create_pairing_code(dir: &Path) -> R<PairingCode> {
    if is_paired(dir) {
        return Err(invalid(
            "This CA server is already paired with a CA Manager. To pair it again, run `ca-node unpair` first.",
        ));
    }
    let sbox = open_dir(dir)?;
    let key = KeyPair::generate(KeyType::EcP256).map_err(pki)?;
    let name = build_name("ca-node pairing", None, None).map_err(pki)?;
    let expires_at = now() + PAIRING_TTL;
    // The manager only checks the fingerprint; the clocks may differ.
    let der = ca_pki::create_root(&key, name, now() - 86_400, expires_at + 86_400).map_err(pki)?;
    let mut code = PairingCode {
        secret: ca_pki::random_bytes().map_err(pki)?,
        fingerprint: [0; 16],
    };
    code.fingerprint.copy_from_slice(&sha256(&der)[..16]);
    write_json(
        &pairing_path(dir),
        &Pairing {
            secret_hash: hex(&sha256(hex(&code.secret).as_bytes())),
            certificate: pem::encode("CERTIFICATE", &der),
            key: seal_key(&sbox, &key, PAIRING_AAD)?,
            expires_at,
        },
    )?;
    Ok(code)
}

/// Removes the pairing. `false` if the node was not paired.
pub fn unpair(dir: &Path) -> R<bool> {
    remove(&pairing_path(dir))?;
    remove(&control_path(dir))
}

fn seal_key(sbox: &SecretBox, key: &KeyPair, aad: &[u8]) -> R<String> {
    sbox.seal(&key.to_pkcs8().map_err(pki)?, aad).map_err(pki)
}

fn open_key(sbox: &SecretBox, sealed: &str, aad: &[u8]) -> R<KeyPair> {
    KeyPair::from_pkcs8(&sbox.open(sealed, aad).map_err(pki)?).map_err(pki)
}

/// The control port of a node.
#[derive(Debug)]
pub struct Control {
    node: Node,
    dir: PathBuf,
    /// Key for the most recently issued CSR.
    pending: Mutex<Option<KeyPair>>,
}

/// What a new connection is allowed to do.
enum Mode {
    Paired(rustls::ServerConfig),
    Pairing(rustls::ServerConfig),
    Closed,
}

fn tls_config(
    chain: &ParsedCert,
    key: &KeyPair,
    client_ca: Option<&ParsedCert>,
) -> R<rustls::ServerConfig> {
    let tls = |e: rustls::Error| internal(format!("TLS: {e}"));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls)?;
    let builder = match client_ca {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(CertificateDer::from(ca.der().to_vec()))
                .map_err(tls)?;
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| internal(format!("TLS: {e}")))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let key = server::certified_key(vec![chain.der().to_vec()], key)?;
    let mut cfg = builder.with_cert_resolver(Arc::new(server::Resolver::new(key)));
    // Every connection is fully verified, even after unpairing.
    cfg.send_tls13_tickets = 0;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

impl Control {
    pub fn new(node: Node) -> Self {
        Self {
            dir: node.inner.opts.dir.clone(),
            node,
            pending: Mutex::new(None),
        }
    }

    fn sbox(&self) -> &SecretBox {
        &self.node.inner.sbox
    }

    fn mode(&self) -> R<Mode> {
        if let Some(p) = read_json::<Paired>(&control_path(&self.dir))? {
            let cert = ParsedCert::from_pem(&p.certificate).map_err(pki)?;
            let ca = ParsedCert::from_pem(&p.control_ca).map_err(pki)?;
            let key = open_key(self.sbox(), &p.key, KEY_AAD)?;
            return Ok(Mode::Paired(tls_config(&cert, &key, Some(&ca))?));
        }
        match self.pairing()? {
            Some(p) => {
                let cert = ParsedCert::from_pem(&p.certificate).map_err(pki)?;
                let key = open_key(self.sbox(), &p.key, PAIRING_AAD)?;
                Ok(Mode::Pairing(tls_config(&cert, &key, None)?))
            }
            None => Ok(Mode::Closed),
        }
    }

    /// The valid pairing code, if there is one.
    fn pairing(&self) -> R<Option<Pairing>> {
        let p = read_json::<Pairing>(&pairing_path(&self.dir))?;
        Ok(p.filter(|p| now() < p.expires_at))
    }

    fn check_secret(&self, secret: &str) -> R<()> {
        let ok = !is_paired(&self.dir)
            && self.pairing()?.is_some_and(|p| {
                constant_time_eq(
                    hex(&sha256(secret.as_bytes())).as_bytes(),
                    p.secret_hash.as_bytes(),
                )
            });
        if ok {
            Ok(())
        } else {
            tracing::warn!("Pairing with an invalid or expired code rejected");
            Err(invalid(
                "The pairing code is invalid or expired. Generate a new one with `ca-node pair`.",
            ))
        }
    }

    /// Generates the next key of the control port and returns the CSR.
    fn new_csr(&self) -> R<String> {
        let key = KeyPair::generate(KeyType::EcP256).map_err(pki)?;
        let csr = ca_pki::create_csr(&key, "ca-node", &Sans::default()).map_err(pki)?;
        *lock(&self.pending) = Some(key);
        Ok(csr)
    }

    /// Verifies and stores a certificate for the pending key.
    fn install(&self, node_id: String, certificate: String, control_ca: String) -> R<()> {
        let mut pending = lock(&self.pending);
        let key = pending
            .as_ref()
            .ok_or_else(|| invalid("There is no pending certificate request."))?;
        let cert = ParsedCert::from_pem(&certificate).map_err(|e| invalid(e.0))?;
        let ca = ParsedCert::from_pem(&control_ca).map_err(|e| invalid(e.0))?;
        if !ca.is_ca() {
            return Err(invalid(
                "The control CA certificate is not a CA certificate.",
            ));
        }
        ca_pki::verify_issued_by(&cert, &ca).map_err(|e| invalid(e.0))?;
        if !key.matches_spki(&cert.spki_der().map_err(pki)?) {
            return Err(invalid(
                "The certificate does not match the key of the CA server.",
            ));
        }
        write_json(
            &control_path(&self.dir),
            &Paired {
                node_id,
                certificate,
                control_ca,
                key: seal_key(self.sbox(), key, KEY_AAD)?,
                paired_at: Timestamp::now(),
            },
        )?;
        *pending = None;
        Ok(())
    }

    pub(crate) fn pair_begin(&self, req: &PairBegin) -> R<PairBeginReply> {
        self.check_secret(&req.secret)?;
        Ok(PairBeginReply {
            protocol: PROTOCOL_VERSION,
            version: self.node.inner.opts.version.clone(),
            csr: self.new_csr()?,
        })
    }

    pub(crate) fn pair_complete(&self, req: PairComplete) -> R<()> {
        self.check_secret(&req.secret)?;
        self.install(req.node_id.clone(), req.certificate, req.control_ca)?;
        remove(&pairing_path(&self.dir))?;
        tracing::info!(node = %req.node_id, "Paired with CA Manager");
        Ok(())
    }

    fn renew(&self, certificate: String) -> R<()> {
        let old = read_json::<Paired>(&control_path(&self.dir))?
            .ok_or_else(|| invalid("The CA server is not paired."))?;
        self.install(old.node_id, certificate, old.control_ca)?;
        tracing::info!("Control port certificate renewed");
        Ok(())
    }

    /// Operations that concern the control port itself. `None`: up to the CA.
    fn own_op(&self, op: &str, args: &Value) -> Option<R<Value>> {
        fn json<T: Serialize>(v: R<T>) -> R<Value> {
            serde_json::to_value(v?).map_err(|e| internal(e.to_string()))
        }
        match op {
            ControlCsr::OP => Some(json(self.new_csr().map(|csr| CsrReply { csr }))),
            ControlInstall::OP => Some(json(
                serde_json::from_value::<ControlInstall>(args.clone())
                    .map_err(|e| invalid(format!("Invalid request: {e}")))
                    .and_then(|r| self.renew(r.certificate)),
            )),
            Unpair::OP => {
                tracing::warn!("CA Manager removed the pairing");
                Some(json(unpair(&self.dir).map(|_| ())))
            }
            _ => None,
        }
    }

    /// Accepts connections until the task is ended.
    pub async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) {
        let calls = Router::new()
            .route(CALL_PATH, post(call_op))
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .with_state(self.clone());
        let pairing = Router::new()
            .route(PAIR_BEGIN_PATH, post(pair_begin))
            .route(PAIR_COMPLETE_PATH, post(pair_complete))
            .layer(DefaultBodyLimit::max(64 << 10))
            .with_state(self.clone());
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let Ok(slot) = slots.clone().acquire_owned().await else {
                return;
            };
            let (tcp, peer) = match listener.accept().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(err = %e, "Accepting a connection");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let (ctl, calls, pairing) = (self.clone(), calls.clone(), pairing.clone());
            tokio::spawn(async move {
                let _slot = slot;
                let mode = blocking(move || ctl.mode()).await;
                let (cfg, app) = match mode {
                    Ok(Mode::Paired(cfg)) => (cfg, calls),
                    Ok(Mode::Pairing(cfg)) => (cfg, pairing),
                    Ok(Mode::Closed) => {
                        tracing::debug!(%peer, "Connection rejected: not paired");
                        return;
                    }
                    Err(e) => {
                        tracing::error!(err = %e, "Control port not usable");
                        return;
                    }
                };
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                    Ok(Ok(tls)) => server::serve_conn(tls, app, false).await,
                    Ok(Err(e)) => tracing::debug!(%peer, err = %e, "TLS handshake rejected"),
                    Err(_) => {}
                }
            });
        }
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> R<T> + Send + 'static) -> R<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| internal(format!("Aborted: {e}")))?
}

fn reply(res: R<Value>) -> axum::Json<CallReply> {
    axum::Json(match res {
        Ok(v) => CallReply::Ok(v),
        Err(e) => CallReply::Error(e),
    })
}

/// Handles a JSON request in a blocking thread.
async fn handle<Q, A>(
    ctl: Arc<Control>,
    body: Bytes,
    f: impl FnOnce(&Control, Q) -> R<A> + Send + 'static,
) -> axum::Json<CallReply>
where
    Q: DeserializeOwned + Send + 'static,
    A: Serialize + Send + 'static,
{
    reply(
        blocking(move || {
            let req = serde_json::from_slice(&body)
                .map_err(|e| invalid(format!("Invalid request: {e}")))?;
            serde_json::to_value(f(&ctl, req)?).map_err(|e| internal(e.to_string()))
        })
        .await,
    )
}

async fn pair_begin(State(ctl): State<Arc<Control>>, body: Bytes) -> axum::Json<CallReply> {
    handle(ctl, body, |c, r: PairBegin| c.pair_begin(&r)).await
}

async fn pair_complete(State(ctl): State<Arc<Control>>, body: Bytes) -> axum::Json<CallReply> {
    handle(ctl, body, Control::pair_complete).await
}

async fn call_op(State(ctl): State<Arc<Control>>, body: Bytes) -> axum::Json<CallReply> {
    handle(ctl, body, |c, r: CallRequest| {
        tracing::debug!(op = %r.op, "Call from CA Manager");
        c.own_op(&r.op, &r.args)
            .unwrap_or_else(|| c.node.inner.dispatch(&r.op, r.args))
    })
    .await
}
