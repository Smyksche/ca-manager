//! Internal control CA: issues the certificates for the mTLS connections
//! between the manager and remote CA servers.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use ca_pki::{
    CaSigner, KeyPair, KeyType, LeafSpec, ParsedCert, Sans, SecretBox, TlsUsage, build_name, pem,
};
use ca_protocol::{NodeError, Timestamp, control_name};
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const DAY: i64 = 86_400;
const CA_LIFETIME: i64 = 20 * 365 * DAY;
/// Lifetime of the certificates of remote CA servers.
pub const NODE_CERT_LIFETIME: i64 = 365 * DAY;
/// Renewal starts at this remaining lifetime.
pub const NODE_CERT_RENEW: i64 = NODE_CERT_LIFETIME / 3;
const CLIENT_LIFETIME: i64 = 7 * DAY;
/// Tolerance for clock differences.
const BACKDATE: i64 = 3600;
const KEY_AAD: &[u8] = b"control-ca:key";

type R<T> = Result<T, NodeError>;

fn pki(e: ca_pki::Error) -> NodeError {
    NodeError::internal(format!("control CA: {e}"))
}

fn tls(e: rustls::Error) -> NodeError {
    NodeError::internal(format!("control CA: {e}"))
}

pub struct ControlCa {
    signer: CaSigner,
    /// Client configuration including the manager's certificate and the renewal time.
    client: Mutex<Option<(i64, Arc<ClientConfig>)>>,
}

impl fmt::Debug for ControlCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ControlCa")
    }
}

impl ControlCa {
    /// Creates a new control CA. Returns it with its certificate (DER) and
    /// sealed key for storing.
    pub fn generate(sbox: &SecretBox) -> R<(Self, Vec<u8>, String)> {
        let key = KeyPair::generate(KeyType::EcP256).map_err(pki)?;
        let name = build_name("CA Manager control CA", None, None).map_err(pki)?;
        let now = Timestamp::now().0;
        let der =
            ca_pki::create_root(&key, name, now - BACKDATE, now + CA_LIFETIME).map_err(pki)?;
        let sealed = sbox
            .seal(&key.to_pkcs8().map_err(pki)?, KEY_AAD)
            .map_err(pki)?;
        Ok((Self::new(&der, key)?, der, sealed))
    }

    pub fn load(sbox: &SecretBox, der: &[u8], sealed: &str) -> R<Self> {
        let key = sbox.open(sealed, KEY_AAD).map_err(pki)?;
        Self::new(der, KeyPair::from_pkcs8(&key).map_err(pki)?)
    }

    fn new(der: &[u8], key: KeyPair) -> R<Self> {
        let cert = ParsedCert::from_der(der).map_err(pki)?;
        Ok(Self {
            signer: CaSigner::new(cert, key).map_err(pki)?,
            client: Mutex::new(None),
        })
    }

    pub fn cert_pem(&self) -> String {
        self.signer.cert().to_pem()
    }

    /// Issues the server certificate of a CA server: (PEM, valid until).
    ///
    /// Valid for TLS servers only: a compromised CA server must not be able to
    /// pose as the manager to others.
    pub fn issue_node_cert(&self, csr: &str, node_id: &str) -> R<(String, i64)> {
        let csr = ca_pki::parse_csr(csr).map_err(pki)?;
        let now = Timestamp::now().0;
        let not_after = now + NODE_CERT_LIFETIME;
        let der = ca_pki::create_leaf(
            &self.signer,
            LeafSpec {
                common_name: node_id.into(),
                sans: Sans::parse(&[control_name(node_id)]).map_err(pki)?,
                usage: TlsUsage::Server,
                spki: csr.spki,
                not_before: now - BACKDATE,
                not_after,
                provisioner: None,
            },
        )
        .map_err(pki)?;
        Ok((pem::encode("CERTIFICATE", &der), not_after))
    }

    /// TLS configuration of the manager as a client; the certificate only lives
    /// in memory and is replaced in time.
    pub fn client_config(&self) -> R<Arc<ClientConfig>> {
        let now = Timestamp::now().0;
        let mut cached = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((renew_at, cfg)) = cached.as_ref()
            && now < *renew_at
        {
            return Ok(cfg.clone());
        }
        let key = KeyPair::generate(KeyType::EcP256).map_err(pki)?;
        let der = ca_pki::create_leaf(
            &self.signer,
            LeafSpec {
                common_name: "ca-manager".into(),
                sans: Sans::default(),
                usage: TlsUsage::Client,
                spki: key.spki().map_err(pki)?,
                not_before: now - BACKDATE,
                not_after: now + CLIENT_LIFETIME,
                provisioner: None,
            },
        )
        .map_err(pki)?;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.signer.cert().der().to_vec()))
            .map_err(tls)?;
        let cfg = super::client::tls_builder()?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_pkcs8().map_err(pki)?)),
            )
            .map_err(tls)?;
        let cfg = Arc::new(cfg);
        *cached = Some((now + CLIENT_LIFETIME / 2, cfg.clone()));
        Ok(cfg)
    }
}
