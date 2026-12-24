//! HTTP client for the control port of remote CA servers. Each call uses its
//! own connection, which avoids having to manage expired connections.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, header};
use ca_protocol::{CONTROL_PORT, CallReply, NodeError};
use hyper_util::rt::TokioIo;
use rustls::client::WantsClientCert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ConfigBuilder, DigitallySignedStruct, SignatureScheme, WantsVerifier};
use serde::Serialize;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::task::JoinSet;

/// Largest response (backups contain the database of the CA).
const MAX_REPLY: usize = 512 << 20;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a call failed.
#[derive(Debug)]
pub enum CallError {
    /// No connection; the request did not arrive.
    Connect(String),
    /// TLS verification failed; the request was not processed.
    Trust(String),
    /// Request sent, but no response received.
    Lost(String),
    /// Response of the node.
    Node(NodeError),
}

/// Address of the control port as `host:port`. Without a port, the default port is used.
pub fn parse_address(s: &str) -> Result<String, NodeError> {
    let invalid = || {
        NodeError::invalid(
            "Invalid address. Expected a name or an IP address, optionally with a port (e.g. 10.0.0.3 or ca1.example.com:9443).",
        )
    };
    let s = s.trim();
    if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
        return Ok(format!("[{ip}]:{CONTROL_PORT}"));
    }
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) if !s.ends_with(']') => (h, p.parse::<u16>().map_err(|_| invalid())?),
        _ => (s, CONTROL_PORT),
    };
    let bare = match host.strip_prefix('[') {
        Some(h) => {
            let h = h.strip_suffix(']').ok_or_else(invalid)?;
            h.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
            h
        }
        None => host,
    };
    let ok = ServerName::try_from(bare).is_ok();
    if !ok || port == 0 {
        return Err(invalid());
    }
    Ok(format!("{host}:{port}"))
}

/// Host of an address checked with [`parse_address`], without brackets.
pub fn address_host(address: &str) -> &str {
    let host = address.rsplit_once(':').map_or(address, |(h, _)| h);
    host.trim_matches(['[', ']'])
}

pub fn tls_builder() -> Result<ConfigBuilder<ClientConfig, WantsVerifier>, NodeError> {
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NodeError::internal(format!("TLS: {e}")))
}

/// Accepts exactly the certificate with the fingerprint from the pairing code.
#[derive(Debug)]
struct Pinned {
    fingerprint: [u8; 16],
    provider: CryptoProvider,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if ca_pki::sha256(cert)[..16] == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS configuration for pairing.
pub fn pinned_config(fingerprint: [u8; 16]) -> Result<Arc<ClientConfig>, NodeError> {
    let builder: ConfigBuilder<ClientConfig, WantsClientCert> = tls_builder()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            fingerprint,
            provider: rustls::crypto::aws_lc_rs::default_provider(),
        }));
    Ok(Arc::new(builder.with_no_client_auth()))
}

/// Readable text for common connection errors, otherwise the system message.
fn connect_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::ConnectionRefused => "connection refused".into(),
        K::TimedOut => "timed out".into(),
        K::HostUnreachable | K::NetworkUnreachable => "no route to server".into(),
        // There is no dedicated ErrorKind for failed DNS lookups.
        _ if e.to_string().starts_with("failed to lookup address") => {
            "name cannot be resolved".into()
        }
        _ => e.to_string(),
    }
}

/// Looks for a TLS error in the error chain.
fn tls_error<'a>(e: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    let mut cur = Some(e);
    while let Some(e) = cur {
        if let Some(t) = e.downcast_ref::<rustls::Error>() {
            return Some(t);
        }
        if let Some(t) = e
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            return tls_error(t);
        }
        cur = e.source();
    }
    None
}

/// Sends a JSON request and reads the response of the node.
pub async fn post<Q: Serialize>(
    address: &str,
    server_name: String,
    tls: Arc<ClientConfig>,
    path: &str,
    body: &Q,
    timeout: Duration,
) -> Result<Value, CallError> {
    let internal = |e: String| CallError::Node(NodeError::internal(e));
    let body = serde_json::to_vec(body).map_err(|e| internal(e.to_string()))?;
    let name = ServerName::try_from(server_name).map_err(|e| internal(e.to_string()))?;

    let connect = async {
        let tcp = TcpStream::connect(address)
            .await
            .map_err(|e| CallError::Connect(connect_error(&e)))?;
        let _ = tcp.set_nodelay(true);
        tokio_rustls::TlsConnector::from(tls)
            .connect(name, tcp)
            .await
            .map_err(|e| match tls_error(&e) {
                Some(t) => CallError::Trust(t.to_string()),
                None => CallError::Connect("connection closed by the CA server".into()),
            })
    };
    let stream = tokio::time::timeout(CONNECT_TIMEOUT.min(timeout), connect)
        .await
        .map_err(|_| CallError::Connect("timed out".into()))??;

    let lost = |e: &(dyn std::error::Error + 'static)| match tls_error(e) {
        Some(t) => CallError::Trust(t.to_string()),
        None => CallError::Lost(e.to_string()),
    };
    let exchange = async {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| lost(&e))?;
        // Ends with this function at the latest.
        let mut task = JoinSet::new();
        task.spawn(conn);
        let req = Request::post(path)
            .header(header::HOST, "ca-node")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .map_err(|e| internal(e.to_string()))?;
        let res = sender.send_request(req).await.map_err(|e| lost(&e))?;
        let status = res.status();
        let bytes = axum::body::to_bytes(Body::new(res.into_body()), MAX_REPLY)
            .await
            .map_err(|e| lost(&e))?;
        if !status.is_success() {
            return Err(internal(format!(
                "The CA server responded with HTTP {status}."
            )));
        }
        match serde_json::from_slice(&bytes) {
            Ok(CallReply::Ok(v)) => Ok(v),
            Ok(CallReply::Error(e)) => Err(CallError::Node(e)),
            Err(e) => Err(internal(format!("read response of the CA server: {e}"))),
        }
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| CallError::Lost("timed out".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        for (input, want) in [
            ("10.0.0.3", "10.0.0.3:9443"),
            (" ca1.example.com:1234 ", "ca1.example.com:1234"),
            ("fd00::3", "[fd00::3]:9443"),
            ("[fd00::3]", "[fd00::3]:9443"),
            ("[fd00::3]:99", "[fd00::3]:99"),
        ] {
            assert_eq!(parse_address(input).as_deref(), Ok(want), "{input}");
        }
        for bad in [
            "",
            "https://x",
            "a b",
            "x:0",
            "x:99999",
            "x:",
            "[zz]:1",
            "x/y",
        ] {
            assert!(parse_address(bad).is_err(), "{bad}");
        }
        assert_eq!(address_host("[fd00::3]:99"), "fd00::3");
        assert_eq!(address_host("10.0.0.3:9443"), "10.0.0.3");
    }
}
