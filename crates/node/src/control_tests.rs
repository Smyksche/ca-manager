//! Tests of the control port at the TLS level: who may do what?

use std::path::Path;
use std::sync::Arc;

use ca_pki::{CaSigner, KeyPair, KeyType, LeafSpec, ParsedCert, Sans, TlsUsage, build_name, pem};
use ca_protocol::*;
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::control::{Control, create_pairing_code, is_paired, unpair};
use crate::{Node, NodeOptions, now};

fn control_ca() -> CaSigner {
    let key = KeyPair::generate(KeyType::EcP256).expect("key");
    let name = build_name("Control CA", None, None).expect("name");
    let der = ca_pki::create_root(&key, name, now() - 60, now() + 86_400).expect("CA");
    CaSigner::new(ParsedCert::from_der(&der).expect("certificate"), key).expect("signer")
}

fn leaf(ca: &CaSigner, usage: TlsUsage, spki: &KeyPair) -> Vec<u8> {
    let spec = LeafSpec {
        common_name: "client".into(),
        sans: Sans::default(),
        usage,
        spki: spki.spki().expect("SPKI"),
        not_before: now() - 60,
        not_after: now() + 3600,
        provisioner: None,
    };
    ca_pki::create_leaf(ca, spec).expect("certificate")
}

/// Client that trusts the server `server` and identifies itself if needed.
fn client(server: &ParsedCert, identity: Option<(&CaSigner, TlsUsage)>) -> Arc<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(server.der().to_vec()))
        .expect("root");
    let b = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS")
    .with_root_certificates(roots);
    Arc::new(match identity {
        None => b.with_no_client_auth(),
        Some((ca, usage)) => {
            let key = KeyPair::generate(KeyType::EcP256).expect("key");
            let der = CertificateDer::from(leaf(ca, usage, &key));
            let key = PrivatePkcs8KeyDer::from(key.to_pkcs8().expect("PKCS#8"));
            b.with_client_auth_cert(vec![der], PrivateKeyDer::Pkcs8(key))
                .expect("client certificate")
        }
    })
}

/// Sends a request. `None` if the server does not answer it.
async fn post(port: u16, cfg: Arc<ClientConfig>, path: &str, body: Value) -> Option<Value> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connection");
    let name = ServerName::try_from(control_name("node-test")).expect("name");
    let mut tls = tokio_rustls::TlsConnector::from(cfg)
        .connect(name, tcp)
        .await
        .ok()?;
    let body = body.to_string();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(req.as_bytes()).await.ok()?;
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    let (_, body) = text.split_once("\r\n\r\n")?;
    serde_json::from_str(body).ok()
}

fn info() -> Value {
    json!({ "op": "info", "args": {} })
}

/// Sets up a pairing directly through the control port's interface.
fn pair(ctl: &Control, dir: &Path, ca: &CaSigner) {
    let code = create_pairing_code(dir).expect("code");
    let secret = ca_pki::hex(&code.secret);
    let begin = PairBegin {
        secret: secret.clone(),
    };
    let csr = ctl.pair_begin(&begin).expect("begin").csr;
    let spec = LeafSpec {
        common_name: "node-test".into(),
        sans: Sans::parse(&[control_name("node-test")]).expect("SAN"),
        usage: TlsUsage::Server,
        spki: ca_pki::parse_csr(&csr).expect("CSR").spki,
        not_before: now() - 60,
        not_after: now() + 3600,
        provisioner: None,
    };
    let cert = ca_pki::create_leaf(ca, spec).expect("certificate");
    let complete = |cert: &[u8]| PairComplete {
        secret: secret.clone(),
        node_id: "node-test".into(),
        certificate: pem::encode("CERTIFICATE", cert),
        control_ca: ca.cert().to_pem(),
    };
    // Certificate for someone else's key or from a foreign CA.
    let other = KeyPair::generate(KeyType::EcP256).expect("key");
    let wrong = leaf(ca, TlsUsage::Server, &other);
    assert!(ctl.pair_complete(complete(&wrong)).is_err());
    let foreign = leaf(&control_ca(), TlsUsage::Server, &other);
    assert!(ctl.pair_complete(complete(&foreign)).is_err());
    assert!(!is_paired(dir));
    ctl.pair_complete(complete(&cert)).expect("complete");
    // One-time code.
    assert!(ctl.pair_begin(&begin).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_paired_manager_gets_in() {
    let dir = std::env::temp_dir().join(format!("ca-node-control-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let node = Node::open(NodeOptions {
        dir: dir.clone(),
        port_min: 0,
        port_max: 0,
        bind_host: "127.0.0.1".into(),
        hostname: "h".into(),
        version: "v".into(),
    })
    .expect("node");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    let ctl = Arc::new(Control::new(node.clone()));
    let task = tokio::spawn(ctl.clone().serve(listener));

    let (ca, foreign) = (control_ca(), control_ca());
    let good = client(ca.cert(), Some((&ca, TlsUsage::Client)));
    assert!(post(port, good.clone(), CALL_PATH, info()).await.is_none());

    pair(&ctl, &dir, &ca);
    let r = post(port, good.clone(), CALL_PATH, info()).await;
    assert_eq!(r.expect("response")["ok"]["hostname"], "h");
    let unknown = json!({ "op": "nonexistent" });
    let r = post(port, good.clone(), CALL_PATH, unknown).await;
    assert_eq!(r.expect("response")["error"]["code"], "unknown_op");
    // Pairing is no longer reachable.
    let body = json!({ "secret": "" });
    assert!(
        post(port, good.clone(), PAIR_BEGIN_PATH, body)
            .await
            .is_none()
    );

    // Without a certificate, with a foreign CA or with the certificate of a
    // CA server, nobody gets in.
    for identity in [
        None,
        Some((&foreign, TlsUsage::Client)),
        Some((&ca, TlsUsage::Server)),
    ] {
        let cfg = client(ca.cert(), identity);
        assert!(post(port, cfg, CALL_PATH, info()).await.is_none());
    }

    // Unpairing takes effect immediately.
    assert!(unpair(&dir).expect("unpair"));
    assert!(post(port, good, CALL_PATH, info()).await.is_none());
    assert!(!unpair(&dir).expect("unpair"));

    // Expired code.
    let code = create_pairing_code(&dir).expect("code");
    let begin = PairBegin {
        secret: ca_pki::hex(&code.secret),
    };
    assert!(ctl.pair_begin(&begin).is_ok());
    let file = dir.join("pairing.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&file).expect("file")).expect("JSON");
    v["expiresAt"] = json!(now() - 1);
    std::fs::write(&file, v.to_string()).expect("file");
    assert!(ctl.pair_begin(&begin).is_err());

    task.abort();
    node.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
