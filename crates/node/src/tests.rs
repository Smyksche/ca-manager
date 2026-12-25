//! Lifecycle tests of the node.

use std::sync::Arc;

use ca_protocol::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{Node, NodeOptions};

pub(crate) struct TestNode {
    pub node: Node,
    pub dir: std::path::PathBuf,
}

impl Drop for TestNode {
    fn drop(&mut self) {
        self.node.shutdown();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(crate) fn open(name: &str) -> TestNode {
    let dir = std::env::temp_dir().join(format!("ca-node-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let node = Node::open(NodeOptions {
        dir: dir.clone(),
        port_min: 0,
        port_max: 0,
        bind_host: "127.0.0.1".into(),
        hostname: "testhost".into(),
        version: "test".into(),
    })
    .expect("open node");
    TestNode { node, dir }
}

/// Free port from the operating system.
pub(crate) fn os_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

pub(crate) fn create_input(name: &str, port: u16) -> CreateInput {
    CreateInput {
        name: name.into(),
        description: "Test".into(),
        organization: "Test".into(),
        country: "DE".into(),
        dns_names: vec!["localhost".into(), "127.0.0.1".into()],
        port: u32::from(port),
        key_type: "EC-P256".into(),
        root_validity_days: 3650,
        intermediate_validity_days: 1825,
        default_cert_hours: 24,
        max_cert_hours: 2160,
        root_mode: "generate".into(),
        start_now: true,
        ..Default::default()
    }
}

pub(crate) async fn c<C: Call>(n: &Node, msg: C) -> Result<C::Reply, NodeError> {
    call(n, msg).await
}

async fn https_get(port: u16, root_pem: &str, path: &str) -> String {
    let mut roots = rustls::RootCertStore::empty();
    let root = ca_pki::ParsedCert::from_pem(root_pem).expect("root");
    roots
        .add(rustls::pki_types::CertificateDer::from(root.der().to_vec()))
        .expect("add");
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    let mut tls = connector.connect(name, tcp).await.expect("TLS handshake");
    tls.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("write");
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_lifecycle() {
    let t = open("lifecycle");
    let n = &t.node;
    let port = os_port();
    let created = c(
        n,
        CreateCa {
            id: "ca-aaaaaaaa".into(),
            created_by: "admin".into(),
            input: create_input("Test CA", port),
        },
    )
    .await
    .expect("create");
    assert_eq!(created.start_error, None);
    let ca = created.ca;
    assert_eq!(ca.status.state, CaState::Running);
    assert_eq!(ca.url, format!("https://localhost:{port}"));
    assert_eq!(
        ca.root.as_ref().expect("root").subject,
        "CN=Test CA Root CA,O=Test,C=DE"
    );
    let id = ca.id.clone();

    // Duplicate name, invalid input.
    let dup = c(
        n,
        CreateCa {
            id: "ca-bbbbbbbb".into(),
            created_by: "x".into(),
            input: create_input("test ca", 0),
        },
    )
    .await;
    assert_eq!(dup.expect_err("duplicate").code, ErrorCode::Invalid);
    let mut bad = create_input("Other", 0);
    bad.country = "DEU".into();
    let e = c(
        n,
        CreateCa {
            id: "ca-cccccccc".into(),
            created_by: "x".into(),
            input: bad,
        },
    )
    .await
    .expect_err("country");
    assert!(e.message.contains("country code"));

    // HTTPS endpoint.
    let root_pem = c(
        n,
        GetCaCert {
            id: id.clone(),
            which: "root".into(),
        },
    )
    .await
    .expect("root");
    let health = https_get(port, &root_pem, "/health").await;
    assert!(health.starts_with("HTTP/1.1 200"), "{health}");
    let roots = https_get(port, &root_pem, "/roots.pem").await;
    assert!(roots.contains("BEGIN CERTIFICATE"));
    assert!(
        https_get(port, &root_pem, "/crl")
            .await
            .starts_with("HTTP/1.1 404")
    );

    // Issue with a generated key and via CSR.
    let issued = c(
        n,
        IssueCert {
            id: id.clone(),
            input: IssueInput {
                common_name: "app.test".into(),
                sans: vec!["app.test".into(), "10.0.0.1".into()],
                validity: "168h".into(),
                key_password: "secret123".into(),
                ..Default::default()
            },
        },
    )
    .await
    .expect("issue");
    assert!(
        issued
            .private_key_pem
            .as_deref()
            .is_some_and(|k| k.contains("ENCRYPTED PRIVATE KEY"))
    );
    assert_eq!(issued.certificate.dns_names, ["app.test"]);
    assert_eq!(issued.certificate.ip_addresses, ["10.0.0.1"]);
    assert_eq!(
        issued.certificate.not_after.0 - issued.certificate.not_before.0,
        168 * 3600 + 60
    );
    let serial = issued.certificate.serial.clone();

    let key = ca_pki::KeyPair::generate(ca_pki::KeyType::Rsa2048).expect("key");
    let csr = ca_pki::create_csr(
        &key,
        "csr.test",
        &ca_pki::Sans::parse(&["csr.test"]).expect("sans"),
    )
    .expect("csr");
    let from_csr = c(
        n,
        IssueCert {
            id: id.clone(),
            input: IssueInput {
                csr,
                ..Default::default()
            },
        },
    )
    .await
    .expect("csr");
    assert!(from_csr.private_key_pem.is_none());
    assert_eq!(from_csr.certificate.key_algorithm, "RSA 2048");

    let too_long = c(
        n,
        IssueCert {
            id: id.clone(),
            input: IssueInput {
                common_name: "x.test".into(),
                validity: "9000h".into(),
                ..Default::default()
            },
        },
    )
    .await;
    assert!(too_long.expect_err("too long").message.contains("outside"));

    // List and search.
    let list = c(
        n,
        ListCerts {
            id: id.clone(),
            query: "APP.test".into(),
            limit: 10,
            ..Default::default()
        },
    )
    .await
    .expect("list");
    assert_eq!(list.total, 1);
    assert_eq!(list.counts.get("valid"), Some(&2));
    let by_hex = c(
        n,
        GetCert {
            id: id.clone(),
            serial: issued.certificate.serial_hex.clone(),
        },
    )
    .await
    .expect("hex");
    assert_eq!(by_hex.serial, serial);
    assert!(by_hex.pem.is_some());

    // Enable the CRL (with restart), revoke.
    let cfg = c(n, GetConfig { id: id.clone() }).await.expect("config");
    let mut s = cfg.settings.expect("settings");
    s.crl_enabled = true;
    s.crl_generate_on_revoke = true;
    let applied = c(
        n,
        ApplyConfig {
            id: id.clone(),
            version: cfg.version.clone(),
            change: ConfigChange::Settings(s),
            restart: true,
        },
    )
    .await
    .expect("apply");
    assert!(applied.changed && applied.restarted && !applied.rolled_back);
    let stale = c(
        n,
        ApplyConfig {
            id: id.clone(),
            version: cfg.version,
            change: ConfigChange::Raw("{}".into()),
            restart: false,
        },
    )
    .await;
    assert_eq!(stale.expect_err("stale").code, ErrorCode::ConfigConflict);
    let cfg = c(n, GetConfig { id: id.clone() }).await.expect("config");
    assert_eq!(cfg.history.len(), 1);

    let crl = c(n, GetCrl { id: id.clone() }).await.expect("crl");
    assert!(crl.available && crl.entries.is_empty());
    c(
        n,
        RevokeCert {
            id: id.clone(),
            serial: serial.clone(),
            reason_code: 1,
            reason: "Test".into(),
        },
    )
    .await
    .expect("revoke");
    let again = c(
        n,
        RevokeCert {
            id: id.clone(),
            serial: serial.clone(),
            reason_code: 1,
            reason: String::new(),
        },
    )
    .await;
    assert_eq!(again.expect_err("duplicate").code, ErrorCode::Invalid);
    let crl = c(n, GetCrl { id: id.clone() }).await.expect("crl");
    assert_eq!(crl.number.as_deref(), Some("2"));
    assert_eq!(crl.entries.len(), 1);
    assert_eq!(crl.entries[0].serial, serial);
    assert!(
        https_get(port, &root_pem, "/1.0/crl")
            .await
            .starts_with("HTTP/1.1 200")
    );
    let revoked = c(
        n,
        ListCerts {
            id: id.clone(),
            status: Some(CertStatus::Revoked),
            ..Default::default()
        },
    )
    .await
    .expect("list");
    assert_eq!(revoked.total, 1);

    // Port change without restart → restart pending.
    let cfg = c(n, GetConfig { id: id.clone() }).await.expect("config");
    let mut s = cfg.settings.expect("settings");
    s.port = u32::from(os_port());
    c(
        n,
        ApplyConfig {
            id: id.clone(),
            version: cfg.version,
            change: ConfigChange::Settings(s),
            restart: false,
        },
    )
    .await
    .expect("port");
    assert!(
        c(n, GetCa { id: id.clone() })
            .await
            .expect("ca")
            .config_pending
    );

    // Backup.
    let short = c(
        n,
        Backup {
            id: id.clone(),
            password: "short".into(),
        },
    )
    .await;
    assert_eq!(short.expect_err("short").code, ErrorCode::Invalid);
    let backup = c(
        n,
        Backup {
            id: id.clone(),
            password: "a long password".into(),
        },
    )
    .await
    .expect("backup");
    use base64::Engine;
    let zip_bytes = base64::engine::general_purpose::STANDARD
        .decode(backup.zip)
        .expect("base64");
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).expect("zip");
    let names: Vec<String> = zip
        .file_names()
        .filter_map(|n| n.ok().map(|n| n.into_owned()))
        .collect();
    for want in [
        "manifest.json",
        "root_ca.crt",
        "intermediate_ca_key.pem",
        "root_ca_key.pem",
        "ca.db",
        "config.json",
    ] {
        assert!(
            names.iter().any(|n| n == want),
            "{want} missing in {names:?}"
        );
    }
    let mut key_pem = String::new();
    std::io::Read::read_to_string(
        &mut zip.by_name("intermediate_ca_key.pem").expect("key"),
        &mut key_pem,
    )
    .expect("read");
    ca_pki::parse_private_key_pem(&key_pem, Some("a long password")).expect("key can be decrypted");

    // Logs, stop, archive, delete.
    let logs = c(
        n,
        GetLogs {
            id: id.clone(),
            lines: 1000,
        },
    )
    .await
    .expect("logs");
    assert!(logs.iter().any(|l| l.contains("Certificate issued")));
    assert!(logs.iter().any(|l| l.contains("path=/health")));
    let deleted = c(n, DeleteCa { id: id.clone() }).await;
    assert_eq!(deleted.expect_err("active").code, ErrorCode::NotArchived);
    let archived = c(n, ArchiveCa { id: id.clone() }).await.expect("archive");
    assert_eq!(archived.status.state, CaState::Stopped);
    assert!(
        c(n, ListCas { archived: false })
            .await
            .expect("list")
            .is_empty()
    );
    let start = c(n, StartCa { id: id.clone() }).await;
    assert_eq!(start.expect_err("archived").code, ErrorCode::Archived);
    c(n, RestoreCa { id: id.clone() }).await.expect("restore");
    c(n, ArchiveCa { id: id.clone() }).await.expect("archive");
    c(n, DeleteCa { id: id.clone() }).await.expect("delete");
    assert_eq!(
        c(n, GetCa { id }).await.expect_err("gone").code,
        ErrorCode::NotFound
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_and_reopen() {
    let t = open("import");
    let n = &t.node;
    // Generate and import a foreign root + intermediate.
    let rk = ca_pki::KeyPair::generate(ca_pki::KeyType::EcP384).expect("k");
    let now = crate::now();
    let root = ca_pki::ParsedCert::from_der(
        &ca_pki::create_root(
            &rk,
            ca_pki::build_name("Ext Root", None, None).expect("n"),
            now - 60,
            now + 86400 * 365,
        )
        .expect("root"),
    )
    .expect("p");
    let signer = ca_pki::CaSigner::new(root.clone(), rk).expect("s");
    let ik = ca_pki::KeyPair::generate(ca_pki::KeyType::EcP256).expect("k");
    let int = ca_pki::ParsedCert::from_der(
        &ca_pki::create_intermediate(
            &signer,
            ik.spki().expect("s"),
            ca_pki::build_name("Ext Int", None, None).expect("n"),
            now - 60,
            now + 86400 * 100,
        )
        .expect("int"),
    )
    .expect("p");
    let mut input = create_input("Import", 0);
    input.port = u32::from(os_port());
    input.root_mode = "import-intermediate".into();
    input.root_cert_pem = root.to_pem();
    input.intermediate_cert_pem = int.to_pem();
    input.intermediate_key_pem = ca_pki::private_key_pem(&ik, Some("pw123456")).expect("pem");
    input.start_now = false;
    input.autostart = true;

    let mut wrong = input.clone();
    wrong.intermediate_key_password = "wrong".into();
    let e = c(
        n,
        CreateCa {
            id: "ca-dddddddd".into(),
            created_by: "a".into(),
            input: wrong,
        },
    )
    .await
    .expect_err("pw");
    assert!(e.message.contains("intermediate key"), "{}", e.message);

    input.intermediate_key_password = "pw123456".into();
    let ca = c(
        n,
        CreateCa {
            id: "ca-dddddddd".into(),
            created_by: "a".into(),
            input,
        },
    )
    .await
    .expect("import")
    .ca;
    assert!(!ca.root_key_stored);
    assert_eq!(ca.status.state, CaState::Stopped);
    assert_eq!(ca.root.expect("root").key_algorithm, "ECDSA P-384");

    // Reopen: the CA is loaded and started via autostart.
    t.node.shutdown();
    let reopened = Node::open(NodeOptions {
        dir: t.dir.clone(),
        port_min: 0,
        port_max: 0,
        bind_host: "127.0.0.1".into(),
        hostname: "testhost".into(),
        version: "test".into(),
    })
    .expect("reopen");
    let mut state = CaState::Stopped;
    for _ in 0..50 {
        state = c(
            &reopened,
            GetCa {
                id: "ca-dddddddd".into(),
            },
        )
        .await
        .expect("get")
        .status
        .state;
        if state == CaState::Running {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(state, CaState::Running);
    reopened.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exports_keys_from_data_dir() {
    let t = open("export");
    let mut input = create_input("Export", os_port());
    input.start_now = false;
    let id = "ca-aaaaaaaa";
    let msg = CreateCa {
        id: id.into(),
        created_by: "admin".into(),
        input,
    };
    let ca = c(&t.node, msg).await.expect("create").ca;
    let password = "a-long-password";
    let keys = crate::export_keys(&t.dir, id, Some(password)).expect("export");
    assert_eq!(keys.len(), 2);
    let (purpose, pem) = &keys[1];
    assert_eq!(*purpose, "intermediate");
    assert!(pem.contains("ENCRYPTED PRIVATE KEY"));
    assert!(ca_pki::parse_private_key_pem(pem, Some("wrong")).is_err());
    let key = ca_pki::parse_private_key_pem(pem, Some(password)).expect("readable");
    assert_eq!(key.key_type().as_str(), ca.key_type);
    let plain = crate::export_keys(&t.dir, id, None).expect("export");
    assert!(plain[0].1.contains("BEGIN PRIVATE KEY"));
    for bad in ["ca-bbbbbbbb", "../cas/ca-aaaaaaaa", ""] {
        assert!(crate::export_keys(&t.dir, bad, None).is_err());
    }
}

/// Backups at the same time must not use the same temporary file, even if the
/// CA has the same ID (here on several nodes, which do not wait for each other).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_backups() {
    let backup = async |name: &str, start: &tokio::sync::Barrier| {
        let t = open(name);
        let id = "ca-aaaaaaaa".to_string();
        let msg = CreateCa {
            id: id.clone(),
            created_by: "admin".into(),
            input: create_input("Backups", os_port()),
        };
        c(&t.node, msg).await.expect("create");
        start.wait().await;
        let password = "a long password".into();
        c(&t.node, Backup { id, password }).await.map(|_| ())
    };
    let start = tokio::sync::Barrier::new(4);
    let (a, b, c, d) = tokio::join!(
        backup("backup1", &start),
        backup("backup2", &start),
        backup("backup3", &start),
        backup("backup4", &start),
    );
    for r in [a, b, c, d] {
        r.expect("backup");
    }
}
