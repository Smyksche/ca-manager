//! Tests of the ACME server with our own counterparts for the checks.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Redirect, Response};
use ca_pki::jose::{Jwk, sign_jws};
use ca_pki::{KeyPair, KeyType, ParsedCert, San, Sans, base64url, create_csr, pem, sha256};
use ca_protocol::*;
use serde_json::{Map, Value, json};

use super::{Net, dns, store};
use crate::server::{Resolver, certified_key};
use crate::step_tests::Fixture;
use crate::tests::c;

type Shared<T> = Arc<Mutex<T>>;

const DIR: &str = "/acme/acme";

fn new_key() -> KeyPair {
    KeyPair::generate(KeyType::EcP256).expect("key")
}

/// Public key as JWK (P-256).
fn jwk(key: &KeyPair) -> Value {
    let spki = key.spki().expect("spki");
    let point = spki.subject_public_key.raw_bytes();
    json!({
        "kty": "EC", "crv": "P-256",
        "x": base64url(&point[1..33]), "y": base64url(&point[33..]),
    })
}

fn csr(key: &KeyPair, cn: &str, sans: &[&str]) -> String {
    let text = create_csr(key, cn, &Sans::parse(sans).expect("sans")).expect("csr");
    base64url(&pem::parse_all(&text).expect("pem")[0].der)
}

/// Counterparts of the checks: web server, DNS server, TLS server.
#[derive(Default, Clone)]
struct Peers {
    /// Path → response; a leading `>` redirects.
    http: Shared<HashMap<String, String>>,
    txt: Shared<Vec<String>>,
    /// Name and digest in the certificate.
    tls: Shared<Option<(San, Vec<u8>)>>,
}

impl Peers {
    async fn start(&self) -> Net {
        async fn answer(State(p): State<Peers>, uri: Uri) -> Response {
            match p.http.lock().expect("lock").get(uri.path()) {
                None => StatusCode::NOT_FOUND.into_response(),
                Some(a) => match a.strip_prefix('>') {
                    Some(to) => Redirect::temporary(to).into_response(),
                    None => a.clone().into_response(),
                },
            }
        }
        let listen = || tokio::net::TcpListener::bind("127.0.0.1:0");
        let http = listen().await.expect("bind");
        let tls = listen().await.expect("bind");
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let net = Net {
            http_port: http.local_addr().expect("addr").port(),
            tls_port: tls.local_addr().expect("addr").port(),
            dns: vec![udp.local_addr().expect("addr")],
            host: Some(Ipv4Addr::LOCALHOST.into()),
            patience: Duration::from_millis(1500),
        };
        let app = Router::new().fallback(answer).with_state(self.clone());
        tokio::spawn(async move {
            let svc = hyper_util::service::TowerToHyperService::new(app);
            while let Ok((tcp, _)) = http.accept().await {
                let conn = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tcp), svc.clone());
                tokio::spawn(conn);
            }
        });
        let txt = self.txt.clone();
        tokio::spawn(async move {
            let mut buf = [0; 1500];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                let records: Vec<_> = txt
                    .lock()
                    .expect("lock")
                    .iter()
                    .map(|t| dns::tests::text(t))
                    .collect();
                let msg = dns::tests::reply(&buf[..n], [0x81, 0x80], &records);
                let _ = udp.send_to(&msg, from).await;
            }
        });
        let cert = self.tls.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = tls.accept().await {
                let Some((name, digest)) = cert.lock().expect("lock").clone() else {
                    continue;
                };
                tokio::spawn(async move {
                    let key = new_key();
                    let der = ca_pki::create_challenge_cert(&key, &name, &digest).expect("cert");
                    // rustls itself rejects the critical extension.
                    let cert = certified_key(vec![der], &key).expect("cert");
                    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .with_safe_default_protocol_versions()
                    .expect("tls")
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(Resolver::new(cert)));
                    cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
                    let _ = tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
                        .accept(tcp)
                        .await;
                });
            }
        });
        net
    }

    fn serve(&self, path: &str, answer: &str) {
        self.http
            .lock()
            .expect("lock")
            .insert(path.into(), answer.into());
    }
}

struct Reply {
    status: u16,
    headers: HeaderMap,
    body: Value,
    text: String,
}

impl Reply {
    fn is(&self, status: u16, kind: &str) {
        assert_eq!(
            (self.status, self.body["type"].as_str()),
            (
                status,
                Some(format!("urn:ietf:params:acme:error:{kind}").as_str())
            ),
            "{}",
            self.body
        );
        assert_eq!(self.headers["content-type"], "application/problem+json");
    }

    fn ok(self, status: u16) -> Self {
        assert_eq!(self.status, status, "{}", self.text);
        self
    }

    fn location(&self) -> String {
        self.headers["location"].to_str().expect("text").to_string()
    }
}

/// An ACME client with its own account.
struct Client<'a> {
    f: &'a Fixture,
    key: KeyPair,
    kid: String,
}

fn path(url: &str) -> &str {
    url.strip_prefix("https://localhost").expect("own address")
}

impl<'a> Client<'a> {
    async fn new(f: &'a Fixture) -> Self {
        let mut c = Self {
            f,
            key: new_key(),
            kid: String::new(),
        };
        let res = c
            .post("/new-account", json!({"contact": ["mailto:a@b.test"]}))
            .await;
        c.kid = res.ok(201).location();
        c
    }

    async fn nonce(&self) -> String {
        let (status, h, _) = self
            .f
            .raw(
                "HEAD",
                &format!("{DIR}/new-nonce"),
                None,
                &[],
                String::new(),
            )
            .await;
        assert_eq!(status, 200);
        h["replay-nonce"].to_str().expect("text").to_string()
    }

    /// Header as sent by a real client.
    async fn header(&self, url: &str) -> Map<String, Value> {
        let mut h = Map::new();
        h.insert("nonce".into(), self.nonce().await.into());
        h.insert("url".into(), format!("https://localhost{url}").into());
        if self.kid.is_empty() {
            h.insert("jwk".into(), jwk(&self.key));
        } else {
            h.insert("kid".into(), self.kid.clone().into());
        }
        h
    }

    fn sign(&self, header: Map<String, Value>, payload: &Value) -> Value {
        let token = sign_jws(&self.key, header, payload).expect("sign");
        let p: Vec<&str> = token.split('.').collect();
        json!({"protected": p[0], "payload": p[1], "signature": p[2]})
    }

    async fn send(&self, url: &str, body: &Value, content_type: &str) -> Reply {
        let (status, headers, bytes) = self
            .f
            .raw(
                "POST",
                url,
                None,
                &[("content-type", content_type)],
                body.to_string(),
            )
            .await;
        assert!(headers.contains_key("replay-nonce"));
        Reply {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or_default(),
            text: String::from_utf8(bytes).expect("text"),
        }
    }

    async fn post(&self, url: &str, payload: Value) -> Reply {
        let url = if url.starts_with("https:") {
            path(url).to_string()
        } else {
            format!("{DIR}{url}")
        };
        let body = self.sign(self.header(&url).await, &payload);
        self.send(&url, &body, "application/jose+json").await
    }

    async fn get(&self, url: &Value) -> Reply {
        self.post(url.as_str().expect("address"), Value::Null).await
    }

    async fn order(&self, ids: &[(&str, &str)]) -> Reply {
        let ids: Vec<Value> = ids
            .iter()
            .map(|(t, v)| json!({"type": t, "value": v}))
            .collect();
        self.post("/new-order", json!({ "identifiers": ids })).await
    }

    fn key_auth(&self, token: &Value) -> String {
        let thumb = Jwk::parse(&jwk(&self.key)).expect("jwk").thumbprint;
        format!("{}.{thumb}", token.as_str().expect("Token"))
    }

    /// Challenge of a given kind from the first authorization of the order.
    async fn challenge(&self, order: &Reply, kind: &str) -> Value {
        let authz = self.get(&order.body["authorizations"][0]).await.ok(200);
        authz.body["challenges"]
            .as_array()
            .expect("list")
            .iter()
            .find(|c| c["type"] == kind)
            .expect("Challenge")
            .clone()
    }

    /// Starts the check and waits for the result.
    async fn validate(&self, ch: &Value) -> Value {
        let url = ch["url"].as_str().expect("url");
        let started = self.post(url, json!({})).await.ok(200);
        assert!(
            started
                .headers
                .get_all("link")
                .iter()
                .any(|l| { l.to_str().expect("text").ends_with(";rel=\"up\"") })
        );
        self.wait(ch).await
    }

    async fn wait(&self, ch: &Value) -> Value {
        for _ in 0..200 {
            let now = self.get(&ch["url"]).await.ok(200);
            if now.body["status"] != "processing" {
                assert!(!now.headers.contains_key("retry-after"));
                return now.body;
            }
            assert_eq!(now.headers["retry-after"], "1");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("check hangs");
    }

    async fn finalize(&self, order: &Reply, csr: &str) -> Reply {
        let url = order.body["finalize"].as_str().expect("finalize");
        self.post(url, json!({ "csr": csr })).await
    }

    /// Orders a certificate for `name` via `http-01`.
    async fn issue(&self, peers: &Peers, name: &str, key: &KeyPair) -> ParsedCert {
        let order = self.order(&[("dns", name)]).await.ok(201);
        let ch = self.challenge(&order, "http-01").await;
        peers.serve_token(&ch, &self.key_auth(&ch["token"]));
        assert_eq!(self.validate(&ch).await["status"], "valid");
        let done = self.finalize(&order, &csr(key, "", &[name])).await.ok(200);
        let chain = self.get(&done.body["certificate"]).await.ok(200);
        ParsedCert::from_pem(&chain.text).expect("certificate")
    }
}

impl Peers {
    fn serve_token(&self, ch: &Value, answer: &str) {
        let token = ch["token"].as_str().expect("Token");
        self.serve(&format!("/.well-known/acme-challenge/{token}"), answer);
    }
}

async fn setup(name: &str) -> (Fixture, Peers) {
    let f = Fixture::new(name).await;
    let peers = Peers::default();
    let net = peers.start().await;
    f.node().inner.acme_net.set(net).expect("not set yet");
    (f, peers)
}

/// Replaces the settings of the `acme` provisioner.
async fn set_provisioner(f: &Fixture, change: impl FnOnce(&mut Value)) {
    let list = c(f.node(), ListProvisioners { id: f.id.clone() })
        .await
        .expect("list");
    let mut p = list
        .into_iter()
        .map(|v| v.provisioner)
        .find(|p| p["name"] == "acme")
        .expect("acme");
    change(&mut p);
    c(
        f.node(),
        UpdateProvisioner {
            id: f.id.clone(),
            name: "acme".into(),
            provisioner: p,
        },
    )
    .await
    .expect("update");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_are_authenticated() {
    let (f, _) = setup("acme-auth").await;
    let (status, h, dir) = f
        .raw("GET", "/acme/acme/directory", None, &[], String::new())
        .await;
    assert_eq!(
        (status, &h["cache-control"]),
        (200, &"no-store".parse().expect("v"))
    );
    let dir: Value = serde_json::from_slice(&dir).expect("json");
    assert_eq!(dir["newOrder"], "https://localhost/acme/acme/new-order");
    // An unknown hostname does not end up in the links.
    let host = [("host", "evil.test")];
    let (_, _, other) = f
        .raw("GET", "/acme/acme/directory", None, &host, String::new())
        .await;
    let other = String::from_utf8(other).expect("text");
    assert!(other.contains(&format!("https://localhost:{}/acme", f.port)));
    assert!(!other.contains("evil"));
    for p in [
        "/acme/nope/directory",
        "/acme/acme",
        "/1.0/acme/acme/directory",
    ] {
        let (status, _, _) = f.raw("GET", p, None, &[], String::new()).await;
        assert_eq!(status, 404, "{p}");
    }
    let (status, _, _) = f
        .raw("GET", "/acme/acme/new-order", None, &[], String::new())
        .await;
    assert_eq!(status, 405);

    let a = Client::new(&f).await;
    // The same key leads to the same account.
    let same = Client {
        f: &f,
        key: KeyPair::from_pkcs8(&a.key.to_pkcs8().expect("p8")).expect("key"),
        kid: String::new(),
    };
    let again = same.post("/new-account", json!({})).await.ok(200);
    assert_eq!(again.location(), a.kid);
    assert_eq!(again.body["contact"], json!(["mailto:a@b.test"]));
    let stranger = Client {
        f: &f,
        key: new_key(),
        kid: String::new(),
    };
    let r = stranger
        .post("/new-account", json!({"onlyReturnExisting": true}))
        .await;
    r.is(400, "accountDoesNotExist");
    let r = stranger
        .post("/new-account", json!({"contact": ["tel:123"]}))
        .await;
    r.is(400, "unsupportedContact");
    // Ordering requires an account.
    stranger
        .order(&[("dns", "a.test")])
        .await
        .is(400, "malformed");

    let url = "/acme/acme/new-order";
    let payload = json!({"identifiers": [{"type": "dns", "value": "a.test"}]});
    let jose = "application/jose+json";
    let good = a.sign(a.header(url).await, &payload);
    a.send(url, &good, "application/json")
        .await
        .is(415, "malformed");
    a.send(url, &good, jose).await.ok(201);
    a.send(url, &good, jose).await.is(400, "badNonce");
    // Modified content, someone else's key.
    let mut forged = a.sign(a.header(url).await, &payload);
    forged["payload"] = base64url(b"{\"identifiers\":[]}").into();
    a.send(url, &forged, jose).await.is(400, "malformed");
    let forged = stranger.sign(a.header(url).await, &payload);
    a.send(url, &forged, jose).await.is(400, "malformed");
    // Signature for a different address or a different host.
    let forged = a.sign(a.header("/acme/acme/revoke-cert").await, &payload);
    a.send(url, &forged, jose).await.is(401, "unauthorized");
    for signed in [
        "https://evil.test/acme/acme/new-order",
        "http://localhost/acme/acme/new-order",
    ] {
        let mut h = a.header(url).await;
        h["url"] = signed.into();
        a.send(url, &a.sign(h, &payload), jose)
            .await
            .is(401, "unauthorized");
    }
    // Both or no key details, unknown account.
    let mut h = a.header(url).await;
    h.insert("jwk".into(), jwk(&a.key));
    a.send(url, &a.sign(h, &payload), jose)
        .await
        .is(400, "malformed");
    let mut h = a.header(url).await;
    h.remove("kid");
    a.send(url, &a.sign(h, &payload), jose)
        .await
        .is(400, "malformed");
    let mut h = a.header(url).await;
    h["kid"] = "https://localhost/acme/acme/account/0".into();
    a.send(url, &a.sign(h, &payload), jose)
        .await
        .is(400, "accountDoesNotExist");
    // Unsigned header and signatures without a key.
    for alg in ["none", "HS256"] {
        let mut h = a.header(url).await;
        h.insert("alg".into(), alg.into());
        let mut v = a.sign(a.header(url).await, &payload);
        v["protected"] = base64url(Value::Object(h).to_string().as_bytes()).into();
        let r = a.send(url, &v, jose).await;
        r.is(400, "badSignatureAlgorithm");
        assert_eq!(r.body["algorithms"][0], "ES256");
    }
    // RSA key too short, secret key.
    for bad in [
        json!({"kty": "RSA", "e": "AQAB", "n": base64url(&[0xff; 128])}),
        json!({"kty": "oct", "k": "AAAA"}),
    ] {
        let mut h = stranger.header("/acme/acme/new-account").await;
        h["jwk"] = bad;
        let v = stranger.sign(h, &json!({}));
        let r = a.send("/acme/acme/new-account", &v, jose).await;
        r.is(400, "badPublicKey");
    }

    // Change contact, someone else's account, deactivate.
    let r = a.post(&a.kid, json!({"contact": []})).await.ok(200);
    assert_eq!(
        (&r.body["contact"], &r.body["status"]),
        (&json!([]), &json!("valid"))
    );
    let b = Client::new(&f).await;
    b.post(&a.kid, json!({"contact": []}))
        .await
        .is(401, "unauthorized");
    let r = a
        .post(&format!("{}/orders", a.kid), Value::Null)
        .await
        .ok(200);
    assert_eq!(r.body["orders"].as_array().map(Vec::len), Some(1));
    a.post(&a.kid, json!({"status": "deactivated"}))
        .await
        .ok(200);
    a.order(&[("dns", "a.test")]).await.is(401, "unauthorized");
    same.post("/new-account", json!({}))
        .await
        .is(401, "unauthorized");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_challenge_to_certificate() {
    let (f, peers) = setup("acme-http").await;
    let a = Client::new(&f).await;
    let b = Client::new(&f).await;
    let key = new_key();
    let names = [("dns", "WWW.a.test"), ("ip", "::ffff:10.0.0.1")];
    let order = a.order(&names).await.ok(201);
    let url = Value::from(order.location());
    assert_eq!(order.body["status"], "pending");
    assert_eq!(order.body["identifiers"][0]["value"], "www.a.test");
    assert_eq!(
        order.body["identifiers"][1],
        json!({"type": "ip", "value": "10.0.0.1"})
    );
    let good = csr(&key, "www.a.test", &["www.a.test", "10.0.0.1"]);
    a.finalize(&order, &good).await.is(403, "orderNotReady");

    let ch = a.challenge(&order, "http-01").await;
    // Other accounts can neither see nor start anything.
    for url in [&url, &order.body["authorizations"][0], &ch["url"]] {
        b.get(url).await.is(401, "unauthorized");
    }
    b.post(ch["url"].as_str().expect("url"), json!({}))
        .await
        .is(401, "unauthorized");
    b.finalize(&order, &good).await.is(401, "unauthorized");

    // The web server is only ready on the second attempt; via redirect.
    let (p, answer) = (peers.clone(), a.key_auth(&ch["token"]));
    let token = ch["token"].as_str().expect("Token").to_string();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        p.serve("/new", &format!("{answer}\n"));
        p.serve(
            &format!("/.well-known/acme-challenge/{token}"),
            ">http://b.test/new",
        );
    });
    let done = a.validate(&ch).await;
    assert_eq!(done["status"], "valid", "{done}");
    assert!(done["validated"].is_string() && done["error"].is_null());
    a.finalize(&order, &good).await.is(403, "orderNotReady");
    let second = a.get(&order.body["authorizations"][1]).await.ok(200);
    let kinds: Vec<&str> = second.body["challenges"]
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|c| c["type"].as_str())
        .collect();
    assert_eq!(
        kinds,
        ["http-01", "tls-alpn-01"],
        "IP addresses have no DNS"
    );
    let ch = &second.body["challenges"][0];
    peers.serve_token(ch, &a.key_auth(&ch["token"]));
    assert_eq!(a.validate(ch).await["status"], "valid");
    assert_eq!(a.get(&url).await.body["status"], "ready");

    // The CSR must have exactly the ordered names and its own key.
    for (cn, sans) in [
        ("", &["www.a.test"][..]),
        ("", &["www.a.test", "10.0.0.1", "x.test"]),
        ("x.test", &["www.a.test", "10.0.0.1"]),
        ("", &["www.a.test", "10.0.0.1", "u@a.test"]),
        ("Not a name", &["www.a.test", "10.0.0.1"]),
    ] {
        a.finalize(&order, &csr(&key, cn, sans))
            .await
            .is(400, "badCSR");
    }
    a.finalize(&order, "AAAA").await.is(400, "badCSR");
    let own = csr(&a.key, "", &["www.a.test", "10.0.0.1"]);
    a.finalize(&order, &own).await.is(400, "badCSR");

    let done = a.finalize(&order, &good).await.ok(200);
    assert_eq!(done.body["status"], "valid");
    let cert_url = done.body["certificate"].clone();
    // Finalizing again changes nothing.
    assert_eq!(
        a.finalize(&order, &good).await.ok(200).body["certificate"],
        cert_url
    );
    b.get(&cert_url).await.is(401, "unauthorized");
    let res = a.get(&cert_url).await.ok(200);
    assert_eq!(
        res.headers["content-type"],
        "application/pem-certificate-chain"
    );
    let chain = ParsedCert::all_from_pem(&res.text).expect("chain");
    assert_eq!(chain.len(), 2);
    ca_pki::verify_issued_by(&chain[0], &chain[1]).expect("signed");
    assert_eq!(chain[0].info().common_name, "www.a.test");
    assert_eq!(chain[0].info().sans, ["www.a.test", "10.0.0.1"]);
    let ext = chain[0].provisioner().expect("extension");
    assert_eq!((ext.kind, ext.name.as_str()), (6, "acme"));

    // Revocation: someone else's account, wrong reason, then our own.
    let cert = base64url(chain[0].der());
    let revoke = async |who: &Client<'_>, v: Value| who.post("/revoke-cert", v).await;
    revoke(&b, json!({"certificate": cert}))
        .await
        .is(401, "unauthorized");
    revoke(&a, json!({"certificate": cert, "reason": 7}))
        .await
        .is(400, "badRevocationReason");
    revoke(&a, json!({"certificate": "AAAA"}))
        .await
        .is(400, "malformed");
    let ca = base64url(chain[1].der());
    revoke(&a, json!({"certificate": ca}))
        .await
        .is(401, "unauthorized");
    revoke(&a, json!({"certificate": cert, "reason": 4}))
        .await
        .ok(200);
    revoke(&a, json!({"certificate": cert}))
        .await
        .is(400, "alreadyRevoked");
    let list = c(
        f.node(),
        ListCerts {
            id: f.id.clone(),
            ..Default::default()
        },
    )
    .await
    .expect("list");
    let r = list.items[0].revocation.clone().expect("revoked");
    assert!(r.acme && r.reason_code == 4);

    // The certificate's key works even without an account.
    let leaf = a.issue(&peers, "b.test", &key).await;
    assert_eq!(leaf.info().common_name, "", "CN only on request");
    let v = json!({"certificate": base64url(leaf.der())});
    let mut holder = Client {
        f: &f,
        key: new_key(),
        kid: String::new(),
    };
    revoke(&holder, v.clone()).await.is(401, "unauthorized");
    holder.key = key;
    revoke(&holder, v).await.ok(200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_checks_are_final_and_discreet() {
    let (f, peers) = setup("acme-fail").await;
    let a = Client::new(&f).await;
    let order = a.order(&[("dns", "a.test")]).await.ok(201);
    let ch = a.challenge(&order, "http-01").await;
    peers.serve_token(&ch, "secret content");
    let done = a.validate(&ch).await;
    assert_eq!(done["status"], "invalid");
    assert_eq!(
        done["error"]["type"],
        "urn:ietf:params:acme:error:unauthorized"
    );
    assert!(!done.to_string().contains("secret"), "{done}");
    assert_eq!(
        a.get(&order.location().into()).await.body["status"],
        "invalid"
    );
    a.finalize(&order, &csr(&new_key(), "", &["a.test"]))
        .await
        .is(403, "orderNotReady");
    // A second attempt at the same check is not possible.
    peers.serve_token(&ch, &a.key_auth(&ch["token"]));
    assert_eq!(a.validate(&ch).await["status"], "invalid");

    // Response with another account's key, forbidden redirect.
    let b = Client::new(&f).await;
    let order = a.order(&[("dns", "a.test")]).await.ok(201);
    let ch = a.challenge(&order, "http-01").await;
    peers.serve_token(&ch, &b.key_auth(&ch["token"]));
    assert_eq!(a.validate(&ch).await["status"], "invalid");
    let order = a.order(&[("dns", "a.test")]).await.ok(201);
    let ch = a.challenge(&order, "http-01").await;
    peers.serve_token(&ch, ">http://localhost:8080/x");
    let done = a.validate(&ch).await;
    assert_eq!(
        done["error"]["type"],
        "urn:ietf:params:acme:error:connection"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_and_tls_challenges() {
    let (f, peers) = setup("acme-dns").await;
    let a = Client::new(&f).await;
    let digest = |ch: &Value| sha256(a.key_auth(&ch["token"]).as_bytes()).to_vec();

    let order = a
        .order(&[("dns", "*.a.test"), ("dns", "a.test")])
        .await
        .ok(201);
    for (i, wildcard) in [(0, true), (1, false)] {
        let authz = a.get(&order.body["authorizations"][i]).await.ok(200);
        assert_eq!(
            authz.body["identifier"],
            json!({"type": "dns", "value": "a.test"})
        );
        assert_eq!(authz.body["wildcard"] == true, wildcard);
        let list = authz.body["challenges"].as_array().expect("list");
        assert_eq!(list.len(), if wildcard { 1 } else { 3 });
        let ch = list.iter().find(|c| c["type"] == "dns-01").expect("dns-01");
        // Both records are under the same name.
        peers.txt.lock().expect("lock").push(base64url(&digest(ch)));
        assert_eq!(a.validate(ch).await["status"], "valid");
    }
    let key = new_key();
    let done = a
        .finalize(&order, &csr(&key, "", &["*.a.test", "a.test"]))
        .await;
    assert_eq!(done.ok(200).body["status"], "valid");
    // Wrong record.
    let order = a.order(&[("dns", "a.test")]).await.ok(201);
    let done = a.validate(&a.challenge(&order, "dns-01").await).await;
    assert_eq!(
        done["error"]["type"],
        "urn:ietf:params:acme:error:unauthorized"
    );

    for (kind, value) in [("dns", "a.test"), ("ip", "10.0.0.1"), ("ip", "2001:db8::1")] {
        let order = a.order(&[(kind, value)]).await.ok(201);
        let ch = a.challenge(&order, "tls-alpn-01").await;
        let san = San::parse(value).expect("san");
        *peers.tls.lock().expect("lock") = Some((san, digest(&ch)));
        let done = a.validate(&ch).await;
        assert_eq!(done["status"], "valid", "{value}: {done}");
    }
    // Different name, different digest.
    let other = San::Dns("b.test".into());
    let same = San::Dns("a.test".into());
    for (san, right) in [(other, true), (same, false)] {
        let order = a.order(&[("dns", "a.test")]).await.ok(201);
        let ch = a.challenge(&order, "tls-alpn-01").await;
        let value = if right { digest(&ch) } else { vec![0; 32] };
        *peers.tls.lock().expect("lock") = Some((san, value));
        assert_eq!(a.validate(&ch).await["status"], "invalid");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_of_the_provisioner_apply() {
    let (f, peers) = setup("acme-rules").await;
    let a = Client::new(&f).await;
    for (kind, value) in [
        ("dns", "10.0.0.1"),
        ("dns", "10.1"),
        ("dns", "a.0x1"),
        ("dns", "a.test."),
        ("dns", " a.test"),
        ("dns", "a@b.test"),
        ("dns", "*.*.test"),
        ("dns", "müller.test"),
        ("dns", ""),
        ("ip", "a.test"),
    ] {
        a.order(&[(kind, value)])
            .await
            .is(400, "rejectedIdentifier");
    }
    a.order(&[("email", "a@b.test")])
        .await
        .is(400, "unsupportedIdentifier");
    a.order(&[]).await.is(400, "malformed");
    a.order(&[("dns", "a.test"); 101])
        .await
        .is(400, "malformed");

    f.set_policy(json!({"x509": {"allow": {"dns": ["*.a.test"]}}}))
        .await;
    a.order(&[("dns", "b.test")])
        .await
        .is(400, "rejectedIdentifier");

    set_provisioner(&f, |p| {
        p["details"]["ACME"] = json!({"challenges": ["HTTP_01"], "forceCn": true});
        p["claims"] = json!({"x509": {"durations": {"default": "2h", "max": "4h"}}});
    })
    .await;
    f.set_policy(json!({"x509": {"allow": {"dns": ["*.a.test"]}, "allowWildcardNames": true}}))
        .await;
    a.order(&[("dns", "*.a.test")])
        .await
        .is(400, "rejectedIdentifier");
    let cert = a.issue(&peers, "x.a.test", &new_key()).await.info();
    assert_eq!(cert.common_name, "x.a.test", "forceCn");
    assert_eq!(cert.not_after - cert.not_before, 2 * 3600 + 60);

    // Lifetime too long: the order stays open.
    let id = json!([{"type": "dns", "value": "x.a.test"}]);
    let late = Timestamp(Timestamp::now().0 + 86_400).to_string();
    let v = json!({"identifiers": id, "notAfter": late});
    let order = a.post("/new-order", v).await.ok(201);
    assert_eq!(order.body["notAfter"], late);
    let ch = a.challenge(&order, "http-01").await;
    peers.serve_token(&ch, &a.key_auth(&ch["token"]));
    assert_eq!(a.validate(&ch).await["status"], "valid");
    let req = csr(&new_key(), "", &["x.a.test"]);
    a.finalize(&order, &req).await.is(403, "unauthorized");
    assert_eq!(
        a.get(&order.location().into()).await.body["status"],
        "ready"
    );
    // The policy still applies at issuance.
    set_provisioner(&f, |p| p["claims"] = Value::Null).await;
    f.set_policy(json!({"x509": {"deny": {"dns": ["x.a.test"]}}}))
        .await;
    a.finalize(&order, &req).await.is(403, "unauthorized");
    f.set_policy(json!({})).await;
    // A webhook that does not approve (here: unreachable) prevents the certificate.
    let hook = json!({"name": "check", "url": "https://127.0.0.1:1/", "kind": "AUTHORIZING"});
    let hook = CreateWebhook {
        id: f.id.clone(),
        provisioner: "acme".into(),
        webhook: hook,
    };
    c(f.node(), hook).await.expect("Webhook");
    a.finalize(&order, &req).await.is(403, "unauthorized");
    let hook = DeleteWebhook {
        id: f.id.clone(),
        provisioner: "acme".into(),
        name: "check".into(),
    };
    c(f.node(), hook).await.expect("Webhook");
    f.set_policy(json!({"x509": {"deny": {"dns": ["y.a.test"]}}}))
        .await;
    a.finalize(&order, &req).await.ok(200);

    // Without the provisioner its accounts are gone as well.
    c(
        f.node(),
        DeleteProvisioner {
            id: f.id.clone(),
            name: "acme".into(),
        },
    )
    .await
    .expect("delete");
    let ca = f.node().inner.ca(&f.id).expect("ca");
    let left: i64 = ca
        .with_db(|c| {
            c.query_row(
                "SELECT (SELECT COUNT(*) FROM acme_accounts) + (SELECT COUNT(*) FROM acme_orders)
                 + (SELECT COUNT(*) FROM acme_authzs) + (SELECT COUNT(*) FROM acme_challenges)",
                [],
                |r| r.get(0),
            )
            .map_err(crate::db::db_err)
        })
        .expect("count");
    assert_eq!(left, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_expiry_and_cleanup() {
    let (f, peers) = setup("acme-restart").await;
    let a = Client::new(&f).await;
    let order = a.order(&[("dns", "a.test")]).await.ok(201);
    let ch = a.challenge(&order, "http-01").await;
    let started = a
        .post(ch["url"].as_str().expect("url"), json!({}))
        .await
        .ok(200);
    assert_eq!(started.body["status"], "processing");
    // Stopping aborts the check, after the start it continues.
    c(f.node(), StopCa { id: f.id.clone() })
        .await
        .expect("stop");
    peers.serve_token(&ch, &a.key_auth(&ch["token"]));
    tokio::time::sleep(Duration::from_millis(300)).await;
    c(f.node(), StartCa { id: f.id.clone() })
        .await
        .expect("start");
    assert_eq!(a.wait(&ch).await["status"], "valid");
    a.finalize(&order, &csr(&new_key(), "", &["a.test"]))
        .await
        .ok(200);

    // Withdraw the authorization.
    let order = a.order(&[("dns", "a.test")]).await.ok(201);
    let authz = order.body["authorizations"][0].as_str().expect("authz");
    let r = a
        .post(authz, json!({"status": "deactivated"}))
        .await
        .ok(200);
    assert_eq!(r.body["status"], "deactivated");
    assert_eq!(
        a.get(&order.location().into()).await.body["status"],
        "invalid"
    );

    // Expired orders are no longer valid and disappear later.
    let order = a.order(&[("dns", "a.test")]).await.ok(201);
    let id = order.location().rsplit('/').next().expect("ID").to_string();
    let ca = f.node().inner.ca(&f.id).expect("ca");
    let t = crate::now();
    let later = t + 86_401;
    let o = ca
        .with_db(|c| store::order(c, &id, later))
        .expect("db")
        .expect("present");
    assert_eq!(
        (o.status.name(), o.authzs[0].status.name()),
        ("invalid", "expired")
    );
    let there = |now: i64| {
        ca.with_db(|c| {
            store::purge(c, now)?;
            store::order(c, &id, now)
        })
        .expect("db")
        .is_some()
    };
    assert!(there(later));
    assert!(!there(t + 9 * 86_400));
    // The account remains.
    a.post(&a.kid, Value::Null).await.ok(200);

    // Limit for open orders.
    let account = a.kid.rsplit('/').next().expect("ID").to_string();
    ca.with_db(|c| {
        for i in 0..super::MAX_OPEN_ORDERS {
            let o = store::Order {
                id: format!("o{i}"),
                account: account.clone(),
                status: store::Status::Pending,
                expires_at: t + 1000,
                not_before: None,
                not_after: None,
                serial: None,
                authzs: Vec::new(),
            };
            store::insert_order(c, &o)?;
        }
        Ok(())
    })
    .expect("create");
    a.order(&[("dns", "a.test")]).await.is(429, "rateLimited");
}
