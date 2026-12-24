//! Tests of the step CLI endpoints: tokens, provisioners, policy, OIDC, webhooks.

#[path = "move_tests.rs"]
mod moves;
#[path = "ssh_tests.rs"]
mod ssh;

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::Request;
use axum::{Json, Router, routing::get, routing::post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_pki::jose::{decrypt_jwe, sign_jws};
use ca_pki::{KeyPair, KeyType, ParsedCert, Sans, create_csr, hmac_sha256};
use ca_protocol::*;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Map, Value, json};

use crate::Node;
use crate::tests::{TestNode, c, create_input, open, os_port};

const PW: &str = "a-long-password";

/// Running CA with credentials for requests.
pub(crate) struct Fixture {
    pub t: TestNode,
    pub id: String,
    pub port: u16,
    pub root: ParsedCert,
}

struct Jwk {
    name: String,
    kid: String,
    key: KeyPair,
}

fn now() -> i64 {
    Timestamp::now().0
}

fn hdr(k: &str, v: impl Into<Value>) -> Map<String, Value> {
    Map::from_iter([(k.to_string(), v.into())])
}

fn csr(key: &KeyPair, cn: &str, sans: &[&str]) -> String {
    create_csr(key, cn, &Sans::parse(sans).expect("sans")).expect("csr")
}

fn new_key() -> KeyPair {
    KeyPair::generate(KeyType::EcP256).expect("key")
}

impl Fixture {
    pub(crate) async fn new(name: &str) -> Self {
        let t = open(name);
        let port = os_port();
        let mut input = create_input("Step", port);
        input.acme = true;
        let created = c(
            &t.node,
            CreateCa {
                id: "ca-stepstep".into(),
                created_by: "x".into(),
                input,
            },
        )
        .await
        .expect("create");
        assert_eq!(created.start_error, None);
        assert!(created.ca.acme_enabled);
        let id = created.ca.id;
        let root = c(
            &t.node,
            GetCaCert {
                id: id.clone(),
                which: "root".into(),
            },
        )
        .await
        .expect("root");
        Self {
            t,
            id,
            port,
            root: ParsedCert::from_pem(&root).expect("root"),
        }
    }

    pub(crate) fn node(&self) -> &Node {
        &self.t.node
    }

    fn aud(&self, path: &str) -> String {
        format!("https://localhost:{}/1.0/{path}", self.port)
    }

    async fn add(&self, provisioner: Value) -> Result<CreatedProvisioner, NodeError> {
        c(
            self.node(),
            CreateProvisioner {
                id: self.id.clone(),
                provisioner,
                jwk_password: String::new(),
            },
        )
        .await
    }

    async fn add_jwk(&self, name: &str, claims: Value) -> Jwk {
        let created = c(
            self.node(),
            CreateProvisioner {
                id: self.id.clone(),
                provisioner: json!({"type": "JWK", "name": name, "claims": claims}),
                jwk_password: PW.into(),
            },
        )
        .await
        .expect("JWK");
        assert_eq!(created.jwk_password, None, "own password");
        // Like the step CLI: load the encrypted key from the CA.
        let (_, list) = self.get("/provisioners").await;
        let p = list["provisioners"]
            .as_array()
            .expect("list")
            .iter()
            .find(|p| p["name"] == name)
            .expect("entry")
            .clone();
        let kid = p["key"]["kid"].as_str().expect("kid").to_string();
        let (status, key) = self
            .get(&format!("/1.0/provisioners/{kid}/encrypted-key"))
            .await;
        assert_eq!((status, &key["key"]), (200, &p["encryptedKey"]));
        let jwk: Value = serde_json::from_slice(
            &decrypt_jwe(PW, key["key"].as_str().expect("key")).expect("JWE"),
        )
        .expect("json");
        Jwk {
            name: name.into(),
            kid,
            key: ec_key(&jwk),
        }
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        self.request("GET", path, None, &[], Value::Null).await
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        self.request("POST", path, None, &[], body).await
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        identity: Option<(&[ParsedCert], &KeyPair)>,
        headers: &[(&str, &str)],
        body: Value,
    ) -> (u16, Value) {
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let (status, _, bytes) = self.raw(method, path, identity, headers, body).await;
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    pub(crate) async fn raw(
        &self,
        method: &str,
        path: &str,
        identity: Option<(&[ParsedCert], &KeyPair)>,
        headers: &[(&str, &str)],
        body: String,
    ) -> (u16, axum::http::HeaderMap, Vec<u8>) {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.root.der().to_vec()))
            .expect("root");
        let b = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("tls")
        .with_root_certificates(roots);
        let cfg = match identity {
            None => b.with_no_client_auth(),
            Some((chain, key)) => b
                .with_client_auth_cert(
                    chain
                        .iter()
                        .map(|c| CertificateDer::from(c.der().to_vec()))
                        .collect(),
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_pkcs8().expect("key"))),
                )
                .expect("client"),
        };
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", self.port))
            .await
            .expect("connect");
        let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").expect("name"), tcp)
            .await
            .expect("handshake");
        let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .expect("http");
        tokio::spawn(conn);
        let mut req = Request::builder().method(method).uri(path);
        if !headers.iter().any(|(k, _)| *k == "host") {
            req = req.header("host", "localhost");
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = s
            .send_request(req.body(Body::from(body)).expect("req"))
            .await
            .expect("response");
        let (parts, body) = res.into_parts();
        let bytes = axum::body::to_bytes(Body::new(body), 1 << 20)
            .await
            .expect("body");
        (parts.status.as_u16(), parts.headers, bytes.to_vec())
    }

    /// Token as created by the step CLI.
    fn claims(&self, j: &Jwk, path: &str, sub: &str, sans: &[&str]) -> Value {
        json!({
            "iss": j.name, "aud": self.aud(path), "sub": sub, "sans": sans,
            "iat": now(), "nbf": now(), "exp": now() + 300,
            "jti": ca_pki::hex(&ca_pki::random_bytes::<16>().expect("jti")),
        })
    }

    async fn sign(&self, token: &str, csr: &str) -> (u16, Value) {
        self.post("/1.0/sign", json!({"csr": csr, "ott": token}))
            .await
    }

    pub(crate) async fn set_policy(&self, policy: Value) {
        c(
            self.node(),
            SetPolicy {
                id: self.id.clone(),
                policy,
            },
        )
        .await
        .expect("policy");
    }
}

impl Jwk {
    fn token(&self, claims: &Value) -> String {
        sign_jws(&self.key, hdr("kid", self.kid.clone()), claims).expect("sign")
    }
}

/// Builds a PKCS#8 from a private JWK (P-256).
fn ec_key(jwk: &Value) -> KeyPair {
    let part = |k: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jwk[k].as_str().expect(k))
            .expect("b64")
    };
    let mut der = vec![
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
    ];
    der.extend(part("d"));
    der.extend([0xa1, 0x44, 0x03, 0x42, 0x00, 0x04]);
    der.extend(part("x"));
    der.extend(part("y"));
    KeyPair::from_pkcs8(&der).expect("PKCS#8")
}

fn chain(res: &Value) -> Vec<ParsedCert> {
    res["certChain"]
        .as_array()
        .expect("chain")
        .iter()
        .map(|c| ParsedCert::from_pem(c.as_str().expect("pem")).expect("certificate"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jwk_sign_and_attacks() {
    let f = Fixture::new("jwk").await;
    let j = f
        .add_jwk(
            "ops",
            json!({"x509": {"durations": {"default": "2h", "max": "4h"}}}),
        )
        .await;
    let key = new_key();
    let names = ["a.test", "10.0.0.1"];
    let req = csr(&key, "a.test", &names);

    let claims = f.claims(&j, "sign", "a.test", &names);
    let token = j.token(&claims);
    let (status, res) = f.sign(&token, &req).await;
    assert_eq!(status, 201, "{res}");
    let leaf = chain(&res).remove(0);
    let info = leaf.info();
    assert_eq!(info.common_name, "a.test");
    assert_eq!(leaf.sans().len(), 2);
    assert_eq!(info.not_after - info.not_before, 2 * 3600 + 60);
    let ext = leaf.provisioner().expect("extension");
    assert_eq!((ext.kind, ext.name.as_str()), (1, "ops"));
    assert_eq!(ext.credential, j.kid);
    // The list names the provisioner, also when searching.
    let list = c(
        f.node(),
        ListCerts {
            id: f.id.clone(),
            query: "ops".into(),
            ..Default::default()
        },
    )
    .await
    .expect("list");
    let p = list.items[0].provisioner.clone().expect("provisioner");
    assert_eq!((p.name.as_str(), p.kind.as_str()), ("ops", "JWK"));

    // Second use – also after a restart and with a different signature.
    let again = async |t: String| f.sign(&t, &req).await;
    assert_eq!(again(token.clone()).await.0, 401);
    c(f.node(), RestartCa { id: f.id.clone() })
        .await
        .expect("restart");
    assert_eq!(again(token).await.0, 401);
    assert_eq!(again(j.token(&claims)).await.0, 401, "same jti");

    // Modified claims in the token.
    type Change = fn(&mut Value);
    let changes: [(&str, Change); 10] = [
        ("expired", |c| c["exp"] = (now() - 120).into()),
        ("no expiry", |c| c["exp"] = Value::Null),
        ("expiry as text", |c| c["exp"] = "9999999999".into()),
        ("from the future", |c| c["nbf"] = (now() + 600).into()),
        ("foreign issuer", |c| c["iss"] = "other".into()),
        ("other CA", |c| {
            c["aud"] = "https://evil.test/1.0/sign".into()
        }),
        ("wrong purpose", |c| {
            c["aud"] = c["aud"]
                .as_str()
                .expect("aud")
                .replace("sign", "revoke")
                .into();
        }),
        ("no audience", |c| c["aud"] = Value::Null),
        ("no subject", |c| c["sub"] = "".into()),
        ("SSH token", |c| {
            c["aud"] = "https://localhost/1.0/ssh/sign".into()
        }),
    ];
    for (what, change) in changes {
        let mut v = f.claims(&j, "sign", "a.test", &names);
        change(&mut v);
        let (status, res) = f.sign(&j.token(&v), &req).await;
        assert_eq!(status, 401, "{what}: {res}");
    }
    // Foreign key with the known kid; unknown kid.
    let v = f.claims(&j, "sign", "a.test", &names);
    let forged = sign_jws(&new_key(), hdr("kid", j.kid.clone()), &v).expect("sign");
    assert_eq!(f.sign(&forged, &req).await.0, 401);
    let forged = sign_jws(&j.key, hdr("kid", "x"), &v).expect("sign");
    assert_eq!(f.sign(&forged, &req).await.0, 401);
    assert_eq!(f.sign("not.a.token", &req).await.0, 401);
    // A rejected token with a wrong signature does not invalidate the real one.
    assert_eq!(f.sign(&j.token(&v), &req).await.0, 201);

    // The CSR does not match the token.
    for (cn, sans) in [
        ("evil.test", &names[..]),
        ("a.test", &["a.test", "evil.test"]),
        ("a.test", &["a.test", "10.0.0.2"]),
    ] {
        let t = j.token(&f.claims(&j, "sign", "a.test", &names));
        let (status, res) = f.sign(&t, &csr(&key, cn, sans)).await;
        assert_eq!(status, 403, "{cn} {sans:?}: {res}");
    }
    // Binding to a specific CSR.
    let bind = |fp: &str| {
        let mut v = f.claims(&j, "sign", "a.test", &names);
        v["cnf"] = json!({ "x5rt#S256": fp });
        j.token(&v)
    };
    let fp = ca_pki::base64url(&ca_pki::parse_csr(&req).expect("csr").fingerprint);
    assert_eq!(f.sign(&bind("AAAA"), &req).await.0, 403);
    assert_eq!(f.sign(&bind(&fp), &req).await.0, 201);

    // Lifetime: within the limits of the provisioner.
    for (not_after, want) in [
        ("3h", 201),
        ("5h", 403),
        ("1m", 403),
        ("-1h", 403),
        ("x", 400),
    ] {
        let t = j.token(&f.claims(&j, "sign", "a.test", &names));
        let (status, res) = f
            .post(
                "/sign",
                json!({"csr": req, "ott": t, "notAfter": not_after}),
            )
            .await;
        assert_eq!(status, want, "{not_after}: {res}");
    }
    let (status, _) = f.post("/sign", json!({"csr": "", "ott": "x"})).await;
    assert_eq!(status, 400);

    // The policy applies here too; after that the common name is affected as well.
    f.set_policy(json!({"x509": {"allow": {"dns": ["*.ok.test"]}}}))
        .await;
    let t = j.token(&f.claims(&j, "sign", "a.test", &names));
    let (status, res) = f.sign(&t, &req).await;
    assert_eq!(status, 403);
    assert!(
        res["message"]
            .as_str()
            .is_some_and(|m| m.contains("policy"))
    );
    // … and for the web UI.
    let issue = async |name: &str| {
        c(
            f.node(),
            IssueCert {
                id: f.id.clone(),
                input: IssueInput {
                    common_name: name.into(),
                    ..Default::default()
                },
            },
        )
        .await
    };
    assert!(
        issue("a.test")
            .await
            .expect_err("policy")
            .message
            .contains("policy")
    );
    issue("a.ok.test").await.expect("allowed");

    // After the provisioner is deleted, no token is valid anymore.
    c(
        f.node(),
        DeleteProvisioner {
            id: f.id.clone(),
            name: "ops".into(),
        },
    )
    .await
    .expect("delete");
    let t = j.token(&f.claims(&j, "sign", "a.ok.test", &["a.ok.test"]));
    assert_eq!(f.sign(&t, &csr(&key, "", &["a.ok.test"])).await.0, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renew_rekey_revoke() {
    let f = Fixture::new("renew").await;
    let j = f.add_jwk("ops", Value::Null).await;
    let key = new_key();
    let get_cert = async |name: &str| {
        let t = j.token(&f.claims(&j, "sign", name, &[name]));
        let (status, res) = f.sign(&t, &csr(&key, name, &[name])).await;
        assert_eq!(status, 201, "{res}");
        chain(&res)
    };
    let old = get_cert("r.test").await;

    // Renew with the client certificate.
    let (status, res) = f
        .request("POST", "/1.0/renew", Some((&old, &key)), &[], Value::Null)
        .await;
    assert_eq!(status, 201, "{res}");
    let new = chain(&res);
    assert_eq!(new[0].sans(), old[0].sans());
    assert_eq!(new[0].provisioner(), old[0].provisioner());
    assert_ne!(new[0].serial_bytes(), old[0].serial_bytes());
    let span = |c: &ParsedCert| c.not_after() - c.not_before();
    assert_eq!(span(&new[0]), span(&old[0]));
    assert_eq!(
        f.post("/renew", Value::Null).await.0,
        400,
        "without certificate"
    );

    // New key.
    let key2 = new_key();
    let body = json!({"csr": csr(&key2, "any", &["any.test"])});
    let (status, res) = f
        .request("POST", "/rekey", Some((&old, &key)), &[], body.clone())
        .await;
    assert_eq!(status, 201, "{res}");
    let rekeyed = chain(&res);
    assert!(key2.matches_spki(&rekeyed[0].spki_der().expect("spki")));
    assert_eq!(rekeyed[0].sans(), old[0].sans(), "names stay");
    assert_eq!(f.post("/rekey", body).await.0, 400);

    // Renew with a token (for expired certificates).
    let renew_token = |signer: &KeyPair, cert: &ParsedCert, sub: &str| {
        sign_jws(
            signer,
            hdr("x5cInsecure", json!([STANDARD.encode(cert.der())])),
            &json!({
                "iss": "step-ca-client/1.0", "sub": sub, "aud": f.aud("renew"),
                "nbf": now(), "exp": now() + 300,
                "jti": ca_pki::hex(&ca_pki::random_bytes::<8>().expect("jti")),
            }),
        )
        .expect("sign")
    };
    let with_token = async |t: &str| {
        let auth = format!("Bearer {t}");
        f.request(
            "POST",
            "/renew",
            None,
            &[("authorization", &auth)],
            Value::Null,
        )
        .await
        .0
    };
    let t = renew_token(&key, &old[0], "r.test");
    assert_eq!(with_token(&t).await, 201);
    assert_eq!(with_token(&t).await, 401, "second use");
    assert_eq!(
        with_token(&renew_token(&key2, &old[0], "r.test")).await,
        401
    );
    assert_eq!(with_token(&renew_token(&key, &old[0], "x.test")).await, 401);
    // Self-made certificate with the same serial number or from a foreign CA.
    let own = ca_pki::create_root(
        &key,
        ca_pki::build_name("r.test", None, None).expect("name"),
        now() - 60,
        now() + 600,
    )
    .expect("certificate");
    let own = ParsedCert::from_der(&own).expect("parse");
    assert_eq!(with_token(&renew_token(&key, &own, "r.test")).await, 401);

    // Revocation with a certificate: only its own.
    let serial = |c: &ParsedCert| ca_pki::serial_to_decimal(&c.serial_bytes());
    let revoke = |s: String| json!({"serial": s, "passive": true, "reasonCode": 1});
    let id = Some((old.as_slice(), &key));
    assert_eq!(
        f.request("POST", "/revoke", id, &[], revoke(serial(&new[0])))
            .await
            .0,
        403
    );
    let (status, res) = f
        .request("POST", "/1.0/revoke", id, &[], revoke(serial(&old[0])))
        .await;
    assert_eq!((status, &res["status"]), (200, &json!("ok")));
    // After that, neither renewal nor new keys.
    assert_eq!(
        f.request("POST", "/renew", id, &[], Value::Null).await.0,
        401
    );
    assert_eq!(with_token(&renew_token(&key, &old[0], "r.test")).await, 401);

    // Revocation with a token: the serial number in the token must match.
    let ott = |sub: &str| j.token(&f.claims(&j, "revoke", sub, &[]));
    let (a, b) = (serial(&new[0]), serial(&rekeyed[0]));
    let with = |s: &str, t: String| {
        let mut v = revoke(s.to_string());
        v["ott"] = t.into();
        v
    };
    assert_eq!(f.post("/revoke", with(&a, ott(&b))).await.0, 403);
    assert_eq!(f.post("/revoke", with(&a, ott(&a))).await.0, 200);
    assert_eq!(
        f.post("/revoke", with(&a, ott(&a))).await.0,
        400,
        "duplicate"
    );
    assert_eq!(
        f.post("/revoke", revoke(b.clone())).await.0,
        400,
        "without proof"
    );
    assert_eq!(f.post("/revoke", with("abc", ott("abc"))).await.0, 400);
    let sign = j.token(&f.claims(&j, "sign", &b, &[]));
    assert_eq!(
        f.post("/revoke", with(&b, sign)).await.0,
        401,
        "token for issuing"
    );

    // Disable renewal: on the provisioner and for the whole CA.
    let id2 = Some((rekeyed.as_slice(), &key2));
    let update = async |claims: Value| {
        c(
            f.node(),
            UpdateProvisioner {
                id: f.id.clone(),
                name: "ops".into(),
                provisioner: json!({"type": "JWK", "name": "ops", "claims": claims}),
            },
        )
        .await
        .expect("change")
    };
    let item = update(json!({"disableRenewal": true})).await;
    assert!(item.provisioner["details"]["JWK"]["publicKey"].is_string());
    assert_eq!(
        f.request("POST", "/renew", id2, &[], Value::Null).await.0,
        401
    );
    update(Value::Null).await;
    assert_eq!(
        f.request("POST", "/renew", id2, &[], Value::Null).await.0,
        201
    );
    let cfg = c(f.node(), GetConfig { id: f.id.clone() })
        .await
        .expect("config");
    let mut s = cfg.settings.expect("settings");
    s.disable_renewal = true;
    c(
        f.node(),
        ApplyConfig {
            id: f.id.clone(),
            version: cfg.version,
            change: ConfigChange::Settings(s),
            restart: false,
        },
    )
    .await
    .expect("apply");
    assert_eq!(
        f.request("POST", "/renew", id2, &[], Value::Null).await.0,
        401
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_certificates() {
    let f = Fixture::new("expired").await;
    let cfg = c(f.node(), GetConfig { id: f.id.clone() })
        .await
        .expect("config");
    let mut s = cfg.settings.expect("settings");
    s.min_cert_duration = "1s".into();
    c(
        f.node(),
        ApplyConfig {
            id: f.id.clone(),
            version: cfg.version,
            change: ConfigChange::Settings(s),
            restart: false,
        },
    )
    .await
    .expect("apply");
    let j = f.add_jwk("ops", Value::Null).await;
    let key = new_key();
    let t = j.token(&f.claims(&j, "sign", "e.test", &["e.test"]));
    let body = json!({"csr": csr(&key, "", &["e.test"]), "ott": t, "notAfter": "1s"});
    let (status, res) = f.post("/sign", body).await;
    assert_eq!(status, 201, "{res}");
    let leaf = chain(&res).remove(0);
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let renew = async || {
        let t = sign_jws(
            &key,
            hdr("x5cInsecure", json!([STANDARD.encode(leaf.der())])),
            &json!({"iss": "ops", "sub": "e.test", "aud": f.aud("renew"), "exp": now() + 60, "jti": now().to_string() + &ca_pki::hex(&ca_pki::random_bytes::<4>().expect("r"))}),
        )
        .expect("sign");
        let auth = format!("Bearer {t}");
        f.request(
            "POST",
            "/renew",
            None,
            &[("authorization", &auth)],
            Value::Null,
        )
        .await
        .0
    };
    assert_eq!(renew().await, 401);
    c(
        f.node(),
        UpdateProvisioner {
            id: f.id.clone(),
            name: "ops".into(),
            provisioner: json!({"type": "JWK", "name": "ops", "claims": {"allowRenewalAfterExpiry": true}}),
        },
    )
    .await
    .expect("change");
    assert_eq!(renew().await, 201);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn x5c_provisioner() {
    let f = Fixture::new("x5c").await;
    // Certificate from a foreign CA with signing permission.
    let ca_key = new_key();
    let der = ca_pki::create_root(
        &ca_key,
        ca_pki::build_name("Partner", None, None).expect("name"),
        now() - 60,
        now() + 86_400,
    )
    .expect("root");
    let partner = ca_pki::CaSigner::new(ParsedCert::from_der(&der).expect("p"), ca_key).expect("s");
    let leaf_key = new_key();
    let leaf = |usage| {
        ca_pki::create_leaf(
            &partner,
            ca_pki::LeafSpec {
                common_name: "device".into(),
                sans: Sans::parse(&["device.test"]).expect("sans"),
                usage,
                spki: leaf_key.spki().expect("spki"),
                not_before: now() - 60,
                not_after: now() + 3600,
                provisioner: None,
            },
        )
        .expect("leaf")
    };
    let roots = STANDARD.encode(partner.cert().to_pem());
    f.add(json!({"type": "X5C", "name": "Büro 1", "details": {"X5C": {"roots": [roots]}}}))
        .await
        .expect("X5C");
    let token = |cert: &[u8], signer: &KeyPair, edit: fn(&mut Value)| {
        let mut v = json!({
            "iss": "Büro 1", "sub": "x.test", "sans": ["x.test"],
            "aud": format!("{}#x5c/B%C3%BCro%201", f.aud("sign")),
            "exp": now() + 60, "jti": ca_pki::hex(&ca_pki::random_bytes::<8>().expect("jti")),
        });
        edit(&mut v);
        sign_jws(signer, hdr("x5c", json!([STANDARD.encode(cert)])), &v).expect("sign")
    };
    let key = new_key();
    let req = csr(&key, "x.test", &["x.test"]);
    let good = leaf(ca_pki::TlsUsage::ServerAndClient);
    let (status, res) = f.sign(&token(&good, &leaf_key, |_| ()), &req).await;
    assert_eq!(status, 201, "{res}");
    // Valid no longer than the requester's certificate.
    let issued = chain(&res).remove(0);
    let auth = ParsedCert::from_der(&good).expect("leaf");
    assert!(issued.not_after() <= auth.not_after());

    // The step CLI also sends the name unencoded.
    let raw = token(&good, &leaf_key, |v| {
        let aud = v["aud"]
            .as_str()
            .expect("aud")
            .split('#')
            .next()
            .expect("aud");
        v["aud"] = format!("{aud}#x5c/Büro 1").into();
    });
    assert_eq!(f.sign(&raw, &req).await.0, 201);

    let server_only = leaf(ca_pki::TlsUsage::Server);
    assert_eq!(
        f.sign(&token(&server_only, &leaf_key, |_| ()), &req)
            .await
            .0,
        401
    );
    assert_eq!(
        f.sign(&token(&good, &key, |_| ()), &req).await.0,
        401,
        "foreign key"
    );
    let no_fragment = token(&good, &leaf_key, |v| {
        v["aud"] = v["aud"].as_str().expect("aud").split('#').next().into();
    });
    assert_eq!(f.sign(&no_fragment, &req).await.0, 401);
    // Certificate from this CA instead of the partner CA.
    assert_eq!(
        f.sign(&token(issued.der(), &key, |_| ()), &req).await.0,
        401
    );

    // Own root as X5C: a revoked certificate no longer counts.
    let own = STANDARD.encode(f.root.to_pem());
    f.add(json!({"type": "X5C", "name": "own", "details": {"X5C": {"roots": [own]}}}))
        .await
        .expect("X5C");
    let int = c(
        f.node(),
        GetCaCert {
            id: f.id.clone(),
            which: "intermediate".into(),
        },
    )
    .await
    .expect("int");
    let x5c = json!([
        STANDARD.encode(issued.der()),
        STANDARD.encode(ParsedCert::from_pem(&int).expect("int").der())
    ]);
    let own_token = || {
        let v = json!({
            "iss": "own", "sub": "y.test", "aud": format!("{}#x5c/own", f.aud("sign")),
            "exp": now() + 60, "jti": ca_pki::hex(&ca_pki::random_bytes::<8>().expect("jti")),
        });
        sign_jws(&key, hdr("x5c", x5c.clone()), &v).expect("sign")
    };
    let req = csr(&key, "", &["y.test"]);
    let (status, res) = f.sign(&own_token(), &req).await;
    assert_eq!(status, 201, "{res}");
    c(
        f.node(),
        RevokeCert {
            id: f.id.clone(),
            serial: ca_pki::serial_to_decimal(&issued.serial_bytes()),
            reason_code: 1,
            reason: String::new(),
        },
    )
    .await
    .expect("revoke");
    assert_eq!(f.sign(&own_token(), &req).await.0, 401);
}

/// Small identity provider; the signing key can be rotated.
struct Idp {
    base: String,
    keys: Arc<Mutex<Value>>,
    down: Arc<Mutex<bool>>,
}

impl Idp {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let keys = Arc::new(Mutex::new(json!({"keys": []})));
        let down = Arc::new(Mutex::new(false));
        let (issuer, k, d) = (base.clone(), keys.clone(), down.clone());
        let discovery = move || async move {
            Json(json!({"issuer": issuer, "jwks_uri": format!("{issuer}/keys")}))
        };
        let jwks = move || async move {
            if *d.lock().expect("lock") {
                return Err(axum::http::StatusCode::BAD_GATEWAY);
            }
            Ok(Json(k.lock().expect("lock").clone()))
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/keys", get(jwks));
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self { base, keys, down }
    }

    fn rotate(&self, kid: &str) -> KeyPair {
        let key = new_key();
        let spki = key.spki().expect("spki");
        let p = spki.subject_public_key.raw_bytes();
        let b = ca_pki::base64url;
        *self.keys.lock().expect("lock") = json!({"keys": [
            {"kty": "oct", "k": "AAAA", "kid": "unusable"},
            {"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "x": b(&p[1..33]), "y": b(&p[33..])},
        ]});
        key
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oidc_provisioner() {
    let f = Fixture::new("oidc").await;
    let idp = Idp::start().await;
    let doc = |name: &str, extra: Value| {
        let mut o = json!({
            "clientId": "cli", "clientSecret": "s3cret", "configurationEndpoint": idp.base,
        });
        for (k, v) in extra.as_object().into_iter().flatten() {
            o[k] = v.clone();
        }
        json!({"type": "OIDC", "name": name, "details": {"OIDC": o}})
    };
    let extra = json!({"domains": ["Example.com"], "admins": ["boss@other.com", "ca-admins"]});
    // Without keys the provider is not usable.
    f.add(doc("sso", extra.clone())).await.expect_err("empty");
    let k1 = idp.rotate("k1");
    let created = f.add(doc("sso", extra.clone())).await.expect("OIDC");
    assert_eq!(
        created.provisioner.provisioner["details"]["OIDC"]["clientSecret"],
        "********"
    );

    let token = |key: &KeyPair, kid: &str, edit: &dyn Fn(&mut Value)| {
        let mut v = json!({
            "iss": idp.base, "aud": "cli", "azp": "cli", "sub": "u|1", "email": "alice@Example.com",
            "email_verified": true, "iat": now(), "exp": now() + 300,
            "nonce": ca_pki::hex(&ca_pki::random_bytes::<8>().expect("nonce")),
        });
        edit(&mut v);
        sign_jws(key, hdr("kid", kid), &v).expect("sign")
    };
    let key = new_key();
    let req = csr(&key, "whatever.test", &["whatever.test"]);
    let t = token(&k1, "k1", &|_| ());
    let (status, res) = f.sign(&t, &req).await;
    assert_eq!(status, 201, "{res}");
    // Only its own identity, not the names from the CSR.
    let leaf = chain(&res).remove(0);
    let uri = format!("{}#u%7C1", idp.base);
    assert_eq!(leaf.info().common_name, "u|1");
    assert_eq!(leaf.info().sans, ["alice@example.com", uri.as_str()]);
    assert_eq!(f.sign(&t, &req).await.0, 401, "second use");

    type Edit = fn(&mut Value);
    let bad: [(&str, Edit); 7] = [
        ("issuer", |v| v["iss"] = "https://evil.test".into()),
        ("audience", |v| v["aud"] = "other".into()),
        ("azp", |v| v["azp"] = "other".into()),
        ("domain", |v| v["email"] = "eve@evil.com".into()),
        ("no email", |v| v["email"] = Value::Null),
        ("unverified", |v| v["email_verified"] = false.into()),
        ("expired", |v| v["exp"] = (now() - 100).into()),
    ];
    for (what, edit) in bad {
        let (status, res) = f.sign(&token(&k1, "k1", &edit), &req).await;
        assert_eq!(status, 401, "{what}: {res}");
    }
    assert_eq!(f.sign(&token(&new_key(), "k1", &|_| ()), &req).await.0, 401);

    // Admins (email or group) choose the names and may revoke.
    let boss = |v: &mut Value| v["email"] = "boss@Other.com".into();
    let group = |v: &mut Value| v["groups"] = json!(["ca-admins"]);
    for edit in [&boss as &dyn Fn(&mut Value), &group] {
        let (status, res) = f.sign(&token(&k1, "k1", edit), &req).await;
        assert_eq!(status, 201, "{res}");
        assert_eq!(chain(&res)[0].info().sans, ["whatever.test"]);
    }
    let revoke = |t: String| {
        let serial = ca_pki::serial_to_decimal(&leaf.serial_bytes());
        json!({"serial": serial, "passive": true, "ott": t})
    };
    assert_eq!(
        f.post("/revoke", revoke(token(&k1, "k1", &|_| ()))).await.0,
        401
    );
    assert_eq!(
        f.post("/revoke", revoke(token(&k1, "k1", &boss))).await.0,
        200
    );

    // Key rotation: the new key is loaded automatically …
    let k2 = idp.rotate("k2");
    let mut status = 0;
    for _ in 0..15 {
        status = f.sign(&token(&k2, "k2", &|_| ()), &req).await.0;
        if status == 201 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    assert_eq!(status, 201);
    // … the old one is no longer valid.
    assert_eq!(f.sign(&token(&k1, "k1", &|_| ()), &req).await.0, 401);
    // If the provider goes down, the CA still starts and keeps issuing.
    *idp.down.lock().expect("lock") = true;
    c(f.node(), RestartCa { id: f.id.clone() })
        .await
        .expect("restart");
    assert_eq!(f.sign(&token(&k2, "k2", &|_| ()), &req).await.0, 201);
    assert!(f.add(doc("two", Value::Null)).await.is_err());
    *idp.down.lock().expect("lock") = false;

    // Groups; the masked secret is preserved and appears in the CLI list.
    let updated = c(
        f.node(),
        UpdateProvisioner {
            id: f.id.clone(),
            name: "sso".into(),
            provisioner: doc(
                "sso",
                json!({"clientSecret": "********", "groups": ["pki"]}),
            ),
        },
    )
    .await
    .expect("change");
    assert_eq!(
        updated.provisioner["details"]["OIDC"]["clientSecret"],
        "********"
    );
    let (_, list) = f.get("/1.0/provisioners").await;
    assert_eq!(list["provisioners"][1]["clientSecret"], "s3cret");
    assert_eq!(f.sign(&token(&k2, "k2", &|_| ()), &req).await.0, 401);
    let member = |v: &mut Value| v["groups"] = json!(["x", "pki"]);
    assert_eq!(f.sign(&token(&k2, "k2", &member), &req).await.0, 201);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhooks_decide() {
    let f = Fixture::new("webhook").await;
    let j = f.add_jwk("ops", json!({"ssh": {"enabled": true}})).await;
    c(f.node(), EnableSsh { id: f.id.clone() })
        .await
        .expect("SSH");
    // HTTPS server with a certificate from this CA.
    let issued = c(
        f.node(),
        IssueCert {
            id: f.id.clone(),
            input: IssueInput {
                common_name: "localhost".into(),
                ..Default::default()
            },
        },
    )
    .await
    .expect("certificate");
    let certs = ParsedCert::all_from_pem(&issued.chain_pem).expect("chain");
    let key =
        ca_pki::parse_private_key_pem(&issued.private_key_pem.expect("key"), None).expect("key");
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls")
    .with_no_client_auth()
    .with_single_cert(
        certs
            .iter()
            .map(|c| CertificateDer::from(c.der().to_vec()))
            .collect(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_pkcs8().expect("p8"))),
    )
    .expect("server");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    type Seen = Arc<Mutex<Vec<(axum::http::HeaderMap, axum::body::Bytes)>>>;
    let seen: Seen = Arc::default();
    let answer = Arc::new(Mutex::new((200u16, json!({"allow": true}))));
    let (s, a) = (seen.clone(), answer.clone());
    let app = Router::new().route(
        "/hook",
        post(
            move |h: axum::http::HeaderMap, b: axum::body::Bytes| async move {
                s.lock().expect("lock").push((h, b));
                let (status, v) = a.lock().expect("lock").clone();
                (
                    axum::http::StatusCode::from_u16(status).expect("status"),
                    Json(v),
                )
            },
        ),
    );
    let server = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, app) = (acceptor.clone(), app.clone());
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    crate::server::serve_conn(tls, app, false).await;
                }
            });
        }
    });

    let hook = async |w: Value| {
        c(
            f.node(),
            CreateWebhook {
                id: f.id.clone(),
                provisioner: "ops".into(),
                webhook: w,
            },
        )
        .await
    };
    let url = format!("https://localhost:{port}/hook?token=abc");
    for (bad, why) in [
        (
            json!({"name": "x", "kind": "ENRICHING", "url": url}),
            "Enriching",
        ),
        (
            json!({"name": "x", "kind": "AUTHORIZING", "url": "http://localhost/"}),
            "https",
        ),
        (
            json!({"name": "x", "kind": "AUTHORIZING", "url": "https://a:b@localhost/"}),
            "Credentials",
        ),
        (
            json!({"name": "", "kind": "AUTHORIZING", "url": url}),
            "name",
        ),
        (
            json!({"name": "x", "kind": "AUTHORIZING", "url": url, "bearerToken": {"bearerToken": "a\r\nb"}}),
            "characters",
        ),
    ] {
        let e = hook(bad).await.expect_err(why);
        assert!(e.message.contains(why), "{}", e.message);
    }
    let w = hook(json!({
        "name": "check", "kind": "AUTHORIZING", "certType": "X509", "url": url,
        "basicAuth": {"username": "ca", "password": "s3cret"},
    }))
    .await
    .expect("webhook");
    let secret = STANDARD
        .decode(w["secret"].as_str().expect("secret"))
        .expect("b64");
    assert_eq!(w["basicAuth"]["password"], "********");
    // After that, the secrets can no longer be read anywhere.
    let list = c(f.node(), ListProvisioners { id: f.id.clone() })
        .await
        .expect("list");
    assert_eq!(list[1].provisioner["webhooks"][0]["secret"], "********");
    let raw = std::fs::read(f.t.dir.join("cas").join(&f.id).join("ca.db-wal")).unwrap_or_default();
    assert!(
        !raw.windows(6).any(|x| x == b"s3cret"),
        "plain text in the database"
    );

    let k = new_key();
    let req = csr(&k, "h.test", &["h.test"]);
    let sign = async || {
        let t = j.token(&f.claims(&j, "sign", "h.test", &["h.test"]));
        f.sign(&t, &req).await
    };
    // The webhook applies only to TLS certificates.
    let sign_ssh = async || {
        let mut claims = f.claims(&j, "ssh/sign", "alice", &[]);
        claims["step"] = json!({"ssh": {"certType": "user", "principals": ["alice"]}});
        let key = ca_pki::ssh::PublicKey::of(&k).expect("SSH key");
        let body = json!({"publicKey": STANDARD.encode(key.blob()), "ott": j.token(&claims)});
        f.post("/ssh/sign", body).await
    };
    assert_eq!(sign_ssh().await.0, 201);
    assert!(seen.lock().expect("lock").is_empty());
    assert_eq!(sign().await.0, 201);
    {
        let seen = seen.lock().expect("lock");
        let (h, b) = seen.last().expect("call");
        let want = ca_pki::hex(&hmac_sha256(&secret, b));
        assert_eq!(h["x-smallstep-signature"], want.as_str());
        assert_eq!(h["x-smallstep-webhook-id"], w["id"].as_str().expect("id"));
        assert_eq!(
            h["authorization"],
            format!("Basic {}", STANDARD.encode("ca:s3cret")).as_str()
        );
        let v: Value = serde_json::from_slice(b).expect("json");
        assert_eq!(v["provisionerName"], "ops");
        assert_eq!(v["x509Certificate"]["dnsNames"], json!(["h.test"]));
        assert_eq!(v["x509Certificate"]["publicKeyAlgorithm"], "ECDSA");
    }
    // Without a clear yes there is no certificate.
    for (status, body, calls) in [
        (
            200,
            json!({"allow": false, "error": {"code": "x", "message": "nope"}}),
            1,
        ),
        (200, json!({}), 1),
        (200, json!("yes"), 1),
        (403, json!({"allow": true}), 1),
        (302, json!({"allow": true}), 1),
        (500, json!({"allow": true}), 2),
    ] {
        *answer.lock().expect("lock") = (status, body.clone());
        seen.lock().expect("lock").clear();
        let (got, res) = sign().await;
        assert_eq!(got, 403, "{status} {body}: {res}");
        assert!(!res.to_string().contains("nope"), "reason only in the log");
        assert_eq!(seen.lock().expect("lock").len(), calls, "{status}");
    }
    // Changing without a new password keeps the old one.
    *answer.lock().expect("lock") = (200, json!({"allow": true}));
    let updated = c(
        f.node(),
        UpdateWebhook {
            id: f.id.clone(),
            provisioner: "ops".into(),
            name: "check".into(),
            webhook: json!({
                "name": "check", "kind": "AUTHORIZING", "url": url,
                "basicAuth": {"username": "new", "password": "********"},
            }),
        },
    )
    .await
    .expect("change");
    assert_eq!(updated["secret"], "********");
    assert_eq!(sign().await.0, 201);
    let auth = seen.lock().expect("lock").last().expect("call").0["authorization"].clone();
    assert_eq!(
        auth,
        format!("Basic {}", STANDARD.encode("new:s3cret")).as_str()
    );
    // Now it applies to all types.
    assert_eq!(sign_ssh().await.0, 201);
    let v: Value =
        serde_json::from_slice(&seen.lock().expect("lock").last().expect("call").1).expect("json");
    assert_eq!(v["sshCertificate"]["type"], "user");
    assert_eq!(v["sshCertificate"]["principals"], json!(["alice"]));
    assert_eq!(v["x509Certificate"], Value::Null);
    *answer.lock().expect("lock") = (200, json!({"allow": false}));
    assert_eq!(sign_ssh().await.0, 403);
    *answer.lock().expect("lock") = (200, json!({"allow": true}));

    // Backup: secrets only encrypted.
    let zip = c(
        f.node(),
        Backup {
            id: f.id.clone(),
            password: PW.into(),
        },
    )
    .await
    .expect("backup")
    .zip;
    let zip = STANDARD.decode(zip).expect("b64");
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip)).expect("zip");
    let mut read = |name: &str| {
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut zip.by_name(name).expect(name), &mut out).expect("read");
        out
    };
    let db = read("ca.db");
    assert!(!db.windows(5).any(|x| x == b"v1:AA"), "sealed values");
    let jwe = String::from_utf8(read("webhook_secrets.jwe")).expect("jwe");
    let secrets: Value =
        serde_json::from_slice(&decrypt_jwe(PW, &jwe).expect("open")).expect("json");
    assert_eq!(secrets[0]["credential"], "s3cret");

    // Service not reachable: no certificate either.
    server.abort();
    let _ = server.await;
    assert_eq!(sign().await.0, 403);
    c(
        f.node(),
        DeleteWebhook {
            id: f.id.clone(),
            provisioner: "ops".into(),
            name: "check".into(),
        },
    )
    .await
    .expect("delete");
    assert_eq!(sign().await.0, 201);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provisioner_validation() {
    let f = Fixture::new("validate").await;
    // Editing also works while the CA is stopped.
    c(f.node(), StopCa { id: f.id.clone() })
        .await
        .expect("stop");
    for (doc, why) in [
        (json!({"type": "JWK", "name": " "}), "needs a name"),
        (json!({"type": "SCEP", "name": "x"}), "“SCEP”"),
        (
            json!({"type": "JWK", "name": "x", "x509Template": {}}),
            "x509Template",
        ),
        (json!({"type": "ACME", "name": "acme"}), "already"),
        (
            json!({"type": "ACME", "name": "x", "details": {"ACME": {"requireEab": true}}}),
            "EAB",
        ),
        (
            json!({"type": "ACME", "name": "x", "details": {"ACME": {"challenges": ["DEVICE_ATTEST_01"]}}}),
            "challenge",
        ),
        (json!({"type": "X5C", "name": "x"}), "root certificate"),
        (
            json!({"type": "X5C", "name": "x", "details": {"X5C": {"roots": ["eA=="]}}}),
            "root certificate",
        ),
        (json!({"type": "OIDC", "name": "x"}), "Client ID"),
        (
            json!({"type": "OIDC", "name": "x", "details": {"OIDC": {"clientId": "a", "configurationEndpoint": "ftp://x"}}}),
            "discovery URL",
        ),
        (
            json!({"type": "JWK", "name": "x", "claims": {"x509": {"durations": {"default": "1x"}}}}),
            "valid duration",
        ),
        (
            json!({"type": "JWK", "name": "x", "claims": {"x509": {"durations": {"default": "2h", "max": "1h"}}}}),
            "between",
        ),
    ] {
        let e = f.add(doc.clone()).await.expect_err(why);
        assert!(e.message.contains(why), "{doc}: {}", e.message);
    }
    let short = c(
        f.node(),
        CreateProvisioner {
            id: f.id.clone(),
            provisioner: json!({"type": "JWK", "name": "x"}),
            jwk_password: "elevenchars".into(),
        },
    )
    .await;
    assert!(short.expect_err("short").message.contains("12 characters"));
    let created = f
        .add(json!({"type": "JWK", "name": "x"}))
        .await
        .expect("JWK");
    let pw = created.jwk_password.expect("password");
    let jwe = created.provisioner.provisioner["details"]["JWK"]["encryptedPrivateKey"]
        .as_str()
        .and_then(|s| STANDARD.decode(s).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .expect("jwe");
    decrypt_jwe(&pw, &jwe).expect("password matches");

    let update = async |name: &str, p: Value| {
        c(
            f.node(),
            UpdateProvisioner {
                id: f.id.clone(),
                name: name.into(),
                provisioner: p,
            },
        )
        .await
    };
    let e = update("x", json!({"type": "ACME", "name": "x"}))
        .await
        .expect_err("type");
    assert!(e.message.contains("type"));
    let e = update("y", json!({"type": "JWK", "name": "y"}))
        .await
        .expect_err("missing");
    assert_eq!(e.code, ErrorCode::ItemNotFound);
    update("x", json!({"type": "JWK", "name": "new"}))
        .await
        .expect("rename");
    c(f.node(), ArchiveCa { id: f.id.clone() })
        .await
        .expect("archive");
    let e = f
        .add(json!({"type": "JWK", "name": "z"}))
        .await
        .expect_err("archive");
    assert_eq!(e.code, ErrorCode::Archived);
    let policy = c(f.node(), GetPolicy { id: f.id.clone() })
        .await
        .expect("policy");
    assert_eq!(policy, None);
}
