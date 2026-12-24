//! Tests of the SSH CA: web UI, step CLI endpoints, SSHPOP, policy, webhooks.

use ca_pki::ssh::{CertType, Certificate, PublicKey};

use super::*;

const ENABLED: &str = r#"{"ssh": {"enabled": true}}"#;

fn ssh_claims() -> Value {
    serde_json::from_str(ENABLED).expect("json")
}

fn public(key: &KeyPair) -> PublicKey {
    PublicKey::of(key).expect("public key")
}

fn b64(key: &KeyPair) -> String {
    STANDARD.encode(public(key).blob())
}

fn cert(res: &Value) -> Certificate {
    let blob = STANDARD
        .decode(res["crt"].as_str().expect("crt"))
        .expect("base64");
    Certificate::from_blob(&blob).expect("SSH certificate")
}

impl Fixture {
    pub(super) async fn enable_ssh(&self) -> SshFiles {
        let res = c(
            self.node(),
            EnableSsh {
                id: self.id.clone(),
            },
        )
        .await
        .expect("enable");
        assert!(res.changed && res.restarted, "{res:?}");
        self.files().await.expect("files")
    }

    pub(super) async fn files(&self) -> Result<SshFiles, NodeError> {
        c(
            self.node(),
            GetSshFiles {
                id: self.id.clone(),
            },
        )
        .await
    }

    async fn issue_ssh(&self, input: Value) -> Result<SshIssueResult, NodeError> {
        c(
            self.node(),
            IssueSshCert {
                id: self.id.clone(),
                input: serde_json::from_value(input).expect("input"),
            },
        )
        .await
    }

    async fn revoke_ssh(&self, serial: &str) -> Result<(), NodeError> {
        c(
            self.node(),
            RevokeSshCert {
                id: self.id.clone(),
                serial: serial.into(),
                reason_code: 1,
                reason: " lost ".into(),
            },
        )
        .await
    }

    async fn list_ssh(&self, edit: impl FnOnce(&mut ListSshCerts)) -> SshCertList {
        let mut req = ListSshCerts {
            id: self.id.clone(),
            ..Default::default()
        };
        edit(&mut req);
        c(self.node(), req).await.expect("list")
    }

    fn ssh_token(&self, j: &Jwk, sub: &str, options: Value) -> String {
        let mut claims = self.claims(j, "ssh/sign", sub, &[]);
        claims["step"] = json!({ "ssh": options });
        j.token(&claims)
    }

    /// Token with which the holder of an SSH certificate authenticates.
    pub(super) fn sshpop(&self, key: &KeyPair, cert: &Certificate, action: &str) -> String {
        self.sshpop_with(key, cert, action, |_| ())
    }

    fn sshpop_with(
        &self,
        key: &KeyPair,
        cert: &Certificate,
        action: &str,
        edit: impl FnOnce(&mut Value),
    ) -> String {
        let mut claims = json!({
            "iss": "sshpop", "sub": cert.spec.serial.to_string(),
            "aud": format!("{}#sshpop/sshpop", self.aud(&format!("ssh/{action}"))),
            "iat": now(), "nbf": now(), "exp": now() + 300,
            "jti": ca_pki::hex(&ca_pki::random_bytes::<16>().expect("jti")),
        });
        edit(&mut claims);
        sign_jws(key, hdr("sshpop", STANDARD.encode(cert.blob())), &claims).expect("sign")
    }

    /// Host certificate from the web UI including its key.
    pub(super) async fn host(&self, name: &str) -> (KeyPair, Certificate) {
        let key = new_key();
        let res = self
            .issue_ssh(json!({
                "type": "host", "principals": [name], "publicKey": public(&key).line(),
                "validity": "10h",
            }))
            .await
            .expect("host certificate");
        (key, parse_text(&res.certificate_text))
    }
}

fn parse_text(text: &str) -> Certificate {
    let data = text.split_whitespace().nth(1).expect("data");
    Certificate::from_blob(&STANDARD.decode(data).expect("base64")).expect("certificate")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enable_issue_revoke() {
    let f = Fixture::new("ssh-web").await;
    let info = || async {
        c(f.node(), GetSsh { id: f.id.clone() })
            .await
            .expect("Info")
    };
    assert!(!info().await.enabled);
    for code in [
        f.files().await.expect_err("disabled").code,
        f.issue_ssh(json!({"type": "user", "principals": ["a"]}))
            .await
            .expect_err("disabled")
            .code,
    ] {
        assert_eq!(code, ErrorCode::SshDisabled);
    }
    assert_eq!(f.get("/ssh/roots").await.0, 404);
    assert_eq!(
        f.post("/1.0/ssh/renew", json!({"ott": "x"})).await.0,
        501,
        "SSH is disabled"
    );

    let files = f.enable_ssh().await;
    let again = c(f.node(), EnableSsh { id: f.id.clone() }).await;
    assert_eq!(again.expect_err("duplicate").code, ErrorCode::Invalid);
    let i = info().await;
    assert!(i.enabled);
    assert_eq!(i.user_public_key, files.user_ca);
    assert_ne!(files.user_ca, files.host_ca);
    assert_eq!(i.user_limits.default, "24h");
    let (status, roots) = f.get("/1.0/ssh/roots").await;
    assert_eq!(status, 200);
    let user_ca = PublicKey::parse(&files.user_ca).expect("user CA");
    let host_ca = PublicKey::parse(&files.host_ca).expect("host CA");
    assert_eq!(roots["userKey"][0], STANDARD.encode(user_ca.blob()));
    assert_eq!(roots["hostKey"][0], STANDARD.encode(host_ca.blob()));

    // Invalid input.
    for bad in [
        json!({"type": "robot", "principals": ["a"]}),
        json!({"type": "user", "principals": []}),
        json!({"type": "user", "principals": [" "]}),
        json!({"type": "user", "principals": ["a b"]}),
        json!({"type": "user", "principals": ["a,root"]}),
        json!({"type": "user", "principals": ["a"], "keyId": "x\ny"}),
        json!({"type": "user", "principals": ["a"], "passphrase": "short"}),
        json!({"type": "user", "principals": ["a"], "keyType": "DSA"}),
        json!({"type": "user", "principals": ["a"], "publicKey": "ssh-ed25519 AAAA"}),
        json!({"type": "user", "principals": ["a"], "validity": "1m"}),
        json!({"type": "user", "principals": ["a"], "validity": "9000h"}),
    ] {
        let e = f.issue_ssh(bad.clone()).await.expect_err("invalid");
        assert_eq!(e.code, ErrorCode::Invalid, "{bad}: {e}");
    }

    // User: key from the node.
    let res = f
        .issue_ssh(json!({
            "type": "user", "principals": ["alice", "root", "alice"], "keyId": "Alice@Example",
            "passphrase": "a secret phrase", "validity": "8h",
        }))
        .await
        .expect("issue");
    assert!(res.encrypted);
    assert!(
        res.private_key
            .expect("private")
            .contains("OPENSSH PRIVATE KEY")
    );
    assert!(
        res.public_key
            .expect("public")
            .ends_with(" Alice@Example\n")
    );
    let user = parse_text(&res.certificate_text);
    assert_eq!(user.signature_key, user_ca);
    assert_eq!(user.spec.principals, ["alice", "root"]);
    assert_eq!(
        user.spec.valid_before - user.spec.valid_after,
        8 * 3600 + 60
    );
    assert_eq!(user.extensions.len(), 5);
    let serial = res.certificate.serial;

    let (_, host) = f.host("web1.test").await;
    assert_eq!(host.signature_key, host_ca);
    assert!(host.extensions.is_empty());
    assert_eq!(host.spec.kind, CertType::Host);

    let all = f.list_ssh(|_| ()).await;
    assert_eq!(all.total, 2);
    let counts = json!(all.counts);
    assert_eq!(counts, json!({"valid": 2, "user": 1, "host": 1}));
    assert!(all.items.iter().all(|i| i.certificate.is_none()));
    let search = async |q: &str| f.list_ssh(|r| r.query = q.into()).await.total;
    assert_eq!(search("alice@ex").await, 1);
    assert_eq!(search("WEB1").await, 1);
    assert_eq!(search(&serial).await, 1);
    assert_eq!(search("%").await, 0);
    let hosts = f.list_ssh(|r| r.kind = Some(SshCertType::Host)).await;
    assert_eq!(hosts.items[0].principals, ["web1.test"]);

    // Revocation: the revocation list changes immediately, otherwise it stays the same.
    assert_eq!(f.files().await.expect("unchanged"), files);
    f.revoke_ssh(&serial).await.expect("revoke");
    assert_eq!(
        f.revoke_ssh(&serial).await.expect_err("duplicate").code,
        ErrorCode::Invalid
    );
    assert_eq!(
        f.revoke_ssh("5").await.expect_err("foreign").code,
        ErrorCode::ItemNotFound
    );
    let krl = STANDARD
        .decode(f.files().await.expect("files").krl)
        .expect("base64");
    let number = user.spec.serial.to_be_bytes();
    assert!(krl.windows(8).any(|w| w == number));
    let shown = c(
        f.node(),
        GetSshCert {
            id: f.id.clone(),
            serial: serial.clone(),
        },
    )
    .await
    .expect("certificate");
    assert_eq!(shown.status, CertStatus::Revoked);
    assert_eq!(shown.revocation.expect("revocation").reason, "lost");
    assert_eq!(shown.certificate.expect("text"), res.certificate_text);

    // Keys in the backup and the export; the list remains after stopping.
    c(f.node(), StopCa { id: f.id.clone() })
        .await
        .expect("stop");
    let stopped = f
        .issue_ssh(json!({"type": "user", "principals": ["a"]}))
        .await;
    assert_eq!(stopped.expect_err("stopped").code, ErrorCode::NotRunning);
    assert_eq!(f.list_ssh(|_| ()).await.total, 2);
    assert!(f.files().await.is_ok());
    let keys = crate::export_keys(&f.t.dir, &f.id, Some("a long password")).expect("export");
    let names: Vec<_> = keys.iter().map(|k| k.0).collect();
    assert_eq!(names, ["root", "intermediate", "ssh_user", "ssh_host"]);
    assert!(keys[2].1.contains("OPENSSH PRIVATE KEY"));
    let backup = c(
        f.node(),
        Backup {
            id: f.id.clone(),
            password: "a long password".into(),
        },
    )
    .await
    .expect("backup");
    let zip = STANDARD.decode(backup.zip).expect("base64");
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip)).expect("zip");
    assert!(zip.by_name("ssh_user_ca_key.pem").is_ok());
    assert!(zip.by_name("ssh_host_ca_key.pem").is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jwk_tokens() {
    let f = Fixture::new("ssh-jwk").await;
    f.enable_ssh().await;
    let off = f.add_jwk("no-ssh", json!({})).await;
    let j = f
        .add_jwk(
            "ops",
            json!({"ssh": {"enabled": true, "userDurations": {"default": "2h", "max": "4h"}}}),
        )
        .await;
    let key = new_key();
    let sign = async |token: String, extra: Value| {
        let mut body = json!({"publicKey": b64(&key), "ott": token});
        for (k, v) in extra.as_object().into_iter().flatten() {
            body[k] = v.clone();
        }
        f.post("/1.0/ssh/sign", body).await
    };
    let user = json!({"certType": "user", "keyID": "alice@test", "principals": ["alice"]});

    let token = f.ssh_token(&j, "alice@test", user.clone());
    let (status, res) = sign(token.clone(), user.clone()).await;
    assert_eq!(status, 201, "{res}");
    let got = cert(&res);
    assert_eq!(got.spec.key, public(&key));
    assert_eq!(got.spec.key_id, "alice@test");
    assert_eq!(got.spec.valid_before - got.spec.valid_after, 2 * 3600 + 60);
    assert_eq!(sign(token, json!({})).await.0, 401, "second use");

    // Without details: user certificate for the subject.
    let (status, res) = sign(f.ssh_token(&j, "bob", json!({})), json!({})).await;
    assert_eq!(status, 201, "{res}");
    assert_eq!(cert(&res).spec.principals, ["bob"]);
    let host = json!({"certType": "host", "principals": ["web1.test"]});
    let (status, res) = sign(f.ssh_token(&j, "web1.test", host), json!({})).await;
    assert_eq!(status, 201, "{res}");
    assert_eq!(cert(&res).spec.kind, CertType::Host);

    // The request must not contradict the token.
    for (what, extra) in [
        ("type", json!({"certType": "host"})),
        ("key ID", json!({"keyID": "root"})),
        ("principals", json!({"principals": ["alice", "root"]})),
        ("end", json!({"validBefore": "4h"})),
        ("too long", json!({"validAfter": "-9h"})),
    ] {
        let mut o = user.clone();
        o["validBefore"] = "1h".into();
        if what == "too long" {
            o["validBefore"] = "8h".into();
        }
        let (status, res) = sign(f.ssh_token(&j, "alice@test", o), extra).await;
        assert_eq!(status, 403, "{what}: {res}");
    }
    let (status, _) = sign(f.ssh_token(&off, "a", user.clone()), json!({})).await;
    assert_eq!(status, 403, "SSH is disabled on the provisioner");
    // Tokens for TLS are not valid for SSH and vice versa.
    let tls = j.token(&f.claims(&j, "sign", "a.test", &["a.test"]));
    assert_eq!(sign(tls, json!({})).await.0, 401);
    let plain = j.token(&f.claims(&j, "ssh/sign", "a", &[]));
    assert_eq!(sign(plain, json!({})).await.0, 401, "without SSH details");
    let mut legacy = f.claims(&j, "ssh/sign", "a", &[]);
    legacy["aud"] = "step-certificate-authority".into();
    legacy["step"] = json!({"ssh": user});
    assert_eq!(sign(j.token(&legacy), json!({})).await.0, 401);
    let (status, _) = f
        .sign(
            &f.ssh_token(&j, "a.test", user.clone()),
            &csr(&key, "a.test", &["a.test"]),
        )
        .await;
    assert_eq!(status, 401, "SSH token for TLS");
    let (status, _) = sign(
        f.ssh_token(&j, "alice@test", user.clone()),
        json!({"addUserPublicKey": b64(&key)}),
    )
    .await;
    assert_eq!(status, 501);
    let (status, _) = sign("x".into(), json!({"publicKey": "AAAA"})).await;
    assert_eq!(status, 400);

    // Revocation with a token.
    let serial = got.spec.serial.to_string();
    let revoke = async |sub: &str| {
        let ott = j.token(&f.claims(&j, "ssh/revoke", sub, &[]));
        let body = json!({"serial": serial, "ott": ott, "reasonCode": 4, "passive": true});
        f.post("/ssh/revoke", body).await.0
    };
    assert_eq!(revoke("123").await, 403);
    assert_eq!(revoke(&serial).await, 200);
    assert_eq!(revoke(&serial).await, 400, "already revoked");
    let list = f
        .list_ssh(|r| r.status = Some(CertStatus::Revoked))
        .await
        .items;
    assert_eq!(list[0].serial, serial);

    // The list of provisioners includes SSHPOP and the SSH details.
    let (_, list) = f.get("/provisioners").await;
    let find = |name: &str| {
        list["provisioners"]
            .as_array()
            .expect("list")
            .iter()
            .find(|p| p["name"] == name)
            .cloned()
            .unwrap_or_default()
    };
    assert_eq!(find("sshpop")["type"], "SSHPOP");
    assert_eq!(find("ops")["claims"]["enableSSHCA"], true);
    assert_eq!(find("ops")["claims"]["maxUserSSHCertDuration"], "4h");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oidc_identity() {
    let f = Fixture::new("ssh-oidc").await;
    f.enable_ssh().await;
    let idp = Idp::start().await;
    let k = idp.rotate("k1");
    f.add(json!({
        "type": "OIDC", "name": "sso", "claims": ssh_claims(),
        "details": {"OIDC": {
            "clientId": "cli", "configurationEndpoint": idp.base, "admins": ["boss@test.com"],
        }},
    }))
    .await
    .expect("OIDC");
    let sign = async |email: &str, extra: Value| {
        let claims = json!({
            "iss": idp.base, "aud": "cli", "sub": "u1", "email": email,
            "iat": now(), "exp": now() + 300,
            "nonce": ca_pki::hex(&ca_pki::random_bytes::<8>().expect("nonce")),
        });
        let ott = sign_jws(&k, hdr("kid", "k1"), &claims).expect("sign");
        let mut body = json!({"publicKey": b64(&k), "ott": ott});
        for (k, v) in extra.as_object().into_iter().flatten() {
            body[k] = v.clone();
        }
        f.post("/ssh/sign", body).await
    };
    // Requested names only count for admins.
    let wish = json!({"certType": "user", "keyID": "x", "principals": ["root"]});
    let (status, res) = sign("Alice.Doe@test.com", wish.clone()).await;
    assert_eq!(status, 201, "{res}");
    let got = cert(&res);
    assert_eq!(got.spec.key_id, "Alice.Doe@test.com");
    assert_eq!(
        got.spec.principals,
        ["alicedoe", "Alice.Doe", "Alice.Doe@test.com"]
    );
    assert_eq!(got.spec.valid_before - got.spec.valid_after, 16 * 3600 + 60);
    let (_, res) = sign("root@test.com", json!({})).await;
    assert_eq!(cert(&res).spec.principals, ["root@test.com"]);
    assert_eq!(sign("", json!({})).await.0, 403, "without email");
    let host = json!({"certType": "host", "keyID": "h", "principals": ["web1.test"]});
    assert_eq!(sign("alice@test.com", host.clone()).await.0, 403);

    let (status, res) = sign("boss@test.com", wish).await;
    assert_eq!(status, 201, "{res}");
    assert_eq!(cert(&res).spec.principals, ["root"]);
    let (status, res) = sign("boss@test.com", host).await;
    assert_eq!(status, 201, "{res}");
    assert_eq!(cert(&res).spec.kind, CertType::Host);
    assert_eq!(
        sign("boss@test.com", json!({"keyID": "x"})).await.0,
        403,
        "without principals"
    );

    // An admin's certificates are linked to the person as well.
    let list = f.list_ssh(|q| q.query = "alice.doe@".into()).await;
    let who = list.items[0].person.clone().expect("person");
    assert_eq!(
        (who.name.as_str(), who.subject.as_str()),
        ("Alice.Doe@test.com", "u1")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oidc_username_and_person() {
    let f = Fixture::new("ssh-person").await;
    f.enable_ssh().await;
    let idp = Idp::start().await;
    let k = idp.rotate("k1");
    f.add(json!({
        "type": "OIDC", "name": "keycloak", "claims": ssh_claims(),
        "details": {"OIDC": {
            "clientId": "cli", "configurationEndpoint": idp.base, "groups": ["ssh-users"],
            "usernameClaim": " preferred_username ", "reservedUsernames": ["breakglass"],
        }},
    }))
    .await
    .expect("OIDC");
    let sign = async |sub: &str, name: &str, group: &str| {
        let claims = json!({
            "iss": idp.base, "aud": "cli", "sub": sub, "email": "a.doe@test.com",
            "preferred_username": name, "groups": [group], "iat": now(), "exp": now() + 300,
            "nonce": ca_pki::hex(&ca_pki::random_bytes::<8>().expect("nonce")),
        });
        let ott = sign_jws(&k, hdr("kid", "k1"), &claims).expect("sign");
        f.post("/ssh/sign", json!({"publicKey": b64(&k), "ott": ott}))
            .await
    };
    // Groups match with and without a leading slash.
    let mut serials = Vec::new();
    for group in ["ssh-users", "/ssh-users"] {
        let (status, res) = sign("u1", "alice", group).await;
        assert_eq!(status, 201, "{res}");
        let spec = cert(&res).spec;
        assert_eq!(spec.principals, ["alice"]);
        assert_eq!(spec.key_id, "a.doe@test.com");
        serials.push(spec.serial.to_string());
    }
    assert_eq!(sign("u1", "alice", "others").await.0, 401);
    for name in ["root", "breakglass", "Alice"] {
        assert_eq!(sign("u3", name, "ssh-users").await.0, 403, "{name}");
    }
    assert_eq!(sign("u2", "bob", "ssh-users").await.0, 201);
    let web = f
        .issue_ssh(json!({"type": "user", "principals": ["alice"]}))
        .await
        .expect("web UI");
    assert!(web.certificate.person.is_none());

    // All of alice's certificates at once, but no others.
    let revoke = async |serial: &str| {
        let msg = RevokeSshPerson {
            id: f.id.clone(),
            serial: serial.into(),
            reason_code: 1,
            reason: "left the company".into(),
        };
        c(f.node(), msg).await
    };
    let before = f.files().await.expect("files").krl;
    assert_eq!(revoke(&serials[1]).await.expect("revoke").count, 2);
    assert_eq!(revoke(&serials[1]).await.expect("again").count, 0);
    assert_ne!(f.files().await.expect("files").krl, before);
    revoke(&web.certificate.serial)
        .await
        .expect_err("without a person");
    let left = f.list_ssh(|q| q.status = Some(CertStatus::Valid)).await;
    assert_eq!(left.total, 2, "bob and the web UI certificate");
}

/// “My SSH access”: the manager sends the claims of the sign-in along.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_access() {
    let f = Fixture::new("ssh-own").await;
    f.enable_ssh().await;
    let idp = Idp::start().await;
    let k = idp.rotate("k1");
    f.add(json!({
        "type": "OIDC", "name": "keycloak", "claims": ssh_claims(),
        "details": {"OIDC": {
            "clientId": "cli", "configurationEndpoint": idp.base, "groups": ["ssh-users"],
            "admins": ["bosses"], "usernameClaim": "preferred_username",
        }},
    }))
    .await
    .expect("OIDC");
    f.add(json!({
        "type": "OIDC", "name": "no-ssh", "claims": {"ssh": {"enabled": false}},
        "details": {"OIDC": {"clientId": "x", "configurationEndpoint": idp.base}},
    }))
    .await
    .expect("OIDC without SSH");
    let who = |sub: &str, name: &str, groups: &[&str]| {
        json!({
            "iss": idp.base, "aud": "ca-manager", "sub": sub, "email": "a@test.com",
            "preferred_username": name, "groups": groups,
        })
    };
    let own = async |claims: &Value| {
        let msg = GetSshOwn {
            id: f.id.clone(),
            claims: claims.clone(),
        };
        c(f.node(), msg).await
    };
    let issue = async |claims: &Value, provisioner: &str, key: &str| {
        let msg = IssueSshOwn {
            id: f.id.clone(),
            claims: claims.clone(),
            provisioner: provisioner.into(),
            public_key: key.into(),
            passphrase: String::new(),
        };
        c(f.node(), msg).await
    };
    let revoke = async |claims: &Value, serial: &str| {
        let msg = RevokeSshOwn {
            id: f.id.clone(),
            claims: claims.clone(),
            serial: serial.into(),
        };
        c(f.node(), msg).await
    };

    let alice = who("u1", "alice", &["/ssh-users"]);
    let seen = own(&alice).await.expect("overview");
    assert_eq!(seen.options.len(), 1, "only the provisioner with SSH");
    assert_eq!(seen.options[0].provisioner, "keycloak");
    assert_eq!(seen.options[0].principals, ["alice"]);
    assert_eq!(seen.options[0].lifetime, "16h");
    assert!(seen.options[0].error.is_none() && seen.certificates.is_empty());

    // With an existing and with a new key.
    let line = public(&k).line();
    let first = issue(&alice, "keycloak", &line)
        .await
        .expect("existing key");
    assert!(first.private_key.is_none());
    assert_eq!(first.certificate.principals, ["alice"]);
    assert_eq!(first.certificate.kind, SshCertType::User);
    assert_eq!(first.certificate.public_key.as_deref(), Some(line.as_str()));
    let person = first.certificate.person.clone().expect("person");
    assert_eq!(
        (person.name.as_str(), person.subject.as_str()),
        ("alice", "u1")
    );
    let second = issue(&alice, "keycloak", "").await.expect("new key");
    assert!(second.private_key.is_some());

    // Even an admin of the provisioner only gets their own name here.
    let boss = who("u2", "boss", &["ssh-users", "bosses"]);
    let res = issue(&boss, "keycloak", &line).await.expect("admin");
    assert_eq!(res.certificate.principals, ["boss"]);

    // Other people's certificates are invisible and cannot be revoked.
    assert_eq!(own(&alice).await.expect("alice").certificates.len(), 2);
    assert_eq!(own(&boss).await.expect("boss").certificates.len(), 1);
    let mut other_issuer = alice.clone();
    other_issuer["iss"] = json!("https://other.example.com");
    let mut nobody = alice.clone();
    nobody["sub"] = json!(null);
    let serial = &first.certificate.serial;
    for claims in [&boss, &other_issuer] {
        let e = revoke(claims, serial).await.expect_err("foreign");
        assert_eq!(e.code, ErrorCode::ItemNotFound);
    }
    revoke(&nobody, serial).await.expect_err("without subject");
    own(&nobody).await.expect_err("without subject");

    // Different issuer, wrong group, unverified email: no access.
    let mut unverified = alice.clone();
    unverified["email_verified"] = json!(false);
    for claims in [&other_issuer, &who("u3", "eve", &["guests"]), &unverified] {
        assert!(own(claims).await.expect("overview").options.is_empty());
        let e = issue(claims, "keycloak", &line).await.expect_err("access");
        assert_eq!(e.code, ErrorCode::Invalid, "{e:?}");
    }
    for name in ["no-ssh", "sshpop", "does-not-exist"] {
        let e = issue(&alice, name, &line).await.expect_err(name);
        assert_eq!(e.code, ErrorCode::Invalid, "{e:?}");
    }
    // Reserved name: the page states the reason.
    let root = who("u4", "root", &["ssh-users"]);
    let seen = own(&root).await.expect("overview");
    let why = seen.options[0].error.clone().expect("reason");
    assert!(why.contains("reserved"), "{why}");
    let e = issue(&root, "keycloak", &line).await.expect_err("root");
    assert_eq!(e.message, why);

    let before = f.files().await.expect("files").krl;
    revoke(&alice, serial).await.expect("own");
    revoke(&alice, serial).await.expect_err("already revoked");
    assert_ne!(f.files().await.expect("files").krl, before);
    let states: Vec<_> = own(&alice)
        .await
        .expect("overview")
        .certificates
        .iter()
        .map(|c| (c.serial == *serial, c.status))
        .collect();
    assert!(states.contains(&(true, CertStatus::Revoked)));
    assert!(states.contains(&(false, CertStatus::Valid)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sshpop_renew_rekey_revoke() {
    let f = Fixture::new("ssh-pop").await;
    f.enable_ssh().await;
    let (key, old) = f.host("web1.test").await;
    let renew = async |ott: String| f.post("/1.0/ssh/renew", json!({"ott": ott})).await;

    let ott = f.sshpop(&key, &old, "renew");
    let (status, res) = renew(ott.clone()).await;
    assert_eq!(status, 201, "{res}");
    let new = cert(&res);
    assert_ne!(new.spec.serial, old.spec.serial);
    assert_eq!(new.spec.key, old.spec.key);
    assert_eq!(new.spec.principals, old.spec.principals);
    assert_eq!(new.spec.key_id, old.spec.key_id);
    assert_eq!(
        new.spec.valid_before - new.spec.valid_after,
        old.spec.valid_before - old.spec.valid_after
    );
    assert_eq!(renew(ott).await.0, 401, "second use");

    let other = new_key();
    let (status, res) = f
        .post(
            "/ssh/rekey",
            json!({"ott": f.sshpop(&key, &old, "rekey"), "publicKey": b64(&other)}),
        )
        .await;
    assert_eq!(status, 201, "{res}");
    assert_eq!(cert(&res).spec.key, public(&other));

    // Someone else's key, wrong purpose, wrong provisioner, foreign CA.
    assert_eq!(renew(f.sshpop(&other, &old, "renew")).await.0, 401);
    assert_eq!(renew(f.sshpop(&key, &old, "rekey")).await.0, 401);
    let wrong = f.sshpop_with(&key, &old, "renew", |c| c["iss"] = "acme".into());
    assert_eq!(renew(wrong).await.0, 401);
    let evil = KeyPair::generate(KeyType::Ed25519).expect("CA");
    let forged = Certificate::create(&evil, &old.spec).expect("forged");
    assert_eq!(renew(f.sshpop(&key, &forged, "renew")).await.0, 401);

    // User certificates cannot be renewed, only revoked.
    let res = f
        .issue_ssh(json!({
            "type": "user", "principals": ["alice"], "publicKey": public(&key).line(),
        }))
        .await
        .expect("user");
    let user = parse_text(&res.certificate_text);
    assert_eq!(renew(f.sshpop(&key, &user, "renew")).await.0, 403);
    let revoke = async |ott: String, serial: u64| {
        let body = json!({"serial": serial.to_string(), "ott": ott, "passive": true});
        f.post("/1.0/ssh/revoke", body).await.0
    };
    let ott = f.sshpop(&key, &user, "revoke");
    assert_eq!(
        revoke(ott, new.spec.serial).await,
        403,
        "other serial number"
    );
    let ott = f.sshpop(&key, &user, "revoke");
    assert_eq!(revoke(ott, user.spec.serial).await, 200);

    // The policy also applies to renewal.
    f.set_policy(json!({"ssh": {"host": {"deny": {"dns": ["web1.test"]}}}}))
        .await;
    assert_eq!(renew(f.sshpop(&key, &new, "renew")).await.0, 403);
    f.set_policy(json!({})).await;
    f.revoke_ssh(&new.spec.serial.to_string())
        .await
        .expect("revoke");
    assert_eq!(renew(f.sshpop(&key, &new, "renew")).await.0, 401);

    // Expired: only with “renewal after expiry”.
    let db = rusqlite::Connection::open(f.t.dir.join(format!("cas/{}/ca.db", f.id))).expect("db");
    let ca = f.node().inner.ca(&f.id).expect("CA");
    let host_key = crate::ssh::SshCa::load(&ca, &f.node().inner.sbox).expect("key");
    let mut spec = old.spec.clone();
    spec.valid_after = u64::try_from(now() - 7200).expect("time");
    spec.valid_before = u64::try_from(now() - 60).expect("time");
    let expired = Certificate::create(host_key.key(CertType::Host), &spec).expect("expired");
    db.execute(
        "UPDATE ssh_certificates SET blob = ?1 WHERE serial = ?2",
        rusqlite::params![expired.blob(), spec.serial.to_string()],
    )
    .expect("update");
    assert_eq!(renew(f.sshpop(&key, &expired, "renew")).await.0, 401);
    let ott = f.sshpop(&key, &expired, "revoke");
    assert_eq!(revoke(ott, spec.serial).await, 401);
    let update = async |claims: Value| {
        c(
            f.node(),
            UpdateProvisioner {
                id: f.id.clone(),
                name: "sshpop".into(),
                provisioner: json!({"type": "SSHPOP", "name": "sshpop", "claims": claims}),
            },
        )
        .await
        .expect("update");
    };
    update(json!({"allowRenewalAfterExpiry": true})).await;
    assert_eq!(renew(f.sshpop(&key, &expired, "renew")).await.0, 201);
    update(json!({"allowRenewalAfterExpiry": true, "disableRenewal": true})).await;
    assert_eq!(renew(f.sshpop(&key, &expired, "renew")).await.0, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_and_webhook() {
    let f = Fixture::new("ssh-policy").await;
    f.enable_ssh().await;
    let issue = async |kind: &str, name: &str| {
        f.issue_ssh(json!({"type": kind, "principals": [name]}))
            .await
            .is_ok()
    };
    // Rules for users only: hosts are then not allowed.
    f.set_policy(json!({"ssh": {"user": {
        "allow": {"principals": ["alice"], "emails": ["@example.com"]},
        "deny": {"principals": ["root"]},
    }}}))
    .await;
    for (kind, name, want) in [
        ("user", "alice", true),
        ("user", "bob", false),
        ("user", "bob@example.com", true),
        ("user", "bob@evil.com", false),
        ("user", "Root", false),
        ("host", "web1.example.com", false),
    ] {
        assert_eq!(issue(kind, name).await, want, "{kind} {name}");
    }
    f.set_policy(json!({"ssh": {"host": {
        "allow": {"dns": ["*.example.com"], "ips": ["10.0.0.0/8"], "principals": ["*.lab"]},
        "deny": {"dns": ["db.example.com"]},
    }}}))
    .await;
    for (kind, name, want) in [
        ("host", "web1.example.com", true),
        ("host", "WEB1.example.com", true),
        ("host", "db.example.com", false),
        ("host", "10.1.2.3", true),
        ("host", "192.0.2.1", false),
        ("host", "*.example.com", false),
        ("host", "?b.example.com", false),
        ("host", "*", false),
        ("host", "*.lab", true),
        ("user", "alice", false),
    ] {
        assert_eq!(issue(kind, name).await, want, "{kind} {name}");
    }
    for bad in [
        json!({"ssh": {"user": {"allow": {"dns": ["a.test"]}}}}),
        json!({"ssh": {"host": {"allow": {"ips": ["broken"]}}}}),
        json!({"ssh": {"host": {"deny": {"principals": [""]}}}}),
    ] {
        let id = f.id.clone();
        c(f.node(), SetPolicy { id, policy: bad })
            .await
            .expect_err("invalid policy");
    }
}
