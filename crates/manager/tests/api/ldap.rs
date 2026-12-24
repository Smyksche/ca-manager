//! Sign-in against a simulated LDAP directory.

use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use ca_manager::idp::ldap::ber::{self, Reader, group, int, tlv};
use ca_manager::store::IdpType;
use ca_pki::{CaSigner, KeyPair, KeyType, LeafSpec, ParsedCert, San, Sans, TlsUsage};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::{App, PW, app};

const SERVICE: &str = "cn=readonly,dc=example,dc=com";
const SERVICE_PW: &str = "service";

#[derive(Clone)]
struct Entry {
    dn: String,
    password: String,
    attrs: Vec<(String, Vec<Vec<u8>>)>,
}

fn entry(dn: &str, password: &str, attrs: &[(&str, &[&str])]) -> Entry {
    Entry {
        dn: dn.into(),
        password: password.into(),
        attrs: attrs
            .iter()
            .map(|(k, v)| {
                (
                    (*k).to_string(),
                    v.iter().map(|s| s.as_bytes().to_vec()).collect(),
                )
            })
            .collect(),
    }
}

fn person(uid: &str, uuid: &str, groups: &[&str]) -> Entry {
    let groups: Vec<_> = groups
        .iter()
        .map(|g| format!("cn={g},ou=groups,dc=example,dc=com"))
        .collect();
    let groups: Vec<_> = groups.iter().map(String::as_str).collect();
    entry(
        &format!("uid={uid},ou=people,dc=example,dc=com"),
        &format!("{uid}-pass"),
        &[
            ("uid", &[uid]),
            ("cn", &[&format!("Name {uid}")]),
            ("mail", &[&format!("{uid}@example.com")]),
            ("entryUUID", &[uuid]),
            ("memberOf", &groups),
        ],
    )
}

#[derive(Default)]
struct Dir {
    entries: Mutex<Vec<Entry>>,
    binds: Mutex<Vec<String>>,
    tls: Option<TlsAcceptor>,
    ldaps: bool,
    /// Sends additional plaintext after the response to StartTLS.
    inject: bool,
}

impl Dir {
    fn with(entries: Vec<Entry>) -> Self {
        Self {
            entries: Mutex::new(entries),
            ..Self::default()
        }
    }

    fn set(&self, dn: &str, e: Entry) {
        let mut all = self.entries.lock().unwrap();
        all.retain(|x| x.dn != dn);
        all.push(e);
    }

    async fn serve(self: Arc<Self>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let dir = self.clone();
                tokio::spawn(async move {
                    if dir.ldaps {
                        let tls = dir.tls.clone().unwrap();
                        if let Ok(io) = tls.accept(tcp).await {
                            dir.talk(io).await;
                        }
                    } else if let Some(tcp) = dir.talk(tcp).await {
                        let tls = dir.tls.clone().unwrap();
                        if let Ok(io) = tls.accept(tcp).await {
                            dir.talk(io).await;
                        }
                    }
                });
            }
        });
        port
    }

    /// Answers requests; returns the connection for StartTLS.
    async fn talk<T: AsyncRead + AsyncWrite + Unpin>(&self, mut io: T) -> Option<T> {
        let mut bound = String::new();
        loop {
            let raw = read_message(&mut io).await?;
            let mut r = Reader(&raw);
            let id = r.get(ber::INTEGER)?.to_vec();
            let (tag, op) = r.any()?;
            let reply = |op: Vec<u8>, controls: Vec<u8>| {
                group(ber::SEQUENCE, &[tlv(ber::INTEGER, &id), op, controls])
            };
            let result = |tag, code| {
                let text = tlv(ber::OCTETS, b"test server");
                let op = group(tag, &[int(ber::ENUM, code), tlv(ber::OCTETS, b""), text]);
                reply(op, Vec::new())
            };
            let out = match tag {
                0x60 => {
                    let mut b = Reader(op);
                    assert_eq!(b.get(ber::INTEGER)?, [3]);
                    let dn = String::from_utf8(b.get(ber::OCTETS)?.to_vec()).unwrap();
                    let pw = String::from_utf8(b.get(0x80)?.to_vec()).unwrap();
                    self.binds.lock().unwrap().push(dn.clone());
                    // Like Active Directory: an empty password always “succeeds”.
                    let ok = pw.is_empty()
                        || (dn == SERVICE && pw == SERVICE_PW)
                        || self
                            .entries
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|e| e.dn == dn && e.password == pw);
                    bound = if ok { dn } else { String::new() };
                    result(0x61, if ok { 0 } else { 49 })
                }
                0x63 if bound == SERVICE => self.search(op, r.get(0xa0), &reply)?,
                0x63 => result(0x65, 50),
                0x77 if self.tls.is_some() && !self.ldaps => {
                    let mut out = result(0x78, 0);
                    if self.inject {
                        out.extend(result(0x61, 0));
                    }
                    io.write_all(&out).await.ok()?;
                    return Some(io);
                }
                0x77 => result(0x78, 2),
                _ => return None,
            };
            io.write_all(&out).await.ok()?;
        }
    }

    fn search(
        &self,
        op: &[u8],
        controls: Option<&[u8]>,
        reply: &dyn Fn(Vec<u8>, Vec<u8>) -> Vec<u8>,
    ) -> Option<Vec<u8>> {
        let mut q = Reader(op);
        let base = String::from_utf8(q.get(ber::OCTETS)?.to_vec()).unwrap();
        q.get(ber::ENUM)?;
        q.get(ber::ENUM)?;
        let limit = usize::try_from(ber::read_int(q.get(ber::INTEGER)?)?).unwrap();
        q.get(ber::INTEGER)?;
        q.get(ber::BOOLEAN)?;
        let filter = q.any()?;
        let mut wanted = Vec::new();
        let mut attrs = Reader(q.get(ber::SEQUENCE)?);
        while let Some(a) = attrs.get(ber::OCTETS) {
            wanted.push(String::from_utf8(a.to_vec()).unwrap());
        }
        let all = self.entries.lock().unwrap().clone();
        let hits: Vec<&Entry> = all
            .iter()
            .filter(|e| e.dn.ends_with(&base) && matches(&all, e, filter))
            .collect();

        // Paged output; the cookie is the position.
        let page = controls.map(|c| {
            let mut c = Reader(Reader(c).get(ber::SEQUENCE).unwrap());
            c.get(ber::OCTETS).unwrap();
            let value = c.get(ber::OCTETS).unwrap();
            let mut v = Reader(Reader(value).get(ber::SEQUENCE).unwrap());
            let size = ber::read_int(v.get(ber::INTEGER).unwrap()).unwrap();
            let cookie = v.get(ber::OCTETS).unwrap();
            let at = String::from_utf8(cookie.to_vec()).unwrap();
            (at.parse().unwrap_or(0), usize::try_from(size).unwrap())
        });
        let (from, max) = page.unwrap_or((0, if limit == 0 { usize::MAX } else { limit }));
        let mut out = Vec::new();
        for e in hits.iter().skip(from).take(max) {
            let list: Vec<_> = e
                .attrs
                .iter()
                .filter(|(n, _)| wanted.iter().any(|w| w.eq_ignore_ascii_case(n)))
                .map(|(n, v)| {
                    let values: Vec<_> = v.iter().map(|v| tlv(ber::OCTETS, v)).collect();
                    group(
                        ber::SEQUENCE,
                        &[tlv(ber::OCTETS, n.as_bytes()), group(ber::SET, &values)],
                    )
                })
                .collect();
            let body = [
                tlv(ber::OCTETS, e.dn.as_bytes()),
                group(ber::SEQUENCE, &list),
            ];
            out.extend(reply(group(0x64, &body), Vec::new()));
        }
        // Referral to another server, as AD includes it.
        out.extend(reply(tlv(0x73, &tlv(ber::OCTETS, b"ldap://x")), Vec::new()));
        let more = hits.len() > from.saturating_add(max);
        let code = if page.is_none() && more { 4 } else { 0 };
        let done = [
            int(ber::ENUM, code),
            tlv(ber::OCTETS, b""),
            tlv(ber::OCTETS, b""),
        ];
        let controls = page.map_or(Vec::new(), |_| {
            let cookie = if more {
                (from + max).to_string()
            } else {
                String::new()
            };
            let value = group(
                ber::SEQUENCE,
                &[int(ber::INTEGER, 0), tlv(ber::OCTETS, cookie.as_bytes())],
            );
            let control = group(
                ber::SEQUENCE,
                &[
                    tlv(ber::OCTETS, b"1.2.840.113556.1.4.319"),
                    tlv(ber::BOOLEAN, &[0]),
                    tlv(ber::OCTETS, &value),
                ],
            );
            tlv(0xa0, &control)
        });
        out.extend(reply(group(0x65, &done), controls));
        Some(out)
    }
}

async fn read_message<T: AsyncRead + Unpin>(io: &mut T) -> Option<Vec<u8>> {
    let mut head = [0; 2];
    io.read_exact(&mut head).await.ok()?;
    let mut len = usize::from(head[1]);
    if len >= 0x80 {
        let mut bytes = vec![0; len - 0x80];
        io.read_exact(&mut bytes).await.ok()?;
        len = bytes.iter().fold(0, |v, b| (v << 8) | usize::from(*b));
    }
    let mut raw = vec![0; len];
    io.read_exact(&mut raw).await.ok()?;
    Some(raw)
}

fn matches(all: &[Entry], e: &Entry, (tag, content): (u8, &[u8])) -> bool {
    let mut r = Reader(content);
    let mut parts = std::iter::from_fn(|| r.any());
    let has = |e: &Entry, attr: &[u8], v: &[u8]| {
        e.attrs.iter().any(|(n, values)| {
            n.as_bytes().eq_ignore_ascii_case(attr)
                && values.iter().any(|x| x.eq_ignore_ascii_case(v))
        })
    };
    match tag {
        0xa0 => parts.all(|p| matches(all, e, p)),
        0xa1 => parts.any(|p| matches(all, e, p)),
        0xa3 => {
            let (attr, v) = (parts.next().unwrap().1, parts.next().unwrap().1);
            has(e, attr, v)
        }
        0xa9 => {
            // Membership across any number of groups.
            assert_eq!(parts.next().unwrap().1, b"1.2.840.113556.1.4.1941");
            assert_eq!(parts.next().unwrap().1, b"member");
            let mut wanted = vec![parts.next().unwrap().1.to_vec()];
            while let Some(dn) = wanted.pop() {
                if has(e, b"member", &dn) {
                    return true;
                }
                let above = all.iter().filter(|g| has(g, b"member", &dn));
                wanted.extend(above.map(|g| g.dn.clone().into_bytes()));
            }
            false
        }
        t => panic!("Filter {t:x}"),
    }
}

/// Certificate for 127.0.0.1 and the root that vouches for it.
fn tls() -> (TlsAcceptor, String) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let now = i64::try_from(now.as_secs()).unwrap();
    let ca_key = KeyPair::generate(KeyType::EcP256).unwrap();
    let name = ca_pki::build_name("Directory Root", None, None).unwrap();
    let root = ca_pki::create_root(&ca_key, name, now - 60, now + 3600).unwrap();
    let root = ParsedCert::from_der(&root).unwrap();
    let pem = root.to_pem();
    let key = KeyPair::generate(KeyType::EcP256).unwrap();
    let leaf = ca_pki::create_leaf(
        &CaSigner::new(root, ca_key).unwrap(),
        LeafSpec {
            common_name: "ldap".into(),
            sans: Sans(vec![San::Ip("127.0.0.1".parse().unwrap())]),
            usage: TlsUsage::Server,
            spki: key.spki().unwrap(),
            not_before: now - 60,
            not_after: now + 3600,
            provisioner: None,
        },
    )
    .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf)],
            PrivatePkcs8KeyDer::from(key.to_pkcs8().unwrap()).into(),
        )
        .unwrap();
    (TlsAcceptor::from(Arc::new(cfg)), pem)
}

fn config(port: u16, patch: Value) -> Value {
    let mut c = json!({
        "url": format!("ldap://127.0.0.1:{port}"),
        "allowInsecure": true,
        "bindDn": SERVICE,
        "userBaseDn": "ou=people,dc=example,dc=com",
        "idAttr": "entryUUID",
        "adminGroups": ["ca-admins"],
        "viewerGroups": ["cn=ca-viewers,ou=groups,dc=example,dc=com"],
    });
    for (k, v) in patch.as_object().unwrap() {
        c[k] = v.clone();
    }
    c
}

async fn check(a: &App, admin: &str, config: Value, username: &str) -> Value {
    let r = a
        .post(
            "/api/idps/test",
            Some(admin),
            json!({ "type": "ldap", "config": config, "secret": SERVICE_PW, "username": username }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body
}

fn people() -> Vec<Entry> {
    vec![
        person("carol", "u-1", &["ca-admins", "staff"]),
        person("dave", "u-2", &["ca-viewers"]),
        person("erin", "u-3", &["staff"]),
    ]
}

#[tokio::test]
async fn directory_login() {
    let a = app();
    let admin = a.setup().await;
    let dir = Arc::new(Dir::with(people()));
    let port = dir.clone().serve().await;
    let body = json!({ "type": "ldap", "name": "Directory", "secret": SERVICE_PW, "config": config(port, json!({})) });
    let r = a.post("/api/idps", Some(&admin), body.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.body["idp"]["hasSecret"], true);
    assert!(!r.text.contains(SERVICE_PW) && r.body["idp"].get("redirectUri").is_none());
    let path = format!("/api/idps/{}", r.body["idp"]["id"].as_str().unwrap());
    let r = a.get("/api/auth/providers", None).await;
    assert_eq!(r.body, json!({ "providers": [], "ldap": true }));

    // The test with the stored password finds user, groups and role.
    let id = path.rsplit('/').next().unwrap();
    let r = a
        .post(
            "/api/idps/test",
            Some(&admin),
            json!({ "id": id, "type": "ldap", "config": config(port, json!({})), "username": "carol" }),
        )
        .await;
    assert_eq!(r.body["ok"], true, "{}", r.text);
    assert_eq!(r.body["role"], "admin");
    assert_eq!(r.body["identity"]["externalId"], "u-1");
    assert_eq!(
        r.body["details"]["DN"],
        "uid=carol,ou=people,dc=example,dc=com"
    );

    // The first sign-in creates the user.
    let r = a.login(" carol ", "carol-pass").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let user = &r.body["user"];
    assert_eq!(user["role"], "admin");
    assert_eq!(user["displayName"], "Name carol");
    assert_eq!(user["source"]["name"], "Directory");
    assert_eq!(user["source"]["type"], "ldap");
    let carol_id = user["id"].as_i64().unwrap();
    let carol = r.cookie().unwrap();
    let r = a.login("dave", "dave-pass").await;
    assert_eq!(r.body["user"]["role"], "viewer", "{}", r.text);

    // Wrong or empty password, unknown names, filter characters.
    for (name, pw) in [
        ("carol", "wrong"),
        ("carol", ""),
        ("nobody", "x"),
        ("*", "carol-pass"),
        ("carol)(uid=*", "carol-pass"),
    ] {
        let r = a.login(name, pw).await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::UNAUTHORIZED, "invalid_credentials"),
            "{name}"
        );
    }
    let r = a.login("erin", "erin-pass").await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "no_access"));

    // Role and password are managed by the provider.
    let user_path = format!("/api/users/{carol_id}");
    for change in [json!({ "role": "viewer" }), json!({ "password": PW })] {
        let r = a
            .req(Method::PATCH, &user_path, Some(&admin), Some(change))
            .await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::BAD_REQUEST, "external_user")
        );
    }
    let r = a
        .post(
            "/api/auth/password",
            Some(&carol),
            json!({ "currentPassword": "carol-pass", "newPassword": PW }),
        )
        .await;
    assert_eq!(r.code(), "external_user");

    // External administrators cannot lock themselves out: their provider and
    // the last administrator with a local password remain.
    let mut off = body.clone();
    off["enabled"] = json!(false);
    let r = a
        .req(Method::PUT, &path, Some(&carol), Some(off.clone()))
        .await;
    assert_eq!(r.code(), "self_disable");
    let r = a.req(Method::DELETE, &path, Some(&carol), None).await;
    assert_eq!(r.code(), "self_delete");
    let local = a.get("/api/auth/me", Some(&admin)).await.body["user"]["id"].clone();
    let local = format!("/api/users/{local}");
    let r = a.req(Method::DELETE, &local, Some(&carol), None).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "last_admin"));
    for change in [json!({ "role": "viewer" }), json!({ "disabled": true })] {
        let r = a
            .req(Method::PATCH, &local, Some(&carol), Some(change))
            .await;
        assert_eq!(r.code(), "last_admin");
    }

    // Removed from the groups: no more access, open sessions end.
    let dn = "uid=carol,ou=people,dc=example,dc=com";
    dir.set(dn, person("carol", "u-1", &["staff"]));
    assert_eq!(a.login("carol", "carol-pass").await.code(), "no_access");
    let r = a.get("/api/auth/me", Some(&carol)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Same name, different person.
    dir.set(dn, person("carol", "u-9", &["ca-admins"]));
    assert_eq!(
        a.login("carol", "carol-pass").await.status,
        StatusCode::UNAUTHORIZED
    );
    // New role at the next sign-in; disabled accounts stay locked out.
    dir.set(dn, person("carol", "u-1", &["ca-viewers"]));
    let r = a.login("carol", "carol-pass").await;
    assert_eq!(r.body["user"]["role"], "viewer");
    let carol = r.cookie().unwrap();
    let toggle = |disabled: bool| Some(json!({ "disabled": disabled }));
    a.req(Method::PATCH, &user_path, Some(&admin), toggle(true))
        .await;
    let r = a.login("carol", "carol-pass").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    a.req(Method::PATCH, &user_path, Some(&admin), toggle(false))
        .await;
    assert_eq!(
        a.get("/api/auth/me", Some(&carol)).await.status,
        StatusCode::UNAUTHORIZED
    );

    // Provider disabled: sessions end and do not come back to life afterwards.
    let carol = a.login("carol", "carol-pass").await.cookie().unwrap();
    let r = a.req(Method::PUT, &path, Some(&admin), Some(off)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["idp"]["hasSecret"], true);
    assert_eq!(
        a.login("carol", "carol-pass").await.status,
        StatusCode::UNAUTHORIZED
    );
    let mut on = body.clone();
    on["enabled"] = json!(true);
    // The server goes down: error for external users, sign-in works for local ones.
    on["config"] = config(super::os_port(), json!({}));
    a.req(Method::PUT, &path, Some(&admin), Some(on)).await;
    assert_eq!(
        a.get("/api/auth/me", Some(&carol)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = a.login("carol", "carol-pass").await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_GATEWAY, "idp_unavailable")
    );
    assert_eq!(a.login("admin", PW).await.status, StatusCode::OK);

    // Deleting removes the users of the provider.
    let r = a.req(Method::DELETE, &path, Some(&admin), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = a.get("/api/users", Some(&admin)).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1);
    let r = a.get("/api/audit?limit=500", Some(&admin)).await;
    for want in [
        "idp.create",
        "idp.update",
        "idp.delete",
        "identity_mismatch",
        "\"jit\":true",
        "\"deletedUsers\":2",
    ] {
        assert!(r.text.contains(want), "{want}");
    }
    assert!(!r.text.contains(SERVICE_PW) && !r.text.contains("carol-pass"));
}

#[tokio::test]
async fn directory_username_collision() {
    let a = app();
    let admin = a.setup().await;
    let mut boss = person("boss", "u-1", &["ca-admins"]);
    boss.attrs[0].1 = vec![b"admin".to_vec()];
    let dir = Arc::new(Dir::with(vec![boss]));
    let port = dir.serve().await;
    let c = config(port, json!({ "userFilter": "(mail={username})" }));
    a.post(
        "/api/idps",
        Some(&admin),
        json!({ "type": "ldap", "name": "V", "secret": SERVICE_PW, "config": c }),
    )
    .await;
    // An external “admin” does not take over the local account.
    let r = a.login("boss@example.com", "boss-pass").await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::CONFLICT, "username_taken")
    );
    assert_eq!(
        a.login("admin", "boss-pass").await.code(),
        "invalid_credentials"
    );
}

#[tokio::test]
async fn directory_groups() {
    let a = app();
    let admin = a.setup().await;
    let carol = "uid=carol,ou=people,dc=example,dc=com";
    let mut entries = people();
    // As in Active Directory: binary ID, admin only via a subgroup.
    let guid: Vec<u8> = (0..16).map(|i| i + 0xf0).collect();
    entries[0].attrs.push(("objectGUID".into(), vec![guid]));
    entries[0].attrs.retain(|(n, _)| n != "memberOf");
    let names: Vec<_> = (0..1200).map(|i| format!("g{i:04}")).collect();
    entries.extend(names.iter().map(|n| {
        let dn = format!("cn={n},ou=groups,dc=example,dc=com");
        entry(&dn, "", &[("cn", &[n]), ("member", &[carol])])
    }));
    let inner = "cn=g1199,ou=groups,dc=example,dc=com";
    let outer = "cn=CA-Admins,ou=groups,dc=example,dc=com";
    entries.push(entry(outer, "", &[("member", &[inner])]));
    let port = Arc::new(Dir::with(entries)).serve().await;

    // Group search across several pages, direct memberships only.
    let search = json!({ "groupMode": "search", "groupBaseDn": "ou=groups,dc=example,dc=com" });
    let r = check(&a, &admin, config(port, search.clone()), "carol").await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["identity"]["groups"].as_array().unwrap().len(), 1200);
    assert_eq!(r["role"], "");
    // Nested groups.
    let nested =
        json!({ "nestedGroups": true, "groupBaseDn": "dc=example,dc=com", "idAttr": "objectGUID" });
    let r = check(&a, &admin, config(port, nested), "carol").await;
    assert_eq!(r["role"], "admin", "{}", r["message"]);
    assert_eq!(
        r["identity"]["externalId"],
        "f3f2f1f0-f5f4-f7f6-f8f9-fafbfcfdfeff"
    );

    for (patch, username, want) in [
        (json!({}), "", "The connection and service account work."),
        (json!({}), "nobody", "user not found"),
        (
            json!({ "userFilter": "(|(uid={username})(uid=dave)(uid=erin))" }),
            "carol",
            "several matches",
        ),
        (
            json!({ "idAttr": "absent" }),
            "carol",
            "Attribute absent is missing",
        ),
        (
            json!({ "bindDn": "cn=x" }),
            "",
            "Service account sign-in failed",
        ),
        // Without a service account, this directory must not be searchable.
        (json!({ "bindDn": "" }), "carol", "insufficient permissions"),
    ] {
        let r = check(&a, &admin, config(port, patch), username).await;
        let message = r["message"].as_str().unwrap();
        assert!(message.contains(want), "{want}: {message}");
        assert_eq!(r["ok"], username.is_empty() && want.starts_with("The conn"));
    }
    // Service account without a password: the server would accept it, the manager does not.
    let r = a
        .post(
            "/api/idps/test",
            Some(&admin),
            json!({ "type": "ldap", "config": config(port, json!({})) }),
        )
        .await;
    assert_eq!(r.body["ok"], false);
    assert!(r.text.contains("The password is missing"), "{}", r.text);
}

#[tokio::test]
async fn directory_tls() {
    let a = app();
    let admin = a.setup().await;
    let (acceptor, root) = tls();
    let mut ports = Vec::new();
    for (ldaps, inject) in [(false, false), (true, false), (false, true)] {
        let dir = Dir {
            tls: Some(acceptor.clone()),
            ldaps,
            inject,
            ..Dir::with(people())
        };
        ports.push(Arc::new(dir).serve().await);
    }
    let start_tls = |port, patch: Value| {
        let mut c = config(port, patch);
        c["startTls"] = json!(true);
        c["allowInsecure"] = json!(false);
        c
    };
    let ldaps = |patch: Value| {
        let mut c = config(ports[1], patch);
        c["url"] = json!(format!("ldaps://127.0.0.1:{}", ports[1]));
        c
    };
    let trusted = json!({ "caCertPem": root });
    let any = json!({ "insecureSkipVerify": true });
    for (c, ok) in [
        (start_tls(ports[0], trusted.clone()), true),
        (start_tls(ports[0], any.clone()), true),
        (start_tls(ports[0], json!({})), false),
        (ldaps(trusted.clone()), true),
        (ldaps(any.clone()), true),
        (ldaps(json!({})), false),
        // Injected plaintext between StartTLS and encryption.
        (start_tls(ports[2], any), false),
    ] {
        let r = check(&a, &admin, c.clone(), "carol").await;
        assert_eq!(r["ok"], ok, "{c}: {r}");
        if !ok {
            assert!(r["message"].as_str().unwrap().contains("TLS"), "{r}");
        }
    }
    // A server without StartTLS never gets to see a password.
    let dir = Arc::new(Dir::with(people()));
    let port = dir.clone().serve().await;
    let r = check(&a, &admin, start_tls(port, trusted), "carol").await;
    assert!(r["message"].as_str().unwrap().contains("StartTLS"), "{r}");
    assert!(dir.binds.lock().unwrap().is_empty());
}

/// No LDAP server at the other end: an error instead of a crash or hang.
#[tokio::test]
async fn directory_garbage() {
    let a = app();
    let admin = a.setup().await;
    for garbage in [
        &b"HTTP/1.1 400 Bad Request\r\n\r\n"[..],
        &[0x30, 0x84, 0x7f, 0xff, 0xff, 0xff],
        &[0x30, 0x80, 0, 0],
        &[0x30, 0],
        &[0x30, 5, 2, 1, 1, 0x61, 0x7f],
        &[0x30, 5, 2, 1, 9, 0x61, 0],
        // “Notice of Disconnection”
        &[0x30, 12, 2, 1, 0, 0x78, 7, 0x0a, 1, 52, 4, 0, 4, 0],
        &[],
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let _ = tcp.write_all(garbage).await;
            let _ = tcp.shutdown().await;
            let _ = tcp.read_to_end(&mut Vec::new()).await;
        });
        let r = check(&a, &admin, config(port, json!({})), "").await;
        assert_eq!(r["ok"], false, "{garbage:?}");
    }
}

/// Runs against the OpenLDAP container from `e2e/idp/docker-compose.yml`, e.g.
/// with `CA_MANAGER_TEST_LDAP=ldap://localhost:18389`.
#[tokio::test]
async fn openldap_start_tls_and_group_search() {
    let Ok(url) = std::env::var("CA_MANAGER_TEST_LDAP") else {
        return;
    };
    let a = app();
    let admin = a.setup().await;
    let c = json!({
        "url": url, "startTls": true, "insecureSkipVerify": true,
        "bindDn": SERVICE, "userBaseDn": "ou=people,dc=example,dc=com", "idAttr": "entryUUID",
        "groupMode": "search", "groupBaseDn": "ou=groups,dc=example,dc=com",
        "groupFilter": "(&(objectClass=groupOfUniqueNames)(uniqueMember={dn}))",
        "adminGroups": ["ca-admins"],
    });
    let provider =
        json!({ "type": "ldap", "name": "OpenLDAP", "secret": "readonly-pass", "config": c });
    let r = a.post("/api/idps", Some(&admin), provider).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let r = a.login("carol", "carol-pass").await;
    assert_eq!(r.body["user"]["role"], "admin", "{}", r.text);
    assert_eq!(r.body["user"]["email"], "carol@example.com");
    for (name, pw) in [("carol", "wrong"), ("nobody", "x"), ("*)(uid=*", "x")] {
        let r = a.login(name, pw).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{name}");
    }
    assert_eq!(a.login("dave", "dave-pass").await.code(), "no_access");

    // Wrong service account password and unknown certificate.
    let r = check(&a, &admin, c.clone(), "").await;
    assert!(r["message"].as_str().unwrap().contains("LDAP code 49"));
    let mut strict = c;
    strict["insecureSkipVerify"] = json!(false);
    let r = check(&a, &admin, strict, "").await;
    assert!(r["message"].as_str().unwrap().contains("TLS"), "{r}");
    let kinds = a.store.with(|db| db.list_idps()).unwrap();
    assert_eq!(kinds[0].kind, IdpType::Ldap);
}
