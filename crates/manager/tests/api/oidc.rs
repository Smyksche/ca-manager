//! Sign-in via redirect against a simulated OIDC provider. It issues real,
//! signed ID tokens and checks PKCE and the client secret.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ca_manager::idp::ldap::ber::{INTEGER, Reader, SEQUENCE};
use ca_pki::jose::sign_jws;
use ca_pki::{KeyPair, KeyType, base64url, sha256};
use serde_json::{Map, Value, json};

use super::{App, PW, Resp, app, app_with};

const PUBLIC: &str = "https://ca.example.com";
const NOW: i64 = 1_700_000_000;

struct Fake {
    url: String,
    /// Signing key, its `kid` and the published keys.
    key: KeyPair,
    kid: String,
    published: Vec<Value>,
    /// How the client must authenticate: `basic` or `post`.
    auth: &'static str,
    methods: Option<Value>,
    /// code → (code_challenge, nonce)
    codes: HashMap<String, (String, String)>,
    /// Changes to the next ID token; `null` removes a field.
    patch: Value,
    userinfo: Value,
    /// Replaces the ID token.
    token: Option<Forge>,
    /// Counters for discovery and keys.
    hits: (u32, u32),
}

type Shared = Arc<Mutex<Fake>>;
/// Turns the correct ID token into a different one.
type Forge = Box<dyn Fn(&str) -> String + Send>;

fn jwk(key: &KeyPair, kid: &str) -> Value {
    let spki = key.spki().unwrap();
    let raw = spki.subject_public_key.raw_bytes();
    match key.key_type() {
        KeyType::Ed25519 => {
            json!({ "kty": "OKP", "crv": "Ed25519", "kid": kid, "x": base64url(raw) })
        }
        KeyType::EcP256 => json!({
            "kty": "EC", "crv": "P-256", "kid": kid, "use": "sig",
            "x": base64url(&raw[1..33]), "y": base64url(&raw[33..]),
        }),
        _ => {
            let mut r = Reader(Reader(raw).get(SEQUENCE).unwrap());
            let n = r.get(INTEGER).unwrap();
            let n = n.strip_prefix(&[0]).unwrap_or(n);
            let e = r.get(INTEGER).unwrap();
            json!({ "kty": "RSA", "kid": kid, "alg": "RS256", "n": base64url(n), "e": base64url(e) })
        }
    }
}

impl Fake {
    async fn start() -> Shared {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = KeyPair::generate(KeyType::EcP256).unwrap();
        let fake = Arc::new(Mutex::new(Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            published: vec![jwk(&key, "k1")],
            key,
            kid: "k1".into(),
            auth: "basic",
            methods: None,
            codes: HashMap::new(),
            patch: json!({}),
            userinfo: json!({}),
            token: None,
            hits: (0, 0),
        }));
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .route("/userinfo", get(userinfo))
            .with_state(fake.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        fake
    }

    fn claims(&self, nonce: &str) -> Value {
        let mut c = json!({
            "iss": self.url, "aud": "ca-manager", "sub": "sub-alice", "iat": NOW, "exp": NOW + 300,
            "nonce": nonce, "preferred_username": "alice", "email": "alice@example.com",
            "name": "Alice", "groups": ["/ca-admins"],
        });
        for (k, v) in self.patch.as_object().unwrap() {
            if v.is_null() {
                c.as_object_mut().unwrap().remove(k);
            } else {
                c[k] = v.clone();
            }
        }
        c
    }

    fn sign(&self, claims: &Value) -> String {
        let header = Map::from_iter([("kid".to_string(), json!(self.kid))]);
        sign_jws(&self.key, header, claims).unwrap()
    }
}

async fn discovery(State(f): State<Shared>) -> Json<Value> {
    let mut f = f.lock().unwrap();
    f.hits.0 += 1;
    let url = &f.url;
    let mut doc = json!({
        "issuer": url,
        "authorization_endpoint": format!("{url}/authorize?tenant=1"),
        "token_endpoint": format!("{url}/token"),
        "jwks_uri": format!("{url}/jwks"),
        "userinfo_endpoint": format!("{url}/userinfo"),
    });
    if let Some(m) = &f.methods {
        doc["token_endpoint_auth_methods_supported"] = m.clone();
    }
    Json(doc)
}

async fn jwks(State(f): State<Shared>) -> Json<Value> {
    let mut f = f.lock().unwrap();
    f.hits.1 += 1;
    // Unknown key types must not get in the way.
    let mut keys = vec![json!({ "kty": "EC", "crv": "secp256k1", "x": "AA", "y": "AA" })];
    keys.extend(f.published.clone());
    Json(json!({ "keys": keys }))
}

async fn token(
    State(f): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let mut f = f.lock().unwrap();
    let field = |k: &str| form.get(k).cloned().unwrap_or_default();
    let basic = headers.get(header::AUTHORIZATION).map(|v| {
        let v = v.to_str().unwrap().strip_prefix("Basic ").unwrap();
        String::from_utf8(STANDARD.decode(v).unwrap()).unwrap()
    });
    let ok = match f.auth {
        "basic" => basic.as_deref() == Some("ca-manager:s3%2Bcret"),
        _ => {
            basic.is_none()
                && field("client_id") == "ca-manager"
                && field("client_secret") == "s3+cret"
        }
    };
    let error = |status: StatusCode, e: &str| {
        (
            status,
            Json(json!({ "error": e, "error_description": "reason" })),
        )
            .into_response()
    };
    if !ok {
        return error(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    assert_eq!(field("grant_type"), "authorization_code");
    assert!(field("redirect_uri").starts_with(&format!("{PUBLIC}/api/auth/idp/idp-")));
    let (challenge, nonce) = f.codes.remove(&field("code")).unwrap_or_default();
    if challenge != base64url(&sha256(field("code_verifier").as_bytes())) {
        return error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    let signed = f.sign(&f.claims(&nonce));
    let id_token = f.token.as_ref().map_or(signed.clone(), |t| t(&signed));
    Json(json!({ "access_token": "at", "token_type": "Bearer", "id_token": id_token }))
        .into_response()
}

async fn userinfo(State(f): State<Shared>, headers: HeaderMap) -> Response {
    if headers.get(header::AUTHORIZATION).unwrap() != "Bearer at" {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(f.lock().unwrap().userinfo.clone()).into_response()
}

// ---- Browser -------------------------------------------------------------------

async fn browse(a: &App, path: &str, cookie: Option<&str>) -> Resp {
    let mut req = axum::http::Request::builder().uri(path);
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    a.send(req.body(axum::body::Body::empty()).unwrap()).await
}

fn location(r: &Resp) -> &str {
    r.headers[header::LOCATION].to_str().unwrap()
}

fn decode(s: &str) -> String {
    let mut out = Vec::new();
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        if c == b'%' {
            let hex = [b.next().unwrap(), b.next().unwrap()];
            out.push(u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).unwrap());
        } else {
            out.push(c);
        }
    }
    String::from_utf8(out).unwrap()
}

/// Starts a sign-in and signs in at the provider. Returns the path of the
/// return redirect and the cookie of the flow.
async fn authorize(a: &App, f: &Shared, id: &str) -> (String, String) {
    let r = browse(a, &format!("/api/auth/idp/{id}/start"), None).await;
    assert_eq!(r.status, StatusCode::FOUND, "{:?}", r.headers);
    let set = r.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(
        set.contains("; Path=/api/auth/idp/; Max-Age=600; HttpOnly; SameSite=Lax"),
        "{set}"
    );
    let cookie = set.split(';').next().unwrap().to_string();
    let (base, query) = location(&r).split_once('?').unwrap();
    let q: HashMap<_, _> = query
        .split('&')
        .map(|kv| kv.split_once('=').unwrap())
        .map(|(k, v)| (k, decode(v)))
        .collect();
    let mut f = f.lock().unwrap();
    assert_eq!(base, format!("{}/authorize", f.url));
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], "ca-manager");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(cookie, format!("ca_manager_flow={}", q["state"]));
    let code = format!("code-{}", &q["state"][..8]);
    let nonce = q.get("nonce").cloned().unwrap_or_default();
    f.codes
        .insert(code.clone(), (q["code_challenge"].clone(), nonce));
    let back = q["redirect_uri"].strip_prefix(PUBLIC).unwrap();
    (format!("{back}?code={code}&state={}", q["state"]), cookie)
}

/// The whole flow: target of the last redirect and session.
async fn sign_in(a: &App, f: &Shared, id: &str) -> (String, Option<String>) {
    let (path, cookie) = authorize(a, f, id).await;
    let r = browse(a, &path, Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let clear = r.headers.get_all(header::SET_COOKIE).iter();
    assert!(clear.into_iter().any(|c| {
        c.to_str()
            .unwrap()
            .starts_with("ca_manager_flow=; Path=/api/auth/idp/; Max-Age=0")
    }));
    (location(&r).to_string(), r.cookie())
}

fn public_app() -> App {
    app_with(|c| c.public_url = Some(PUBLIC.into()))
}

async fn create(a: &App, admin: &str, body: Value) -> String {
    let r = a.post("/api/idps", Some(admin), body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert!(!r.text.contains("s3+cret"));
    let id = r.body["idp"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        r.body["idp"]["redirectUri"],
        format!("{PUBLIC}/api/auth/idp/{id}/callback")
    );
    id
}

fn oidc(f: &Shared, patch: Value) -> Value {
    let mut c = json!({ "issuer": f.lock().unwrap().url, "clientId": "ca-manager", "adminGroups": ["ca-admins"], "viewerGroups": ["auditors"] });
    for (k, v) in patch.as_object().unwrap() {
        c[k] = v.clone();
    }
    json!({ "type": "oidc", "name": "Keycloak", "secret": "s3+cret", "config": c })
}

fn patch(f: &Shared, v: Value) {
    f.lock().unwrap().patch = v;
}

/// Reason of the last sign-in in the audit log.
async fn last_detail(a: &App, admin: &str) -> String {
    let r = a.get("/api/audit?limit=1", Some(admin)).await;
    let detail = &r.body["items"][0]["details"]["detail"];
    detail.as_str().unwrap_or_default().to_string()
}

const FAILED: &str = "/login?error=idp_error";

#[tokio::test]
async fn login_flow() {
    let a = public_app();
    let admin = a.setup().await;
    let f = Fake::start().await;
    let id = create(&a, &admin, oidc(&f, json!({}))).await;
    let path = format!("/api/idps/{id}");

    let r = a.get("/api/idps", Some(&admin)).await;
    assert_eq!(r.body["publicUrl"], PUBLIC);
    assert_eq!(r.body["items"][0]["config"]["scopes"][0], "openid");
    let r = a.get("/api/auth/providers", None).await;
    assert_eq!(
        r.body,
        json!({ "providers": [{ "id": id, "name": "Keycloak", "type": "oidc" }], "ldap": false })
    );
    let test = oidc(&f, json!({}));
    let test = json!({ "type": "oidc", "config": test["config"] });
    let r = a.post("/api/idps/test", Some(&admin), test).await;
    assert_eq!(r.body["message"], "Discovery succeeded.", "{}", r.text);

    // First sign-in: the user is created, role from the group “/ca-admins”.
    let (to, alice) = sign_in(&a, &f, &id).await;
    assert_eq!(to, "/");
    let alice = alice.unwrap();
    let r = a.get("/api/auth/me", Some(&alice)).await;
    assert_eq!(r.body["user"]["username"], "alice", "{}", r.text);
    assert_eq!(r.body["user"]["role"], "admin");
    assert_eq!(r.body["user"]["source"]["name"], "Keycloak");
    // External accounts have no local password.
    assert_eq!(a.login("alice", PW).await.status, StatusCode::UNAUTHORIZED);

    // Discovery and keys are not fetched at every sign-in.
    let before = f.lock().unwrap().hits;
    patch(&f, json!({ "groups": ["auditors"] }));
    let (_, viewer) = sign_in(&a, &f, &id).await;
    let r = a.get("/api/auth/me", viewer.as_deref()).await;
    assert_eq!(r.body["user"]["role"], "viewer");
    assert_eq!(f.lock().unwrap().hits, before);

    // Without a group no access, not even with open sessions.
    patch(&f, json!({ "groups": ["staff"] }));
    let (to, none) = sign_in(&a, &f, &id).await;
    assert_eq!((to.as_str(), none), ("/login?error=no_access", None));
    assert_eq!(
        a.get("/api/auth/me", Some(&alice)).await.status,
        StatusCode::UNAUTHORIZED
    );

    // Provider disabled: no sign-in, pending flows fail.
    patch(&f, json!({}));
    let (back, cookie) = authorize(&a, &f, &id).await;
    let mut off = oidc(&f, json!({}));
    off["enabled"] = json!(false);
    off["secret"] = json!(null);
    let r = a.req(Method::PUT, &path, Some(&admin), Some(off)).await;
    assert_eq!(r.body["idp"]["hasSecret"], true, "{}", r.text);
    for (path, cookie) in [
        (back, Some(cookie.as_str())),
        (format!("/api/auth/idp/{id}/start"), None),
        ("/api/auth/idp/idp-x/start".into(), None),
    ] {
        let r = browse(&a, &path, cookie).await;
        assert_eq!(location(&r), "/login?error=not_configured");
    }
    let actions = a.audit_actions(&admin).await;
    for want in ["idp.create:true", "idp.update:true", "auth.login:false"] {
        assert!(actions.iter().any(|x| x == want), "{want}");
    }
}

/// “User” role: own SSH access and nothing else. The CA runs on a remote
/// CA server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_ssh_access() {
    let a = public_app();
    let admin = a.setup().await;
    let f = Fake::start().await;
    let mut server = super::nodes::Server::new("own-ssh").await;
    let node = a.paired(&admin, "Server B", &server).await;
    let ca = json!({
        "name": "SSH", "dnsNames": ["localhost"], "keyType": "EC-P256", "rootMode": "generate",
        "rootValidityDays": 3650, "intermediateValidityDays": 1825,
        "defaultCertHours": 24, "maxCertHours": 2160,
        "startNow": true,
    });
    let r = a
        .post(&format!("/api/cas?node={node}"), Some(&admin), ca)
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let ca = r.body["ca"]["id"].as_str().unwrap().to_string();
    let r = a
        .post(
            &format!("/api/cas/{ca}/ssh/enable"),
            Some(&admin),
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let url = f.lock().unwrap().url.clone();
    let prov = json!({ "provisioner": {
        "type": "OIDC", "name": "keycloak", "claims": { "ssh": { "enabled": true } },
        "details": { "OIDC": {
            "clientId": "step", "configurationEndpoint": url, "groups": ["ssh-users"],
            "usernameClaim": "preferred_username",
        }},
    }});
    let r = a
        .post(&format!("/api/cas/{ca}/provisioners"), Some(&admin), prov)
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = create(&a, &admin, oidc(&f, json!({ "userGroups": ["ssh-users"] }))).await;

    // Local accounts have no SSH access of their own.
    let certs = format!("/api/me/ssh/{ca}/certificates");
    let r = a.get("/api/me/ssh", Some(&admin)).await;
    assert_eq!(
        (&r.body["available"], &r.body["items"]),
        (&json!(false), &json!([]))
    );
    let req = json!({ "provisioner": "keycloak" });
    let r = a.post(&certs, Some(&admin), req.clone()).await;
    assert_eq!(r.code(), "reauth_required");
    assert_eq!(
        a.get("/api/me/ssh", None).await.status,
        StatusCode::UNAUTHORIZED
    );

    patch(&f, json!({ "groups": ["/ssh-users"] }));
    let alice = sign_in(&a, &f, &id).await.1.unwrap();
    let r = a.get("/api/auth/me", Some(&alice)).await;
    assert_eq!(r.body["user"]["role"], "user", "{}", r.text);
    let r = a.get("/api/me/ssh", Some(&alice)).await;
    assert_eq!(
        (&r.body["available"], &r.body["fresh"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(r.body["incomplete"], false);
    assert_eq!(r.body["items"][0]["ca"], json!({ "id": ca, "name": "SSH" }));
    assert_eq!(
        r.body["items"][0]["options"][0]["principals"],
        json!(["alice"])
    );

    // Everything else stays closed.
    for (method, path) in [
        (Method::GET, "/api/cas".to_string()),
        (Method::GET, "/api/cas/defaults".into()),
        (Method::GET, format!("/api/cas/{ca}")),
        (Method::GET, format!("/api/cas/{ca}/logs")),
        (Method::GET, format!("/api/cas/{ca}/config")),
        (Method::GET, format!("/api/cas/{ca}/certificates")),
        (Method::GET, format!("/api/cas/{ca}/provisioners")),
        (Method::GET, format!("/api/cas/{ca}/ssh")),
        (Method::GET, format!("/api/cas/{ca}/ssh/certificates")),
        (Method::POST, format!("/api/cas/{ca}/ssh/certificates")),
        (Method::POST, format!("/api/cas/{ca}/stop")),
        (Method::GET, "/api/users".into()),
        (Method::GET, "/api/idps".into()),
        (Method::GET, "/api/nodes".into()),
        (Method::GET, "/api/audit".into()),
    ] {
        let r = a.req(method, &path, Some(&alice), None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }

    let r = a.post(&certs, Some(&alice), req.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.body["certificate"]["principals"], json!(["alice"]));
    assert_eq!(r.body["certificate"]["person"]["subject"], "sub-alice");
    assert!(r.body["privateKey"].is_string());
    let serial = r.body["certificate"]["serial"]
        .as_str()
        .unwrap()
        .to_string();
    let more = json!({ "provisioner": "keycloak", "principals": ["root"] });
    let r = a.post(&certs, Some(&alice), more).await;
    assert_eq!(r.code(), "invalid_json");

    // Another person does not see it and cannot revoke it, not even as an
    // administrator via this page.
    patch(&f, json!({ "sub": "sub-bob", "preferred_username": "bob" }));
    let bob = sign_in(&a, &f, &id).await.1.unwrap();
    let r = a.get("/api/auth/me", Some(&bob)).await;
    assert_eq!(r.body["user"]["role"], "admin");
    let r = a.get("/api/me/ssh", Some(&bob)).await;
    assert_eq!(
        r.body["items"],
        json!([]),
        "not in the group of the provisioner"
    );
    let revoke = format!("{certs}/{serial}/revoke");
    let r = a.post(&revoke, Some(&bob), json!({})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);

    // After an hour, a new certificate requires a new sign-in, revoking does
    // not.
    a.advance(3_600_000);
    let r = a.get("/api/me/ssh", Some(&alice)).await;
    assert_eq!(r.body["fresh"], false, "{}", r.text);
    assert_eq!(
        r.body["items"][0]["certificates"][0]["serial"],
        json!(serial)
    );
    let r = a.post(&certs, Some(&alice), req.clone()).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::FORBIDDEN, "reauth_required")
    );
    let krl = format!("/api/public/cas/{ca}/ssh/revoked_keys.krl");
    let before = a.get(&krl, None).await.text;
    let r = a.post(&revoke, Some(&alice), json!({})).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    assert_ne!(a.get(&krl, None).await.text, before);
    let r = a.get("/api/audit?limit=500", Some(&admin)).await;
    let own = r.body["items"].as_array().unwrap().iter();
    let own = own.filter(|e| e["details"]["self"] == true && e["success"] == true);
    let own: Vec<_> = own
        .map(|e| (e["username"].clone(), e["action"].clone()))
        .collect();
    assert_eq!(
        own,
        [
            (json!("alice"), json!("ca.ssh_revoke")),
            (json!("alice"), json!("ca.ssh_issue"))
        ]
    );

    // CA server outage: the page says that something may be missing.
    server.stop().await;
    let r = a.get("/api/me/ssh", Some(&alice)).await;
    assert_eq!(
        (&r.body["incomplete"], &r.body["items"]),
        (&json!(true), &json!([]))
    );

    // The role does not exist for local accounts or with other providers.
    let user = json!({ "username": "local", "password": PW, "role": "user" });
    let r = a.post("/api/users", Some(&admin), user).await;
    assert_eq!(r.code(), "invalid_role");
    for extra in [
        json!({ "userGroups": ["x"] }),
        json!({ "defaultRole": "user" }),
    ] {
        let mut c = json!({ "authUrl": url, "tokenUrl": url, "userinfoUrl": url, "clientId": "x" });
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        let body = json!({ "type": "oauth2", "name": "Git", "config": c });
        let r = a.post("/api/idps", Some(&admin), body).await;
        assert!(
            r.text.contains("only available with OpenID Connect"),
            "{}",
            r.text
        );
    }
}

#[tokio::test]
async fn rejects_tampered_logins() {
    let a = public_app();
    let admin = a.setup().await;
    let f = Fake::start().await;
    let id = create(&a, &admin, oidc(&f, json!({}))).await;

    for (bad, why) in [
        (json!({ "nonce": "other" }), "nonce does not match"),
        (json!({ "nonce": null }), "nonce does not match"),
        (json!({ "aud": "someone-else" }), "another client"),
        (json!({ "exp": NOW - 3600 }), "expired"),
        (json!({ "iss": "https://evil" }), "issuer"),
        (json!({ "sub": null }), "user ID"),
        (
            json!({ "preferred_username": null, "email": null }),
            "does not return a username",
        ),
    ] {
        patch(&f, bad.clone());
        assert_eq!(sign_in(&a, &f, &id).await, (FAILED.into(), None), "{bad}");
        let got = last_detail(&a, &admin).await;
        assert!(got.contains(why), "{bad}: {got}");
    }
    patch(&f, json!({}));

    // Tampered, unsigned and foreign-key-signed tokens.
    let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let swap = move |signed: &str, header: Option<Value>, claims: Option<Value>| {
        let mut p: Vec<String> = signed.split('.').map(str::to_string).collect();
        if let Some(h) = header {
            p[0] = part(h);
        }
        if let Some(extra) = claims {
            let mut c: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&p[1]).unwrap()).unwrap();
            c["sub"] = extra;
            p[1] = part(c);
        }
        p
    };
    let stranger = KeyPair::generate(KeyType::EcP256).unwrap();
    let forged = move |signed: &str| {
        let c = signed.split('.').nth(1).unwrap();
        let c: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(c).unwrap()).unwrap();
        let header = Map::from_iter([("kid".to_string(), json!("k1"))]);
        sign_jws(&stranger, header, &c).unwrap()
    };
    let cases: [(&str, Forge); 7] = [
        (
            "signature of the token is invalid",
            Box::new(move |t| swap(t, None, Some(json!("sub-boss"))).join(".")),
        ),
        (
            "“none” is not allowed",
            Box::new(move |t| {
                let p = swap(t, Some(json!({ "alg": "none" })), None);
                format!("{}.{}.", p[0], p[1])
            }),
        ),
        (
            "“HS256” is not allowed",
            Box::new(move |t| {
                swap(t, Some(json!({ "alg": "HS256", "kid": "k1" })), None).join(".")
            }),
        ),
        (
            "does not match the key",
            Box::new(move |t| {
                swap(t, Some(json!({ "alg": "RS256", "kid": "k1" })), None).join(".")
            }),
        ),
        ("signature of the token is invalid", Box::new(forged)),
        ("not a valid JWT", Box::new(|_| "not.jwt".into())),
        ("not a valid JWT", Box::new(|_| String::new())),
    ];
    for (why, case) in cases {
        f.lock().unwrap().token = Some(case);
        assert_eq!(sign_in(&a, &f, &id).await, (FAILED.into(), None), "{why}");
        let got = last_detail(&a, &admin).await;
        assert!(got.contains(why), "{why}: {got}");
    }
    f.lock().unwrap().token = None;

    // Return in a different browser, without a cookie, with a wrong state, at the
    // wrong provider, after expiry and a second time.
    let expired = "/login?error=expired";
    let (path, mine) = authorize(&a, &f, &id).await;
    let (_, other) = authorize(&a, &f, &id).await;
    for (path, cookie) in [
        (path.clone(), Some(other.as_str())),
        (path.clone(), None),
        (format!("/api/auth/idp/{id}/callback"), Some(mine.as_str())),
        (format!("{path}&state=x"), Some(mine.as_str())),
        (path.replace(&id, "idp-x"), Some(mine.as_str())),
        // The flow is used up after the attempt at the wrong provider.
        (path, Some(mine.as_str())),
    ] {
        let r = browse(&a, &path, cookie).await;
        assert_eq!((location(&r), r.cookie()), (expired, None), "{path}");
    }
    let (path, cookie) = authorize(&a, &f, &id).await;
    a.advance(600_000);
    let r = browse(&a, &path, Some(&cookie)).await;
    assert_eq!(location(&r), expired);
    a.advance(-600_000);
    let (path, cookie) = authorize(&a, &f, &id).await;
    assert_eq!(location(&browse(&a, &path, Some(&cookie)).await), "/");
    assert_eq!(location(&browse(&a, &path, Some(&cookie)).await), expired);

    // Provider errors are in the audit log, tokens are not.
    let (path, cookie) = authorize(&a, &f, &id).await;
    let path = format!("{path}&error=access_denied").replace("code=code-", "error_description=");
    assert_eq!(location(&browse(&a, &path, Some(&cookie)).await), FAILED);
    let r = a.get("/api/audit?limit=500", Some(&admin)).await;
    assert!(r.text.contains("access_denied") && r.text.contains("nonce does not match"));
    assert!(!r.text.contains("eyJ") && !r.text.contains("s3+cret"));

    // An external “admin” does not take over the local account.
    patch(&f, json!({ "sub": "x", "preferred_username": "Admin" }));
    let (to, _) = sign_in(&a, &f, &id).await;
    assert_eq!(to, "/login?error=username_taken");
}

#[tokio::test]
async fn keys_and_client_authentication() {
    let a = public_app();
    let admin = a.setup().await;
    let f = Fake::start().await;
    let id = create(&a, &admin, oidc(&f, json!({}))).await;
    assert_eq!(sign_in(&a, &f, &id).await.0, "/");

    // Key rotation: the unknown key is fetched, but at most every 10
    // seconds.
    for (i, kind) in [KeyType::Rsa2048, KeyType::Ed25519].into_iter().enumerate() {
        let key = KeyPair::generate(kind).unwrap();
        let kid = format!("new-{i}");
        {
            let mut f = f.lock().unwrap();
            f.published = vec![jwk(&key, &kid)];
            f.key = key;
            f.kid = kid;
        }
        let hits = f.lock().unwrap().hits.1;
        assert_eq!(sign_in(&a, &f, &id).await.0, FAILED);
        assert_eq!(f.lock().unwrap().hits.1, hits);
        a.advance(10_000);
        assert_eq!(sign_in(&a, &f, &id).await.0, "/", "{kind:?}");
        assert_eq!(f.lock().unwrap().hits.1, hits + 1);
    }

    // Client secret in the form: announced or found by trying.
    f.lock().unwrap().auth = "post";
    let (path, cookie) = authorize(&a, &f, &id).await;
    let r = browse(&a, &path, Some(&cookie)).await;
    assert_eq!(location(&r), "/");
    f.lock().unwrap().methods = Some(json!(["client_secret_post"]));
    a.advance(3_600_000);
    patch(&f, json!({ "exp": NOW + 7200 }));
    assert_eq!(sign_in(&a, &f, &id).await.0, "/");
    // A wrong secret fails.
    let mut wrong = oidc(&f, json!({}));
    wrong["secret"] = json!("wrong");
    let path = format!("/api/idps/{id}");
    a.req(Method::PUT, &path, Some(&admin), Some(wrong)).await;
    assert_eq!(sign_in(&a, &f, &id).await.0, FAILED);
    let r = a.get("/api/audit?limit=500", Some(&admin)).await;
    assert!(r.text.contains("invalid_client"), "{}", r.text);
}

#[tokio::test]
async fn userinfo_and_oauth2() {
    let a = public_app();
    let admin = a.setup().await;
    let f = Fake::start().await;
    let id = create(&a, &admin, oidc(&f, json!({ "useUserinfo": true }))).await;
    patch(&f, json!({ "groups": null }));
    let info = |v: Value| f.lock().unwrap().userinfo = v;

    // Userinfo only adds what is missing in the ID token.
    info(json!({ "sub": "sub-alice", "groups": ["ca-admins"], "name": "Wrong" }));
    let (to, c) = sign_in(&a, &f, &id).await;
    assert_eq!(to, "/");
    let r = a.get("/api/auth/me", c.as_deref()).await;
    assert_eq!(r.body["user"]["role"], "admin");
    assert_eq!(r.body["user"]["displayName"], "Alice");
    info(json!({ "sub": "sub-bob", "groups": ["ca-admins"] }));
    assert_eq!(sign_in(&a, &f, &id).await.0, FAILED);

    // OAuth 2.0 without an ID token, fields as on GitHub.
    let url = f.lock().unwrap().url.clone();
    let id = create(
        &a,
        &admin,
        json!({ "type": "oauth2", "name": "Git", "secret": "s3+cret", "config": {
            "authUrl": format!("{url}/authorize"), "tokenUrl": format!("{url}/token"),
            "userinfoUrl": format!("{url}/userinfo"), "clientId": "ca-manager",
            "idField": "id", "usernameField": "login", "groupsField": "teams", "viewerGroups": ["ops"],
        }}),
    )
    .await;
    info(json!({ "id": 4711, "login": "octo", "teams": [{ "name": "ops" }] }));
    let (to, c) = sign_in(&a, &f, &id).await;
    assert_eq!(to, "/");
    let r = a.get("/api/auth/me", c.as_deref()).await;
    assert_eq!(r.body["user"]["username"], "octo");
    assert_eq!(r.body["user"]["source"]["type"], "oauth2");
    info(json!({ "login": "octo" }));
    assert_eq!(sign_in(&a, &f, &id).await.0, FAILED);
}

#[tokio::test]
async fn provider_administration() {
    let a = app();
    let admin = a.setup().await;
    let f = Fake::start().await;
    let good = oidc(&f, json!({}));
    let id = {
        let r = a.post("/api/idps", Some(&admin), good.clone()).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        // Without a public address, there is no redirect URI and no button.
        assert!(r.body["idp"].get("redirectUri").is_none());
        r.body["idp"]["id"].as_str().unwrap().to_string()
    };
    let r = a.get("/api/auth/providers", None).await;
    assert_eq!(r.body["providers"], json!([]));
    let r = browse(&a, &format!("/api/auth/idp/{id}/start"), None).await;
    assert_eq!(location(&r), "/login?error=not_configured");

    let with = |k: &str, v: Value| {
        let mut b = good.clone();
        b[k] = v;
        b
    };
    for (body, status, code) in [
        (good.clone(), StatusCode::CONFLICT, "name_taken"),
        (
            with("name", json!("KEYCLOAK")),
            StatusCode::CONFLICT,
            "name_taken",
        ),
        (
            with("name", json!(" ")),
            StatusCode::BAD_REQUEST,
            "invalid_name",
        ),
        (
            with("type", json!("saml")),
            StatusCode::BAD_REQUEST,
            "invalid_type",
        ),
        (
            with("config", json!({})),
            StatusCode::BAD_REQUEST,
            "invalid_config",
        ),
        (
            with("config", json!("x")),
            StatusCode::BAD_REQUEST,
            "invalid_config",
        ),
        (
            with("more", json!(1)),
            StatusCode::BAD_REQUEST,
            "invalid_json",
        ),
    ] {
        let r = a.post("/api/idps", Some(&admin), body.clone()).await;
        assert_eq!((r.status, r.code()), (status, code), "{body}");
    }
    let path = format!("/api/idps/{id}");
    let put = |body: Value| a.req(Method::PUT, &path, Some(&admin), Some(body));
    assert_eq!(put(with("type", json!("ldap"))).await.code(), "type_change");
    // A missing secret stays, an empty one deletes it.
    for (secret, has) in [
        (json!(null), true),
        (json!(""), false),
        (json!(null), false),
    ] {
        let r = put(with("secret", secret)).await;
        assert_eq!(r.body["idp"]["hasSecret"], has, "{}", r.text);
    }
    assert_eq!(
        a.get("/api/idps/idp-x", Some(&admin)).await.status,
        StatusCode::NOT_FOUND
    );

    // Faulty discovery: wrong issuer, no provider.
    let port = super::os_port();
    let url = f.lock().unwrap().url.clone();
    for (issuer, want) in [
        (format!("{url}/x"), "HTTP 404"),
        (url.replace("127.0.0.1", "localhost"), "calls itself"),
        (format!("http://127.0.0.1:{port}"), "Connection failed"),
    ] {
        let test = json!({ "type": "oidc", "config": { "issuer": issuer, "clientId": "x" } });
        let r = a.post("/api/idps/test", Some(&admin), test).await;
        assert_eq!(r.body["ok"], false);
        assert!(r.text.contains(want), "{issuer}: {}", r.text);
    }

    a.create_user(&admin, "viewer1", "viewer").await;
    let viewer = a.login("viewer1", PW).await.cookie().unwrap();
    for (method, path) in [
        (Method::GET, "/api/idps"),
        (Method::POST, "/api/idps/test"),
        (Method::DELETE, path.as_str()),
    ] {
        let r = a.req(method, path, Some(&viewer), Some(json!({}))).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
}
