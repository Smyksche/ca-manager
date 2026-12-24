//! Tests of the HTTP API against the real router with an in-memory database.
#![allow(clippy::unwrap_used)]

mod ldap;
mod moves;
mod nodes;
mod oidc;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use ca_manager::api::{self, AppState};
use ca_manager::clock::Clock;
use ca_manager::config::Config;
use ca_manager::nodes::Nodes;
use ca_manager::store::Store;
use ca_protocol::{BoxFuture, ErrorCode, NodeError, Transport};
use serde_json::{Value, json};
use tower::ServiceExt;

const PW: &str = "very-secret-password";
const HOUR: i64 = 3_600_000;

static ASSETS: &[(&str, &[u8])] = &[
    ("index.html", b"<!doctype html><title>CA Manager</title>"),
    ("assets/app-1234.js", b"console.log(1)"),
    ("favicon.svg", b"<svg/>"),
];

/// Local node that disrupts a step of a move on request.
struct Local {
    node: ca_node::Node,
    /// This many steps still succeed; then the request (`false`) or only the
    /// response (`true`) gets lost.
    fault: std::sync::Mutex<Option<(usize, bool)>>,
}

impl Transport for Local {
    fn call_raw(&self, op: &'static str, args: Value) -> BoxFuture<'_, Result<Value, NodeError>> {
        let mut fault = self.fault.lock().unwrap();
        let hit = match &mut *fault {
            Some((0, after)) if op.starts_with("move_") => Some(*after),
            Some((n, _)) if op.starts_with("move_") => {
                *n -= 1;
                None
            }
            _ => None,
        };
        if hit.is_some() {
            *fault = None;
        }
        Box::pin(async move {
            let lost = || Err(NodeError::new(ErrorCode::Unavailable, "disrupted"));
            match hit {
                Some(false) => lost(),
                Some(true) => {
                    let _ = self.node.call_raw(op, args).await;
                    lost()
                }
                None => self.node.call_raw(op, args).await,
            }
        })
    }
}

struct App {
    router: Router,
    state: Arc<AppState>,
    now: Arc<AtomicI64>,
    store: Store,
    node: ca_node::Node,
    local: Arc<Local>,
    dir: std::path::PathBuf,
}

impl Drop for App {
    fn drop(&mut self) {
        self.node.shutdown();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Free port from the operating system.
fn os_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[derive(Debug)]
struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Value,
    text: String,
}

impl Resp {
    /// Value of the session cookie from Set-Cookie (empty when deleted).
    fn cookie(&self) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| v.strip_prefix("ca_manager_session="))
            .map(|v| v.split(';').next().unwrap_or("").to_string())
    }

    fn code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or("")
    }
}

fn app() -> App {
    app_with(|_| {})
}

fn app_with(f: impl FnOnce(&mut Config)) -> App {
    let now = Arc::new(AtomicI64::new(1_700_000_000_000));
    let n = now.clone();
    let clock = Clock::from_fn(move || n.load(Ordering::SeqCst));
    let store = Store::open_in_memory(clock.clone()).unwrap();
    let mut cfg = Config::with_data_dir("/not/used");
    f(&mut cfg);
    static N: AtomicI64 = AtomicI64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ca-manager-api-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let port = os_port();
    let node = ca_node::Node::open(ca_node::NodeOptions {
        dir: dir.clone(),
        port_min: port,
        port_max: port,
        bind_host: "127.0.0.1".into(),
        hostname: "testhost".into(),
        version: "test".into(),
    })
    .unwrap();
    let sbox = Arc::new(ca_manager::secrets::SecretBox::new(&[7; 32]).unwrap());
    let local = Arc::new(Local {
        node: node.clone(),
        fault: std::sync::Mutex::default(),
    });
    let nodes = Nodes::open(store.clone(), local.clone(), sbox.clone()).unwrap();
    let state = AppState::new(cfg, store.clone(), clock, ASSETS, nodes, sbox);
    let router =
        api::router(state.clone()).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 40000))));
    App {
        router,
        state,
        now,
        store,
        node,
        local,
        dir,
    }
}

impl App {
    async fn req(
        &self,
        method: Method,
        path: &str,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> Resp {
        let mut b = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::HOST, "localhost");
        if method != Method::GET {
            b = b.header("x-requested-with", "ca-manager");
        }
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, format!("ca_manager_session={c}"));
        }
        let req = match body {
            Some(v) => b
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string())),
            None => b.body(Body::empty()),
        }
        .unwrap();
        self.send(req).await
    }

    async fn send(&self, req: Request<Body>) -> Resp {
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes).to_string();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Resp {
            status,
            headers,
            body,
            text,
        }
    }

    async fn get(&self, path: &str, cookie: Option<&str>) -> Resp {
        self.req(Method::GET, path, cookie, None).await
    }

    async fn post(&self, path: &str, cookie: Option<&str>, body: Value) -> Resp {
        self.req(Method::POST, path, cookie, Some(body)).await
    }

    async fn setup(&self) -> String {
        let r = self
            .post(
                "/api/setup",
                None,
                json!({ "username": "admin", "password": PW }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.cookie().unwrap()
    }

    async fn login(&self, user: &str, pw: &str) -> Resp {
        self.post(
            "/api/auth/login",
            None,
            json!({ "username": user, "password": pw }),
        )
        .await
    }

    async fn create_user(&self, admin: &str, name: &str, role: &str) -> i64 {
        let r = self
            .post(
                "/api/users",
                Some(admin),
                json!({ "username": name, "password": PW, "role": role }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.body["user"]["id"].as_i64().unwrap()
    }

    fn advance(&self, ms: i64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    async fn audit_actions(&self, admin: &str) -> Vec<String> {
        let r = self.get("/api/audit?limit=500", Some(admin)).await;
        r.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| format!("{}:{}", e["action"].as_str().unwrap(), e["success"]))
            .collect()
    }
}

#[tokio::test]
async fn setup_flow() {
    let a = app();
    assert_eq!(
        a.get("/api/setup/status", None).await.body,
        json!({ "needsSetup": true })
    );

    let r = a
        .post(
            "/api/setup",
            None,
            json!({ "username": "a b", "password": PW }),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "invalid_username")
    );
    let r = a
        .post(
            "/api/setup",
            None,
            json!({ "username": "admin", "password": "short" }),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "weak_password")
    );

    let r = a
        .post(
            "/api/setup",
            None,
            json!({ "username": "admin", "password": PW }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(r.body["user"]["role"], "admin");
    assert_eq!(r.body["user"]["source"], Value::Null);
    let set_cookie = r.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"));
    assert!(
        !set_cookie.contains("Secure"),
        "auto without TLS: no Secure"
    );
    let cookie = r.cookie().unwrap();

    let me = a.get("/api/auth/me", Some(&cookie)).await;
    assert_eq!(me.body["user"]["username"], "admin");
    assert!(me.body["user"]["lastLoginAt"].is_string());

    assert_eq!(
        a.get("/api/setup/status", None).await.body,
        json!({ "needsSetup": false })
    );
    let r = a
        .post(
            "/api/setup",
            None,
            json!({ "username": "second", "password": PW }),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::CONFLICT, "already_setup")
    );
    assert!(
        a.audit_actions(&cookie)
            .await
            .contains(&"system.setup:true".to_string())
    );
}

#[tokio::test]
async fn login_logout() {
    let a = app();
    a.setup().await;

    let r = a.login("admin", "wrong-password").await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::UNAUTHORIZED, "invalid_credentials")
    );
    let r = a.login("nobody", PW).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::UNAUTHORIZED, "invalid_credentials")
    );

    // The case of the name does not matter.
    let r = a.login("ADMIN", PW).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let cookie = r.cookie().unwrap();
    assert_eq!(
        a.get("/api/auth/me", Some(&cookie)).await.status,
        StatusCode::OK
    );

    let r = a.post("/api/auth/logout", Some(&cookie), json!({})).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(r.cookie().as_deref(), Some(""));
    let r = a.get("/api/auth/me", Some(&cookie)).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::UNAUTHORIZED, "unauthenticated")
    );
    // An invalid cookie is deleted.
    assert_eq!(r.cookie().as_deref(), Some(""));
    assert_eq!(
        a.post("/api/auth/logout", None, json!({})).await.status,
        StatusCode::UNAUTHORIZED
    );

    let admin = a.login("admin", PW).await.cookie().unwrap();
    let actions = a.audit_actions(&admin).await;
    for want in ["auth.login:false", "auth.login:true", "auth.logout:true"] {
        assert!(
            actions.contains(&want.to_string()),
            "{want} missing in {actions:?}"
        );
    }
    let r = a
        .get("/api/audit?action=auth.login&limit=500", Some(&admin))
        .await;
    let reasons: Vec<_> = r.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["details"]["reason"].clone())
        .collect();
    assert!(reasons.contains(&json!("wrong_password")) && reasons.contains(&json!("unknown_user")));
}

#[tokio::test]
async fn login_replaces_existing_session() {
    let a = app();
    let first = a.setup().await;
    let r = a
        .send(
            Request::post("/api/auth/login")
                .header(header::HOST, "localhost")
                .header("x-requested-with", "ca-manager")
                .header(header::COOKIE, format!("ca_manager_session={first}"))
                .body(Body::from(
                    json!({ "username": "admin", "password": PW }).to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let second = r.cookie().unwrap();
    assert_ne!(first, second);
    assert_eq!(
        a.get("/api/auth/me", Some(&first)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        a.get("/api/auth/me", Some(&second)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn csrf_protection() {
    let a = app();
    let cookie = a.setup().await;
    let body = json!({ "username": "x-user", "password": PW, "role": "viewer" }).to_string();
    let base = || {
        Request::post("/api/users")
            .header(header::HOST, "ca.example.com")
            .header(header::COOKIE, format!("ca_manager_session={cookie}"))
    };

    let r = a.send(base().body(Body::from(body.clone())).unwrap()).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "csrf"));

    let r = a
        .send(
            base()
                .header("x-requested-with", "ca-manager")
                .header(header::ORIGIN, "https://evil.example.com")
                .body(Body::from(body.clone()))
                .unwrap(),
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "csrf"));

    let r = a
        .send(
            base()
                .header("x-requested-with", "ca-manager")
                .header(header::ORIGIN, "https://ca.example.com")
                .body(Body::from(body))
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
}

#[tokio::test]
async fn roles_and_user_management() {
    let a = app();
    let admin = a.setup().await;
    let viewer_id = a.create_user(&admin, "reader", "viewer").await;

    let r = a
        .post(
            "/api/users",
            Some(&admin),
            json!({ "username": "READER", "password": PW, "role": "viewer" }),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::CONFLICT, "username_taken")
    );
    let r = a
        .post(
            "/api/users",
            Some(&admin),
            json!({ "username": "new", "password": PW, "role": "god" }),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "invalid_role")
    );

    let viewer = a.login("reader", PW).await.cookie().unwrap();
    assert_eq!(
        a.get("/api/cas", Some(&viewer)).await.body,
        json!({ "items": [] })
    );
    let r = a.get("/api/users", Some(&viewer)).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "forbidden"));
    assert_eq!(
        a.get("/api/audit", Some(&viewer)).await.status,
        StatusCode::FORBIDDEN
    );
    let r = a
        .post(
            "/api/users",
            Some(&viewer),
            json!({ "username": "x", "password": PW, "role": "admin" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let list = a.get("/api/users", Some(&admin)).await;
    assert_eq!(list.body["items"].as_array().unwrap().len(), 2);

    // A role change ends the sessions of the affected user.
    let path = format!("/api/users/{viewer_id}");
    let r = a
        .req(
            Method::PATCH,
            &path,
            Some(&admin),
            Some(json!({ "role": "admin" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["user"]["role"], "admin");
    assert_eq!(
        a.get("/api/auth/me", Some(&viewer)).await.status,
        StatusCode::UNAUTHORIZED
    );

    let r = a
        .req(Method::PATCH, &path, Some(&admin), Some(json!({})))
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "empty_update")
    );
    let r = a
        .req(
            Method::PATCH,
            &path,
            Some(&admin),
            Some(json!({ "unknown": 1 })),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "invalid_json")
    );
    let r = a
        .req(
            Method::PATCH,
            "/api/users/abc",
            Some(&admin),
            Some(json!({ "disabled": true })),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "invalid_id")
    );
    let r = a
        .req(
            Method::PATCH,
            "/api/users/999",
            Some(&admin),
            Some(json!({ "disabled": true })),
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "not_found"));

    // Disabling blocks the sign-in.
    let r = a
        .req(
            Method::PATCH,
            &path,
            Some(&admin),
            Some(json!({ "disabled": true })),
        )
        .await;
    assert_eq!(r.body["user"]["disabled"], true);
    assert_eq!(a.login("reader", PW).await.status, StatusCode::UNAUTHORIZED);

    let r = a
        .req(
            Method::PATCH,
            &path,
            Some(&admin),
            Some(json!({ "disabled": false, "password": "new-long-password" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        a.login("reader", "new-long-password").await.status,
        StatusCode::OK
    );

    let r = a.req(Method::DELETE, &path, Some(&admin), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = a.req(Method::DELETE, &path, Some(&admin), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let actions = a.audit_actions(&admin).await;
    for want in ["user.create:true", "user.update:true", "user.delete:true"] {
        assert!(actions.contains(&want.to_string()), "{want} missing");
    }
    let r = a
        .get("/api/audit?action=user.update&limit=1", Some(&admin))
        .await;
    assert_eq!(r.body["total"], 3);
    assert_eq!(r.body["items"][0]["details"]["passwordReset"], true);
}

#[tokio::test]
async fn protects_own_account() {
    let a = app();
    let admin = a.setup().await;
    let me = a.get("/api/auth/me", Some(&admin)).await.body["user"]["id"]
        .as_i64()
        .unwrap();
    let path = format!("/api/users/{me}");

    let r = a
        .req(
            Method::PATCH,
            &path,
            Some(&admin),
            Some(json!({ "role": "viewer" })),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "self_change")
    );
    let r = a
        .req(
            Method::PATCH,
            &path,
            Some(&admin),
            Some(json!({ "disabled": true })),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "self_change")
    );
    let r = a.req(Method::DELETE, &path, Some(&admin), None).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "self_delete")
    );
    // Keeping your own role is not a role change.
    let r = a
        .req(
            Method::PATCH,
            &path,
            Some(&admin),
            Some(json!({ "role": "admin" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);

    // Resetting your own password: other sessions end, the current one stays.
    let other_session = a.login("admin", PW).await.cookie().unwrap();
    let r = a
        .req(
            Method::PATCH,
            &path,
            Some(&admin),
            Some(json!({ "password": "other-password-1" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        a.get("/api/auth/me", Some(&admin)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        a.get("/api/auth/me", Some(&other_session)).await.status,
        StatusCode::UNAUTHORIZED
    );

    // A second admin can be disabled and deleted; their sessions end.
    let second = a.create_user(&admin, "admin2", "admin").await;
    let second_cookie = a.login("admin2", PW).await.cookie().unwrap();
    let r = a
        .req(
            Method::PATCH,
            &format!("/api/users/{second}"),
            Some(&admin),
            Some(json!({ "disabled": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        a.get("/api/auth/me", Some(&second_cookie)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = a
        .req(
            Method::DELETE,
            &format!("/api/users/{second}"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        a.store.with(|db| db.count_active_local_admins()).unwrap(),
        1
    );
}

#[tokio::test]
async fn change_password() {
    let a = app();
    let cookie = a.setup().await;
    let other = a.login("admin", PW).await.cookie().unwrap();
    let r = a
        .post(
            "/api/auth/password",
            Some(&cookie),
            json!({ "currentPassword": "wrong", "newPassword": "new-password-123" }),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "wrong_password")
    );
    let r = a
        .post(
            "/api/auth/password",
            Some(&cookie),
            json!({ "currentPassword": PW, "newPassword": "short" }),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "weak_password")
    );
    let r = a
        .post(
            "/api/auth/password",
            Some(&cookie),
            json!({ "currentPassword": PW, "newPassword": "new-password-123" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        a.get("/api/auth/me", Some(&cookie)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        a.get("/api/auth/me", Some(&other)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(a.login("admin", PW).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        a.login("admin", "new-password-123").await.status,
        StatusCode::OK
    );

    let r = a
        .get("/api/audit?action=auth.password_change", Some(&cookie))
        .await;
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[1]["details"]["reason"], "wrong_current_password");
}

#[tokio::test]
async fn session_timeouts() {
    let a = app();
    let cookie = a.setup().await;
    // Activity extends the session (idle timeout 8 h).
    for _ in 0..4 {
        a.advance(7 * HOUR);
        assert_eq!(
            a.get("/api/auth/me", Some(&cookie)).await.status,
            StatusCode::OK
        );
    }
    // More than 8 h of inactivity ends it.
    a.advance(9 * HOUR);
    assert_eq!(
        a.get("/api/auth/me", Some(&cookie)).await.status,
        StatusCode::UNAUTHORIZED
    );

    // Maximum duration of 7 days despite activity.
    let cookie = a.login("admin", PW).await.cookie().unwrap();
    for _ in 0..23 {
        a.advance(7 * HOUR);
        assert_eq!(
            a.get("/api/auth/me", Some(&cookie)).await.status,
            StatusCode::OK
        );
    }
    a.advance(7 * HOUR);
    assert_eq!(
        a.get("/api/auth/me", Some(&cookie)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        a.store.with(|db| db.delete_expired_sessions()).unwrap(),
        0,
        "expired session already deleted"
    );
}

#[tokio::test]
async fn rate_limit() {
    let a = app();
    a.setup().await;
    for _ in 0..10 {
        assert_eq!(
            a.login("admin", "wrong-password").await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    let r = a.login("admin", PW).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    );
    let retry: u64 = r.headers[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((800..=901).contains(&retry), "{retry}");
    a.advance(15 * 60 * 1000);
    assert_eq!(a.login("admin", PW).await.status, StatusCode::OK);
}

#[tokio::test]
async fn secure_cookie_modes() {
    let a = app_with(|c| c.cookie_secure = ca_manager::config::CookieSecure::Always);
    let r = a
        .post(
            "/api/setup",
            None,
            json!({ "username": "admin", "password": PW }),
        )
        .await;
    assert!(
        r.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("; Secure")
    );

    let a = app();
    a.setup().await;
    let r = a
        .send(
            Request::post("/api/auth/login")
                .header(header::HOST, "localhost")
                .header("x-requested-with", "ca-manager")
                .header("x-forwarded-proto", "https")
                .body(Body::from(
                    json!({ "username": "admin", "password": PW }).to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert!(
        r.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("; Secure")
    );
}

#[tokio::test]
async fn request_validation() {
    let a = app();
    let r = a.req(Method::POST, "/api/setup", None, None).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "invalid_json")
    );
    let r = a
        .post(
            "/api/setup",
            None,
            json!({ "username": "admin", "password": PW, "extra": 1 }),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "invalid_json")
    );
    let big = json!({ "username": "x".repeat(2 << 20), "password": PW });
    let r = a.post("/api/setup", None, big).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::PAYLOAD_TOO_LARGE, "body_too_large")
    );

    let r = a.get("/api/missing", None).await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "not_found"));
    let r = a.req(Method::DELETE, "/api/setup/status", None, None).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed")
    );
    let r = a.get("/api/users", None).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::UNAUTHORIZED, "unauthenticated")
    );

    let r = a.get("/api/health", None).await;
    assert_eq!(r.body["status"], "ok");
    assert_eq!(r.body["version"], ca_manager::VERSION);
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        a.get("/api/auth/providers", None).await.body,
        json!({ "providers": [], "ldap": false })
    );
}

#[tokio::test]
async fn web_ui_and_headers() {
    let a = app();
    let r = a.get("/", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains("CA Manager"));
    assert_eq!(r.headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-cache");
    assert_eq!(r.headers["x-frame-options"], "DENY");
    assert!(
        r.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );

    let r = a.get("/cas/123/certificates", None).await;
    assert!(
        r.text.contains("CA Manager"),
        "browser routes return index.html"
    );
    let r = a.get("/assets/app-1234.js", None).await;
    assert_eq!(
        r.headers[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
    assert_eq!(
        a.get("/assets/missing.js", None).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        a.get("/favicon.svg", None).await.headers[header::CONTENT_TYPE],
        "image/svg+xml"
    );
    let r = a.req(Method::POST, "/", None, Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn trusts_proxy_only_when_configured() {
    for (trust, want) in [(false, "10.0.0.7"), (true, "192.0.2.9")] {
        let a = app_with(|c| c.trust_proxy = trust);
        let r = a
            .send(
                Request::post("/api/setup")
                    .header(header::HOST, "localhost")
                    .header("x-requested-with", "ca-manager")
                    .header("x-forwarded-for", "203.0.113.1, 192.0.2.9")
                    .body(Body::from(
                        json!({ "username": "admin", "password": PW }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        let cookie = r.cookie().unwrap();
        let r = a.get("/api/audit", Some(&cookie)).await;
        assert_eq!(r.body["items"][0]["ip"], want);
    }
}

/// Provisioners, webhooks and policy: permissions, responses and audit log.
async fn provisioners_via_api(a: &App, id: &str, admin: &str, viewer: &str) {
    let base = format!("/api/cas/{id}");
    let provs = format!("{base}/provisioners");
    // The name contains characters that are encoded in the URL.
    let one = format!("{provs}/Team%2F%C3%84");
    let hooks = format!("{one}/webhooks");
    let new = json!({ "provisioner": { "type": "JWK", "name": "Team/Ä" }, "jwkPassword": "" });
    let policy = json!({ "policy": { "x509": { "deny": { "dns": ["evil.test"] } } } });

    let r = a.post(&provs, Some(viewer), new.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = a
        .req(
            Method::PUT,
            &format!("{base}/policy"),
            Some(viewer),
            Some(policy.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = a.post(&provs, Some(admin), new.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.body["provisioner"]["provisioner"]["name"], "Team/Ä");
    let password = r.body["jwkPassword"].as_str().unwrap().to_string();
    assert!(password.len() >= 20);
    let r = a.post(&provs, Some(admin), new).await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid"));
    let r = a.get(&provs, Some(viewer)).await;
    assert!(!r.text.contains(&password));

    let hook = |url: &str| json!({ "webhook": { "name": "w", "kind": "AUTHORIZING", "url": url } });
    let r = a.post(&hooks, Some(admin), hook("https://x.test/")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let secret = r.body["webhook"]["secret"].as_str().unwrap().to_string();
    let r = a
        .req(
            Method::PUT,
            &format!("{hooks}/w"),
            Some(admin),
            Some(hook("https://y.test/")),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["webhook"]["url"], "https://y.test/");
    let r = a
        .req(Method::DELETE, &format!("{hooks}/w"), Some(admin), None)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = a
        .req(Method::DELETE, &format!("{hooks}/w"), Some(admin), None)
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "not_found"));

    let update = json!({ "provisioner": { "type": "JWK", "name": "ops" } });
    let r = a.req(Method::PUT, &one, Some(admin), Some(update)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["provisioner"]["provisioner"]["name"], "ops");

    let path = format!("{base}/policy");
    let r = a.get(&path, Some(viewer)).await;
    assert_eq!(r.body, json!({ "policy": null }));
    let r = a
        .req(Method::PUT, &path, Some(admin), Some(policy.clone()))
        .await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &policy));
    let r = a
        .post(
            &format!("{base}/certificates"),
            Some(admin),
            json!({ "commonName": "evil.test" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = a.req(Method::DELETE, &path, Some(admin), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = a
        .req(Method::DELETE, &format!("{provs}/ops"), Some(admin), None)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    let r = a.get("/api/audit?limit=100", Some(admin)).await;
    for action in [
        "provisioner_create",
        "provisioner_update",
        "provisioner_delete",
        "webhook_create",
        "webhook_update",
        "webhook_delete",
        "policy_update",
        "policy_delete",
    ] {
        assert!(r.text.contains(&format!("ca.{action}")), "{action}");
    }
    assert!(r.text.contains("Team/Ä (JWK)"));
    assert!(!r.text.contains(&password) && !r.text.contains(&secret));
}

async fn ssh_via_api(a: &App, id: &str, admin: &str, viewer: &str) {
    let base = format!("/api/cas/{id}/ssh");
    let krl = format!("/api/public/cas/{id}/ssh/revoked_keys.krl");
    let r = a.get(&base, Some(viewer)).await;
    assert_eq!(r.body["enabled"], false, "{}", r.text);
    let certs = format!("{base}/certificates");
    let r = a.get(&certs, Some(viewer)).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "ssh_disabled"));
    assert_eq!(a.get(&krl, None).await.status, StatusCode::NOT_FOUND);

    let enable = format!("{base}/enable");
    let r = a.post(&enable, Some(viewer), json!({})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = a.post(&enable, Some(admin), json!({})).await;
    assert_eq!(r.body["restarted"], true, "{}", r.text);
    let r = a.get(&base, Some(viewer)).await;
    assert_eq!(r.body["krlPath"], krl);

    // Public files without sign-in.
    let r = a.get(&krl, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.starts_with("SSHKRL"));
    let before = r.text;
    let r = a
        .get(&format!("/api/public/cas/{id}/ssh/user_ca.pub"), None)
        .await;
    assert!(r.text.starts_with("ssh-ed25519 "), "{}", r.text);
    for path in [
        format!("/api/public/cas/{id}/ssh/ssh_user"),
        "/api/public/cas/ca-aaaaaaaa/ssh/user_ca.pub".to_string(),
    ] {
        assert_eq!(a.get(&path, None).await.status, StatusCode::NOT_FOUND);
    }

    let input = json!({ "type": "user", "keyId": "", "principals": ["alice"], "publicKey": "",
        "keyType": "Ed25519", "passphrase": "secret-passphrase", "validity": "8h" });
    let r = a.post(&certs, Some(viewer), input.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = a.post(&certs, Some(admin), input).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.body["encrypted"], true);
    let serial = r.body["certificate"]["serial"]
        .as_str()
        .unwrap()
        .to_string();
    let r = a
        .get(
            &format!("{certs}?q=alice&type=user&status=valid"),
            Some(viewer),
        )
        .await;
    assert_eq!(r.body["items"][0]["serial"], json!(serial), "{}", r.text);
    let r = a.get(&format!("{certs}?type=x"), Some(viewer)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let one = format!("{certs}/{serial}");
    let r = a.get(&one, Some(viewer)).await;
    assert_eq!(r.body["certificate"]["keyId"], "alice", "{}", r.text);
    let r = a.get(&format!("{certs}/1"), Some(viewer)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let revoke = format!("{one}/revoke");
    let body = json!({ "reasonCode": 1, "reason": "" });
    let r = a.post(&revoke, Some(viewer), body.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = a.post(&revoke, Some(admin), body.clone()).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let r = a.post(&revoke, Some(admin), body).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_ne!(a.get(&krl, None).await.text, before);

    let r = a.get("/api/audit?limit=500", Some(admin)).await;
    for action in ["ssh_enable", "ssh_issue", "ssh_revoke"] {
        assert!(r.text.contains(&format!("ca.{action}")), "{action}");
    }
    assert!(!r.text.contains("secret-passphrase"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ca_lifecycle_via_api() {
    let a = app();
    let admin = a.setup().await;
    let r = a.get("/api/cas/defaults", Some(&admin)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["dnsNames"], json!(["testhost", "localhost"]));
    let port = r.body["port"].as_u64().unwrap();
    assert!(port > 0);

    let input = json!({
        "name": "API CA", "description": "", "organization": "Test", "country": "DE",
        "dnsNames": ["localhost", "127.0.0.1"], "port": 0, "keyType": "EC-P256",
        "rootValidityDays": 3650, "intermediateValidityDays": 1825,
        "defaultCertHours": 24, "maxCertHours": 720, "rootMode": "generate",
        "acme": false, "ssh": false, "autostart": false, "startNow": true,
    });
    let r = a.post("/api/cas", Some(&admin), input).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert!(r.body.get("startError").is_none(), "{}", r.text);
    let ca = &r.body["ca"];
    assert_eq!(ca["status"]["state"], "running");
    assert_eq!(ca["port"].as_u64(), Some(port));
    let id = ca["id"].as_str().unwrap().to_string();

    // Viewers: may read but not write.
    let r = a
        .post(
            "/api/users",
            Some(&admin),
            json!({ "username": "reader", "password": PW, "role": "viewer" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let viewer = a.login("reader", PW).await.cookie().unwrap();
    let r = a.get("/api/cas", Some(&viewer)).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1);
    let issue = json!({ "commonName": "svc.test", "sans": ["svc.test"] });
    let r = a
        .post(
            &format!("/api/cas/{id}/certificates"),
            Some(&viewer),
            issue.clone(),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let r = a
        .post(&format!("/api/cas/{id}/certificates"), Some(&admin), issue)
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let serial = r.body["certificate"]["serial"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        r.body["privateKeyPem"]
            .as_str()
            .unwrap()
            .contains("PRIVATE KEY")
    );

    let r = a
        .get(&format!("/api/cas/{id}/certificates?q=svc"), Some(&viewer))
        .await;
    assert_eq!(r.body["total"], 1);
    let r = a
        .post(
            &format!("/api/cas/{id}/certificates/{serial}/revoke"),
            Some(&admin),
            json!({ "reasonCode": 1, "reason": "Test" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let r = a.get(&format!("/api/cas/{id}/crl"), Some(&viewer)).await;
    assert_eq!(r.body["available"], false);

    let r = a
        .get(&format!("/api/cas/{id}/certs/chain"), Some(&viewer))
        .await;
    assert_eq!(r.text.matches("BEGIN CERTIFICATE").count(), 2);
    assert_eq!(
        r.headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"API-CA_chain.crt\""
    );

    let r = a
        .post(
            &format!("/api/cas/{id}/backup"),
            Some(&admin),
            json!({ "password": "short" }),
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid"));
    let r = a
        .post(
            &format!("/api/cas/{id}/backup"),
            Some(&admin),
            json!({ "password": "a-long-password" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers[header::CONTENT_TYPE], "application/zip");

    let r = a
        .get(&format!("/api/cas/{id}/provisioners"), Some(&viewer))
        .await;
    assert_eq!(r.body, json!({ "items": [] }));
    ssh_via_api(&a, &id, &admin, &viewer).await;
    provisioners_via_api(&a, &id, &admin, &viewer).await;
    let r = a.get("/api/cas/ca-zzzzzzzz", Some(&viewer)).await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "not_found"));

    // Only archived CAs can be deleted, and only with confirmation.
    let r = a
        .req(
            Method::DELETE,
            &format!("/api/cas/{id}?confirm=API%20CA"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "not_archived"));
    let r = a
        .post(&format!("/api/cas/{id}/archive"), Some(&admin), json!({}))
        .await;
    assert_eq!(r.body["ca"]["status"]["state"], "stopped");
    let r = a
        .req(
            Method::DELETE,
            &format!("/api/cas/{id}?confirm=wrong"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(r.code(), "confirm_mismatch");
    let r = a
        .req(
            Method::DELETE,
            &format!("/api/cas/{id}?confirm=API%20CA"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    let r = a.get("/api/audit", Some(&admin)).await;
    let actions: Vec<&str> = r.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    for want in [
        "ca.create",
        "ca.start",
        "ca.cert_issue",
        "ca.cert_revoke",
        "ca.backup",
        "ca.archive",
        "ca.delete",
    ] {
        assert!(actions.contains(&want), "{want} missing in {actions:?}");
    }
}
