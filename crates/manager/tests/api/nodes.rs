//! Remote CA servers: pairing, control via mTLS, outage and removal.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::http::{Method, StatusCode};
use ca_node::control::{self, Control};
use ca_node::{Node, NodeOptions};
use ca_protocol::*;
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use super::{App, PW, Resp, app, os_port};

/// A CA server in the same process, reachable only via its control port.
pub(super) struct Server {
    pub(super) node: Node,
    task: JoinHandle<()>,
    pub(super) dir: PathBuf,
    pub(super) port: u16,
    pub(super) ca_port: u16,
}

impl Server {
    pub(super) async fn start(dir: &Path, port: u16, ca_port: u16) -> Self {
        let node = Node::open(NodeOptions {
            dir: dir.into(),
            port_min: ca_port,
            port_max: ca_port,
            bind_host: "127.0.0.1".into(),
            hostname: "ca-server".into(),
            version: "test".into(),
        })
        .unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(Arc::new(Control::new(node.clone())).serve(listener));
        Self {
            node,
            task,
            dir: dir.into(),
            port,
            ca_port,
        }
    }

    pub(super) async fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ca-server-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self::start(&dir, 0, os_port()).await
    }

    pub(super) async fn stop(&mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
        let node = self.node.clone();
        tokio::task::spawn_blocking(move || node.shutdown())
            .await
            .unwrap();
    }

    fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn code(&self) -> String {
        control::create_pairing_code(&self.dir).unwrap().to_string()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
        self.node.shutdown();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl App {
    async fn pair(&self, admin: &str, name: &str, address: &str, code: &str) -> Resp {
        let body = json!({ "name": name, "address": address, "code": code });
        self.post("/api/nodes", Some(admin), body).await
    }

    pub(super) async fn paired(&self, admin: &str, name: &str, s: &Server) -> String {
        let r = self.pair(admin, name, &s.address(), &s.code()).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.body["node"]["id"].as_str().unwrap().to_string()
    }

    pub(super) async fn cas(&self, admin: &str) -> Vec<Value> {
        let r = self.get("/api/cas", Some(admin)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body["items"].as_array().unwrap().clone()
    }

    pub(super) async fn delete(&self, admin: &str, path: &str) -> Resp {
        self.req(Method::DELETE, path, Some(admin), None).await
    }
}

pub(super) fn input(name: &str) -> Value {
    json!({
        "name": name, "description": "", "organization": "", "country": "DE",
        "dnsNames": ["localhost"], "port": 0, "keyType": "EC-P256",
        "rootValidityDays": 3650, "intermediateValidityDays": 1825,
        "defaultCertHours": 24, "maxCertHours": 720, "rootMode": "generate",
        "autostart": true, "startNow": true,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_errors() {
    let a = app();
    let admin = a.setup().await;
    let s = Server::new("errors").await;
    let bad = |r: &Resp, status, text: &str| {
        assert_eq!(r.status, status, "{}", r.text);
        assert!(r.text.contains(text), "{}", r.text);
    };

    // Without a code, the control port accepts nothing.
    let mut code = PairingCode {
        secret: [1; 16],
        fingerprint: [2; 16],
    };
    let r = a.pair(&admin, "S", &s.address(), &code.to_string()).await;
    bad(&r, StatusCode::SERVICE_UNAVAILABLE, "No connection");
    assert_eq!(r.code(), "node_unavailable");

    // Wrong fingerprint, wrong secret, typos.
    let good: PairingCode = s.code().parse().unwrap();
    code.secret = good.secret;
    let r = a.pair(&admin, "S", &s.address(), &code.to_string()).await;
    bad(&r, StatusCode::BAD_REQUEST, "does not match the CA server");
    code = PairingCode {
        secret: [1; 16],
        ..good
    };
    let r = a.pair(&admin, "S", &s.address(), &code.to_string()).await;
    bad(&r, StatusCode::BAD_REQUEST, "invalid or expired");
    let r = a.pair(&admin, "S", &s.address(), "abcd").await;
    bad(&r, StatusCode::BAD_REQUEST, "incomplete");
    let r = a.pair(&admin, "", &s.address(), &good.to_string()).await;
    bad(&r, StatusCode::BAD_REQUEST, "1–64 characters");
    let r = a.pair(&admin, "S", "https://x", &good.to_string()).await;
    bad(&r, StatusCode::BAD_REQUEST, "Invalid address");

    // A new code invalidates the old one.
    let newer = s.code();
    let r = a.pair(&admin, "S", &s.address(), &good.to_string()).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = a.pair(&admin, "S", &s.address(), &newer).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    // It is valid only once, and a paired server does not generate a new one.
    let r = a.pair(&admin, "S2", &s.address(), &newer).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(control::create_pairing_code(&s.dir).is_err());

    // Names are unique, regardless of case.
    let s2 = Server::new("errors2").await;
    let r = a.pair(&admin, "s", &s2.address(), &s2.code()).await;
    bad(&r, StatusCode::BAD_REQUEST, "name already exists");

    a.create_user(&admin, "viewer", "viewer").await;
    let viewer = a.login("viewer", PW).await.cookie().unwrap();
    let r = a.get("/api/nodes", Some(&viewer)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let actions = a.audit_actions(&admin).await;
    for want in ["node.pair:true", "node.pair:false"] {
        assert!(actions.contains(&want.to_string()), "{want}: {actions:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_ca_lifecycle() {
    let a = app();
    let admin = a.setup().await;
    let mut s = Server::new("lifecycle").await;
    let node = a.paired(&admin, "Site B", &s).await;

    let r = a.get("/api/nodes", Some(&admin)).await;
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], "local");
    assert_eq!(items[1]["online"], true);
    assert_eq!(items[1]["hostname"], "ca-server");
    assert!(items[1]["lastSeenAt"].is_string());

    let r = a
        .get(&format!("/api/cas/defaults?node={node}"), Some(&admin))
        .await;
    assert_eq!(r.body["port"], s.ca_port, "{}", r.text);
    assert_eq!(r.body["dnsNames"][0], "127.0.0.1");

    // Create a local and a remote CA; names are unique across all servers.
    let r = a.post("/api/cas", Some(&admin), input("Local")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert!(r.body["ca"].get("node").is_none());
    let local_id = r.body["ca"]["id"].as_str().unwrap().to_string();
    let path = format!("/api/cas?node={node}");
    let r = a.post(&path, Some(&admin), input("LOCAL")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.text.contains("another CA server"), "{}", r.text);
    let r = a.post(&path, Some(&admin), input("Branch")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.body["ca"]["node"]["name"], "Site B");
    assert_eq!(r.body["ca"]["node"]["online"], true);
    assert_eq!(r.body["ca"]["status"]["state"], "running", "{}", r.text);
    let id = r.body["ca"]["id"].as_str().unwrap().to_string();
    let r = a.post("/api/cas", Some(&admin), input("Branch")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let rename = Some(json!({ "name": "branch" }));
    let r = a
        .req(
            Method::PATCH,
            &format!("/api/cas/{local_id}"),
            Some(&admin),
            rename,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = a
        .post("/api/cas?node=node-missing", Some(&admin), input("X"))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.text.contains("CA server not found"));

    let names: Vec<_> = a
        .cas(&admin)
        .await
        .iter()
        .map(|c| c["name"].clone())
        .collect();
    assert_eq!(names, ["Branch", "Local"]);

    // Certificate, backup and configuration go through the control connection.
    let ca = format!("/api/cas/{id}");
    let r = a
        .post(
            &format!("{ca}/certificates"),
            Some(&admin),
            json!({ "commonName": "app.local", "sans": ["app.local"], "keyType": "EC-P256" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let r = a.get(&format!("{ca}/certificates"), Some(&admin)).await;
    assert_eq!(r.body["total"], 1, "{}", r.text);
    let r = a
        .post(
            &format!("{ca}/backup"),
            Some(&admin),
            json!({ "password": "a-long-password" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.starts_with("PK"));

    // SSH: the manager knows the revocation list right after the revocation.
    let ssh = format!("{ca}/ssh");
    let r = a
        .post(&format!("{ssh}/enable"), Some(&admin), json!({}))
        .await;
    assert_eq!(r.body["restarted"], true, "{}", r.text);
    let body = json!({ "type": "host", "principals": ["web1.local"] });
    let r = a
        .post(&format!("{ssh}/certificates"), Some(&admin), body)
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let serial = r.body["certificate"]["serial"].as_str().unwrap();
    let r = a
        .post(
            &format!("{ssh}/certificates/{serial}/revoke"),
            Some(&admin),
            json!({ "reasonCode": 0, "reason": "" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let krl_path = format!("/api/public/cas/{id}/ssh/revoked_keys.krl");
    let files = call(&s.node, GetSshFiles { id: id.clone() }).await.unwrap();

    // Renew the control certificate: new certificate, connection stays usable.
    let file = s.dir.join("control.json");
    let before = std::fs::read_to_string(&file).unwrap();
    a.state.nodes.renew_cert(&node).await.unwrap();
    assert_ne!(before, std::fs::read_to_string(&file).unwrap());
    assert_eq!(
        a.get(&ca, Some(&admin)).await.body["ca"]["node"]["online"],
        true
    );

    // Outage: the last state stays visible, local CAs stay usable.
    let (port, ca_port) = (s.port, s.ca_port);
    s.stop().await;
    let list = a.cas(&admin).await;
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["status"]["state"], "unreachable");
    assert_eq!(list[0]["node"]["online"], false);
    assert_eq!(list[1]["status"]["state"], "running");
    let r = a.get(&ca, Some(&admin)).await;
    assert_eq!(r.body["ca"]["status"]["state"], "unreachable", "{}", r.text);
    let r = a.post(&format!("{ca}/stop"), Some(&admin), json!({})).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::SERVICE_UNAVAILABLE, "node_unavailable")
    );
    assert!(r.text.contains("Site B"), "{}", r.text);
    let r = a.get("/api/nodes", Some(&admin)).await;
    assert_eq!(r.body["items"][1]["online"], false);
    assert_eq!(r.body["items"][1]["caCount"], 1);
    // The SSH files can still be fetched, even if nobody did so before the outage.
    assert_eq!(a.state.nodes.ssh_files(&id).await.unwrap(), files);
    let r = a.get(&krl_path, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // Recovery with autostart of the CA.
    let dir = s.dir.clone();
    std::mem::forget(s);
    let s = Server::start(&dir, port, ca_port).await;
    let mut state = Value::Null;
    for _ in 0..100 {
        state = a.get(&ca, Some(&admin)).await.body["ca"]["status"]["state"].clone();
        if state == "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(state, "running");

    // Rename, then remove: the CA keeps running on the server.
    let path = format!("/api/nodes/{node}");
    let r = a
        .req(
            Method::PATCH,
            &path,
            Some(&admin),
            Some(json!({ "name": "Site C" })),
        )
        .await;
    assert_eq!(r.body["node"]["name"], "Site C", "{}", r.text);
    let r = a.delete(&admin, &format!("{path}?confirm=wrong")).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "confirm_mismatch")
    );
    let r = a.delete(&admin, &format!("{path}?confirm=Site%20C")).await;
    assert_eq!(
        (r.status, &r.body["unpaired"]),
        (StatusCode::OK, &json!(true))
    );
    assert_eq!(a.cas(&admin).await.len(), 1);
    assert!(!control::is_paired(&s.dir));
    assert_eq!(a.get(&ca, Some(&admin)).await.status, StatusCode::NOT_FOUND);
    let on_node = call(&s.node, GetCa { id: id.clone() }).await.unwrap();
    assert_eq!(on_node.status.state, CaState::Running);

    // After pairing again, it is back and can be deleted.
    a.paired(&admin, "Site B", &s).await;
    assert_eq!(a.cas(&admin).await.len(), 2);
    let r = a
        .post(&format!("{ca}/archive"), Some(&admin), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(a.cas(&admin).await.len(), 1);
    let r = a.get("/api/cas?archived=true", Some(&admin)).await;
    assert_eq!(r.body["items"][0]["id"], json!(id));
    let r = a
        .post(&format!("{ca}/restore"), Some(&admin), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    a.post(&format!("{ca}/archive"), Some(&admin), json!({}))
        .await;
    let r = a.delete(&admin, &format!("{ca}?confirm=Branch")).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let r = a.get("/api/cas?archived=true", Some(&admin)).await;
    assert_eq!(r.body["items"], json!([]));
}

/// A compromised CA server must not be able to take over CAs of other servers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn servers_cannot_claim_foreign_cas() {
    let a = app();
    let admin = a.setup().await;
    let (s1, s2) = (Server::new("claim1").await, Server::new("claim2").await);
    let mut local = input("Local");
    local["startNow"] = json!(false);
    let r = a.post("/api/cas", Some(&admin), local).await;
    let local_id = r.body["ca"]["id"].as_str().unwrap().to_string();
    let create = |s: &Server, id: &str, name: &str| {
        let (node, id) = (s.node.clone(), id.to_string());
        let input = CreateInput {
            start_now: false,
            ..serde_json::from_value(input(name)).unwrap()
        };
        async move {
            let created_by = "x".into();
            let msg = CreateCa {
                id,
                created_by,
                input,
            };
            call(&node, msg).await.unwrap()
        }
    };
    create(&s1, "ca-aaaaaaaa", "Genuine").await;
    create(&s2, "ca-aaaaaaaa", "Fake").await;
    a.paired(&admin, "One", &s1).await;
    a.paired(&admin, "Two", &s2).await;
    let list = a.cas(&admin).await;
    let names: Vec<_> = list.iter().map(|c| c["name"].clone()).collect();
    assert_eq!(names, ["Genuine", "Local"]);

    let s3 = Server::new("claim3").await;
    create(&s3, &local_id, "Planted").await;
    a.paired(&admin, "Three", &s3).await;
    assert_eq!(a.cas(&admin).await.len(), 2);
    let r = a.get(&format!("/api/cas/{local_id}"), Some(&admin)).await;
    assert_eq!(r.body["ca"]["name"], "Local");
}
