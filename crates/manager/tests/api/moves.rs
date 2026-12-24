//! Moving CAs between CA servers.

use std::time::Duration;

use axum::http::{Method, StatusCode};
use ca_manager::nodes::{LOCAL, MoveInput};
use ca_protocol::*;
use serde_json::{Value, json};

use super::nodes::{Server, input};
use super::{App, Resp, app};

impl App {
    async fn move_to(&self, admin: &str, ca: &str, body: Value) -> Resp {
        self.post(&format!("/api/cas/{ca}/move"), Some(admin), body)
            .await
    }

    async fn ca(&self, admin: &str, id: &str) -> Value {
        let r = self.get(&format!("/api/cas/{id}"), Some(admin)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body["ca"].clone()
    }

    /// Waits until the move is finished or interrupted.
    async fn settled(&self, admin: &str, id: &str) -> Value {
        for _ in 0..400 {
            let ca = self.ca(admin, id).await;
            if ca["move"]["running"] != true {
                return ca;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("move is stuck");
    }

    async fn new_ca(&self, admin: &str) -> String {
        let r = self.post("/api/cas", Some(admin), input("Move")).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.body["ca"]["id"].as_str().unwrap().to_string()
    }
}

/// Copies of the CA on the nodes: `None` = none, otherwise (locked, running).
async fn copy(node: &ca_node::Node, id: &str) -> Option<(bool, bool)> {
    let v = call(node, GetCa { id: id.into() }).await.ok()?;
    Some((v.moving.is_some(), v.status.state == CaState::Running))
}

const RUNNING: Option<(bool, bool)> = Some((false, true));

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn round_trip() {
    let a = app();
    let admin = a.setup().await;
    let (s1, s2) = (Server::new("move1").await, Server::new("move2").await);
    let (n1, n2) = (
        a.paired(&admin, "One", &s1).await,
        a.paired(&admin, "Two", &s2).await,
    );
    let id = a.new_ca(&admin).await;
    let path = format!("/api/cas/{id}");
    let r = a
        .post(&format!("{path}/ssh/enable"), Some(&admin), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let body = json!({ "commonName": "a.test", "sans": ["a.test"], "keyType": "EC-P256" });
    let r = a
        .post(&format!("{path}/certificates"), Some(&admin), body)
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let krl = format!("/api/public/cas/{id}/ssh/revoked_keys.krl");
    let before = a.ca(&admin, &id).await;

    // Administrators only, sensible targets only; the CA keeps running meanwhile.
    a.create_user(&admin, "reader", "viewer").await;
    let viewer = a.login("reader", super::PW).await.cookie().unwrap();
    let r = a.move_to(&viewer, &id, json!({ "node": n1 })).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    for (body, text) in [
        (json!({ "node": LOCAL }), "already on this"),
        (json!({ "node": "node-missing" }), "not found"),
        (json!({ "node": n1, "port": 80 }), "between 1024"),
        (json!({ "node": n1, "dnsNames": ["a b"] }), "DNS name"),
        (json!({ "node": n1, "extra": 1 }), "extra"),
    ] {
        let r = a.move_to(&admin, &id, body).await;
        assert!(r.status.is_client_error(), "{}", r.text);
        assert!(r.text.contains(text), "{text}: {}", r.text);
    }
    let r = a.move_to(&admin, "ca-zzzzzzzz", json!({ "node": n1 }));
    assert_eq!(r.await.status, StatusCode::NOT_FOUND);
    for op in ["resume", "abort"] {
        let r = a
            .post(&format!("{path}/move/{op}"), Some(&admin), json!({}))
            .await;
        assert!(r.text.contains("no unfinished move"), "{}", r.text);
    }
    assert_eq!(copy(&a.node, &id).await, RUNNING);

    // Local → One → Two → Local.
    let nodes = [
        (LOCAL, &a.node),
        (n1.as_str(), &s1.node),
        (n2.as_str(), &s2.node),
    ];
    for (from, to) in [(0, 1), (1, 2), (2, 0)] {
        let body = json!({ "node": nodes[to].0, "dnsNames": ["127.0.0.1", format!("s{to}.test")] });
        let r = a.move_to(&admin, &id, body).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let ca = a.settled(&admin, &id).await;
        assert!(ca.get("move").is_none(), "{ca}");
        assert!(ca.get("moving").is_none(), "{ca}");
        assert_eq!(ca["status"]["state"], "running", "{ca}");
        assert_eq!(ca["dnsNames"][1], format!("s{to}.test"));
        assert_eq!(ca["rootFingerprint"], before["rootFingerprint"]);
        match nodes[to].0 {
            LOCAL => assert!(ca.get("node").is_none(), "{ca}"),
            node => assert_eq!(ca["node"]["id"], node),
        }
        assert_eq!(copy(nodes[from].1, &id).await, None);
        assert_eq!(copy(nodes[to].1, &id).await, RUNNING);
        // Exactly once in the list, even after further polls.
        for _ in 0..2 {
            let list = a.cas(&admin).await;
            assert_eq!(list.len(), 1, "{list:?}");
            assert_eq!(list[0]["node"], ca["node"]);
        }
        let r = a.get(&format!("{path}/certificates"), Some(&admin)).await;
        assert_eq!(r.body["total"], 1, "{}", r.text);
        assert_eq!(a.get(&krl, None).await.status, StatusCode::OK);
    }
    let actions = a.audit_actions(&admin).await;
    let moved = actions.iter().filter(|x| *x == "ca.move:true").count();
    assert_eq!(moved, 3, "{actions:?}");
    assert!(actions.iter().any(|x| x == "ca.move:false"));

    // Stopped stays stopped; archived CAs do not move.
    a.post(&format!("{path}/stop"), Some(&admin), json!({}))
        .await;
    a.move_to(&admin, &id, json!({ "node": n1 })).await;
    let ca = a.settled(&admin, &id).await;
    assert_eq!(
        (&ca["node"]["id"], &ca["status"]["state"]),
        (&json!(n1), &json!("stopped"))
    );
    a.post(&format!("{path}/archive"), Some(&admin), json!({}))
        .await;
    let r = a.move_to(&admin, &id, json!({ "node": LOCAL })).await;
    assert_eq!(r.code(), "archived", "{}", r.text);
}

/// Disrupts every single step, before and after it is executed. Afterwards it
/// must be possible to continue or cancel the move, and two copies must never
/// be usable.
async fn faults(back: bool, resume: bool) {
    let a = app();
    let admin = a.setup().await;
    let s = Server::new(&format!("fault-{back}-{resume}")).await;
    let node = a.paired(&admin, "One", &s).await;
    let id = a.new_ca(&admin).await;
    let nodes = &a.state.nodes;
    let go = async |to: &str, fault| {
        let body = MoveInput {
            node: to.into(),
            ..Default::default()
        };
        let (_, job) = nodes.prepare_move(&id, body, "admin").await.unwrap();
        *a.local.fault.lock().unwrap() = fault;
        let res = nodes.run_move(job).await;
        (res, a.local.fault.lock().unwrap().take().is_none())
    };
    let (from, to) = match back {
        false => (LOCAL, node.as_str()),
        true => (node.as_str(), LOCAL),
    };
    if back {
        go(from, None).await.0.unwrap();
    }
    let (src, dst) = match back {
        false => (&a.node, &s.node),
        true => (&s.node, &a.node),
    };
    let mut hits = 0;
    for after in [false, true] {
        for step in 0.. {
            let (res, hit) = go(to, Some((step, after))).await;
            if !hit {
                res.unwrap();
                go(from, None).await.0.unwrap();
                break;
            }
            hits += 1;
            let what = format!("step {step}, after: {after}");
            res.expect_err(&what);
            let free = [copy(src, &id).await, copy(dst, &id).await]
                .iter()
                .filter(|c| matches!(c, Some((false, _))))
                .count();
            assert!(free <= 1, "{what}");
            // Everything stays visible and cannot be changed in passing.
            let list = a.cas(&admin).await;
            assert_eq!(list.len(), 1, "{what}: {list:?}");
            assert_eq!(list[0]["move"]["running"], false, "{what}");
            assert!(
                list[0]["move"]["error"]
                    .as_str()
                    .unwrap()
                    .contains("disrupted")
            );
            let r = a.move_to(&admin, &id, json!({ "node": to })).await;
            assert_eq!(r.code(), "moving", "{what}: {}", r.text);

            let mut moved = resume;
            if !resume && let Err(e) = nodes.abort_move(&id).await {
                assert!(
                    e.message.contains("in operation on the target"),
                    "{what}: {e}"
                );
                moved = true;
            }
            if moved {
                let (_, job) = nodes.resume_move(&id).await.unwrap();
                nodes.run_move(job).await.expect(&what);
                assert_eq!(copy(src, &id).await, None, "{what}");
                assert_eq!(copy(dst, &id).await, RUNNING, "{what}");
                go(from, None).await.0.expect(&what);
            }
            assert_eq!(copy(src, &id).await, RUNNING, "{what}");
            assert_eq!(copy(dst, &id).await, None, "{what}");
            let list = a.cas(&admin).await;
            assert!(list.len() == 1 && list[0].get("move").is_none(), "{what}");
        }
    }
    assert_eq!(hits, 8, "four steps on the local node");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn faults_out_resume() {
    faults(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn faults_out_abort() {
    faults(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn faults_back_resume() {
    faults(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn faults_back_abort() {
    faults(true, false).await;
}

/// Outage and removal of a CA server involved in a move.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_lost() {
    let a = app();
    let admin = a.setup().await;
    let mut s = Server::new("lost").await;
    let node = a.paired(&admin, "One", &s).await;
    let id = a.new_ca(&admin).await;
    let path = format!("/api/cas/{id}");
    let nodes = &a.state.nodes;
    let body = MoveInput {
        node: node.clone(),
        ..Default::default()
    };
    let (_, job) = nodes.prepare_move(&id, body, "admin").await.unwrap();
    // The activation succeeds, the cleanup does not.
    *a.local.fault.lock().unwrap() = Some((3, false));
    nodes.run_move(job).await.unwrap_err();
    assert_eq!(a.ca(&admin, &id).await["move"]["phase"], "cleanup");
    let r = a
        .post(&format!("{path}/move/abort"), Some(&admin), json!({}))
        .await;
    assert!(r.text.contains("can only be continued"), "{}", r.text);

    // With an unfinished move, a reachable server cannot be removed.
    let remove = format!("/api/nodes/{node}?confirm=One");
    let r = a.delete(&admin, &remove).await;
    assert!(r.text.contains("unfinished move"), "{}", r.text);
    let r = a
        .post(&format!("{path}/move/resume"), Some(&admin), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let ca = a.settled(&admin, &id).await;
    assert!(ca.get("move").is_none(), "{ca}");

    // Back again, but the server goes down before the first step.
    let body = MoveInput {
        node: LOCAL.into(),
        ..Default::default()
    };
    let (_, job) = nodes.prepare_move(&id, body, "admin").await.unwrap();
    s.stop().await;
    nodes.run_move(job).await.unwrap_err();
    let ca = a.ca(&admin, &id).await;
    assert_eq!(ca["status"]["state"], "unreachable");
    assert_eq!(ca["move"]["phase"], "copy", "{ca}");
    // Gone for good: removing works, which also settles the move.
    let r = a.delete(&admin, &remove).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(a.cas(&admin).await.is_empty());
}

/// The manager no longer knows the move, for example after a restore.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_move() {
    let a = app();
    let admin = a.setup().await;
    let mut s = Server::new("unknown").await;
    a.paired(&admin, "One", &s).await;
    let id = a.new_ca(&admin).await;
    let abort = format!("/api/cas/{id}/move/abort");
    let lock = || MoveLock {
        move_id: "move-aaaaaaaa".into(),
        id: id.clone(),
    };
    call(&a.node, lock()).await.unwrap();
    let ca = a.ca(&admin, &id).await;
    assert_eq!(ca["move"]["phase"], "unknown", "{ca}");
    let r = a
        .post(&format!("/api/cas/{id}/start"), Some(&admin), json!({}))
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "moving"));
    let rename = Some(json!({ "name": "New" }));
    let r = a
        .req(
            Method::PATCH,
            &format!("/api/cas/{id}"),
            Some(&admin),
            rename,
        )
        .await;
    assert_eq!(r.code(), "moving", "{}", r.text);

    let r = a.post(&abort, Some(&admin), json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(copy(&a.node, &id).await, RUNNING);

    // If it runs elsewhere or a server cannot be asked, it stays locked.
    call(&a.node, lock()).await.unwrap();
    let created = CreateCa {
        id: id.clone(),
        created_by: "x".into(),
        input: serde_json::from_value(input("Move")).unwrap(),
    };
    call(&s.node, created).await.unwrap();
    let r = a.post(&abort, Some(&admin), json!({})).await;
    assert!(
        r.text.contains("already in operation on “One”"),
        "{}",
        r.text
    );
    s.stop().await;
    let r = a.post(&abort, Some(&admin), json!({})).await;
    assert_eq!(r.code(), "node_unavailable", "{}", r.text);
    assert_eq!(copy(&a.node, &id).await, Some((true, false)));
}
