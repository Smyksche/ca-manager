//! Move between two nodes.

use super::*;
use crate::NodeOptions;

const MOVE: &str = "move-aaaaaaaa";

fn begin(f: &Fixture, port: u16) -> MoveBegin {
    MoveBegin {
        move_id: MOVE.into(),
        id: f.id.clone(),
        name: "Step".into(),
        port,
        dns_names: vec![" LOCALHOST ".into(), "new.test".into()],
    }
}

async fn lock(f: &Fixture) -> Result<MoveLockReply, NodeError> {
    let (move_id, id) = (MOVE.into(), f.id.clone());
    c(f.node(), MoveLock { move_id, id }).await
}

/// Transfers up to storing the CA on the target; `edit` modifies the last message.
async fn copy(
    f: &Fixture,
    to: &Node,
    port: u16,
    edit: impl FnOnce(&mut MoveCommit),
) -> Result<MoveCommit, NodeError> {
    let b = c(to, begin(f, port)).await?;
    lock(f).await?;
    let e = c(
        f.node(),
        MoveExport {
            move_id: MOVE.into(),
            id: f.id.clone(),
            recipient: b.recipient,
        },
    )
    .await?;
    let mut offset = 0;
    while offset < e.size {
        let move_id = MOVE.to_string();
        let MoveData { data } = c(f.node(), MoveRead { move_id, offset }).await?;
        let msg = MoveWrite {
            move_id: MOVE.into(),
            offset,
            data,
        };
        offset += STANDARD.decode(&msg.data).expect("b64").len() as u64;
        c(to, msg.clone()).await?;
        assert!(c(to, msg).await.is_err(), "duplicate chunk");
    }
    let mut msg = MoveCommit {
        move_id: MOVE.into(),
        id: f.id.clone(),
        size: e.size,
        sha256: e.sha256,
        secrets: e.secrets,
        port: b.port,
        dns_names: b.dns_names,
    };
    edit(&mut msg);
    c(to, msg.clone()).await?;
    Ok(msg)
}

async fn activate(to: &Node, f: &Fixture, start: bool) -> Result<CaView, NodeError> {
    let (move_id, id) = (MOVE.into(), f.id.clone());
    c(to, MoveActivate { move_id, id, start }).await
}

async fn abort(to: &Node, f: &Fixture) -> bool {
    let (move_id, id) = (MOVE.into(), f.id.clone());
    let r = c(to, MoveAbort { move_id, id }).await;
    r.expect("abort").activated
}

async fn unlock(f: &Fixture) -> CaView {
    let (move_id, id) = (Some(MOVE.into()), f.id.clone());
    c(f.node(), MoveUnlock { move_id, id })
        .await
        .expect("unlocked")
}

async fn finish(f: &Fixture) -> Result<(), NodeError> {
    let (move_id, id) = (MOVE.into(), f.id.clone());
    c(f.node(), MoveFinish { move_id, id }).await
}

async fn view(n: &Node, id: &str) -> Result<CaView, NodeError> {
    c(n, GetCa { id: id.into() }).await
}

async fn issue(f: &Fixture) -> Result<IssueResult, NodeError> {
    let input = IssueInput {
        common_name: "web.test".into(),
        ..Default::default()
    };
    let id = f.id.clone();
    c(f.node(), IssueCert { id, input }).await
}

/// Reopens the node, as after a restart of the program.
async fn reopen(t: &mut TestNode) {
    t.node.shutdown();
    t.node = Node::open(NodeOptions {
        dir: t.dir.clone(),
        port_min: 0,
        port_max: 0,
        bind_host: "127.0.0.1".into(),
        hostname: "testhost".into(),
        version: "test".into(),
    })
    .expect("open");
}

/// Everything moves along and is afterwards usable only on the target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_move() {
    let mut f = Fixture::new("move-src").await;
    let j = f.add_jwk("ops", json!({"ssh": {"enabled": true}})).await;
    f.add_jwk("asked", Value::Null).await;
    f.enable_ssh().await;
    let hook = CreateWebhook {
        id: f.id.clone(),
        provisioner: "asked".into(),
        webhook: json!({"name": "h", "url": "https://hook.test/x", "kind": "AUTHORIZING"}),
    };
    c(f.node(), hook).await.expect("webhook");
    let hook_secrets = |n: &Node| {
        let ca = n.inner.ca("ca-stepstep").expect("CA");
        n.inner.all_webhook_secrets(&ca).expect("secrets")
    };
    let secrets = hook_secrets(f.node());
    assert_eq!(secrets.len(), 1);
    let key = new_key();
    let token = j.token(&f.claims(&j, "sign", "r.test", &["r.test"]));
    let (_, res) = f.sign(&token, &csr(&key, "r.test", &["r.test"])).await;
    let old = chain(&res);
    let serial = issue(&f).await.expect("certificate").certificate.serial;
    let (host_key, host) = f.host("web1.test").await;
    let files = f.files().await.expect("SSH files");
    // More than one chunk: random data cannot be compressed.
    let ca = f.node().inner.ca(&f.id).expect("CA");
    ca.with_db(|c| {
        c.execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
             INSERT INTO certificates (serial, issued_at, not_after, provisioner, search, der)
             SELECT 'f' || i, 1, 1, '', '', randomblob(1000) FROM n;",
        )
        .map_err(crate::db::db_err)
    })
    .expect("filler");
    drop(ca);

    let mut target = open("move-dst");
    let port = os_port();
    let sent = copy(&f, &target.node, port, |_| ()).await.expect("copy");
    assert!(sent.size > 2 * MOVE_CHUNK, "{}", sent.size);

    // Now neither of the two copies is usable, not even after a restart.
    reopen(&mut f.t).await;
    reopen(&mut target).await;
    for (n, role) in [(f.node(), MoveRole::Out), (&target.node, MoveRole::In)] {
        let v = view(n, &f.id).await.expect("CA");
        assert_eq!((v.moving, v.status.state), (Some(role), CaState::Stopped));
        let id = || f.id.clone();
        let revoke = RevokeCert {
            id: id(),
            serial: serial.clone(),
            reason_code: 1,
            reason: String::new(),
        };
        let issue = IssueCert {
            id: id(),
            input: IssueInput {
                common_name: "x.test".into(),
                ..Default::default()
            },
        };
        for (what, e) in [
            ("start", c(n, StartCa { id: id() }).await.err()),
            ("restart", c(n, RestartCa { id: id() }).await.err()),
            ("archive", c(n, ArchiveCa { id: id() }).await.err()),
            ("policy", c(n, DeletePolicy { id: id() }).await.err()),
            ("revoke", c(n, revoke).await.err()),
            ("issue", c(n, issue).await.err()),
        ] {
            assert_eq!(e.map(|e| e.code), Some(ErrorCode::Moving), "{what}");
        }
        // Reading and backing up still work.
        let password = PW.to_string();
        c(n, Backup { id: id(), password }).await.expect("backup");
        assert_eq!(
            view(n, &f.id).await.expect("CA").moving,
            Some(role),
            "stays locked"
        );
    }

    // Put into operation; repeating it changes nothing.
    for _ in 0..2 {
        let v = activate(&target.node, &f, true).await.expect("start");
        assert_eq!((v.moving, v.status.state), (None, CaState::Running));
        assert_eq!((v.port, v.dns_names.len()), (port, 2));
    }
    assert!(abort(&target.node, &f).await, "already in operation");
    finish(&f).await.expect("clean up");
    finish(&f).await.expect("repeat");
    assert!(view(f.node(), &f.id).await.is_err());
    assert!(!f.t.dir.join("cas").join(&f.id).exists());
    assert!(!f.t.dir.join(crate::moves::DIR).join(MOVE).exists());

    // Continue working at the new location with the old credentials.
    let (new, id) = (target.node.clone(), f.id.clone());
    assert_eq!(hook_secrets(&new), secrets);
    let n = Fixture {
        t: target,
        id,
        port,
        root: f.root.clone(),
    };
    assert_eq!(n.files().await.expect("SSH files"), files);
    let (status, res) = n
        .request("POST", "/renew", Some((&old, &key)), &[], Value::Null)
        .await;
    assert_eq!(status, 201, "{res}");
    let token = j.token(&n.claims(&j, "sign", "s.test", &["s.test"]));
    let (status, res) = n.sign(&token, &csr(&key, "s.test", &["s.test"])).await;
    assert_eq!(status, 201, "{res}");
    let ott = n.sshpop(&host_key, &host, "renew");
    let (status, res) = n.post("/ssh/renew", json!({ "ott": ott })).await;
    assert_eq!(status, 201, "{res}");
    let revoke = RevokeCert {
        id: n.id.clone(),
        serial: serial.clone(),
        reason_code: 1,
        reason: String::new(),
    };
    c(n.node(), revoke).await.expect("revoke");
    let count: i64 = n
        .node()
        .inner
        .ca(&n.id)
        .expect("CA")
        .with_db(|c| {
            c.query_row("SELECT count(*) FROM certificates", [], |r| r.get(0))
                .map_err(crate::db::db_err)
        })
        .expect("count");
    assert_eq!(count, 5004, "5000 filler, 2 old, 2 new");

    // And back again, to the old port.
    let back = open("move-back");
    copy(&n, &back.node, f.port, |_| ()).await.expect("back");
    activate(&back.node, &n, false).await.expect("in operation");
    finish(&n).await.expect("clean up");
    let v = view(&back.node, &n.id).await.expect("CA");
    assert_eq!((v.moving, v.status.state), (None, CaState::Stopped));
}

/// Canceling in any state releases the original again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abort_and_errors() {
    let f = Fixture::new("move-abort").await;
    let target = open("move-abort-dst");
    let to = &target.node;
    let port = os_port();
    let invalid = |r: Result<MoveCommit, NodeError>, text: &str| {
        let e = r.expect_err(text);
        assert!(e.message.contains(text), "{}", e.message);
    };

    // The target refuses before the original is locked.
    invalid(copy(&f, to, f.port, |_| ()).await, "already in use");
    invalid(copy(&f, to, 80, |_| ()).await, "between 1024");
    let same = begin(&f, port);
    let e = c(f.node(), same).await.expect_err("same server");
    assert!(e.message.contains("this ID"), "{}", e.message);
    let mut bad = begin(&f, port);
    bad.dns_names = vec!["not valid".into()];
    assert!(c(to, bad).await.is_err());
    let mut bad = begin(&f, port);
    bad.move_id = "move-../../..".into();
    assert!(c(to, bad).await.is_err());
    let input = create_input("STEP", os_port());
    let other = CreateCa {
        id: "ca-bbbbbbbb".into(),
        created_by: "x".into(),
        input,
    };
    c(to, other).await.expect("other CA");
    invalid(copy(&f, to, port, |_| ()).await, "with the name");
    let id = "ca-bbbbbbbb".to_string();
    c(to, ArchiveCa { id }).await.expect("archive");
    assert_eq!(view(f.node(), &f.id).await.expect("CA").moving, None);
    assert!(finish(&f).await.is_err(), "not locked");
    issue(&f).await.expect("keeps running");

    // Corrupted or encrypted for someone else: nothing is left behind.
    let r = copy(&f, to, port, |m| m.sha256 = "00".repeat(32)).await;
    invalid(r, "corrupted");
    let foreign = ca_pki::TransferKey::generate().expect("key");
    let foreign = foreign.public().expect("public");
    let r = copy(&f, to, port, |m| {
        m.secrets = ca_pki::seal_for(&foreign, b"{}", b"").expect("seal");
    });
    assert!(r.await.is_err());
    let empty = |m: &mut MoveCommit| m.id = "ca-cccccccc".into();
    assert!(copy(&f, to, port, empty).await.is_err());
    assert!(view(to, &f.id).await.is_err());
    assert!(activate(to, &f, true).await.is_err());
    assert_eq!(issue(&f).await.expect_err("locked").code, ErrorCode::Moving);
    assert!(!abort(to, &f).await);
    assert!(
        !to.inner
            .opts
            .dir
            .join(crate::moves::DIR)
            .join(MOVE)
            .exists()
    );
    assert_eq!(unlock(&f).await.status.state, CaState::Running);
    issue(&f).await.expect("unlocked again");

    // The port is in use at startup: the copy stays locked, canceling works.
    copy(&f, to, port, |_| ()).await.expect("copy");
    let busy = std::net::TcpListener::bind(("127.0.0.1", port)).expect("port");
    let e = activate(to, &f, true).await.expect_err("in use");
    assert_eq!(e.code, ErrorCode::ActionFailed, "{}", e.message);
    drop(busy);
    let v = view(to, &f.id).await.expect("copy");
    assert_eq!(v.moving, Some(MoveRole::In));
    assert!(!abort(to, &f).await);
    assert!(view(to, &f.id).await.is_err());
    assert!(!to.inner.opts.dir.join("cas").join(&f.id).exists());
    unlock(&f).await;
    assert_eq!(unlock(&f).await.moving, None, "repeat");
    issue(&f).await.expect("unlocked again");

    // A new attempt replaces the abandoned copy.
    copy(&f, to, port, |_| ()).await.expect("copy");
    copy(&f, to, port, |_| ()).await.expect("new attempt");
    activate(to, &f, true).await.expect("in operation");
    // If a locked leftover remains here, it does not get in the way of the return.
    let n = Fixture {
        t: target,
        id: f.id.clone(),
        port,
        root: f.root.clone(),
    };
    copy(&n, f.node(), f.port, |_| ()).await.expect("back");
    activate(f.node(), &n, true).await.expect("in operation");
    issue(&f).await.expect("at the old location");
}

/// Whatever is still in progress when locking can no longer store anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_lost_while_locking() {
    let f = Arc::new(Fixture::new("move-race").await);
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let f = f.clone();
        tasks.push(tokio::spawn(async move {
            let mut ok = 0;
            while issue(&f).await.is_ok() {
                ok += 1;
            }
            ok
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let target = open("move-race-dst");
    copy(&f, &target.node, os_port(), |_| ())
        .await
        .expect("copy");
    let mut issued = 0;
    for t in tasks {
        issued += t.await.expect("task");
    }
    assert!(issued > 0);
    let list = ListCerts {
        id: f.id.clone(),
        ..Default::default()
    };
    let copied = c(&target.node, list).await.expect("list").total;
    assert_eq!(copied, issued, "all issued certificates are in the copy");
}
