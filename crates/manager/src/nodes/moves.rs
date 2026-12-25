//! Move of a CA to another CA server.
//!
//! `ca_moves` records the state, so that a move can be continued or canceled
//! after an outage or restart. It never continues by itself. Until the CA is
//! in operation on the target, it belongs to its old server.

use std::collections::HashMap;

use super::*;
use crate::store::{CaMove, MovePhase};

/// Running moves and their progress in percent.
#[derive(Debug, Default)]
pub(super) struct Running(Mutex<HashMap<String, u8>>);

/// A recorded move and its progress, `None` if it is interrupted.
#[derive(Debug)]
pub(super) struct Recorded {
    pub record: CaMove,
    progress: Option<u8>,
}

/// Registers a move and unregisters it on drop.
#[derive(Debug)]
struct Guard(Arc<Running>, String);

/// A registered move, ready for [`Nodes::run_move`].
#[derive(Debug)]
pub struct MoveJob(Guard);

impl Running {
    fn enter(self: &Arc<Self>, id: &str) -> R<Guard> {
        let mut map = lock(&self.0);
        if map.contains_key(id) {
            return Err(NodeError::new(
                ErrorCode::Moving,
                "This CA is currently being moved.",
            ));
        }
        map.insert(id.into(), 0);
        Ok(Guard(self.clone(), id.into()))
    }

    fn progress(&self, id: &str) -> Option<u8> {
        lock(&self.0).get(id).copied()
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        lock(&self.0.0).remove(&self.1);
    }
}

/// Target of a move.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MoveInput {
    pub node: String,
    /// 0 = automatic.
    #[serde(default)]
    pub port: u16,
    /// Empty = as before.
    #[serde(default)]
    pub dns_names: Vec<String>,
}

fn too_old(server: &str) -> impl Fn(NodeError) -> NodeError + '_ {
    move |e| match e.code {
        ErrorCode::UnknownOp => NodeError::invalid(format!(
            "{server} does not support moving CAs yet. Please install the same version there as on CA Manager ({}).",
            crate::VERSION
        )),
        _ => e,
    }
}

impl Nodes {
    /// The progress is read together with the records: a move unregisters only after
    /// its record is deleted. Read later, a move that just ended would look interrupted.
    pub(super) async fn moves(&self) -> R<Vec<Recorded>> {
        let running = self.moving.clone();
        self.store
            .call(move |db| {
                let recorded = |record: CaMove| Recorded {
                    progress: running.progress(&record.ca_id),
                    record,
                };
                Ok(db.ca_moves()?.into_iter().map(recorded).collect())
            })
            .await
            .map_err(store_err)
    }

    pub async fn ca_move(&self, id: &str) -> R<Option<CaMove>> {
        let id = id.to_string();
        self.store
            .call(move |db| db.ca_move(&id))
            .await
            .map_err(store_err)
    }

    /// CAs the local node is responsible for: without new copies that are not
    /// in operation yet, and without originals that have already moved.
    pub(super) async fn local_cas(&self, archived: bool, moves: &[Recorded]) -> R<Vec<CaView>> {
        let mut list = call(&*self.local, ListCas { archived }).await?;
        list.retain(|v| responsible(LOCAL, v, moves));
        Ok(list)
    }

    /// Name of a CA server for display and audit log.
    pub fn node_name(&self, id: &str) -> String {
        match id {
            LOCAL => "Local".into(),
            _ => self
                .remote(id)
                .map_or_else(|| id.to_string(), |r| r.link().0),
        }
    }

    /// Replaces the node's lock with details about the move.
    pub(super) fn with_move(&self, mut v: Value, moves: &[Recorded]) -> Value {
        let locked = v
            .as_object_mut()
            .and_then(|o| o.remove("moving"))
            .is_some_and(|r| r == json!(MoveRole::Out));
        let node = |id: &str| json!({ "id": id, "name": self.node_name(id) });
        if let Some(Recorded {
            record: m,
            progress,
        }) = moves.iter().find(|m| v["id"] == m.record.ca_id)
        {
            v["move"] = json!({
                "phase": m.phase.as_str(),
                "source": node(&m.source),
                "target": node(&m.target),
                "running": progress.is_some(),
                "progress": progress,
                "error": m.error,
                "startedBy": m.started_by,
                "startedAt": crate::clock::format_rfc3339(m.started_at),
            });
        } else if locked {
            // The manager does not know the move (anymore), e.g. after its database
            // was restored.
            v["move"] = json!({ "phase": "unknown", "running": false, "error": "" });
        }
        v
    }

    async fn move_phase(&self, m: &mut CaMove, phase: MovePhase) -> R<()> {
        m.phase = phase;
        let (id, start) = (m.ca_id.clone(), m.start);
        self.store
            .call(move |db| db.set_ca_move(&id, phase, start))
            .await
            .map_err(store_err)
    }

    async fn end_move(&self, id: &str) -> R<()> {
        let id = id.to_string();
        self.store
            .call(move |db| db.delete_ca_move(&id))
            .await
            .map_err(store_err)
    }

    /// Checks a move and records it. [`Self::run_move`] comes
    /// next.
    pub async fn prepare_move(
        &self,
        id: &str,
        input: MoveInput,
        user: &str,
    ) -> R<(CaMove, MoveJob)> {
        let guard = self.moving.enter(id)?;
        if self.ca_move(id).await?.is_some() {
            return Err(NodeError::new(
                ErrorCode::Moving,
                "The last move of this CA is not finished yet.",
            ));
        }
        let source = self.target_of(id).await?;
        let target = self.target(Some(&input.node))?;
        if source.id() == target.id() {
            return Err(NodeError::invalid("The CA is already on this CA server."));
        }
        let ca = self.call_target(&source, GetCa { id: id.into() }).await?;
        if ca.archived_at.is_some() {
            return Err(NodeError::new(
                ErrorCode::Archived,
                "Archived CAs cannot be moved. Please restore the CA first.",
            ));
        }
        // Without a move, this changes nothing; it shows whether the source supports moves.
        let probe = MoveUnlock {
            move_id: Some(String::new()),
            id: id.into(),
        };
        self.call_target(&source, probe)
            .await
            .map_err(too_old("The current CA server"))?;
        let dns_names = if input.dns_names.is_empty() {
            ca.dns_names.clone()
        } else {
            input.dns_names
        };
        let mut m = CaMove {
            ca_id: id.into(),
            move_id: random_id("move")?,
            source: source.id().into(),
            target: target.id().into(),
            port: input.port,
            dns_names,
            phase: MovePhase::Copy,
            start: false,
            error: String::new(),
            started_by: user.into(),
            started_at: 0,
        };
        let begin = begin(&m, &ca.name);
        let reply = self
            .call_target(&target, begin)
            .await
            .map_err(too_old("The target"))?;
        (m.port, m.dns_names) = (reply.port, reply.dns_names);
        let row = m.clone();
        self.store
            .call(move |db| db.create_ca_move(&row))
            .await
            .map_err(store_err)?;
        Ok((m, MoveJob(guard)))
    }

    /// Registers an interrupted move to be continued.
    pub async fn resume_move(&self, id: &str) -> R<(CaMove, MoveJob)> {
        let guard = self.moving.enter(id)?;
        let m = self.ca_move(id).await?.ok_or_else(no_move)?;
        Ok((m, MoveJob(guard)))
    }

    /// Completes a recorded or interrupted move. On an error, it stops and can
    /// be continued or canceled.
    pub async fn run_move(&self, job: MoveJob) -> R<()> {
        let id = job.0.1.as_str();
        let Some(m) = self.ca_move(id).await? else {
            return Err(no_move());
        };
        let set_error = |text: String| {
            let id = id.to_string();
            self.store.call(move |db| db.set_ca_move_error(&id, &text))
        };
        set_error(String::new()).await.map_err(store_err)?;
        tracing::info!(ca = %id, from = %m.source, to = %m.target, phase = m.phase.as_str(), "move running");
        let res = self.move_steps(m).await;
        match &res {
            Ok(()) => {
                tracing::info!(ca = %id, "move completed");
                self.end_move(id).await?;
            }
            Err(e) => {
                tracing::error!(ca = %id, err = %e, "move interrupted");
                set_error(e.message.clone()).await.map_err(store_err)?;
            }
        }
        res
    }

    async fn move_steps(&self, mut m: CaMove) -> R<()> {
        let source = self.target(Some(&m.source))?;
        let target = self.target(Some(&m.target))?;
        if m.phase == MovePhase::Copy {
            m.start = self.move_copy(&m, &source, &target).await?;
            // Record first, then send: if the response gets lost, it is clear that
            // the CA may already be in operation on the target.
            self.move_phase(&mut m, MovePhase::Activate).await?;
        }
        if m.phase == MovePhase::Activate {
            let msg = MoveActivate {
                move_id: m.move_id.clone(),
                id: m.ca_id.clone(),
                start: m.start,
            };
            let view = match self.call_target(&target, msg).await {
                Err(e) if e.code == ErrorCode::NotFound => {
                    self.move_phase(&mut m, MovePhase::Copy).await?;
                    return Err(NodeError::invalid(
                        "The copy on the target is missing. It will be transferred again when you continue.",
                    ));
                }
                r => r?,
            };
            // Running polls of both servers are outdated from here on.
            for r in [&source, &target].into_iter().filter_map(Target::remote) {
                r.epoch.fetch_add(1, Ordering::SeqCst);
            }
            let node = target.remote().map(|r| r.id.clone());
            self.store
                .call(move |db| db.ca_moved(node.as_deref(), &view))
                .await
                .map_err(store_err)?;
            if target.remote().is_some()
                && let Err(e) = self.ssh_files(&m.ca_id).await
                && e.code != ErrorCode::SshDisabled
            {
                tracing::warn!(ca = %m.ca_id, err = %e, "fetch SSH files");
            }
        }
        let msg = MoveFinish {
            move_id: m.move_id.clone(),
            id: m.ca_id.clone(),
        };
        self.call_target(&source, msg).await?;
        if let Some(r) = source.remote() {
            r.epoch.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Locks the original and stores a locked copy on the target. Returns
    /// whether the CA was running before.
    async fn move_copy(&self, m: &CaMove, source: &Target, target: &Target) -> R<bool> {
        let (id, move_id) = (|| m.ca_id.clone(), || m.move_id.clone());
        let ca = self.call_target(source, GetCa { id: id() }).await?;
        let recipient = self
            .call_target(target, begin(m, &ca.name))
            .await?
            .recipient;
        let msg = MoveLock {
            move_id: move_id(),
            id: id(),
        };
        let start = self.call_target(source, msg).await?.was_running;
        let msg = MoveExport {
            move_id: move_id(),
            id: id(),
            recipient,
        };
        let copy = self.call_target(source, msg).await?;
        for offset in (0..copy.size).step_by(usize::try_from(MOVE_CHUNK).unwrap_or(1 << 20)) {
            let msg = MoveRead {
                move_id: move_id(),
                offset,
            };
            let data = self.call_target(source, msg).await?.data;
            let msg = MoveWrite {
                move_id: move_id(),
                offset,
                data,
            };
            self.call_target(target, msg).await?;
            let done = (offset + MOVE_CHUNK).min(copy.size) * 100 / copy.size;
            lock(&self.moving.0).insert(id(), u8::try_from(done).unwrap_or(100));
        }
        let msg = MoveCommit {
            move_id: move_id(),
            id: id(),
            size: copy.size,
            sha256: copy.sha256,
            secrets: copy.secrets,
            port: m.port,
            dns_names: m.dns_names.clone(),
        };
        self.call_target(target, msg).await?;
        Ok(start)
    }

    /// Cancels an interrupted move and unlocks the original.
    pub async fn abort_move(&self, id: &str) -> R<()> {
        let _guard = self.moving.enter(id)?;
        let Some(m) = self.ca_move(id).await? else {
            return self.unlock_unknown(id).await;
        };
        let active = || {
            NodeError::invalid(
                "The CA is already in operation on the target. The move can only be continued.",
            )
        };
        if m.phase == MovePhase::Cleanup {
            return Err(active());
        }
        let msg = MoveAbort {
            move_id: m.move_id.clone(),
            id: id.into(),
        };
        let target = self.target(Some(&m.target))?;
        match self.call_target(&target, msg).await {
            Ok(r) if r.activated => return Err(active()),
            Ok(_) => {}
            // Before activation, at most a locked copy is left on the target; the next
            // move there replaces it.
            Err(e) if m.phase == MovePhase::Copy => {
                tracing::warn!(ca = %id, err = %e, "copy on the target not discarded");
            }
            Err(e) => {
                return Err(NodeError::new(
                    e.code,
                    format!(
                        "The CA may already be in operation on the target. You can only cancel once this has been clarified. {}",
                        e.message
                    ),
                ));
            }
        }
        let msg = MoveUnlock {
            move_id: Some(m.move_id),
            id: id.into(),
        };
        let source = self.target(Some(&m.source))?;
        self.call_target(&source, msg).await?;
        self.end_move(id).await
    }

    /// Unlocks a locked CA whose move the manager does not know. This only
    /// works if it is verifiably not in operation anywhere else.
    async fn unlock_unknown(&self, id: &str) -> R<()> {
        let owner = self.target_of(id).await?;
        let ca = self.call_target(&owner, GetCa { id: id.into() }).await?;
        if ca.moving != Some(MoveRole::Out) {
            return Err(no_move());
        }
        let mut others = vec![Target::Local];
        others.extend(self.remotes().into_iter().map(Target::Remote));
        for t in others.iter().filter(|t| t.id() != owner.id()) {
            match self.call_target(t, GetCa { id: id.into() }).await {
                Ok(v) if v.moving.is_none() => {
                    return Err(NodeError::invalid(format!(
                        "The CA is already in operation on “{}”.",
                        self.node_name(t.id())
                    )));
                }
                Err(e) if e.code != ErrorCode::NotFound => return Err(e),
                _ => {}
            }
        }
        let msg = MoveUnlock {
            move_id: None,
            id: id.into(),
        };
        self.call_target(&owner, msg).await.map(|_| ())
    }

    /// A CA server with an unfinished move may only be removed if it is down.
    pub(super) async fn check_no_moves(&self, r: &Remote) -> R<()> {
        for Recorded {
            record: m,
            progress,
        } in self.moves().await?
        {
            if (m.source == r.id || m.target == r.id)
                && (progress.is_some() || r.probe(NodeInfoReq {}).await.is_ok())
            {
                return Err(NodeError::invalid(
                    "There is still an unfinished move on this CA server. Please continue or cancel it at the CA first.",
                ));
            }
        }
        Ok(())
    }
}

/// Is the server `node` responsible for this copy of a CA?
pub(super) fn responsible(node: &str, v: &CaView, moves: &[Recorded]) -> bool {
    v.moving != Some(MoveRole::In)
        && !moves
            .iter()
            .map(|m| &m.record)
            .any(|m| m.ca_id == v.id && m.source == node && m.phase == MovePhase::Cleanup)
}

fn begin(m: &CaMove, name: &str) -> MoveBegin {
    MoveBegin {
        move_id: m.move_id.clone(),
        id: m.ca_id.clone(),
        name: name.into(),
        port: m.port,
        dns_names: m.dns_names.clone(),
    }
}

fn no_move() -> NodeError {
    NodeError::invalid("There is no unfinished move for this CA.")
}
