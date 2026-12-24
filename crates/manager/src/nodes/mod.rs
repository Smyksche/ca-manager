//! CA servers: the local node and the paired remote ones.
//!
//! The CA server is always authoritative for its CAs. The manager only
//! remembers which CA is on which remote server and its last state, so that
//! it stays visible even during an outage.

mod client;
mod control_ca;
mod moves;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use ca_pki::SecretBox;
use ca_protocol::*;
use futures_util::future::{join, join_all};
use serde_json::{Value, json};

use crate::store::{NodeRow, RemoteCa, Store, StoreError};
use client::CallError;
use control_ca::ControlCa;

pub use client::parse_address;
pub use moves::{MoveInput, MoveJob};

/// ID of the local node in the API.
pub const LOCAL: &str = "local";
/// Interval of the regular polling of remote CA servers.
const POLL: Duration = Duration::from_secs(15);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

type R<T> = Result<T, NodeError>;

/// Operations that change something: if there is no response, their outcome is unknown.
const WRITES: &[&str] = &[
    CreateCa::OP,
    UpdateCa::OP,
    StartCa::OP,
    StopCa::OP,
    RestartCa::OP,
    ArchiveCa::OP,
    RestoreCa::OP,
    DeleteCa::OP,
    ApplyConfig::OP,
    IssueCert::OP,
    RevokeCert::OP,
    CreateProvisioner::OP,
    UpdateProvisioner::OP,
    DeleteProvisioner::OP,
    CreateWebhook::OP,
    UpdateWebhook::OP,
    DeleteWebhook::OP,
    SetPolicy::OP,
    DeletePolicy::OP,
    EnableSsh::OP,
    IssueSshCert::OP,
    RevokeSshCert::OP,
    RevokeSshPerson::OP,
    IssueSshOwn::OP,
    RevokeSshOwn::OP,
    MoveLock::OP,
    MoveCommit::OP,
    MoveActivate::OP,
    MoveAbort::OP,
    MoveUnlock::OP,
    MoveFinish::OP,
    ControlInstall::OP,
    Unpair::OP,
];

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn store_err(e: StoreError) -> NodeError {
    NodeError::internal(e.to_string())
}

fn unknown_node() -> NodeError {
    NodeError::new(ErrorCode::ItemNotFound, "CA server not found.")
}

/// Random ID: prefix plus 8 base32 characters.
pub fn random_id(prefix: &str) -> R<String> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let b: [u8; 5] = ca_pki::random_bytes().map_err(|e| NodeError::internal(e.to_string()))?;
    let bits = b.iter().fold(0u64, |acc, x| (acc << 8) | u64::from(*x));
    let id: String = (0..8)
        .rev()
        .map(|i| char::from(ALPHABET[usize::try_from((bits >> (i * 5)) & 31).unwrap_or(0)]))
        .collect();
    Ok(format!("{prefix}-{id}"))
}

fn check_name(name: &str) -> R<String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 64 {
        return Err(NodeError::invalid("The name must be 1–64 characters long."));
    }
    Ok(n.to_string())
}

fn name_error(e: StoreError) -> NodeError {
    match e {
        StoreError::Conflict => NodeError::invalid("A CA server with this name already exists."),
        StoreError::NotFound => unknown_node(),
        e => store_err(e),
    }
}

#[derive(Debug, Clone, Default)]
struct State {
    /// `None`: not polled yet.
    online: Option<bool>,
    error: Option<String>,
}

/// A remote CA server.
pub struct Remote {
    id: String,
    /// Name and address; can be changed.
    link: RwLock<(String, String)>,
    control: Result<Arc<ControlCa>, String>,
    state: Mutex<State>,
    /// Poll one at a time, so that no old state overwrites a new one.
    refresh: tokio::sync::Mutex<()>,
    /// Counts created and deleted CAs. If the value changes during a poll,
    /// its list is outdated.
    epoch: AtomicU64,
}

impl fmt::Debug for Remote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Remote({})", self.id)
    }
}

impl Remote {
    fn new(id: &str, name: &str, address: &str, control: Result<Arc<ControlCa>, String>) -> Self {
        Self {
            id: id.into(),
            link: RwLock::new((name.into(), address.into())),
            control,
            state: Mutex::default(),
            refresh: tokio::sync::Mutex::new(()),
            epoch: AtomicU64::new(0),
        }
    }

    fn link(&self) -> (String, String) {
        self.link
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn state(&self) -> State {
        lock(&self.state).clone()
    }

    fn online(&self) -> bool {
        self.state().online == Some(true)
    }

    fn set_state(&self, error: Option<String>) {
        let online = error.is_none();
        let old = std::mem::replace(
            &mut *lock(&self.state),
            State {
                online: Some(online),
                error: error.clone(),
            },
        );
        if old.online != Some(online) {
            let name = self.link().0;
            match error {
                None => tracing::info!(node = %name, "CA server reachable"),
                Some(err) => tracing::warn!(node = %name, %err, "CA server not reachable"),
            }
        }
    }

    fn unavailable(&self, name: &str, reason: String) -> NodeError {
        let e = NodeError::new(
            ErrorCode::Unavailable,
            format!("The CA server “{name}” is not reachable: {reason}"),
        );
        self.set_state(Some(reason));
        e
    }

    async fn raw(&self, op: &str, args: Value, timeout: Duration) -> R<Value> {
        let (name, address) = self.link();
        let tls = match &self.control {
            Ok(c) => c.client_config()?,
            Err(e) => return Err(self.unavailable(&name, e.clone())),
        };
        let req = CallRequest {
            op: op.into(),
            args,
        };
        client::post(
            &address,
            control_name(&self.id),
            tls,
            CALL_PATH,
            &req,
            timeout,
        )
        .await
        .map_err(|e| match e {
            CallError::Node(e) => e,
            CallError::Connect(e) => self.unavailable(&name, e),
            CallError::Trust(e) => self.unavailable(
                &name,
                format!("Mutual authentication failed ({e}). It may be paired with a different CA Manager."),
            ),
            CallError::Lost(e) if WRITES.contains(&op) => {
                tracing::warn!(node = %name, op, err = %e, "no response from CA server");
                NodeError::new(
                    ErrorCode::Unavailable,
                    format!("The CA server “{name}” did not respond. The outcome is unknown – please check the current state before you try again."),
                )
            }
            CallError::Lost(e) => self.unavailable(&name, e),
        })
    }

    async fn probe<C: Call>(&self, msg: C) -> R<C::Reply> {
        let args = serde_json::to_value(&msg).map_err(|e| NodeError::internal(e.to_string()))?;
        let reply = self.raw(C::OP, args, PROBE_TIMEOUT).await?;
        serde_json::from_value(reply)
            .map_err(|e| NodeError::internal(format!("read response of {}: {e}", C::OP)))
    }
}

impl Transport for Remote {
    fn call_raw(&self, op: &'static str, args: Value) -> BoxFuture<'_, R<Value>> {
        let timeout = Duration::from_secs(match op {
            Backup::OP | MoveExport::OP | MoveCommit::OP => 300,
            // Generating RSA keys takes a while on slow servers.
            CreateCa::OP | IssueCert::OP | IssueSshCert::OP => 180,
            _ => 60,
        });
        Box::pin(self.raw(op, args, timeout))
    }
}

/// Target of an operation.
#[derive(Clone)]
enum Target {
    Local,
    Remote(Arc<Remote>),
}

impl Target {
    fn id(&self) -> &str {
        match self {
            Self::Local => LOCAL,
            Self::Remote(r) => &r.id,
        }
    }

    fn remote(&self) -> Option<&Arc<Remote>> {
        match self {
            Self::Local => None,
            Self::Remote(r) => Some(r),
        }
    }
}

/// All CA servers.
pub struct Nodes {
    store: Store,
    sbox: Arc<SecretBox>,
    local: Arc<dyn Transport>,
    /// Control CA; `None` as long as nothing has ever been paired.
    control: tokio::sync::Mutex<Option<Result<Arc<ControlCa>, String>>>,
    remotes: RwLock<BTreeMap<String, Arc<Remote>>>,
    moving: Arc<moves::Running>,
}

impl fmt::Debug for Nodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Nodes")
    }
}

impl Nodes {
    /// Loads the pairings from the database.
    pub fn open(
        store: Store,
        local: Arc<dyn Transport>,
        sbox: Arc<SecretBox>,
    ) -> Result<Self, StoreError> {
        let (row, nodes) = store.with(|db| Ok((db.control_ca()?, db.list_nodes()?)))?;
        let control = row.map(|(cert, key)| {
            ControlCa::load(&sbox, &cert, &key).map(Arc::new).map_err(|e| {
                tracing::error!(
                    err = %e,
                    "The key of the control CA is not readable (wrong master key?). Remote CA servers cannot be controlled. If the master key is lost, use `ca-manager node reset` and pair them again."
                );
                "The control CA of the manager is not readable (wrong master key?).".to_string()
            })
        });
        let remotes = nodes
            .iter()
            .map(|n| {
                let c = control
                    .clone()
                    .unwrap_or_else(|| Err("The control CA is missing.".into()));
                let r = Remote::new(&n.id, &n.name, &n.address, c);
                (n.id.clone(), Arc::new(r))
            })
            .collect();
        Ok(Self {
            store,
            sbox,
            local,
            control: tokio::sync::Mutex::new(control),
            remotes: RwLock::new(remotes),
            moving: Arc::default(),
        })
    }

    fn remotes(&self) -> Vec<Arc<Remote>> {
        self.remotes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    fn remote(&self, id: &str) -> Option<Arc<Remote>> {
        self.remotes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    fn target(&self, node: Option<&str>) -> R<Target> {
        match node {
            None | Some("" | LOCAL) => Ok(Target::Local),
            Some(id) => self.remote(id).map(Target::Remote).ok_or_else(unknown_node),
        }
    }

    async fn snapshot(&self, id: &str) -> R<Option<(Arc<Remote>, CaView)>> {
        if self.remotes().is_empty() {
            return Ok(None);
        }
        let key = id.to_string();
        let row = self
            .store
            .call(move |db| db.remote_ca(&key))
            .await
            .map_err(store_err)?;
        Ok(row.and_then(|r| Some((self.remote(&r.node_id)?, r.view))))
    }

    async fn call_target<C: Call>(&self, target: &Target, msg: C) -> R<C::Reply> {
        match target {
            Target::Local => call(&*self.local, msg).await,
            Target::Remote(r) => call(&**r, msg).await,
        }
    }

    /// Runs an operation on the CA server of the CA `id`.
    pub async fn call<C: Call>(&self, id: &str, msg: C) -> R<C::Reply> {
        match self.snapshot(id).await? {
            Some((r, _)) => call(&*r, msg).await,
            None => call(&*self.local, msg).await,
        }
    }

    // ---- CAs -----------------------------------------------------------------

    /// All CAs of all servers. For unreachable ones, the last known state.
    pub async fn list_cas(&self, archived: bool) -> R<Vec<Value>> {
        self.refresh_reachable().await;
        let moves = self.moves().await?;
        let mut items: Vec<(String, Value)> = self
            .local_cas(archived, &moves)
            .await?
            .into_iter()
            .map(|v| (v.name.to_lowercase(), json!(v)))
            .collect();
        for RemoteCa { node_id, view } in self.remote_cas().await? {
            if view.archived_at.is_some() == archived
                && let Some(r) = self.remote(&node_id)
            {
                items.push((view.name.to_lowercase(), remote_view(&r, &view)));
            }
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(items
            .into_iter()
            .map(|(_, v)| self.with_move(v, &moves))
            .collect())
    }

    async fn remote_cas(&self) -> R<Vec<RemoteCa>> {
        if self.remotes().is_empty() {
            return Ok(Vec::new());
        }
        self.store
            .call(|db| db.remote_cas())
            .await
            .map_err(store_err)
    }

    /// A single CA; if its server is down, the last known state.
    pub async fn get_ca(&self, id: &str) -> R<Value> {
        let msg = GetCa { id: id.into() };
        let Some((r, last)) = self.snapshot(id).await? else {
            let v = call(&*self.local, msg).await?;
            return Ok(self.present(v).await);
        };
        match call(&*r, msg).await {
            Ok(v) => Ok(self.present(v).await),
            Err(e) if e.code == ErrorCode::Unavailable => {
                let moves: Vec<_> = self.ca_move(id).await?.into_iter().collect();
                Ok(self.with_move(remote_view(&r, &last), &moves))
            }
            Err(e) => Err(e),
        }
    }

    /// Prepares the response of a CA server for the web UI and, for remote
    /// servers, remembers the new state.
    pub async fn present(&self, view: CaView) -> Value {
        let moves: Vec<_> = self
            .ca_move(&view.id)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
        let Ok(Some((r, _))) = self.snapshot(&view.id).await else {
            return self.with_move(json!(view), &moves);
        };
        self.remember(&r, &view).await;
        if !r.online() {
            r.set_state(None);
        }
        self.with_move(remote_view(&r, &view), &moves)
    }

    async fn remember(&self, r: &Remote, view: &CaView) {
        let (node, view) = (r.id.clone(), view.clone());
        if let Err(e) = self
            .store
            .call(move |db| db.put_remote_ca(&node, &view))
            .await
        {
            tracing::error!(err = %e, "save state of a CA");
        }
    }

    /// Is the name already taken by an active CA on another server?
    /// (On the same server, the node checks this.)
    async fn name_taken_elsewhere(&self, name: &str, target: &Target) -> R<bool> {
        let remotes = self.remote_cas().await?;
        if remotes.is_empty() && matches!(target, Target::Local) {
            return Ok(false);
        }
        let name = name.trim();
        let own = match target {
            Target::Local => None,
            Target::Remote(r) => Some(r.id.as_str()),
        };
        let hit = remotes.iter().any(|c| {
            Some(c.node_id.as_str()) != own
                && c.view.archived_at.is_none()
                && c.view.name.eq_ignore_ascii_case(name)
        });
        if hit || own.is_none() {
            return Ok(hit);
        }
        let local = self.local_cas(false, &self.moves().await?).await?;
        Ok(local.iter().any(|c| c.name.eq_ignore_ascii_case(name)))
    }

    async fn check_ca_name(&self, name: &str, target: &Target) -> R<()> {
        if self.name_taken_elsewhere(name, target).await? {
            return Err(NodeError::invalid(
                "An active CA with this name already exists on another CA server.",
            ));
        }
        Ok(())
    }

    async fn target_of(&self, id: &str) -> R<Target> {
        Ok(match self.snapshot(id).await? {
            Some((r, _)) => Target::Remote(r),
            None => Target::Local,
        })
    }

    /// Suggestions for a new CA on the given server.
    pub async fn defaults(&self, node: Option<&str>) -> R<CaDefaults> {
        let target = self.target(node)?;
        let mut d = self.call_target(&target, Defaults {}).await?;
        if let Target::Remote(r) = &target {
            // The CA is reachable at the address of the control port as well.
            let host = client::address_host(&r.link().1).to_string();
            d.dns_names.retain(|n| *n != host);
            d.dns_names.insert(0, host);
        }
        Ok(d)
    }

    /// Creates a CA. Also returns the name of the remote server.
    pub async fn create_ca(
        &self,
        node: Option<&str>,
        msg: CreateCa,
    ) -> R<(CreateReply, Option<String>)> {
        let target = self.target(node)?;
        self.check_ca_name(&msg.input.name, &target).await?;
        let id = msg.id.clone();
        let reply = self.call_target(&target, msg).await?;
        let Target::Remote(r) = target else {
            return Ok((reply, None));
        };
        if reply.ca.id != id {
            return Err(NodeError::internal(
                "The CA server created the CA with a different ID.",
            ));
        }
        r.epoch.fetch_add(1, Ordering::SeqCst);
        self.remember(&r, &reply.ca).await;
        Ok((reply, Some(r.link().0)))
    }

    pub async fn update_ca(&self, msg: UpdateCa) -> R<CaView> {
        let target = self.target_of(&msg.id).await?;
        if let Some(name) = &msg.name {
            self.check_ca_name(name, &target).await?;
        }
        self.call_target(&target, msg).await
    }

    pub async fn restore_ca(&self, msg: RestoreCa) -> R<CaView> {
        let target = self.target_of(&msg.id).await?;
        let get = GetCa { id: msg.id.clone() };
        let ca = self.call_target(&target, get).await?;
        self.check_ca_name(&ca.name, &target).await?;
        self.call_target(&target, msg).await
    }

    pub async fn delete_ca(&self, msg: DeleteCa) -> R<()> {
        let id = msg.id.clone();
        let target = self.target_of(&id).await?;
        self.call_target(&target, msg).await?;
        if let Target::Remote(r) = target {
            r.epoch.fetch_add(1, Ordering::SeqCst);
            self.store
                .call(move |db| db.delete_remote_ca(&id))
                .await
                .map_err(store_err)?;
        }
        Ok(())
    }

    // ---- SSH -----------------------------------------------------------------

    /// Public SSH files of a CA. If its CA server is down, the last known
    /// state is used.
    pub async fn ssh_files(&self, id: &str) -> R<SshFiles> {
        let msg = GetSshFiles { id: id.into() };
        let Some((r, last)) = self.snapshot(id).await? else {
            return call(&*self.local, msg).await;
        };
        // Fetching needs no sign-in; an outage must not hold it up.
        let res = if r.state().online == Some(false) {
            Err(NodeError::new(
                ErrorCode::Unavailable,
                format!("The CA server “{}” is not reachable.", r.link().0),
            ))
        } else {
            r.probe(msg).await
        };
        let key = id.to_string();
        match res {
            Ok(files) => {
                let copy = files.clone();
                self.store
                    .call(move |db| db.put_remote_ssh_files(&key, &copy))
                    .await
                    .map_err(store_err)?;
                Ok(files)
            }
            Err(e) if e.code == ErrorCode::Unavailable && last.archived_at.is_none() => self
                .store
                .call(move |db| db.remote_ssh_files(&key))
                .await
                .map_err(store_err)?
                .ok_or(e),
            Err(e) => Err(e),
        }
    }

    /// Fetches the new state of the SSH files after a change.
    pub async fn remember_ssh_files(&self, id: &str) {
        if let Err(e) = self.ssh_files(id).await {
            tracing::warn!(ca = %id, err = %e, "fetch SSH files");
        }
    }

    // ---- Polling -------------------------------------------------------------

    /// Polls all servers that were not down last time. Those that are down are
    /// checked by [`Self::run`] in the background, so that they hold up nobody.
    async fn refresh_reachable(&self) {
        let list = self.remotes();
        let due = list.iter().filter(|r| r.state().online != Some(false));
        join_all(due.map(|r| self.refresh(r))).await;
    }

    async fn refresh(&self, r: &Arc<Remote>) {
        let _one = r.refresh.lock().await;
        let epoch = r.epoch.load(Ordering::SeqCst);
        match self.fetch(r).await {
            Ok((info, views)) => {
                if let Err(e) = self.apply(r, epoch, info, views).await {
                    // The server may have been removed in the meantime.
                    if self.remote(&r.id).is_some() {
                        tracing::error!(err = %e, "save state of a CA server");
                    }
                }
                r.set_state(None);
            }
            Err(e) if e.code == ErrorCode::Unavailable => {}
            Err(e) => r.set_state(Some(e.message)),
        }
    }

    async fn fetch(&self, r: &Remote) -> R<(NodeInfo, Vec<CaView>)> {
        let info = r.probe(NodeInfoReq {}).await?;
        check_protocol(info.protocol, &info.version)?;
        let (active, archived) = join(
            r.probe(ListCas { archived: false }),
            r.probe(ListCas { archived: true }),
        )
        .await;
        let mut views = active?;
        views.extend(archived?);
        Ok((info, views))
    }

    async fn apply(
        &self,
        r: &Arc<Remote>,
        epoch: u64,
        info: NodeInfo,
        mut views: Vec<CaView>,
    ) -> R<()> {
        // A remote server must not claim CAs that belong to others.
        let moves = self.moves().await?;
        let local = join(self.local_cas(false, &moves), self.local_cas(true, &moves)).await;
        let mut local_ids: Vec<String> = local.0?.into_iter().map(|c| c.id).collect();
        local_ids.extend(local.1?.into_iter().map(|c| c.id));
        views.retain(|v| moves::responsible(&r.id, v, &moves));
        views.retain(|v| {
            let ok = valid_ca_id(&v.id) && !local_ids.contains(&v.id);
            if !ok {
                tracing::warn!(node = %r.id, ca = %v.id, "ignored CA with foreign or invalid ID");
            }
            ok
        });
        let node = r.clone();
        let foreign = self
            .store
            .call(move |db| {
                db.node_seen(&node.id, &info.version, &info.hostname)?;
                // Compare only here: database access is exclusive, and creating or
                // deleting increments the counter before its own write.
                if node.epoch.load(Ordering::SeqCst) == epoch {
                    db.sync_remote_cas(&node.id, &views)
                } else {
                    Ok(Vec::new())
                }
            })
            .await
            .map_err(store_err)?;
        for ca in foreign {
            tracing::warn!(node = %r.id, %ca, "CA belongs to another CA server and is ignored");
        }
        Ok(())
    }

    /// Background task: check reachability, renew certificates.
    pub async fn run(&self) {
        let mut tick = tokio::time::interval(POLL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let list = self.remotes();
            join_all(list.iter().map(|r| self.refresh(r))).await;
            if let Err(e) = self.renew_due().await {
                tracing::error!(err = %e, "check control certificates");
            }
        }
    }

    async fn renew_due(&self) -> R<()> {
        if self.remotes().is_empty() {
            return Ok(());
        }
        let rows = self
            .store
            .call(|db| db.list_nodes())
            .await
            .map_err(store_err)?;
        let limit = (Timestamp::now().0 + control_ca::NODE_CERT_RENEW) * 1000;
        for n in rows.iter().filter(|n| n.cert_not_after < limit) {
            if self.remote(&n.id).is_some_and(|r| r.online())
                && let Err(e) = self.renew_cert(&n.id).await
            {
                tracing::error!(node = %n.name, err = %e, "renew control certificate");
            }
        }
        Ok(())
    }

    /// Renews key and certificate of the control port of a CA server.
    pub async fn renew_cert(&self, id: &str) -> R<()> {
        let r = self.remote(id).ok_or_else(unknown_node)?;
        let control = r
            .control
            .clone()
            .map_err(|e| NodeError::new(ErrorCode::Unavailable, e))?;
        let csr = call(&*r, ControlCsr {}).await?.csr;
        let (certificate, not_after) = control.issue_node_cert(&csr, id)?;
        call(&*r, ControlInstall { certificate }).await?;
        let key = id.to_string();
        self.store
            .call(move |db| db.set_node_cert(&key, not_after * 1000))
            .await
            .map_err(store_err)?;
        tracing::info!(node = %r.link().0, "control certificate renewed");
        Ok(())
    }

    // ---- Management ------------------------------------------------------------

    /// All CA servers, the local one first.
    pub async fn list(&self) -> R<Vec<Value>> {
        self.refresh_reachable().await;
        let info = call(&*self.local, NodeInfoReq {}).await?;
        let count = self.local_cas(false, &self.moves().await?).await?.len();
        let mut out = vec![json!({
            "id": LOCAL, "name": "Local", "local": true, "address": "", "online": true,
            "version": info.version, "hostname": info.hostname, "caCount": count,
        })];
        let cas = self.remote_cas().await?;
        let rows = self
            .store
            .call(|db| db.list_nodes())
            .await
            .map_err(store_err)?;
        out.extend(rows.iter().map(|n| self.node_dto(n, &cas)));
        Ok(out)
    }

    fn node_dto(&self, n: &NodeRow, cas: &[RemoteCa]) -> Value {
        let state = self.remote(&n.id).map(|r| r.state()).unwrap_or_default();
        let count = cas
            .iter()
            .filter(|c| c.node_id == n.id && c.view.archived_at.is_none())
            .count();
        json!({
            "id": n.id, "name": n.name, "local": false, "address": n.address,
            "online": state.online == Some(true), "lastError": state.error,
            "version": n.version, "hostname": n.hostname, "caCount": count,
            "lastSeenAt": n.last_seen_at.map(crate::clock::format_rfc3339),
            "certNotAfter": crate::clock::format_rfc3339(n.cert_not_after),
            "createdAt": crate::clock::format_rfc3339(n.created_at),
        })
    }

    pub async fn get(&self, id: &str) -> R<Value> {
        let row = self.row(id).await?;
        Ok(self.node_dto(&row, &self.remote_cas().await?))
    }

    pub async fn row(&self, id: &str) -> R<NodeRow> {
        let id = id.to_string();
        self.store
            .call(move |db| db.get_node(&id))
            .await
            .map_err(name_error)
    }

    /// Loads the control CA or creates it on first pairing.
    async fn control(&self) -> R<Arc<ControlCa>> {
        let mut slot = self.control.lock().await;
        match &*slot {
            Some(Ok(c)) => return Ok(c.clone()),
            Some(Err(e)) => return Err(NodeError::new(ErrorCode::Unavailable, e.clone())),
            None => {}
        }
        let (ca, cert, key) = ControlCa::generate(&self.sbox)?;
        self.store
            .call(move |db| db.create_control_ca(&cert, &key))
            .await
            .map_err(store_err)?;
        let ca = Arc::new(ca);
        *slot = Some(Ok(ca.clone()));
        Ok(ca)
    }

    /// Pairs a CA server and returns its ID.
    pub async fn pair(&self, name: &str, address: &str, code: &str) -> R<String> {
        let name = check_name(name)?;
        let address = parse_address(address)?;
        let code: PairingCode = code.parse()?;
        let wanted = name.to_lowercase();
        if self
            .remotes()
            .iter()
            .any(|r| r.link().0.to_lowercase() == wanted)
        {
            return Err(name_error(StoreError::Conflict));
        }
        let control = self.control().await?;
        let tls = client::pinned_config(code.fingerprint)?;
        let secret = ca_pki::hex(&code.secret);

        let begin = PairBegin {
            secret: secret.clone(),
        };
        let reply = pair_post(&address, tls.clone(), PAIR_BEGIN_PATH, &begin).await?;
        let reply: PairBeginReply = serde_json::from_value(reply)
            .map_err(|e| NodeError::internal(format!("read response of the CA server: {e}")))?;
        check_protocol(reply.protocol, &reply.version)?;

        let id = random_id("node")?;
        let (certificate, not_after) = control.issue_node_cert(&reply.csr, &id)?;
        let complete = PairComplete {
            secret,
            node_id: id.clone(),
            certificate,
            control_ca: control.cert_pem(),
        };
        pair_post(&address, tls, PAIR_COMPLETE_PATH, &complete).await?;

        // mTLS applies from now on; try it right away.
        let remote = Arc::new(Remote::new(&id, &name, &address, Ok(control)));
        let info = remote.probe(NodeInfoReq {}).await.map_err(|e| {
            NodeError::new(
                e.code,
                format!(
                    "{} Run `ca-node unpair` there before trying again.",
                    e.message
                ),
            )
        })?;
        let row = NodeRow {
            id: id.clone(),
            name,
            address,
            version: info.version,
            hostname: info.hostname,
            cert_not_after: not_after * 1000,
            last_seen_at: None,
            created_at: 0,
        };
        if let Err(e) = self.store.call(move |db| db.create_node(&row)).await {
            let _ = remote.probe(Unpair {}).await;
            return Err(name_error(e));
        }
        self.remotes
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), remote.clone());
        self.refresh(&remote).await;
        Ok(id)
    }

    /// Changes name and address of a CA server.
    pub async fn update(&self, id: &str, name: Option<&str>, address: Option<&str>) -> R<()> {
        let r = self.remote(id).ok_or_else(unknown_node)?;
        let (old_name, old_address) = r.link();
        let name = name.map_or(Ok(old_name), check_name)?;
        let address = address.map_or(Ok(old_address), parse_address)?;
        let (key, n, a) = (id.to_string(), name.clone(), address.clone());
        self.store
            .call(move |db| db.update_node(&key, &n, &a))
            .await
            .map_err(name_error)?;
        *r.link.write().unwrap_or_else(PoisonError::into_inner) = (name, address);
        self.refresh(&r).await;
        Ok(())
    }

    /// Removes a CA server. `false` if it was not reachable and the pairing
    /// still has to be removed there.
    pub async fn remove(&self, id: &str) -> R<bool> {
        let r = self.remote(id).ok_or_else(unknown_node)?;
        self.check_no_moves(&r).await?;
        let unpaired = r.probe(Unpair {}).await.is_ok();
        let key = id.to_string();
        self.store
            .call(move |db| db.delete_node(&key))
            .await
            .map_err(name_error)?;
        self.remotes
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        Ok(unpaired)
    }
}

fn check_protocol(protocol: u32, version: &str) -> R<()> {
    if protocol == PROTOCOL_VERSION {
        return Ok(());
    }
    Err(NodeError::invalid(format!(
        "The CA server (version {version}) speaks protocol {protocol}, CA Manager (version {}) speaks protocol {PROTOCOL_VERSION}. Please bring both to the same version.",
        crate::VERSION
    )))
}

async fn pair_post<Q: serde::Serialize>(
    address: &str,
    tls: Arc<rustls::ClientConfig>,
    path: &str,
    body: &Q,
) -> R<Value> {
    let name = control_name("pairing");
    client::post(address, name, tls, path, body, Duration::from_secs(20))
        .await
        .map_err(|e| {
            let msg = match e {
                CallError::Node(e) => return e,
                CallError::Trust(_) => {
                    return NodeError::invalid(format!(
                        "The pairing code does not match the CA server at {address}. Either the code is outdated or a different server responds at this address."
                    ));
                }
                CallError::Connect(e) => format!(
                    "No connection to {address}: {e}. Is `ca-node` running there, is the port open and the pairing code still valid?"
                ),
                CallError::Lost(e) => format!(
                    "The CA server at {address} did not confirm the pairing ({e}). If it already considers itself paired, run `ca-node unpair` and then `ca-node pair` there."
                ),
            };
            NodeError::new(ErrorCode::Unavailable, msg)
        })
}

/// JSON of a CA on a remote server.
fn remote_view(r: &Remote, view: &CaView) -> Value {
    let state = r.state();
    let online = state.online == Some(true);
    let mut v = json!(view);
    v["node"] = json!({ "id": r.id, "name": r.link().0, "online": online });
    if !online {
        v["status"] = json!({
            "state": "unreachable", "healthy": false, "restarts": 0,
            "lastError": state.error,
        });
        v["configPending"] = json!(false);
    }
    v
}
