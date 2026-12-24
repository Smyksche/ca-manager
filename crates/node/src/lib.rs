//! CA node: holds the keys, runs the CAs and answers the manager's
//! operations (see `ca-protocol`).
//!
//! All operations run in blocking threads (SQLite, cryptography); the
//! HTTPS endpoints of the CAs run as tasks on the Tokio runtime.

mod acme;
mod api;
mod backup;
mod ca;
mod certs;
mod config;
pub mod control;
mod create;
mod db;
mod export;
pub mod http;
mod log;
mod moves;
mod oidc;
mod policy;
mod provisioners;
mod server;
mod sign;
mod ssh;
mod tokens;
pub mod url;
mod webhooks;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use ca_pki::{SecretBox, TransferKey};
use ca_protocol::*;
use serde_json::Value;

use crate::ca::Ca;

pub use export::{export_keys, secrets_command};

/// Version of the program. Set via `CA_MANAGER_VERSION` in release builds.
pub const VERSION: &str = match option_env!("CA_MANAGER_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

pub(crate) type R<T> = Result<T, NodeError>;

pub(crate) fn invalid(msg: impl Into<String>) -> NodeError {
    NodeError::invalid(msg)
}

pub(crate) fn internal(msg: impl Into<String>) -> NodeError {
    NodeError::internal(msg)
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn now() -> i64 {
    Timestamp::now().0
}

/// Creates the data directory if necessary and loads (or generates) the node key.
pub(crate) fn open_dir(dir: &Path) -> R<SecretBox> {
    let pki = |e: ca_pki::Error| internal(e.to_string());
    std::fs::create_dir_all(dir).map_err(|e| internal(format!("{}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let path = dir.join("node.key");
    let key = match ca_pki::read_key_file(&path).map_err(pki)? {
        Some(k) => k,
        None => {
            tracing::info!(path = %path.display(), "New node key generated");
            ca_pki::create_key_file(&path).map_err(pki)?
        }
    };
    SecretBox::new(&key).map_err(pki)
}

/// Key types for CA keys.
pub const CA_KEY_TYPES: [&str; 4] = ["EC-P256", "EC-P384", "RSA-3072", "RSA-4096"];

/// Settings of the node.
#[derive(Debug, Clone)]
pub struct NodeOptions {
    /// Data directory (node key and CAs).
    pub dir: PathBuf,
    pub port_min: u16,
    pub port_max: u16,
    /// Address the CAs bind to; empty = all.
    pub bind_host: String,
    /// Hostname for default DNS names.
    pub hostname: String,
    pub version: String,
}

/// A CA node.
#[derive(Clone)]
pub struct Node {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Node({})", self.inner.opts.dir.display())
    }
}

pub(crate) struct Inner {
    /// Reference to itself for the HTTP endpoints of the CAs.
    me: Weak<Inner>,
    opts: NodeOptions,
    sbox: SecretBox,
    rt: tokio::runtime::Handle,
    cas: Mutex<BTreeMap<String, Arc<Ca>>>,
    /// Serializes creation and restoring (names and ports).
    create: Mutex<()>,
    /// Targets of the ACME checks; tests set their own ports.
    acme_net: OnceLock<acme::Net>,
    /// Expected moves to this node.
    incoming: Mutex<BTreeMap<String, Arc<TransferKey>>>,
}

impl Node {
    /// Opens the node, starts CAs with autostart and the maintenance.
    /// Must be called within a Tokio runtime.
    pub fn open(opts: NodeOptions) -> R<Self> {
        let sbox = open_dir(&opts.dir)?;
        // Leftovers of interrupted moves; they start over.
        let _ = std::fs::remove_dir_all(opts.dir.join(moves::DIR));
        let cas_dir = opts.dir.join("cas");
        std::fs::create_dir_all(&cas_dir)
            .map_err(|e| internal(format!("{}: {e}", cas_dir.display())))?;
        let mut cas = BTreeMap::new();
        let entries = std::fs::read_dir(&cas_dir).map_err(|e| internal(e.to_string()))?;
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.join("ca.db").is_file() {
                continue;
            }
            match Ca::load(dir.clone()) {
                Ok(ca) => {
                    cas.insert(ca.id.clone(), Arc::new(ca));
                }
                Err(e) => {
                    tracing::error!(dir = %dir.display(), err = %e, "CA cannot be loaded")
                }
            }
        }
        let inner = Arc::new_cyclic(|me| Inner {
            me: me.clone(),
            opts,
            sbox,
            rt: tokio::runtime::Handle::current(),
            cas: Mutex::new(cas),
            create: Mutex::new(()),
            acme_net: OnceLock::new(),
            incoming: Mutex::default(),
        });
        inner.spawn_background();
        Ok(Self { inner })
    }

    /// Stops all CAs (on exit).
    pub fn shutdown(&self) {
        for ca in self.inner.all() {
            ca.stop_now();
        }
    }
}

impl Transport for Node {
    fn call_raw(&self, op: &'static str, args: Value) -> BoxFuture<'_, Result<Value, NodeError>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || inner.dispatch(op, args))
                .await
                .map_err(|e| internal(format!("Operation {op} aborted: {e}")))?
        })
    }
}

impl Inner {
    fn dispatch(self: &Arc<Self>, op: &str, args: Value) -> R<Value> {
        macro_rules! route {
            ($($ty:ty => $f:ident),* $(,)?) => {
                $(if op == <$ty as Call>::OP {
                    let req: $ty = serde_json::from_value(args)
                        .map_err(|e| invalid(format!("Invalid request: {e}")))?;
                    let reply: <$ty as Call>::Reply = self.$f(req)?;
                    return serde_json::to_value(reply).map_err(|e| internal(e.to_string()));
                })*
            };
        }
        route! {
            NodeInfoReq => info,
            Defaults => defaults,
            ListCas => list,
            GetCa => get,
            CreateCa => create_ca,
            UpdateCa => update,
            StartCa => start,
            StopCa => stop,
            RestartCa => restart,
            ArchiveCa => archive,
            RestoreCa => restore,
            DeleteCa => delete,
            GetLogs => logs,
            GetCaCert => ca_cert,
            GetConfig => config,
            GetConfigHistory => config_history,
            ValidateConfig => config_validate,
            ApplyConfig => config_apply,
            ListCerts => list_certs,
            GetCert => get_cert,
            IssueCert => issue,
            RevokeCert => revoke,
            GetCrl => crl,
            Backup => backup,
            ListProvisioners => provisioners,
            CreateProvisioner => create_provisioner,
            UpdateProvisioner => update_provisioner,
            DeleteProvisioner => delete_provisioner,
            CreateWebhook => create_webhook,
            UpdateWebhook => update_webhook,
            DeleteWebhook => delete_webhook,
            GetPolicy => policy,
            SetPolicy => set_policy,
            DeletePolicy => delete_policy,
            GetSsh => ssh_info,
            EnableSsh => enable_ssh,
            GetSshFiles => ssh_files,
            ListSshCerts => list_ssh_certs,
            GetSshCert => get_ssh_cert,
            IssueSshCert => issue_ssh,
            RevokeSshCert => revoke_ssh,
            RevokeSshPerson => revoke_ssh_person,
            GetSshOwn => ssh_own,
            IssueSshOwn => issue_ssh_own,
            RevokeSshOwn => revoke_ssh_own,
            MoveBegin => move_begin,
            MoveLock => move_lock,
            MoveExport => move_export,
            MoveRead => move_read,
            MoveWrite => move_write,
            MoveCommit => move_commit,
            MoveActivate => move_activate,
            MoveAbort => move_abort,
            MoveUnlock => move_unlock,
            MoveFinish => move_finish,
        }
        Err(NodeError::new(
            ErrorCode::UnknownOp,
            format!("Unknown operation “{op}”."),
        ))
    }

    pub(crate) fn all(&self) -> Vec<Arc<Ca>> {
        lock(&self.cas).values().cloned().collect()
    }

    pub(crate) fn ca(&self, id: &str) -> R<Arc<Ca>> {
        lock(&self.cas)
            .get(id)
            .cloned()
            .ok_or_else(NodeError::not_found)
    }

    /// Like [`Self::ca`], but not an archived CA.
    pub(crate) fn editable_ca(&self, id: &str) -> R<Arc<Ca>> {
        let ca = self.ca(id)?;
        if ca.archived() {
            return Err(NodeError::new(ErrorCode::Archived, "The CA is archived."));
        }
        Ok(ca)
    }

    fn info(&self, _: NodeInfoReq) -> R<NodeInfo> {
        Ok(NodeInfo {
            protocol: PROTOCOL_VERSION,
            version: self.opts.version.clone(),
            hostname: self.opts.hostname.clone(),
        })
    }

    /// Ports of active CAs, except `except`.
    pub(crate) fn used_ports(&self, except: Option<&str>) -> Vec<u16> {
        self.all()
            .iter()
            .filter(|c| Some(c.id.as_str()) != except && !c.archived())
            .filter_map(|c| c.port())
            .collect()
    }

    pub(crate) fn free_port(&self) -> R<u16> {
        let used = self.used_ports(None);
        (self.opts.port_min..=self.opts.port_max)
            .find(|p| !used.contains(p) && server::port_free(&self.opts.bind_host, *p))
            .ok_or_else(|| {
                invalid(format!(
                    "There is no free port left in the port range {}–{}.",
                    self.opts.port_min, self.opts.port_max
                ))
            })
    }

    fn defaults(&self, _: Defaults) -> R<CaDefaults> {
        let mut dns = vec!["localhost".to_string()];
        let host = self.opts.hostname.to_ascii_lowercase();
        if !host.is_empty() && host != "localhost" {
            dns.insert(0, host);
        }
        Ok(CaDefaults {
            port: self.free_port().unwrap_or(0),
            dns_names: dns,
            port_min: self.opts.port_min,
            port_max: self.opts.port_max,
            key_types: CA_KEY_TYPES.iter().map(ToString::to_string).collect(),
        })
    }

    fn list(&self, req: ListCas) -> R<Vec<CaView>> {
        let mut out: Vec<CaView> = self
            .all()
            .iter()
            .filter(|c| c.archived() == req.archived)
            .map(|c| c.view(false))
            .collect();
        out.sort_by_key(|a| a.name.to_lowercase());
        Ok(out)
    }

    fn get(&self, req: GetCa) -> R<CaView> {
        Ok(self.ca(&req.id)?.view(true))
    }

    /// Maintenance: renew TLS certificates, regenerate CRLs; autostart.
    fn spawn_background(self: &Arc<Self>) {
        for ca in self.all() {
            if ca.autostart() && !ca.archived() && ca.move_role().is_none() {
                let inner = self.clone();
                self.rt.spawn_blocking(move || {
                    if let Err(e) = inner.start_ca(&ca) {
                        tracing::error!(ca = %ca.id, err = %e, "Autostart failed");
                    }
                });
            }
        }
        let weak = Arc::downgrade(self);
        self.rt.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let Some(inner) = weak.upgrade() else { return };
                let _ = tokio::task::spawn_blocking(move || {
                    for ca in inner.all() {
                        ca.maintain(&inner);
                    }
                })
                .await;
            }
        });
    }
}

#[cfg(test)]
mod control_tests;
#[cfg(test)]
mod step_tests;
#[cfg(test)]
mod tests;
