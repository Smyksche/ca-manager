//! A CA: state, lifecycle and configuration.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use ca_pki::{CaSigner, KeyPair, ParsedCert};
use ca_protocol::*;
use rusqlite::Connection;
use tokio::task::JoinSet;

use crate::acme::{self, Acme};
use crate::api::Handle;
use crate::config::{self, CaConfig};
use crate::db::{self, Meta, Move, SshKeys};
use crate::log::LogRing;
use crate::policy::Policy;
use crate::provisioners::{Kind, Provisioner};
use crate::server::{self, Listener, Public, TLS_LIFETIME};
use crate::ssh::{self, SshCa};
use crate::{Inner, R, http, internal, invalid, lock, now, oidc};

/// Cached metadata and configuration.
#[derive(Debug, Clone)]
struct Cache {
    meta: Meta,
    root: ParsedCert,
    intermediate: ParsedCert,
    root_key_stored: bool,
    raw: String,
    config: Result<CaConfig, String>,
}

/// A running CA.
pub(crate) struct Running {
    started_at: i64,
    port: u16,
    dns: Vec<String>,
    tls_min: String,
    listener: Listener,
    pub signer: Arc<CaSigner>,
    ssh: Option<Arc<SshCa>>,
    tls_renew_at: i64,
    /// Running ACME checks; they end with the CA.
    pub checks: JoinSet<()>,
}

pub(crate) struct Ca {
    pub id: String,
    pub dir: PathBuf,
    db: Mutex<Connection>,
    /// Serializes start, stop and changes.
    pub op: Mutex<()>,
    cache: Mutex<Cache>,
    pub run: Mutex<Option<Running>>,
    last_error: Mutex<Option<String>>,
    pub log: Arc<LogRing>,
    pub public: Arc<RwLock<Public>>,
    provisioners: Mutex<Arc<Vec<Provisioner>>>,
    policy: Mutex<Arc<Policy>>,
    http: OnceLock<http::Client>,
    pub oidc: Mutex<oidc::Cache>,
    /// Serializes requests to identity providers.
    pub oidc_fetch: Mutex<()>,
    pub acme: Acme,
    moving: Mutex<Option<Move>>,
}

/// Address of the CA under its first name.
pub(crate) fn public_url(dns: &[String], port: u16) -> String {
    let host = dns.first().map_or("localhost", String::as_str);
    if host.contains(':') {
        format!("https://[{host}]:{port}")
    } else {
        format!("https://{host}:{port}")
    }
}

pub(crate) fn key_aad(id: &str, purpose: &str) -> Vec<u8> {
    format!("ca:{id}:key:{purpose}").into_bytes()
}

fn parse_cert(der: &[u8]) -> R<ParsedCert> {
    ParsedCert::from_der(der).map_err(|e| internal(e.to_string()))
}

fn cert_info(c: &ParsedCert) -> CertInfo {
    let i = c.info();
    CertInfo {
        subject: i.subject,
        issuer: i.issuer,
        serial: i.serial_hex,
        not_before: Timestamp(i.not_before),
        not_after: Timestamp(i.not_after),
        fingerprint: i.fingerprint,
        key_algorithm: i.key_algorithm,
        signature_algorithm: i.signature_algorithm,
    }
}

/// Timestamp for history entries: `20060102T150405.000Z`.
pub(crate) fn history_id() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let ts = Timestamp(i64::try_from(d.as_secs()).unwrap_or(0))
        .to_string()
        .replace(['-', ':'], "");
    format!("{}.{:03}Z", ts.trim_end_matches('Z'), d.subsec_millis())
}

impl Ca {
    pub fn load(dir: PathBuf) -> R<Self> {
        let conn = db::open(&dir.join("ca.db"))?;
        let meta = db::load_meta(&conn)?;
        let raw = db::get_config(&conn)?;
        let root_key_stored = db::get_key(&conn, "root")?.is_some();
        let cache = Cache {
            root: parse_cert(&meta.root_cert)?,
            intermediate: parse_cert(&meta.intermediate_cert)?,
            config: CaConfig::parse(&raw).map_err(|e| e.message),
            meta,
            raw,
            root_key_stored,
        };
        let crl = db::get_crl(&conn)?.map(|c| c.der);
        let provisioners = Self::load_provisioners(&conn)?;
        let policy = Self::load_policy(&conn)?;
        let moving = db::get_move(&conn)?;
        if moving.as_ref().is_some_and(|m| m.role.is_some()) {
            db::set_locked(&conn, true)?;
        }
        let log = Arc::new(LogRing::default());
        log.set_json(cache.config.as_ref().is_ok_and(|c| c.log_format == "json"));
        Ok(Self {
            id: cache.meta.id.clone(),
            dir,
            db: Mutex::new(conn),
            op: Mutex::new(()),
            public: Arc::new(RwLock::new(Public {
                root: cache.meta.root_cert.clone(),
                intermediate: cache.meta.intermediate_cert.clone(),
                crl,
            })),
            cache: Mutex::new(cache),
            run: Mutex::new(None),
            last_error: Mutex::new(None),
            log,
            provisioners: Mutex::new(Arc::new(provisioners)),
            policy: Mutex::new(Arc::new(policy)),
            http: OnceLock::new(),
            oidc: Mutex::default(),
            oidc_fetch: Mutex::default(),
            acme: Acme::default(),
            moving: Mutex::new(moving),
        })
    }

    pub fn provisioners(&self) -> Arc<Vec<Provisioner>> {
        lock(&self.provisioners).clone()
    }

    pub fn set_provisioners(&self, list: Arc<Vec<Provisioner>>) {
        *lock(&self.provisioners) = list;
    }

    pub fn policy(&self) -> Arc<Policy> {
        lock(&self.policy).clone()
    }

    pub fn set_policy(&self, p: Policy) {
        *lock(&self.policy) = Arc::new(p);
    }

    /// Client for outgoing calls; created on first use.
    pub fn http(&self) -> R<&http::Client> {
        if let Some(c) = self.http.get() {
            return Ok(c);
        }
        // Also trusts its own root (for services with certificates from this CA).
        let c = http::Client::new(http::tls_config(&[self.root()])?);
        Ok(self.http.get_or_init(|| c))
    }

    /// Discards the keys of a changed identity provider.
    pub fn forget_oidc(&self, provisioner: &str) {
        lock(&self.oidc).remove(provisioner);
    }

    pub fn with_db<T>(&self, f: impl FnOnce(&Connection) -> R<T>) -> R<T> {
        f(&lock(&self.db))
    }

    pub fn meta(&self) -> Meta {
        lock(&self.cache).meta.clone()
    }

    pub fn name(&self) -> String {
        lock(&self.cache).meta.name.clone()
    }

    pub fn archived(&self) -> bool {
        lock(&self.cache).meta.archived_at.is_some()
    }

    pub fn move_state(&self) -> Option<Move> {
        lock(&self.moving).clone()
    }

    /// Locked for a move?
    pub fn move_role(&self) -> Option<MoveRole> {
        lock(&self.moving).as_ref().and_then(|m| m.role)
    }

    pub fn set_move(&self, m: Option<Move>) -> R<()> {
        self.with_db(|c| db::set_move(c, m.as_ref()))?;
        *lock(&self.moving) = m;
        Ok(())
    }

    pub fn autostart(&self) -> bool {
        lock(&self.cache).meta.autostart
    }

    pub fn port(&self) -> Option<u16> {
        lock(&self.cache).config.as_ref().ok().map(|c| c.port)
    }

    pub fn running(&self) -> bool {
        lock(&self.run).is_some()
    }

    pub fn intermediate(&self) -> ParsedCert {
        lock(&self.cache).intermediate.clone()
    }

    pub fn root(&self) -> ParsedCert {
        lock(&self.cache).root.clone()
    }

    pub fn raw_config(&self) -> String {
        lock(&self.cache).raw.clone()
    }

    /// Valid configuration, or an error meant for users.
    pub fn config(&self) -> R<CaConfig> {
        lock(&self.cache)
            .config
            .clone()
            .map_err(|e| invalid(format!("The configuration of the CA is invalid: {e}")))
    }

    fn set_meta(&self, meta: Meta) -> R<()> {
        self.with_db(|c| db::update_meta(c, &meta))?;
        lock(&self.cache).meta = meta;
        Ok(())
    }

    fn set_config(&self, raw: &str, cfg: CaConfig) -> R<()> {
        let hid = history_id();
        self.with_db(|c| db::set_config(c, raw, Some((&hid, now()))))?;
        self.log.set_json(cfg.log_format == "json");
        let mut cache = lock(&self.cache);
        cache.raw = raw.to_string();
        cache.config = Ok(cfg);
        Ok(())
    }

    /// The signer of a running CA.
    pub fn signer(&self) -> R<Arc<CaSigner>> {
        if self.archived() {
            return Err(NodeError::new(ErrorCode::Archived, "The CA is archived."));
        }
        if self.move_role().is_some() {
            return Err(db::moving());
        }
        lock(&self.run)
            .as_ref()
            .map(|r| r.signer.clone())
            .ok_or_else(|| {
                NodeError::new(
                    ErrorCode::NotRunning,
                    "The CA must be running to use this feature.",
                )
            })
    }

    /// The SSH CA of a running CA.
    pub fn ssh_signer(&self) -> R<Arc<SshCa>> {
        if self.meta().ssh.is_none() {
            return Err(ssh::disabled());
        }
        self.signer()?;
        lock(&self.run)
            .as_ref()
            .and_then(|r| r.ssh.clone())
            .ok_or_else(ssh::disabled)
    }

    /// Adds newly generated SSH keys to the metadata.
    pub fn ssh_enabled(&self, keys: SshKeys) {
        lock(&self.cache).meta.ssh = Some(keys);
    }

    pub fn load_signer(&self, inner: &Inner) -> R<CaSigner> {
        let sealed = self
            .with_db(|c| db::get_key(c, "intermediate"))?
            .ok_or_else(|| internal("The intermediate key is missing from the database."))?;
        let der = inner
            .sbox
            .open(&sealed, &key_aad(&self.id, "intermediate"))
            .map_err(|e| internal(format!("Decrypting the intermediate key: {e}")))?;
        let key = KeyPair::from_pkcs8(&der).map_err(|e| internal(e.to_string()))?;
        CaSigner::new(self.intermediate(), key).map_err(|e| internal(e.to_string()))
    }

    fn status(&self) -> CaStatus {
        let run = lock(&self.run);
        let last_error = lock(&self.last_error).clone();
        match run.as_ref() {
            Some(r) => CaStatus {
                state: CaState::Running,
                started_at: Some(Timestamp(r.started_at)),
                healthy: true,
                last_error: None,
                restarts: 0,
            },
            None => CaStatus {
                state: if last_error.is_some() && !self.archived() {
                    CaState::Failed
                } else {
                    CaState::Stopped
                },
                started_at: None,
                healthy: false,
                last_error,
                restarts: 0,
            },
        }
    }

    /// The running instance uses a port, DNS names or TLS version that are no longer configured.
    fn pending_restart(&self) -> bool {
        let cfg = lock(&self.cache).config.clone();
        let run = lock(&self.run);
        match (run.as_ref(), cfg) {
            (Some(r), Ok(c)) => {
                r.port != c.port || r.dns != c.dns_names || r.tls_min != c.tls.min_version
            }
            _ => false,
        }
    }

    pub fn view(&self, with_certs: bool) -> CaView {
        let cache = lock(&self.cache).clone();
        let (port, dns) = cache
            .config
            .as_ref()
            .map_or((0, Vec::new()), |c| (c.port, c.dns_names.clone()));
        let m = &cache.meta;
        CaView {
            id: m.id.clone(),
            name: m.name.clone(),
            description: m.description.clone(),
            url: public_url(&dns, port),
            port,
            dns_names: dns,
            key_type: m.key_type.clone(),
            root_mode: m.root_mode.clone(),
            root_key_stored: cache.root_key_stored,
            root_fingerprint: ca_pki::hex(&ca_pki::sha256(cache.root.der())),
            root_not_after: Timestamp(cache.root.not_after()),
            intermediate_not_after: Timestamp(cache.intermediate.not_after()),
            acme_enabled: self
                .provisioners()
                .iter()
                .any(|p| p.kind == Kind::Acme && p.name == "acme"),
            autostart: m.autostart,
            provisioner_name: String::new(),
            created_at: Timestamp(m.created_at),
            created_by: m.created_by.clone(),
            archived_at: m.archived_at.map(Timestamp),
            status: self.status(),
            config_pending: self.pending_restart(),
            moving: self.move_role(),
            root: with_certs.then(|| cert_info(&cache.root)),
            intermediate: with_certs.then(|| cert_info(&cache.intermediate)),
        }
    }

    /// Stops without the lock (when the program exits).
    pub fn stop_now(&self) {
        lock(&self.run).take();
    }

    /// Regular maintenance of a running CA.
    pub fn maintain(&self, inner: &Inner) {
        let _op = lock(&self.op);
        let t = now();
        let renew = {
            let run = lock(&self.run);
            match run.as_ref() {
                Some(r) if t >= r.tls_renew_at => Some((r.signer.clone(), r.dns.clone())),
                Some(_) => None,
                None => return,
            }
        };
        if let Some((signer, dns)) = renew {
            match server::tls_cert(&signer, &dns, t) {
                Ok((key, not_after)) => {
                    if let Some(r) = lock(&self.run).as_mut() {
                        r.listener.resolver.set(key);
                        r.tls_renew_at = renew_at(t, not_after);
                    }
                    self.log.info("TLS certificate renewed", &[]);
                }
                Err(e) => self.log.error(
                    "Renewing the TLS certificate failed",
                    &[("err", &e.message)],
                ),
            }
        }
        if let Err(e) = self.with_db(|c| {
            db::purge_tokens(c, t)?;
            acme::store::purge(c, t)
        }) {
            self.log.error("Cleanup failed", &[("err", &e.message)]);
        }
        if let Err(e) = crate::certs::refresh_crl(self, inner, false) {
            self.log
                .error("Generating the CRL failed", &[("err", &e.message)]);
        }
    }
}

fn renew_at(now: i64, not_after: i64) -> i64 {
    now + (not_after - now) * 2 / 3
}

fn action_failed(msg: impl Into<String>) -> NodeError {
    NodeError::new(ErrorCode::ActionFailed, msg)
}

impl Inner {
    /// Starts a CA (the `op` lock must be held).
    pub(crate) fn start_locked(&self, ca: &Ca) -> R<()> {
        if ca.archived() {
            return Err(NodeError::new(ErrorCode::Archived, "The CA is archived."));
        }
        if ca.move_role().is_some() {
            return Err(db::moving());
        }
        if ca.running() {
            return Ok(());
        }
        let res = self.try_start(ca);
        match &res {
            Ok(port) => {
                *lock(&ca.last_error) = None;
                ca.log.info("CA started", &[("port", &port.to_string())]);
            }
            Err(e) => {
                *lock(&ca.last_error) = Some(e.message.clone());
                ca.log.error("Start failed", &[("err", &e.message)]);
            }
        }
        res.map(|_| ())
    }

    fn try_start(&self, ca: &Ca) -> R<u16> {
        let cfg = ca.config().map_err(|e| action_failed(e.message))?;
        let signer = Arc::new(ca.load_signer(self)?);
        let ssh = match ca.meta().ssh {
            Some(_) => Some(Arc::new(SshCa::load(ca, &self.sbox)?)),
            None => None,
        };
        let t = now();
        let (key, not_after) = server::tls_cert(&signer, &cfg.dns_names, t)?;
        let listener = server::spawn(
            &self.rt,
            &self.opts.bind_host,
            cfg.port,
            cfg.tls.min_version == "1.3",
            key,
            server::HttpState {
                public: ca.public.clone(),
                log: ca.log.clone(),
                ca: Handle {
                    inner: self.me.clone(),
                    id: ca.id.clone(),
                },
            },
        )
        .map_err(action_failed)?;
        let mut checks = JoinSet::new();
        if let Err(e) = self.resume_checks(ca, &mut checks) {
            ca.log
                .error("Resuming the ACME checks failed", &[("err", &e.message)]);
        }
        *lock(&ca.run) = Some(Running {
            started_at: t,
            port: cfg.port,
            dns: cfg.dns_names.clone(),
            tls_min: cfg.tls.min_version.clone(),
            listener,
            signer,
            ssh,
            tls_renew_at: renew_at(t, not_after.min(t + TLS_LIFETIME)),
            checks,
        });
        if let Err(e) = crate::certs::refresh_crl(ca, self, false) {
            ca.log
                .error("Generating the CRL failed", &[("err", &e.message)]);
        }
        Ok(cfg.port)
    }

    pub(crate) fn stop_locked(ca: &Ca) {
        let running = lock(&ca.run).take();
        if let Some(r) = running {
            r.listener.close();
            ca.log.info("CA stopped", &[]);
        }
    }

    pub(crate) fn start_ca(&self, ca: &Ca) -> R<()> {
        let _op = lock(&ca.op);
        self.start_locked(ca)
    }

    pub(crate) fn start(&self, req: StartCa) -> R<CaView> {
        let ca = self.ca(&req.id)?;
        self.start_ca(&ca)?;
        Ok(ca.view(true))
    }

    pub(crate) fn stop(&self, req: StopCa) -> R<CaView> {
        let ca = self.ca(&req.id)?;
        let _op = lock(&ca.op);
        Self::stop_locked(&ca);
        Ok(ca.view(true))
    }

    pub(crate) fn restart(&self, req: RestartCa) -> R<CaView> {
        let ca = self.ca(&req.id)?;
        let _op = lock(&ca.op);
        if ca.archived() {
            return Err(NodeError::new(ErrorCode::Archived, "The CA is archived."));
        }
        if ca.move_role().is_some() {
            return Err(db::moving());
        }
        Self::stop_locked(&ca);
        self.start_locked(&ca)?;
        Ok(ca.view(true))
    }

    /// The name is already taken among the active CAs (except `except`).
    pub(crate) fn name_taken(&self, name: &str, except: Option<&str>) -> bool {
        self.all().iter().any(|c| {
            Some(c.id.as_str()) != except && !c.archived() && c.name().eq_ignore_ascii_case(name)
        })
    }

    pub(crate) fn update(&self, req: UpdateCa) -> R<CaView> {
        let ca = self.ca(&req.id)?;
        let _op = lock(&ca.op);
        let _create = lock(&self.create);
        let mut meta = ca.meta();
        if let Some(name) = &req.name {
            let n = name.trim();
            if n.is_empty() || n.chars().count() > 64 {
                return Err(invalid("The name must be 1–64 characters long."));
            }
            if meta.archived_at.is_none() && self.name_taken(n, Some(&ca.id)) {
                return Err(invalid("There is already an active CA with this name."));
            }
            meta.name = n.to_string();
        }
        if let Some(d) = &req.description {
            if d.chars().count() > 500 {
                return Err(invalid(
                    "The description must not be longer than 500 characters.",
                ));
            }
            meta.description = d.trim().to_string();
        }
        if let Some(a) = req.autostart {
            meta.autostart = a;
        }
        ca.set_meta(meta)?;
        Ok(ca.view(true))
    }

    pub(crate) fn archive(&self, req: ArchiveCa) -> R<CaView> {
        let ca = self.ca(&req.id)?;
        let _op = lock(&ca.op);
        let mut meta = ca.meta();
        if meta.archived_at.is_some() {
            return Err(NodeError::new(ErrorCode::Archived, "The CA is archived."));
        }
        Self::stop_locked(&ca);
        *lock(&ca.last_error) = None;
        meta.archived_at = Some(now());
        ca.set_meta(meta)?;
        ca.log.info("CA archived", &[]);
        Ok(ca.view(true))
    }

    pub(crate) fn restore(&self, req: RestoreCa) -> R<CaView> {
        let ca = self.ca(&req.id)?;
        let _op = lock(&ca.op);
        let _create = lock(&self.create);
        let mut meta = ca.meta();
        if meta.archived_at.is_none() {
            return Err(invalid("The CA is not archived."));
        }
        let port = ca.port().unwrap_or(0);
        if self.name_taken(&meta.name, Some(&ca.id))
            || self.used_ports(Some(&ca.id)).contains(&port)
        {
            return Err(invalid(format!(
                "The name or port ({port}) is now used by another active CA."
            )));
        }
        meta.archived_at = None;
        ca.set_meta(meta)?;
        ca.log.info("CA restored", &[]);
        Ok(ca.view(true))
    }

    pub(crate) fn delete(&self, req: DeleteCa) -> R<()> {
        let ca = self.ca(&req.id)?;
        let _op = lock(&ca.op);
        if !ca.archived() {
            return Err(NodeError::new(
                ErrorCode::NotArchived,
                "Only archived CAs can be deleted permanently.",
            ));
        }
        self.remove_ca(&ca)
    }

    pub(crate) fn remove_ca(&self, ca: &Ca) -> R<()> {
        lock(&self.cas).remove(&ca.id);
        std::fs::remove_dir_all(&ca.dir)
            .map_err(|e| internal(format!("Deleting the CA directory: {e}")))?;
        tracing::info!(ca = %ca.id, "CA deleted");
        Ok(())
    }

    pub(crate) fn logs(&self, req: GetLogs) -> R<Vec<String>> {
        let n = if req.lines == 0 || req.lines > 5000 {
            500
        } else {
            req.lines
        };
        Ok(self.ca(&req.id)?.log.tail(n))
    }

    pub(crate) fn ca_cert(&self, req: GetCaCert) -> R<String> {
        let ca = self.ca(&req.id)?;
        let (root, int) = (ca.root().to_pem(), ca.intermediate().to_pem());
        match req.which.as_str() {
            "root" => Ok(root),
            "intermediate" => Ok(int),
            "chain" => Ok(int + &root),
            _ => Err(NodeError::not_found()),
        }
    }

    // ---- Configuration ---------------------------------------------------------

    pub(crate) fn config(&self, req: GetConfig) -> R<ConfigView> {
        let ca = self.ca(&req.id)?;
        let raw = ca.raw_config();
        let parsed = CaConfig::parse(&raw);
        let history = ca
            .with_db(db::config_history)?
            .into_iter()
            .map(|(id, raw, created_at)| HistoryEntry {
                id,
                created_at: Timestamp(created_at),
                size: raw.len(),
                version: config::version(&raw),
            })
            .collect();
        Ok(ConfigView {
            version: config::version(&raw),
            settings: parsed.as_ref().ok().map(CaConfig::settings),
            parse_error: parsed.err().map(|e| e.message),
            pending_restart: ca.pending_restart(),
            history,
            raw,
        })
    }

    pub(crate) fn config_history(&self, req: GetConfigHistory) -> R<RawConfig> {
        let ca = self.ca(&req.id)?;
        let raw = ca
            .with_db(|c| db::config_history_entry(c, &req.hid))?
            .ok_or_else(|| NodeError::new(ErrorCode::ItemNotFound, "Version not found."))?;
        Ok(RawConfig {
            version: config::version(&raw),
            raw,
        })
    }

    pub(crate) fn config_validate(&self, req: ValidateConfig) -> R<()> {
        self.ca(&req.id)?;
        CaConfig::parse(&req.raw).map(|_| ())
    }

    pub(crate) fn config_apply(&self, req: ApplyConfig) -> R<ApplyResult> {
        let ca = self.ca(&req.id)?;
        let _op = lock(&ca.op);
        if ca.archived() {
            return Err(NodeError::new(ErrorCode::Archived, "The CA is archived."));
        }
        let cur_raw = ca.raw_config();
        if req.version != config::version(&cur_raw) {
            return Err(NodeError::new(
                ErrorCode::ConfigConflict,
                "The configuration has been changed in the meantime. Please reload and make your change again.",
            ));
        }
        let (next_raw, next) = match &req.change {
            ConfigChange::Raw(raw) => (raw.clone(), CaConfig::parse(raw)?),
            ConfigChange::Settings(s) => {
                let next = ca.config()?.with_settings(s)?;
                (next.to_raw(), next)
            }
        };
        let mut res = ApplyResult {
            version: config::version(&next_raw),
            ..Default::default()
        };
        let cur = CaConfig::parse(&cur_raw).ok();
        if res.version != config::version(&cur_raw) {
            res.changed = true;
            if cur.as_ref().map(|c| c.port) != Some(next.port) {
                if next.port < 1024 {
                    return Err(invalid("The port must be at least 1024."));
                }
                if self.used_ports(Some(&ca.id)).contains(&next.port) {
                    return Err(invalid(format!(
                        "Port {} is already used by another CA.",
                        next.port
                    )));
                }
            }
            ca.set_config(&next_raw, next)?;
            ca.log
                .info("Configuration changed", &[("version", &res.version)]);
        }
        let pending = ca.pending_restart();
        if !req.restart || !ca.running() || (!res.changed && !pending) {
            if ca.running()
                && let Err(e) = crate::certs::refresh_crl(&ca, self, false)
            {
                ca.log
                    .error("Generating the CRL failed", &[("err", &e.message)]);
            }
            return Ok(res);
        }
        Self::stop_locked(&ca);
        let Err(err) = self.start_locked(&ca) else {
            res.restarted = true;
            return Ok(res);
        };
        res.start_error = Some(err.message.clone());
        if !res.changed {
            return Ok(res);
        }
        // Roll back; the faulty version stays in the history.
        let Some(cur) = cur else { return Ok(res) };
        ca.set_config(&cur_raw, cur)?;
        ca.log
            .warn("Configuration rolled back", &[("err", &err.message)]);
        res.rolled_back = true;
        res.version = config::version(&cur_raw);
        if let Err(e) = self.start_locked(&ca) {
            res.start_error = Some(format!(
                "{} – The CA does not start with the previous configuration either: {}",
                err.message, e.message
            ));
        }
        Ok(res)
    }
}
