//! Audit log: security-relevant actions in the database and the process log.

use serde_json::Value;

use crate::store::{NewAuditEntry, Store};

/// Action names following the scheme `<area>.<action>`.
pub mod action {
    pub const SETUP: &str = "system.setup";
    pub const BOOTSTRAP_ADMIN: &str = "system.bootstrap_admin";
    pub const LOGIN: &str = "auth.login";
    pub const LOGOUT: &str = "auth.logout";
    pub const PASSWORD_CHANGE: &str = "auth.password_change";
    pub const USER_CREATE: &str = "user.create";
    pub const USER_UPDATE: &str = "user.update";
    pub const USER_DELETE: &str = "user.delete";
    pub const IDP_CREATE: &str = "idp.create";
    pub const IDP_UPDATE: &str = "idp.update";
    pub const IDP_DELETE: &str = "idp.delete";
    pub const NODE_PAIR: &str = "node.pair";
    pub const NODE_UPDATE: &str = "node.update";
    pub const NODE_REMOVE: &str = "node.remove";
    pub const CA_CREATE: &str = "ca.create";
    pub const CA_UPDATE: &str = "ca.update";
    pub const CA_START: &str = "ca.start";
    pub const CA_STOP: &str = "ca.stop";
    pub const CA_RESTART: &str = "ca.restart";
    pub const CA_ARCHIVE: &str = "ca.archive";
    pub const CA_RESTORE: &str = "ca.restore";
    pub const CA_MOVE: &str = "ca.move";
    pub const CA_MOVE_ABORT: &str = "ca.move_abort";
    pub const CA_DELETE: &str = "ca.delete";
    pub const CA_BACKUP: &str = "ca.backup";
    pub const CA_CONFIG_UPDATE: &str = "ca.config_update";
    pub const CA_CERT_ISSUE: &str = "ca.cert_issue";
    pub const CA_CERT_REVOKE: &str = "ca.cert_revoke";
    pub const CA_PROVISIONER_CREATE: &str = "ca.provisioner_create";
    pub const CA_PROVISIONER_UPDATE: &str = "ca.provisioner_update";
    pub const CA_PROVISIONER_DELETE: &str = "ca.provisioner_delete";
    pub const CA_WEBHOOK_CREATE: &str = "ca.webhook_create";
    pub const CA_WEBHOOK_UPDATE: &str = "ca.webhook_update";
    pub const CA_WEBHOOK_DELETE: &str = "ca.webhook_delete";
    pub const CA_POLICY_UPDATE: &str = "ca.policy_update";
    pub const CA_POLICY_DELETE: &str = "ca.policy_delete";
    pub const CA_SSH_ENABLE: &str = "ca.ssh_enable";
    pub const CA_SSH_ISSUE: &str = "ca.ssh_issue";
    pub const CA_SSH_REVOKE: &str = "ca.ssh_revoke";
}

/// Who triggered an action.
#[derive(Debug, Clone, Default)]
pub struct Actor {
    pub user_id: Option<i64>,
    pub username: String,
    pub ip: String,
}

impl Actor {
    /// Actor without a user account (e.g. `system`, `cli` or a failed sign-in).
    pub fn named(username: impl Into<String>, ip: impl Into<String>) -> Self {
        Self {
            user_id: None,
            username: username.into(),
            ip: ip.into(),
        }
    }
}

/// An action to be logged.
#[derive(Debug, Clone)]
pub struct Event {
    pub action: &'static str,
    pub target_type: &'static str,
    pub target_id: String,
    pub success: bool,
    pub details: Option<Value>,
}

impl Event {
    pub fn ok(action: &'static str) -> Self {
        Self {
            action,
            target_type: "",
            target_id: String::new(),
            success: true,
            details: None,
        }
    }

    pub fn failed(action: &'static str) -> Self {
        Self {
            success: false,
            ..Self::ok(action)
        }
    }

    pub fn target(mut self, kind: &'static str, id: impl ToString) -> Self {
        self.target_type = kind;
        self.target_id = id.to_string();
        self
    }

    pub fn details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

/// Writes audit entries.
#[derive(Debug, Clone)]
pub struct Recorder {
    store: Store,
}

impl Recorder {
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    fn entry(actor: &Actor, ev: &Event) -> NewAuditEntry {
        NewAuditEntry {
            user_id: actor.user_id,
            username: actor.username.clone(),
            action: ev.action.to_string(),
            target_type: ev.target_type.to_string(),
            target_id: ev.target_id.clone(),
            success: ev.success,
            ip: actor.ip.clone(),
            details: ev.details.as_ref().map(Value::to_string),
        }
    }

    fn log(actor: &Actor, ev: &Event) {
        tracing::info!(
            action = ev.action,
            user = %actor.username,
            ip = %actor.ip,
            target_type = ev.target_type,
            target_id = %ev.target_id,
            success = ev.success,
            "audit"
        );
    }

    /// Writes an event. Errors are logged but not propagated, so that an audit
    /// problem does not leave an action half done.
    pub async fn record(&self, actor: &Actor, ev: Event) {
        let entry = Self::entry(actor, &ev);
        if let Err(e) = self.store.call(move |db| db.insert_audit(&entry)).await {
            tracing::error!(err = %e, action = ev.action, "could not write audit entry");
        }
        Self::log(actor, &ev);
    }

    /// Like [`record`](Self::record), but synchronous (command line, startup).
    pub fn record_blocking(&self, actor: &Actor, ev: Event) {
        let entry = Self::entry(actor, &ev);
        if let Err(e) = self.store.with(|db| db.insert_audit(&entry)) {
            tracing::error!(err = %e, action = ev.action, "could not write audit entry");
        }
        Self::log(actor, &ev);
    }
}
