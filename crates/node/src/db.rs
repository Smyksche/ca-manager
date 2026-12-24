//! SQLite database of a CA (`cas/<id>/ca.db`).

use std::path::Path;

use ca_protocol::{ErrorCode, MoveRole, NodeError};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{R, internal};

const SCHEMA: &str = "
CREATE TABLE ca (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    key_type TEXT NOT NULL,
    root_mode TEXT NOT NULL,
    acme INTEGER NOT NULL,
    ssh INTEGER NOT NULL,
    autostart INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    archived_at INTEGER,
    root_cert BLOB NOT NULL,
    intermediate_cert BLOB NOT NULL
);
-- Private keys as PKCS#8, sealed with the node key.
CREATE TABLE keys (
    purpose TEXT PRIMARY KEY,
    sealed TEXT NOT NULL
);
CREATE TABLE config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    raw TEXT NOT NULL
);
CREATE TABLE config_history (
    id TEXT PRIMARY KEY,
    raw TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE certificates (
    serial TEXT PRIMARY KEY,
    issued_at INTEGER NOT NULL,
    not_after INTEGER NOT NULL,
    provisioner TEXT NOT NULL,
    search TEXT NOT NULL,
    der BLOB NOT NULL,
    revoked_at INTEGER,
    reason_code INTEGER,
    reason TEXT
);
CREATE INDEX certificates_issued ON certificates (issued_at DESC);
CREATE INDEX certificates_revoked ON certificates (revoked_at) WHERE revoked_at IS NOT NULL;
CREATE TABLE crl (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    number INTEGER NOT NULL,
    der BLOB NOT NULL,
    this_update INTEGER NOT NULL,
    next_update INTEGER NOT NULL
);
";

/// Steps from one schema version to the next; the first one leads to version 2.
const MIGRATIONS: &[&str] = &["
CREATE TABLE provisioners (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    doc TEXT NOT NULL
);
-- Secrets sealed with the node key.
CREATE TABLE webhooks (
    id TEXT PRIMARY KEY,
    provisioner TEXT NOT NULL,
    name TEXT NOT NULL,
    doc TEXT NOT NULL,
    sealed TEXT NOT NULL,
    UNIQUE (provisioner, name)
);
CREATE TABLE policy (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    doc TEXT NOT NULL
);
-- One-time tokens that have already been used.
CREATE TABLE used_tokens (
    id TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;
ALTER TABLE certificates ADD COLUMN provisioner_id TEXT NOT NULL DEFAULT '';
INSERT INTO provisioners (id, name, doc)
    SELECT lower(hex(randomblob(16))), 'acme', '{\"type\":\"ACME\",\"name\":\"acme\",\"details\":{\"ACME\":{}}}'
    FROM ca WHERE acme = 1;
",
"
CREATE TABLE acme_accounts (
    id TEXT PRIMARY KEY,
    provisioner TEXT NOT NULL,
    thumbprint TEXT NOT NULL,
    jwk TEXT NOT NULL,
    contact TEXT NOT NULL,
    deactivated INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (provisioner, thumbprint)
);
CREATE INDEX acme_accounts_created ON acme_accounts (created_at);
CREATE TABLE acme_orders (
    id TEXT PRIMARY KEY,
    account TEXT NOT NULL,
    status TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    not_before INTEGER,
    not_after INTEGER,
    serial TEXT
);
CREATE INDEX acme_orders_account ON acme_orders (account, expires_at);
CREATE INDEX acme_orders_expires ON acme_orders (expires_at);
-- Authorizations per name; wildcards with a leading '*.'.
CREATE TABLE acme_authzs (
    id TEXT PRIMARY KEY,
    order_id TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL
);
CREATE INDEX acme_authzs_order ON acme_authzs (order_id);
CREATE TABLE acme_challenges (
    id TEXT PRIMARY KEY,
    authz TEXT NOT NULL,
    kind TEXT NOT NULL,
    token TEXT NOT NULL,
    status TEXT NOT NULL,
    error_type TEXT,
    error TEXT,
    validated_at INTEGER
);
CREATE INDEX acme_challenges_authz ON acme_challenges (authz);
ALTER TABLE certificates ADD COLUMN acme_account TEXT NOT NULL DEFAULT '';
ALTER TABLE certificates ADD COLUMN revoked_acme INTEGER NOT NULL DEFAULT 0;
",
"
-- Public SSH CA keys as an authorized_keys line; empty = SSH not enabled.
ALTER TABLE ca ADD COLUMN ssh_user_key TEXT NOT NULL DEFAULT '';
ALTER TABLE ca ADD COLUMN ssh_host_key TEXT NOT NULL DEFAULT '';
UPDATE ca SET ssh = 0;
CREATE TABLE ssh_certificates (
    serial TEXT PRIMARY KEY,
    host INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    valid_after INTEGER NOT NULL,
    valid_before INTEGER NOT NULL,
    provisioner TEXT NOT NULL,
    provisioner_id TEXT NOT NULL,
    search TEXT NOT NULL,
    blob BLOB NOT NULL,
    revoked_at INTEGER,
    reason_code INTEGER,
    reason TEXT
);
CREATE INDEX ssh_certificates_valid ON ssh_certificates (valid_after DESC);
CREATE INDEX ssh_certificates_revoked ON ssh_certificates (revoked_at) WHERE revoked_at IS NOT NULL;
",
"
-- Person (JSON) from the OIDC token and their key built from issuer and subject; otherwise empty.
ALTER TABLE ssh_certificates ADD COLUMN person TEXT NOT NULL DEFAULT '';
ALTER TABLE ssh_certificates ADD COLUMN person_key TEXT NOT NULL DEFAULT '';
CREATE INDEX ssh_certificates_person ON ssh_certificates (person_key) WHERE person_key <> '';
",
"
-- Move to another CA server. role: 'out' (original, locked), 'in' (new copy,
-- locked) or '' (moved here and in operation).
CREATE TABLE move (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    move_id TEXT NOT NULL,
    role TEXT NOT NULL,
    was_running INTEGER NOT NULL
);
"];

/// Number of configuration versions kept.
pub const MAX_HISTORY: usize = 20;

pub fn db_err(e: rusqlite::Error) -> ca_protocol::NodeError {
    // During a move the database is read-only (see `set_move`).
    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ReadOnly) {
        return moving();
    }
    internal(format!("Database: {e}"))
}

pub fn moving() -> NodeError {
    NodeError::new(
        ErrorCode::Moving,
        "The CA is currently being moved to another CA server and is locked until then.",
    )
}

/// Highest schema version this program can read.
pub fn latest_version() -> usize {
    MIGRATIONS.len() + 1
}

/// Opens (and creates if necessary) the database of a CA.
pub fn open(path: &Path) -> R<Connection> {
    let conn = Connection::open(path).map_err(db_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;",
    )
    .map_err(db_err)?;
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(db_err)?;
    if version == 0 {
        conn.execute_batch(&format!("BEGIN; {SCHEMA} PRAGMA user_version = 1; COMMIT;"))
            .map_err(db_err)?;
    }
    let version = usize::try_from(version.max(1)).unwrap_or(usize::MAX);
    if version > latest_version() {
        return Err(internal(format!(
            "Database {} was created by a newer version (schema {version}).",
            path.display()
        )));
    }
    for (i, step) in MIGRATIONS.iter().enumerate().skip(version - 1) {
        conn.execute_batch(&format!(
            "BEGIN; {step} PRAGMA user_version = {}; COMMIT;",
            i + 2
        ))
        .map_err(db_err)?;
    }
    Ok(conn)
}

/// State of a move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Move {
    pub move_id: String,
    /// `None`: the CA has been moved here and is in operation.
    pub role: Option<MoveRole>,
    pub was_running: bool,
}

pub fn get_move(c: &Connection) -> R<Option<Move>> {
    c.query_row("SELECT move_id, role, was_running FROM move", [], |r| {
        Ok(Move {
            move_id: r.get(0)?,
            role: match r.get::<_, String>(1)?.as_str() {
                "" => None,
                "in" => Some(MoveRole::In),
                _ => Some(MoveRole::Out),
            },
            was_running: r.get(2)?,
        })
    })
    .optional()
    .map_err(db_err)
}

/// Locks the database against changes or releases it. This way even an issuance
/// already in progress ends without a result instead of being missing after the move.
pub fn set_locked(c: &Connection, locked: bool) -> R<()> {
    c.pragma_update(None, "query_only", locked).map_err(db_err)
}

/// Records the state of a move and locks the database accordingly.
pub fn set_move(c: &Connection, m: Option<&Move>) -> R<()> {
    set_locked(c, false)?;
    match m {
        Some(m) => c.execute(
            "INSERT OR REPLACE INTO move (id, move_id, role, was_running) VALUES (1, ?1, ?2, ?3)",
            params![
                m.move_id,
                match m.role {
                    None => "",
                    Some(MoveRole::In) => "in",
                    Some(MoveRole::Out) => "out",
                },
                m.was_running
            ],
        ),
        None => c.execute("DELETE FROM move", []),
    }
    .map_err(db_err)?;
    // The record must survive a power failure before the other CA server
    // continues: otherwise both copies, or neither, would end up running.
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .map_err(db_err)?;
    set_locked(c, m.is_some_and(|m| m.role.is_some()))
}

/// Public keys of the SSH CA as an `authorized_keys` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeys {
    pub user: String,
    pub host: String,
}

/// Metadata of a CA.
#[derive(Debug, Clone)]
pub struct Meta {
    pub id: String,
    pub name: String,
    pub description: String,
    pub key_type: String,
    pub root_mode: String,
    pub acme: bool,
    /// Public SSH CA keys, if SSH is enabled.
    pub ssh: Option<SshKeys>,
    pub autostart: bool,
    pub created_at: i64,
    pub created_by: String,
    pub archived_at: Option<i64>,
    pub root_cert: Vec<u8>,
    pub intermediate_cert: Vec<u8>,
}

pub fn insert_meta(c: &Connection, m: &Meta) -> R<()> {
    c.execute(
        "INSERT INTO ca (id, name, description, key_type, root_mode, acme, ssh, autostart, created_at, created_by,
            archived_at, root_cert, intermediate_cert, ssh_user_key, ssh_host_key)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            m.id,
            m.name,
            m.description,
            m.key_type,
            m.root_mode,
            m.acme,
            m.ssh.is_some(),
            m.autostart,
            m.created_at,
            m.created_by,
            m.archived_at,
            m.root_cert,
            m.intermediate_cert,
            m.ssh.as_ref().map_or("", |k| k.user.as_str()),
            m.ssh.as_ref().map_or("", |k| k.host.as_str())
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

pub fn load_meta(c: &Connection) -> R<Meta> {
    c.query_row(
        "SELECT id, name, description, key_type, root_mode, acme, ssh, autostart, created_at, created_by, archived_at,
            root_cert, intermediate_cert, ssh_user_key, ssh_host_key FROM ca",
        [],
        |r| {
            let keys = SshKeys {
                user: r.get(13)?,
                host: r.get(14)?,
            };
            Ok(Meta {
                id: r.get(0)?,
                name: r.get(1)?,
                description: r.get(2)?,
                key_type: r.get(3)?,
                root_mode: r.get(4)?,
                acme: r.get(5)?,
                ssh: r.get::<_, bool>(6)?.then_some(keys),
                autostart: r.get(7)?,
                created_at: r.get(8)?,
                created_by: r.get(9)?,
                archived_at: r.get(10)?,
                root_cert: r.get(11)?,
                intermediate_cert: r.get(12)?,
            })
        },
    )
    .map_err(db_err)
}

pub fn update_meta(c: &Connection, m: &Meta) -> R<()> {
    c.execute(
        "UPDATE ca SET name = ?1, description = ?2, autostart = ?3, archived_at = ?4",
        params![m.name, m.description, m.autostart, m.archived_at],
    )
    .map_err(db_err)?;
    Ok(())
}

/// Records new SSH CA keys; they cannot be replaced.
pub fn set_ssh_keys(c: &Connection, k: &SshKeys) -> R<()> {
    c.execute(
        "UPDATE ca SET ssh = 1, ssh_user_key = ?1, ssh_host_key = ?2",
        params![k.user, k.host],
    )
    .map_err(db_err)?;
    Ok(())
}

pub fn put_key(c: &Connection, purpose: &str, sealed: &str) -> R<()> {
    c.execute(
        "INSERT INTO keys (purpose, sealed) VALUES (?1, ?2)
         ON CONFLICT (purpose) DO UPDATE SET sealed = excluded.sealed",
        params![purpose, sealed],
    )
    .map_err(db_err)?;
    Ok(())
}

pub fn get_key(c: &Connection, purpose: &str) -> R<Option<String>> {
    c.query_row(
        "SELECT sealed FROM keys WHERE purpose = ?1",
        [purpose],
        |r| r.get(0),
    )
    .optional()
    .map_err(db_err)
}

/// All sealed keys as (purpose, text).
pub fn keys(c: &Connection) -> R<Vec<(String, String)>> {
    let mut st = c
        .prepare("SELECT purpose, sealed FROM keys")
        .map_err(db_err)?;
    let rows = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

pub fn get_config(c: &Connection) -> R<String> {
    c.query_row("SELECT raw FROM config WHERE id = 1", [], |r| r.get(0))
        .map_err(db_err)
}

/// Writes the configuration; the previous one goes into the history (`history_id`).
pub fn set_config(c: &Connection, raw: &str, history_id: Option<(&str, i64)>) -> R<()> {
    let tx = c.unchecked_transaction().map_err(db_err)?;
    if let Some((hid, now)) = history_id {
        let cur: Option<String> = tx
            .query_row("SELECT raw FROM config WHERE id = 1", [], |r| r.get(0))
            .optional()
            .map_err(db_err)?;
        if let Some(cur) = cur {
            tx.execute(
                "INSERT OR REPLACE INTO config_history (id, raw, created_at) VALUES (?1, ?2, ?3)",
                params![hid, cur, now],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM config_history WHERE id NOT IN (SELECT id FROM config_history ORDER BY id DESC LIMIT ?1)",
                [MAX_HISTORY as i64],
            )
            .map_err(db_err)?;
        }
    }
    tx.execute(
        "INSERT INTO config (id, raw) VALUES (1, ?1) ON CONFLICT (id) DO UPDATE SET raw = excluded.raw",
        [raw],
    )
    .map_err(db_err)?;
    tx.commit().map_err(db_err)
}

/// History, newest first: (id, raw, created_at).
pub fn config_history(c: &Connection) -> R<Vec<(String, String, i64)>> {
    let mut st = c
        .prepare("SELECT id, raw, created_at FROM config_history ORDER BY id DESC")
        .map_err(db_err)?;
    let rows = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

pub fn config_history_entry(c: &Connection, hid: &str) -> R<Option<String>> {
    c.query_row("SELECT raw FROM config_history WHERE id = ?1", [hid], |r| {
        r.get(0)
    })
    .optional()
    .map_err(db_err)
}

/// A stored certificate.
#[derive(Debug, Clone)]
pub struct CertRow {
    pub der: Vec<u8>,
    pub provisioner: String,
    pub provisioner_id: String,
    pub revoked_at: Option<i64>,
    pub reason_code: Option<u8>,
    pub reason: Option<String>,
    /// The revocation came in via ACME.
    pub revoked_acme: bool,
}

const CERT_COLS: &str =
    "der, provisioner, provisioner_id, revoked_at, reason_code, reason, revoked_acme";

fn cert_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CertRow> {
    Ok(CertRow {
        der: r.get(0)?,
        provisioner: r.get(1)?,
        provisioner_id: r.get(2)?,
        revoked_at: r.get(3)?,
        reason_code: r.get(4)?,
        reason: r.get(5)?,
        revoked_acme: r.get(6)?,
    })
}

/// A newly issued certificate.
#[derive(Debug)]
pub struct NewCert<'a> {
    pub serial: &'a str,
    pub issued_at: i64,
    pub not_after: i64,
    pub provisioner: &'a str,
    pub provisioner_id: &'a str,
    pub search: &'a str,
    pub der: &'a [u8],
}

pub fn insert_cert(c: &Connection, n: &NewCert<'_>) -> R<()> {
    c.execute(
        "INSERT INTO certificates (serial, issued_at, not_after, provisioner, provisioner_id, search, der)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            n.serial,
            n.issued_at,
            n.not_after,
            n.provisioner,
            n.provisioner_id,
            n.search,
            n.der
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

pub fn get_cert(c: &Connection, serial: &str) -> R<Option<CertRow>> {
    c.query_row(
        &format!("SELECT {CERT_COLS} FROM certificates WHERE serial = ?1"),
        [serial],
        cert_row,
    )
    .optional()
    .map_err(db_err)
}

/// Filter for the certificate list.
#[derive(Debug, Clone, Default)]
pub struct CertQuery {
    /// Search terms (lowercase); one match is enough.
    pub terms: Vec<String>,
    pub status: Option<ca_protocol::CertStatus>,
    pub now: i64,
    pub offset: usize,
    pub limit: usize,
}

pub(crate) fn like(term: &str) -> String {
    let escaped = term
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// Returns one page and the total number of matches.
pub fn list_certs(c: &Connection, q: &CertQuery) -> R<(Vec<CertRow>, usize)> {
    use ca_protocol::CertStatus;
    let mut cond = vec!["1 = 1".to_string()];
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    match q.status {
        Some(CertStatus::Valid) => {
            cond.push(format!("revoked_at IS NULL AND not_after > {}", q.now))
        }
        Some(CertStatus::Expired) => {
            cond.push(format!("revoked_at IS NULL AND not_after <= {}", q.now))
        }
        Some(CertStatus::Revoked) => cond.push("revoked_at IS NOT NULL".into()),
        None => {}
    }
    if !q.terms.is_empty() {
        let ors: Vec<String> = q
            .terms
            .iter()
            .map(|t| {
                args.push(like(t).into());
                format!("search LIKE ?{} ESCAPE '\\'", args.len())
            })
            .collect();
        cond.push(format!("({})", ors.join(" OR ")));
    }
    let wh = cond.join(" AND ");
    let total: i64 = c
        .query_row(
            &format!("SELECT COUNT(*) FROM certificates WHERE {wh}"),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let mut st = c
        .prepare(&format!(
            "SELECT {CERT_COLS} FROM certificates WHERE {wh} ORDER BY issued_at DESC, serial LIMIT {} OFFSET {}",
            q.limit, q.offset
        ))
        .map_err(db_err)?;
    let rows = st
        .query_map(rusqlite::params_from_iter(args.iter()), cert_row)
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    Ok((rows, usize::try_from(total).unwrap_or(0)))
}

/// Number of valid, expired and revoked certificates.
pub fn cert_counts(c: &Connection, now: i64) -> R<(usize, usize, usize)> {
    c.query_row(
        "SELECT
            COALESCE(SUM(revoked_at IS NULL AND not_after > ?1), 0),
            COALESCE(SUM(revoked_at IS NULL AND not_after <= ?1), 0),
            COALESCE(SUM(revoked_at IS NOT NULL), 0)
         FROM certificates",
        [now],
        |r| {
            let n = |i| r.get::<_, i64>(i).map(|v| usize::try_from(v).unwrap_or(0));
            Ok((n(0)?, n(1)?, n(2)?))
        },
    )
    .map_err(db_err)
}

pub fn revoke_cert(
    c: &Connection,
    serial: &str,
    at: i64,
    code: u8,
    reason: &str,
    acme: bool,
) -> R<bool> {
    let n = c
        .execute(
            "UPDATE certificates SET revoked_at = ?2, reason_code = ?3, reason = ?4, revoked_acme = ?5
             WHERE serial = ?1 AND revoked_at IS NULL",
            params![serial, at, code, reason, acme],
        )
        .map_err(db_err)?;
    Ok(n == 1)
}

/// Revoked certificates that have not expired yet: (serial in decimal, revoked_at, reason_code).
pub fn revoked_for_crl(c: &Connection, now: i64) -> R<Vec<(String, i64, u8)>> {
    let mut st = c
        .prepare(
            "SELECT serial, revoked_at, reason_code FROM certificates
             WHERE revoked_at IS NOT NULL AND not_after > ?1 ORDER BY revoked_at",
        )
        .map_err(db_err)?;
    let rows = st
        .query_map([now], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get::<_, Option<u8>>(2)?.unwrap_or(0),
            ))
        })
        .map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

/// Stored CRL.
#[derive(Debug, Clone)]
pub struct CrlRow {
    pub number: u64,
    pub der: Vec<u8>,
    pub this_update: i64,
    pub next_update: i64,
}

pub fn get_crl(c: &Connection) -> R<Option<CrlRow>> {
    c.query_row(
        "SELECT number, der, this_update, next_update FROM crl WHERE id = 1",
        [],
        |r| {
            Ok(CrlRow {
                number: u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                der: r.get(1)?,
                this_update: r.get(2)?,
                next_update: r.get(3)?,
            })
        },
    )
    .optional()
    .map_err(db_err)
}

pub fn set_crl(c: &Connection, row: &CrlRow) -> R<()> {
    c.execute(
        "INSERT INTO crl (id, number, der, this_update, next_update) VALUES (1, ?1, ?2, ?3, ?4)
         ON CONFLICT (id) DO UPDATE SET number = excluded.number, der = excluded.der,
            this_update = excluded.this_update, next_update = excluded.next_update",
        params![
            i64::try_from(row.number).unwrap_or(i64::MAX),
            row.der,
            row.this_update,
            row.next_update
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

// ---- Provisioners, webhooks, policy --------------------------------------------

#[derive(Debug, Clone)]
pub struct ProvisionerRow {
    pub id: String,
    pub name: String,
    pub doc: String,
}

pub fn provisioners(c: &Connection) -> R<Vec<ProvisionerRow>> {
    let mut st = c
        .prepare("SELECT id, name, doc FROM provisioners ORDER BY position")
        .map_err(db_err)?;
    let rows = st
        .query_map([], |r| {
            Ok(ProvisionerRow {
                id: r.get(0)?,
                name: r.get(1)?,
                doc: r.get(2)?,
            })
        })
        .map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

pub fn insert_provisioner(c: &Connection, p: &ProvisionerRow) -> R<()> {
    c.execute(
        "INSERT INTO provisioners (id, name, doc) VALUES (?1, ?2, ?3)",
        params![p.id, p.name, p.doc],
    )
    .map_err(db_err)?;
    Ok(())
}

pub fn update_provisioner(c: &Connection, p: &ProvisionerRow) -> R<bool> {
    let n = c
        .execute(
            "UPDATE provisioners SET name = ?2, doc = ?3 WHERE id = ?1",
            params![p.id, p.name, p.doc],
        )
        .map_err(db_err)?;
    Ok(n == 1)
}

/// Deletes a provisioner together with its webhooks and ACME accounts.
pub fn delete_provisioner(c: &Connection, id: &str) -> R<()> {
    let tx = c.unchecked_transaction().map_err(db_err)?;
    tx.execute("DELETE FROM webhooks WHERE provisioner = ?1", [id])
        .map_err(db_err)?;
    crate::acme::store::delete_provisioner(&tx, id)?;
    tx.execute("DELETE FROM provisioners WHERE id = ?1", [id])
        .map_err(db_err)?;
    tx.commit().map_err(db_err)
}

#[derive(Debug, Clone)]
pub struct WebhookRow {
    pub id: String,
    pub provisioner: String,
    pub name: String,
    pub doc: String,
    pub sealed: String,
}

pub fn webhooks(c: &Connection) -> R<Vec<WebhookRow>> {
    let mut st = c
        .prepare("SELECT id, provisioner, name, doc, sealed FROM webhooks ORDER BY rowid")
        .map_err(db_err)?;
    let rows = st
        .query_map([], |r| {
            Ok(WebhookRow {
                id: r.get(0)?,
                provisioner: r.get(1)?,
                name: r.get(2)?,
                doc: r.get(3)?,
                sealed: r.get(4)?,
            })
        })
        .map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

pub fn webhook_sealed(c: &Connection, id: &str) -> R<Option<String>> {
    c.query_row("SELECT sealed FROM webhooks WHERE id = ?1", [id], |r| {
        r.get(0)
    })
    .optional()
    .map_err(db_err)
}

pub fn put_webhook(c: &Connection, w: &WebhookRow) -> R<()> {
    c.execute(
        "INSERT INTO webhooks (id, provisioner, name, doc, sealed) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (id) DO UPDATE SET doc = excluded.doc, sealed = excluded.sealed",
        params![w.id, w.provisioner, w.name, w.doc, w.sealed],
    )
    .map_err(db_err)?;
    Ok(())
}

pub fn delete_webhook(c: &Connection, id: &str) -> R<()> {
    c.execute("DELETE FROM webhooks WHERE id = ?1", [id])
        .map_err(db_err)?;
    Ok(())
}

pub fn get_policy(c: &Connection) -> R<Option<String>> {
    c.query_row("SELECT doc FROM policy WHERE id = 1", [], |r| r.get(0))
        .optional()
        .map_err(db_err)
}

pub fn set_policy(c: &Connection, doc: Option<&str>) -> R<()> {
    match doc {
        Some(d) => c.execute(
            "INSERT INTO policy (id, doc) VALUES (1, ?1) ON CONFLICT (id) DO UPDATE SET doc = excluded.doc",
            [d],
        ),
        None => c.execute("DELETE FROM policy", []),
    }
    .map_err(db_err)?;
    Ok(())
}

// ---- One-time tokens -----------------------------------------------------------

/// Records a token as used. `false` if it already was.
pub fn use_token(c: &Connection, id: &str, expires_at: i64) -> R<bool> {
    let n = c
        .execute(
            "INSERT OR IGNORE INTO used_tokens (id, expires_at) VALUES (?1, ?2)",
            params![id, expires_at],
        )
        .map_err(db_err)?;
    Ok(n == 1)
}

/// Removes records whose tokens have expired anyway.
pub fn purge_tokens(c: &Connection, now: i64) -> R<()> {
    c.execute("DELETE FROM used_tokens WHERE expires_at < ?1", [now])
        .map_err(db_err)?;
    Ok(())
}
