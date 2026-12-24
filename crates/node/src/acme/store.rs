//! ACME data in the CA's database: accounts, orders, authorizations and
//! challenges.

use std::net::IpAddr;

use ca_pki::San;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::Value;

use crate::R;
use crate::db::db_err;

/// How long expired orders are kept.
const KEEP: i64 = 7 * 86_400;

#[derive(Debug, Clone)]
pub struct Account {
    pub id: String,
    pub jwk: Value,
    pub contact: Vec<String>,
    pub deactivated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pending,
    Ready,
    Processing,
    Valid,
    Invalid,
    Deactivated,
    Expired,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Processing => "processing",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Deactivated => "deactivated",
            Self::Expired => "expired",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "ready" => Self::Ready,
            "processing" => Self::Processing,
            "valid" => Self::Valid,
            "deactivated" => Self::Deactivated,
            _ => Self::Invalid,
        }
    }
}

/// A name the client proves control of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identifier {
    Dns { name: String, wildcard: bool },
    Ip(IpAddr),
}

impl Identifier {
    pub fn san(&self) -> San {
        match self {
            Self::Dns {
                name,
                wildcard: true,
            } => San::Dns(format!("*.{name}")),
            Self::Dns { name, .. } => San::Dns(name.clone()),
            Self::Ip(ip) => San::Ip(*ip),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Dns { .. } => "dns",
            Self::Ip(_) => "ip",
        }
    }

    /// Hostname or address without `*.`.
    pub fn host(&self) -> String {
        match self {
            Self::Dns { name, .. } => name.clone(),
            Self::Ip(ip) => ip.to_string(),
        }
    }

    pub fn wildcard(&self) -> bool {
        matches!(self, Self::Dns { wildcard: true, .. })
    }

    fn from_san(s: &str) -> Self {
        if let Ok(ip) = s.parse() {
            return Self::Ip(ip);
        }
        let base = s.strip_prefix("*.");
        Self::Dns {
            name: base.unwrap_or(s).to_string(),
            wildcard: base.is_some(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Challenge {
    pub id: String,
    /// `http-01`, `dns-01` or `tls-alpn-01`.
    pub kind: String,
    pub token: String,
    pub status: Status,
    /// Error type and message.
    pub error: Option<(String, String)>,
    pub validated_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Authz {
    pub id: String,
    pub identifier: Identifier,
    pub status: Status,
    pub challenges: Vec<Challenge>,
}

#[derive(Debug, Clone)]
pub struct Order {
    pub id: String,
    pub account: String,
    pub status: Status,
    pub expires_at: i64,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    /// Serial number of the issued certificate.
    pub serial: Option<String>,
    pub authzs: Vec<Authz>,
}

/// A running check.
#[derive(Debug, Clone)]
pub struct Job {
    pub challenge: String,
    pub kind: String,
    pub token: String,
    pub identifier: Identifier,
    pub thumbprint: String,
}

// ---- Accounts ------------------------------------------------------------------

fn account_row(r: &Row<'_>) -> rusqlite::Result<Account> {
    Ok(Account {
        id: r.get(0)?,
        jwk: serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default(),
        contact: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
        deactivated: r.get(3)?,
    })
}

const ACCOUNT: &str = "SELECT id, jwk, contact, deactivated FROM acme_accounts";

pub fn account(c: &Connection, provisioner: &str, id: &str) -> R<Option<Account>> {
    c.query_row(
        &format!("{ACCOUNT} WHERE provisioner = ?1 AND id = ?2"),
        [provisioner, id],
        account_row,
    )
    .optional()
    .map_err(db_err)
}

pub fn account_by_key(c: &Connection, provisioner: &str, thumbprint: &str) -> R<Option<Account>> {
    c.query_row(
        &format!("{ACCOUNT} WHERE provisioner = ?1 AND thumbprint = ?2"),
        [provisioner, thumbprint],
        account_row,
    )
    .optional()
    .map_err(db_err)
}

pub fn insert_account(
    c: &Connection,
    a: &Account,
    provisioner: &str,
    thumbprint: &str,
    now: i64,
) -> R<()> {
    c.execute(
        "INSERT OR IGNORE INTO acme_accounts (id, provisioner, thumbprint, jwk, contact, deactivated, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
        params![
            a.id,
            provisioner,
            thumbprint,
            a.jwk.to_string(),
            serde_json::json!(a.contact).to_string(),
            now
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

pub fn update_account(c: &Connection, a: &Account) -> R<()> {
    c.execute(
        "UPDATE acme_accounts SET contact = ?2, deactivated = ?3 WHERE id = ?1",
        params![
            a.id,
            serde_json::json!(a.contact).to_string(),
            a.deactivated
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

pub fn accounts_since(c: &Connection, since: i64) -> R<i64> {
    c.query_row(
        "SELECT COUNT(*) FROM acme_accounts WHERE created_at > ?1",
        [since],
        |r| r.get(0),
    )
    .map_err(db_err)
}

// ---- Orders --------------------------------------------------------------------

pub fn insert_order(c: &Connection, o: &Order) -> R<()> {
    let tx = c.unchecked_transaction().map_err(db_err)?;
    tx.execute(
        "INSERT INTO acme_orders (id, account, status, expires_at, not_before, not_after)
         VALUES (?1, ?2, 'pending', ?3, ?4, ?5)",
        params![o.id, o.account, o.expires_at, o.not_before, o.not_after],
    )
    .map_err(db_err)?;
    for a in &o.authzs {
        tx.execute(
            "INSERT INTO acme_authzs (id, order_id, name, status) VALUES (?1, ?2, ?3, 'pending')",
            params![a.id, o.id, a.identifier.san().to_string()],
        )
        .map_err(db_err)?;
        for ch in &a.challenges {
            tx.execute(
                "INSERT INTO acme_challenges (id, authz, kind, token, status) VALUES (?1, ?2, ?3, ?4, 'pending')",
                params![ch.id, a.id, ch.kind, ch.token],
            )
            .map_err(db_err)?;
        }
    }
    tx.commit().map_err(db_err)
}

fn challenges(c: &Connection, authz: &str) -> R<Vec<Challenge>> {
    let mut st = c
        .prepare(
            "SELECT id, kind, token, status, error_type, error, validated_at
             FROM acme_challenges WHERE authz = ?1 ORDER BY rowid",
        )
        .map_err(db_err)?;
    let rows = st
        .query_map([authz], |r| {
            let error = r.get::<_, Option<String>>(4)?;
            Ok(Challenge {
                id: r.get(0)?,
                kind: r.get(1)?,
                token: r.get(2)?,
                status: Status::parse(&r.get::<_, String>(3)?),
                error: error.zip(r.get(5)?),
                validated_at: r.get(6)?,
            })
        })
        .map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

/// Loads an order with its authorizations. Expiry and the state of the
/// authorizations are reflected in the status.
pub fn order(c: &Connection, id: &str, now: i64) -> R<Option<Order>> {
    let row = c
        .query_row(
            "SELECT id, account, status, expires_at, not_before, not_after, serial
             FROM acme_orders WHERE id = ?1",
            [id],
            |r| {
                Ok(Order {
                    id: r.get(0)?,
                    account: r.get(1)?,
                    status: Status::parse(&r.get::<_, String>(2)?),
                    expires_at: r.get(3)?,
                    not_before: r.get(4)?,
                    not_after: r.get(5)?,
                    serial: r.get(6)?,
                    authzs: Vec::new(),
                })
            },
        )
        .optional()
        .map_err(db_err)?;
    let Some(mut o) = row else { return Ok(None) };
    let expired = now >= o.expires_at;
    let mut st = c
        .prepare("SELECT id, name, status FROM acme_authzs WHERE order_id = ?1 ORDER BY rowid")
        .map_err(db_err)?;
    let rows = st
        .query_map([id], |r| {
            Ok(Authz {
                id: r.get(0)?,
                identifier: Identifier::from_san(&r.get::<_, String>(1)?),
                status: Status::parse(&r.get::<_, String>(2)?),
                challenges: Vec::new(),
            })
        })
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    for mut a in rows {
        if expired && matches!(a.status, Status::Pending | Status::Valid) {
            a.status = Status::Expired;
        }
        a.challenges = challenges(c, &a.id)?;
        o.authzs.push(a);
    }
    if o.status == Status::Pending {
        if o.authzs.iter().all(|a| a.status == Status::Valid) {
            o.status = Status::Ready;
        } else if o
            .authzs
            .iter()
            .any(|a| a.status != Status::Pending && a.status != Status::Valid)
        {
            o.status = Status::Invalid;
        }
    }
    Ok(Some(o))
}

/// Order an authorization belongs to.
pub fn order_of_authz(c: &Connection, authz: &str) -> R<Option<String>> {
    c.query_row(
        "SELECT order_id FROM acme_authzs WHERE id = ?1",
        [authz],
        |r| r.get(0),
    )
    .optional()
    .map_err(db_err)
}

/// Orders of an account that have not expired yet.
pub fn orders_of(c: &Connection, account: &str, now: i64) -> R<Vec<String>> {
    let mut st = c
        .prepare(
            "SELECT id FROM acme_orders WHERE account = ?1 AND expires_at > ?2
             AND status != 'invalid' ORDER BY expires_at DESC LIMIT 1000",
        )
        .map_err(db_err)?;
    let rows = st
        .query_map(params![account, now], |r| r.get(0))
        .map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

/// Number of uncompleted orders of the last day.
pub fn open_orders(c: &Connection, account: &str, now: i64) -> R<i64> {
    c.query_row(
        "SELECT COUNT(*) FROM acme_orders WHERE account = ?1 AND expires_at > ?2 AND status != 'valid'",
        params![account, now],
        |r| r.get(0),
    )
    .map_err(db_err)
}

/// Reserves an order for issuance; only one call wins.
pub fn claim_order(c: &Connection, id: &str) -> R<bool> {
    let n = c
        .execute(
            "UPDATE acme_orders SET status = 'processing' WHERE id = ?1 AND status = 'pending'",
            [id],
        )
        .map_err(db_err)?;
    Ok(n == 1)
}

/// Releases an order again after an error.
pub fn release_order(c: &Connection, id: &str) -> R<()> {
    c.execute(
        "UPDATE acme_orders SET status = 'pending' WHERE id = ?1 AND status = 'processing'",
        [id],
    )
    .map_err(db_err)?;
    Ok(())
}

/// Completes an order and records the account on the certificate.
pub fn complete_order(c: &Connection, o: &Order, serial: &str) -> R<()> {
    let tx = c.unchecked_transaction().map_err(db_err)?;
    tx.execute(
        "UPDATE certificates SET acme_account = ?2 WHERE serial = ?1",
        [serial, &o.account],
    )
    .map_err(db_err)?;
    tx.execute(
        "UPDATE acme_orders SET status = 'valid', serial = ?2 WHERE id = ?1",
        [&o.id, serial],
    )
    .map_err(db_err)?;
    tx.commit().map_err(db_err)
}

/// A renewed certificate belongs to the same account.
pub fn inherit_account(c: &Connection, old: &str, new: &str) -> R<()> {
    c.execute(
        "UPDATE certificates SET acme_account =
         (SELECT acme_account FROM certificates WHERE serial = ?1) WHERE serial = ?2",
        [old, new],
    )
    .map_err(db_err)?;
    Ok(())
}

/// Account through which a certificate was issued; empty = not via ACME.
pub fn cert_account(c: &Connection, serial: &str) -> R<String> {
    c.query_row(
        "SELECT acme_account FROM certificates WHERE serial = ?1",
        [serial],
        |r| r.get(0),
    )
    .optional()
    .map(Option::unwrap_or_default)
    .map_err(db_err)
}

pub fn deactivate_authz(c: &Connection, id: &str) -> R<()> {
    c.execute(
        "UPDATE acme_authzs SET status = 'deactivated' WHERE id = ?1 AND status IN ('pending', 'valid')",
        [id],
    )
    .map_err(db_err)?;
    Ok(())
}

// ---- Checks --------------------------------------------------------------------

/// Marks a check as running; `false` if it already is.
pub fn begin_challenge(c: &Connection, id: &str) -> R<bool> {
    let n = c
        .execute(
            "UPDATE acme_challenges SET status = 'processing' WHERE id = ?1 AND status = 'pending'",
            [id],
        )
        .map_err(db_err)?;
    Ok(n == 1)
}

/// Running checks: all of them or a specific one.
pub fn jobs(c: &Connection, challenge: Option<&str>) -> R<Vec<Job>> {
    let mut st = c
        .prepare(
            "SELECT ch.id, ch.kind, ch.token, a.name, acc.thumbprint
             FROM acme_challenges ch
             JOIN acme_authzs a ON a.id = ch.authz
             JOIN acme_orders o ON o.id = a.order_id
             JOIN acme_accounts acc ON acc.id = o.account
             WHERE ch.status = 'processing' AND a.status = 'pending'
             AND (?1 IS NULL OR ch.id = ?1)",
        )
        .map_err(db_err)?;
    let rows = st
        .query_map([challenge], |r| {
            Ok(Job {
                challenge: r.get(0)?,
                kind: r.get(1)?,
                token: r.get(2)?,
                identifier: Identifier::from_san(&r.get::<_, String>(3)?),
                thumbprint: r.get(4)?,
            })
        })
        .map_err(db_err)?;
    rows.collect::<Result<_, _>>().map_err(db_err)
}

/// Failed attempt of a running check that keeps going.
pub fn note_failure(c: &Connection, id: &str, kind: &str, message: &str) -> R<()> {
    c.execute(
        "UPDATE acme_challenges SET error_type = ?2, error = ?3 WHERE id = ?1 AND status = 'processing'",
        [id, kind, message],
    )
    .map_err(db_err)?;
    Ok(())
}

/// Finishes a check; its result also applies to the authorization.
pub fn finish_challenge(
    c: &Connection,
    id: &str,
    result: Result<(), (&str, &str)>,
    now: i64,
) -> R<()> {
    let tx = c.unchecked_transaction().map_err(db_err)?;
    let (status, error) = match result {
        Ok(()) => ("valid", None),
        Err(e) => ("invalid", Some(e)),
    };
    let n = tx
        .execute(
            "UPDATE acme_challenges SET status = ?2, error_type = ?3, error = ?4, validated_at = ?5
             WHERE id = ?1 AND status = 'processing'",
            params![
                id,
                status,
                error.map(|e| e.0),
                error.map(|e| e.1),
                error.is_none().then_some(now)
            ],
        )
        .map_err(db_err)?;
    if n == 1 {
        tx.execute(
            "UPDATE acme_authzs SET status = ?2 WHERE status = 'pending'
             AND id = (SELECT authz FROM acme_challenges WHERE id = ?1)",
            [id, status],
        )
        .map_err(db_err)?;
    }
    tx.commit().map_err(db_err)
}

// ---- Cleanup -------------------------------------------------------------------

/// On CA start: an interrupted issuance may be retried.
pub fn recover(c: &Connection) -> R<()> {
    c.execute(
        "UPDATE acme_orders SET status = 'pending' WHERE status = 'processing'",
        [],
    )
    .map_err(db_err)?;
    Ok(())
}

fn delete_orders(c: &Connection, cond: &str, arg: &dyn rusqlite::ToSql) -> R<()> {
    let orders = format!("SELECT id FROM acme_orders WHERE {cond}");
    let authzs = format!("SELECT id FROM acme_authzs WHERE order_id IN ({orders})");
    for sql in [
        format!("DELETE FROM acme_challenges WHERE authz IN ({authzs})"),
        format!("DELETE FROM acme_authzs WHERE order_id IN ({orders})"),
        format!("DELETE FROM acme_orders WHERE {cond}"),
    ] {
        c.execute(&sql, [arg]).map_err(db_err)?;
    }
    Ok(())
}

/// Deletes orders that expired a while ago. Accounts are kept, because clients
/// do not recreate them on their own.
pub fn purge(c: &Connection, now: i64) -> R<()> {
    let tx = c.unchecked_transaction().map_err(db_err)?;
    delete_orders(&tx, "expires_at < ?1", &(now - KEEP))?;
    tx.commit().map_err(db_err)
}

/// Deletes everything that belongs to a provisioner (inside a transaction).
pub fn delete_provisioner(c: &Connection, id: &str) -> R<()> {
    delete_orders(
        c,
        "account IN (SELECT id FROM acme_accounts WHERE provisioner = ?1)",
        &id,
    )?;
    c.execute("DELETE FROM acme_accounts WHERE provisioner = ?1", [id])
        .map_err(db_err)?;
    Ok(())
}
