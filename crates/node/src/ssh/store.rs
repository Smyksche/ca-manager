//! Table of issued SSH certificates.

use ca_protocol::{CertStatus, SshCertType, SshPerson};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};

use crate::R;
use crate::db::{db_err, like};
use crate::internal;

#[derive(Debug, Clone)]
pub struct SshRow {
    pub blob: Vec<u8>,
    pub provisioner_id: String,
    pub revoked_at: Option<i64>,
    pub reason_code: Option<u8>,
    pub reason: Option<String>,
    pub person: Option<SshPerson>,
}

const COLS: &str = "blob, provisioner_id, revoked_at, reason_code, reason, person";

fn person_key(p: &SshPerson) -> String {
    format!("{}\n{}", p.issuer, p.subject)
}

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SshRow> {
    Ok(SshRow {
        blob: r.get(0)?,
        provisioner_id: r.get(1)?,
        revoked_at: r.get(2)?,
        reason_code: r.get(3)?,
        reason: r.get(4)?,
        person: serde_json::from_str(&r.get::<_, String>(5)?).ok(),
    })
}

#[derive(Debug)]
pub struct NewSshCert<'a> {
    pub serial: &'a str,
    pub host: bool,
    pub issued_at: i64,
    pub valid_after: i64,
    pub valid_before: i64,
    pub provisioner: &'a str,
    pub provisioner_id: &'a str,
    pub search: &'a str,
    pub blob: &'a [u8],
    pub person: Option<&'a SshPerson>,
}

pub fn insert(c: &Connection, n: &NewSshCert<'_>) -> R<()> {
    let person = match n.person {
        Some(p) => serde_json::to_string(p).map_err(|e| internal(e.to_string()))?,
        None => String::new(),
    };
    c.execute(
        "INSERT INTO ssh_certificates
            (serial, host, issued_at, valid_after, valid_before, provisioner, provisioner_id, search, blob,
             person, person_key)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            n.serial,
            n.host,
            n.issued_at,
            n.valid_after,
            n.valid_before,
            n.provisioner,
            n.provisioner_id,
            n.search,
            n.blob,
            person,
            n.person.map(person_key).unwrap_or_default()
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

pub fn get(c: &Connection, serial: &str) -> R<Option<SshRow>> {
    c.query_row(
        &format!("SELECT {COLS} FROM ssh_certificates WHERE serial = ?1"),
        [serial],
        row,
    )
    .optional()
    .map_err(db_err)
}

#[derive(Debug, Clone, Default)]
pub struct Query {
    /// Search term, in lower case.
    pub term: String,
    pub status: Option<CertStatus>,
    pub kind: Option<SshCertType>,
    pub now: i64,
    pub offset: usize,
    pub limit: usize,
}

/// Returns one page and the total number of matches.
pub fn list(c: &Connection, q: &Query) -> R<(Vec<SshRow>, usize)> {
    let mut cond = vec!["1 = 1".to_string()];
    let mut args: Vec<Value> = Vec::new();
    match q.status {
        Some(CertStatus::Valid) => {
            cond.push(format!("revoked_at IS NULL AND valid_before > {}", q.now));
        }
        Some(CertStatus::Expired) => {
            cond.push(format!("revoked_at IS NULL AND valid_before <= {}", q.now));
        }
        Some(CertStatus::Revoked) => cond.push("revoked_at IS NOT NULL".into()),
        None => {}
    }
    if let Some(kind) = q.kind {
        cond.push(format!("host = {}", u8::from(kind == SshCertType::Host)));
    }
    if !q.term.is_empty() {
        args.push(like(&q.term).into());
        cond.push("search LIKE ?1 ESCAPE '\\'".into());
    }
    let wh = cond.join(" AND ");
    let total: i64 = c
        .query_row(
            &format!("SELECT COUNT(*) FROM ssh_certificates WHERE {wh}"),
            params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .map_err(db_err)?;
    let mut st = c
        .prepare(&format!(
            "SELECT {COLS} FROM ssh_certificates WHERE {wh}
             ORDER BY valid_after DESC, serial LIMIT {} OFFSET {}",
            q.limit, q.offset
        ))
        .map_err(db_err)?;
    let rows = st
        .query_map(params_from_iter(args.iter()), row)
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    Ok((rows, usize::try_from(total).unwrap_or(0)))
}

/// Count per status and type; entries with 0 are omitted.
pub fn counts(c: &Connection, now: i64) -> R<Vec<(&'static str, usize)>> {
    const KEYS: [&str; 5] = ["valid", "expired", "revoked", "user", "host"];
    c.query_row(
        "SELECT
            COALESCE(SUM(revoked_at IS NULL AND valid_before > ?1), 0),
            COALESCE(SUM(revoked_at IS NULL AND valid_before <= ?1), 0),
            COALESCE(SUM(revoked_at IS NOT NULL), 0),
            COALESCE(SUM(host = 0), 0),
            COALESCE(SUM(host = 1), 0)
         FROM ssh_certificates",
        [now],
        |r| {
            let mut out = Vec::new();
            for (i, k) in KEYS.into_iter().enumerate() {
                let n: i64 = r.get(i)?;
                if n > 0 {
                    out.push((k, usize::try_from(n).unwrap_or(0)));
                }
            }
            Ok(out)
        },
    )
    .map_err(db_err)
}

pub fn revoke(c: &Connection, serial: &str, at: i64, code: u8, reason: &str) -> R<bool> {
    let n = c
        .execute(
            "UPDATE ssh_certificates SET revoked_at = ?2, reason_code = ?3, reason = ?4
             WHERE serial = ?1 AND revoked_at IS NULL",
            params![serial, at, code, reason],
        )
        .map_err(db_err)?;
    Ok(n == 1)
}

/// The newest certificates of a person.
pub fn by_person(c: &Connection, person: &SshPerson, limit: usize) -> R<Vec<SshRow>> {
    c.prepare(&format!(
        "SELECT {COLS} FROM ssh_certificates WHERE person_key = ?1
         ORDER BY valid_after DESC, serial LIMIT {limit}"
    ))
    .and_then(|mut st| st.query_map([person_key(person)], row)?.collect())
    .map_err(db_err)
}

/// Revokes all certificates of a person that are still valid and returns their number.
pub fn revoke_person(
    c: &Connection,
    person: &SshPerson,
    at: i64,
    code: u8,
    reason: &str,
) -> R<usize> {
    c.execute(
        "UPDATE ssh_certificates SET revoked_at = ?2, reason_code = ?3, reason = ?4
         WHERE person_key = ?1 AND revoked_at IS NULL AND valid_before > ?2",
        params![person_key(person), at, code, reason],
    )
    .map_err(db_err)
}

/// Content of the revocation list.
#[derive(Debug, Default)]
pub struct Revoked {
    pub user: Vec<u64>,
    pub host: Vec<u64>,
    /// Time of the last revocation.
    pub last: Option<i64>,
}

/// Revoked certificates that have not expired yet.
pub fn revoked(c: &Connection, now: i64) -> R<Revoked> {
    let mut out = Revoked {
        last: c
            .query_row("SELECT MAX(revoked_at) FROM ssh_certificates", [], |r| {
                r.get(0)
            })
            .map_err(db_err)?,
        ..Default::default()
    };
    let mut st = c
        .prepare(
            "SELECT serial, host FROM ssh_certificates WHERE revoked_at IS NOT NULL AND valid_before > ?1",
        )
        .map_err(db_err)?;
    let rows = st
        .query_map([now], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))
        .map_err(db_err)?;
    for entry in rows {
        let (serial, host) = entry.map_err(db_err)?;
        if let Ok(serial) = serial.parse() {
            if host { &mut out.host } else { &mut out.user }.push(serial);
        }
    }
    Ok(out)
}
