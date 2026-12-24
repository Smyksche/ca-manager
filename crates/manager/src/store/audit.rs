use rusqlite::types::Value;
use rusqlite::{params, params_from_iter};

use super::{Db, Result};

/// New entry in the audit log.
#[derive(Debug, Default)]
pub struct NewAuditEntry {
    pub user_id: Option<i64>,
    pub username: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub success: bool,
    pub ip: String,
    /// JSON object or `None`.
    pub details: Option<String>,
}

/// Stored entry in the audit log.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub user_id: Option<i64>,
    pub username: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub success: bool,
    pub ip: String,
    pub details: Option<String>,
}

/// Filter for [`Db::list_audit`].
#[derive(Debug, Default)]
pub struct AuditFilter {
    /// Prefix of the action, e.g. `user.` or `auth.login`.
    pub action: String,
    pub username: String,
    pub limit: i64,
    pub offset: i64,
}

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

impl Db<'_> {
    pub fn insert_audit(&self, e: &NewAuditEntry) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO audit_log (ts, user_id, username, action, target_type, target_id, success, ip, details)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                self.now,
                e.user_id,
                e.username,
                e.action,
                e.target_type,
                e.target_id,
                e.success,
                e.ip,
                e.details
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Entries (newest first) and the total number of matches.
    pub fn list_audit(&self, f: &AuditFilter) -> Result<(Vec<AuditEntry>, i64)> {
        let limit = if f.limit <= 0 || f.limit > 500 {
            50
        } else {
            f.limit
        };
        let offset = f.offset.max(0);
        let mut cond = Vec::new();
        let mut args: Vec<Value> = Vec::new();
        if !f.action.is_empty() {
            cond.push("action LIKE ? ESCAPE '\\'");
            args.push(Value::Text(format!("{}%", escape_like(&f.action))));
        }
        if !f.username.is_empty() {
            cond.push("username = ? COLLATE NOCASE");
            args.push(Value::Text(f.username.clone()));
        }
        let where_sql = if cond.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", cond.join(" AND "))
        };

        let total: i64 = self.conn.query_row(
            &format!("SELECT COUNT(*) FROM audit_log{where_sql}"),
            params_from_iter(args.iter()),
            |r| r.get(0),
        )?;
        args.push(Value::Integer(limit));
        args.push(Value::Integer(offset));
        let mut stmt = self.conn.prepare(&format!(
            "SELECT id, ts, user_id, username, action, target_type, target_id, success, ip, details
             FROM audit_log{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        ))?;
        let rows = stmt.query_map(params_from_iter(args.iter()), |r| {
            Ok(AuditEntry {
                id: r.get(0)?,
                ts: r.get(1)?,
                user_id: r.get(2)?,
                username: r.get(3)?,
                action: r.get(4)?,
                target_type: r.get(5)?,
                target_id: r.get(6)?,
                success: r.get(7)?,
                ip: r.get(8)?,
                details: r.get(9)?,
            })
        })?;
        Ok((rows.collect::<rusqlite::Result<_>>()?, total))
    }
}

#[cfg(test)]
mod tests {
    use crate::clock::Clock;
    use crate::store::{AuditFilter, NewAuditEntry, Store};

    #[test]
    fn filter_by_prefix_and_user() {
        let store = Store::open_in_memory(Clock::from_fn(|| 1000)).expect("store");
        store
            .with(|db| {
                for (action, user) in [("auth.login", "a"), ("user.create", "a"), ("auth_x", "b")] {
                    db.insert_audit(&NewAuditEntry {
                        action: action.into(),
                        username: user.into(),
                        success: true,
                        ..Default::default()
                    })?;
                }
                // "_" must not act as a wildcard.
                let (items, total) = db.list_audit(&AuditFilter {
                    action: "auth.".into(),
                    ..Default::default()
                })?;
                assert_eq!((items.len(), total), (1, 1));
                let (items, _) = db.list_audit(&AuditFilter {
                    username: "A".into(),
                    ..Default::default()
                })?;
                assert_eq!(items.len(), 2);
                assert_eq!(items[0].action, "user.create");
                let (items, total) = db.list_audit(&AuditFilter {
                    limit: 1,
                    offset: 1,
                    ..Default::default()
                })?;
                assert_eq!((items.len(), total), (1, 3));
                Ok(())
            })
            .expect("queries");
    }
}
