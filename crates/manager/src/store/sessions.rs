use rusqlite::{OptionalExtension, params};

use super::{Db, Result};

/// Sign-in session. `id` is the SHA-256 (hex) of the cookie token.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub user_id: i64,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_seen_at: i64,
    pub ip: String,
    pub user_agent: String,
    /// Verified claims of the ID token (JSON); empty without OIDC.
    pub claims: String,
}

impl Db<'_> {
    pub fn create_session(&self, s: &Session) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sessions (id, user_id, created_at, expires_at, last_seen_at, ip, user_agent, claims)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![s.id, s.user_id, s.created_at, s.expires_at, s.last_seen_at, s.ip, s.user_agent, s.claims],
        )?;
        Ok(())
    }

    pub fn find_session(&self, id: &str) -> Result<Option<Session>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, user_id, created_at, expires_at, last_seen_at, ip, user_agent, claims FROM sessions WHERE id = ?1",
                [id],
                |r| {
                    Ok(Session {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        created_at: r.get(2)?,
                        expires_at: r.get(3)?,
                        last_seen_at: r.get(4)?,
                        ip: r.get(5)?,
                        user_agent: r.get(6)?,
                        claims: r.get(7)?,
                    })
                },
            )
            .optional()?)
    }

    /// Updates last activity and expiry.
    pub fn touch_session(&self, id: &str, last_seen: i64, expires: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE sessions SET last_seen_at = ?1, expires_at = ?2 WHERE id = ?3",
            params![last_seen, expires, id],
        )?;
        Ok(())
    }

    pub fn delete_session(&self, id: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM sessions WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Deletes all sessions of a user except `except`.
    pub fn delete_user_sessions(&self, user_id: i64, except: Option<&str>) -> Result<()> {
        self.conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND id <> ?2",
            params![user_id, except.unwrap_or("")],
        )?;
        Ok(())
    }

    /// Removes expired sessions and returns their number.
    pub fn delete_expired_sessions(&self) -> Result<usize> {
        Ok(self
            .conn
            .execute("DELETE FROM sessions WHERE expires_at < ?1", [self.now])?)
    }
}
