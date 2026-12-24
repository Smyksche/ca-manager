//! Identity providers, pending sign-ins and external users.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::{Db, Result, Role, StoreError, User};

/// Kind of an identity provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdpType {
    Oidc,
    Oauth2,
    Ldap,
}

impl IdpType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Oauth2 => "oauth2",
            Self::Ldap => "ldap",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "oidc" => Some(Self::Oidc),
            "oauth2" => Some(Self::Oauth2),
            "ldap" => Some(Self::Ldap),
            _ => None,
        }
    }

    pub(super) fn column(r: &Row<'_>, i: usize) -> rusqlite::Result<Self> {
        let s: String = r.get(i)?;
        Self::parse(&s).ok_or_else(|| {
            rusqlite::Error::InvalidColumnType(i, "type".into(), rusqlite::types::Type::Text)
        })
    }
}

/// A configured identity provider.
#[derive(Debug, Clone)]
pub struct Idp {
    pub id: String,
    pub kind: IdpType,
    pub name: String,
    pub enabled: bool,
    pub position: i64,
    /// JSON, see [`crate::idp::config`].
    pub config: String,
    /// Sealed; empty = none.
    pub secret: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// A pending sign-in via redirect.
#[derive(Debug)]
pub struct AuthFlow {
    /// SHA-256 of the `state`.
    pub id: String,
    pub idp_id: String,
    pub nonce: String,
    pub code_verifier: String,
    pub expires_at: i64,
}

/// What an identity provider says about a user.
#[derive(Debug)]
pub struct ExternalUser {
    pub idp_id: String,
    pub external_id: String,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub role: Role,
}

const COLUMNS: &str = "id, type, name, enabled, position, config, secret, created_at, updated_at";

fn from_row(r: &Row<'_>) -> rusqlite::Result<Idp> {
    Ok(Idp {
        id: r.get(0)?,
        kind: IdpType::column(r, 1)?,
        name: r.get(2)?,
        enabled: r.get(3)?,
        position: r.get(4)?,
        config: r.get(5)?,
        secret: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

impl Db<'_> {
    /// Creates a provider. [`StoreError::Conflict`] if the name is taken.
    pub fn create_idp(&self, p: &Idp) -> Result<Idp> {
        self.conn.execute(
            "INSERT INTO identity_providers (id, type, name, enabled, position, config, secret, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
            params![p.id, p.kind.as_str(), p.name, p.enabled, p.position, p.config, p.secret, self.now],
        )?;
        self.get_idp(&p.id)
    }

    /// Saves name, status, order, configuration and secret.
    pub fn update_idp(&self, p: &Idp) -> Result<Idp> {
        self.conn.execute(
            "UPDATE identity_providers SET name = ?1, enabled = ?2, position = ?3, config = ?4, secret = ?5, updated_at = ?6
             WHERE id = ?7",
            params![p.name, p.enabled, p.position, p.config, p.secret, self.now, p.id],
        )?;
        self.get_idp(&p.id)
    }

    pub fn get_idp(&self, id: &str) -> Result<Idp> {
        Ok(self.conn.query_row(
            &format!("SELECT {COLUMNS} FROM identity_providers WHERE id = ?1"),
            [id],
            from_row,
        )?)
    }

    /// All providers in display order.
    pub fn list_idps(&self) -> Result<Vec<Idp>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM identity_providers ORDER BY position, name COLLATE NOCASE"
        ))?;
        let rows = stmt.query_map([], from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Deletes a provider together with its users.
    pub fn delete_idp(&self, id: &str) -> Result<()> {
        match self
            .conn
            .execute("DELETE FROM identity_providers WHERE id = ?1", [id])?
        {
            0 => Err(StoreError::NotFound),
            _ => Ok(()),
        }
    }

    pub fn count_idp_users(&self, id: &str) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM users WHERE idp_id = ?1", [id], |r| {
                r.get(0)
            })?)
    }

    /// Ends the sessions of all users of a provider.
    pub fn delete_idp_sessions(&self, id: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE idp_id = ?1)",
            [id],
        )?;
        Ok(())
    }

    /// Saves a pending sign-in and cleans up expired ones.
    pub fn create_auth_flow(&self, f: &AuthFlow) -> Result<()> {
        self.conn
            .execute("DELETE FROM auth_flows WHERE expires_at <= ?1", [self.now])?;
        self.conn.execute(
            "INSERT INTO auth_flows (id, idp_id, nonce, code_verifier, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![f.id, f.idp_id, f.nonce, f.code_verifier, f.expires_at],
        )?;
        Ok(())
    }

    /// Returns a pending sign-in exactly once and deletes it.
    pub fn take_auth_flow(&self, id: &str) -> Result<Option<AuthFlow>> {
        let flow = self
            .conn
            .query_row(
                "DELETE FROM auth_flows WHERE id = ?1 RETURNING id, idp_id, nonce, code_verifier, expires_at",
                [id],
                |r| {
                    Ok(AuthFlow {
                        id: r.get(0)?,
                        idp_id: r.get(1)?,
                        nonce: r.get(2)?,
                        code_verifier: r.get(3)?,
                        expires_at: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(flow.filter(|f| self.now < f.expires_at))
    }

    pub fn find_external_user(&self, idp_id: &str, external_id: &str) -> Result<Option<User>> {
        let id: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM users WHERE idp_id = ?1 AND external_id = ?2",
                [idp_id, external_id],
                |r| r.get(0),
            )
            .optional()?;
        id.map(|id| self.get_user(id)).transpose()
    }

    /// Creates a user without a local password.
    /// [`StoreError::Conflict`] if the name is taken.
    pub fn create_external_user(&self, e: &ExternalUser) -> Result<User> {
        self.conn.execute(
            "INSERT INTO users (username, password_hash, role, display_name, email, idp_id, external_id, created_at, updated_at)
             VALUES (?1, '', ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![e.username, e.role.as_str(), e.display_name, e.email, e.idp_id, e.external_id, self.now],
        )?;
        self.get_user(self.conn.last_insert_rowid())
    }

    /// Takes over role, display name and email from the provider. The
    /// username only if it is free.
    pub fn sync_external_user(&self, id: i64, e: &ExternalUser) -> Result<User> {
        self.conn.execute(
            "UPDATE users SET role = ?1, display_name = ?2, email = ?3, updated_at = ?4 WHERE id = ?5",
            params![e.role.as_str(), e.display_name, e.email, self.now, id],
        )?;
        self.conn.execute(
            "UPDATE OR IGNORE users SET username = ?1 WHERE id = ?2",
            params![e.username, id],
        )?;
        self.get_user(id)
    }
}
