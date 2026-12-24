use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::{Db, IdpType, Result, StoreError};

/// Role in the web UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Viewer,
    /// Own SSH access only; assigned by an OIDC provider.
    User,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Viewer => "viewer",
            Self::User => "user",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Self::Admin),
            "viewer" => Some(Self::Viewer),
            "user" => Some(Self::User),
            _ => None,
        }
    }

    /// Role for a local account. “User” is not one of them: without signing in
    /// via OIDC, there is no own SSH access.
    pub fn parse_local(s: &str) -> Option<Self> {
        Self::parse(s).filter(|r| *r != Self::User)
    }
}

/// Identity provider that a user comes from.
#[derive(Debug, Clone, Serialize)]
pub struct Source {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: IdpType,
    #[serde(skip)]
    pub enabled: bool,
    /// ID of the user at the provider.
    #[serde(skip)]
    pub external_id: String,
}

/// User of the web UI.
#[derive(Clone)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub role: Role,
    pub disabled: bool,
    pub display_name: String,
    pub email: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_login_at: Option<i64>,
    /// Empty for local accounts.
    pub source: Option<Source>,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("disabled", &self.disabled)
            .finish_non_exhaustive()
    }
}

/// Partial change to a user; `None` leaves the value unchanged.
#[derive(Debug, Default)]
pub struct UserUpdate {
    pub role: Option<Role>,
    pub disabled: Option<bool>,
    pub password_hash: Option<String>,
}

const SELECT: &str =
    "SELECT u.id, u.username, u.password_hash, u.role, u.disabled, u.display_name, u.email,
        u.created_at, u.updated_at, u.last_login_at, p.id, p.name, p.type, p.enabled, u.external_id
    FROM users u LEFT JOIN identity_providers p ON p.id = u.idp_id";

fn from_row(r: &Row<'_>) -> rusqlite::Result<User> {
    let role: String = r.get(3)?;
    Ok(User {
        id: r.get(0)?,
        username: r.get(1)?,
        password_hash: r.get(2)?,
        role: Role::parse(&role).unwrap_or(Role::User),
        disabled: r.get(4)?,
        display_name: r.get(5)?,
        email: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
        last_login_at: r.get(9)?,
        source: match r.get(10)? {
            Some(id) => Some(Source {
                id,
                name: r.get(11)?,
                kind: IdpType::column(r, 12)?,
                enabled: r.get(13)?,
                external_id: r.get(14)?,
            }),
            None => None,
        },
    })
}

impl Db<'_> {
    /// Creates a user. [`StoreError::Conflict`] if the name is taken.
    pub fn create_user(&self, username: &str, password_hash: &str, role: Role) -> Result<User> {
        self.conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)",
            params![username, password_hash, role.as_str(), self.now],
        )?;
        self.get_user(self.conn.last_insert_rowid())
    }

    pub fn get_user(&self, id: i64) -> Result<User> {
        Ok(self
            .conn
            .query_row(&format!("{SELECT} WHERE u.id = ?1"), [id], from_row)?)
    }

    /// Finds a user by name (case-insensitive).
    pub fn find_user_by_username(&self, username: &str) -> Result<Option<User>> {
        Ok(self
            .conn
            .query_row(
                &format!("{SELECT} WHERE u.username = ?1"),
                [username],
                from_row,
            )
            .optional()?)
    }

    /// All users, sorted by name.
    pub fn list_users(&self) -> Result<Vec<User>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{SELECT} ORDER BY u.username COLLATE NOCASE"))?;
        let rows = stmt.query_map([], from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn count_users(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?)
    }

    /// Active administrators with a local password. Only they can still get in
    /// when all identity providers are down.
    pub fn count_active_local_admins(&self) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND idp_id IS NULL",
            [],
            |r| r.get(0),
        )?)
    }

    pub fn update_user(&self, id: i64, upd: UserUpdate) -> Result<User> {
        let mut u = self.get_user(id)?;
        if let Some(r) = upd.role {
            u.role = r;
        }
        if let Some(d) = upd.disabled {
            u.disabled = d;
        }
        if let Some(h) = upd.password_hash {
            u.password_hash = h;
        }
        self.conn.execute(
            "UPDATE users SET role = ?1, disabled = ?2, password_hash = ?3, updated_at = ?4 WHERE id = ?5",
            params![u.role.as_str(), u.disabled, u.password_hash, self.now, id],
        )?;
        self.get_user(id)
    }

    /// Sets the time of the last sign-in.
    pub fn touch_login(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE users SET last_login_at = ?1 WHERE id = ?2",
            params![self.now, id],
        )?;
        Ok(())
    }

    /// Deletes a user including sessions.
    pub fn delete_user(&self, id: i64) -> Result<()> {
        match self.conn.execute("DELETE FROM users WHERE id = ?1", [id])? {
            0 => Err(StoreError::NotFound),
            _ => Ok(()),
        }
    }
}
