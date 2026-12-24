//! SQLite database of CA Manager.
//!
//! A single connection behind a mutex: that is enough for an admin UI, and
//! there are no `SQLITE_BUSY` errors. Calls from async code go through
//! [`Store::call`] in a blocking thread.

mod audit;
mod idps;
mod moves;
mod nodes;
mod sessions;
mod users;

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use rusqlite::Connection;

pub use audit::{AuditEntry, AuditFilter, NewAuditEntry};
pub use idps::{AuthFlow, ExternalUser, Idp, IdpType};
pub use moves::{CaMove, MovePhase};
pub use nodes::{NodeRow, RemoteCa};
pub use sessions::Session;
pub use users::{Role, Source, User, UserUpdate};

use crate::clock::Clock;

/// Schema migrations; the position corresponds to `PRAGMA user_version`.
const MIGRATIONS: &[&str] = &[
    include_str!("migrations/0001_init.sql"),
    include_str!("migrations/0002_nodes.sql"),
    include_str!("migrations/0003_ssh.sql"),
    include_str!("migrations/0004_identity_providers.sql"),
    include_str!("migrations/0005_user_role.sql"),
    include_str!("migrations/0006_ca_moves.sql"),
];

/// Errors of the database layer.
#[derive(Debug)]
pub enum StoreError {
    NotFound,
    /// Unique constraint violated.
    Conflict,
    Db(rusqlite::Error),
    Other(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("not found"),
            Self::Conflict => f.write_str("already exists"),
            Self::Db(e) => write!(f, "database: {e}"),
            Self::Other(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        match &e {
            rusqlite::Error::QueryReturnedNoRows => Self::NotFound,
            rusqlite::Error::SqliteFailure(f, _)
                if f.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                    || f.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY =>
            {
                Self::Conflict
            }
            _ => Self::Db(e),
        }
    }
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;

/// Access point to the database.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    clock: Clock,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Store")
    }
}

/// An open connection along with the time of the call.
#[derive(Debug)]
pub struct Db<'a> {
    conn: &'a Connection,
    now: i64,
}

impl Store {
    /// Opens (or creates) the database and applies migrations.
    pub fn open(path: &Path, clock: Clock) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Self::init(conn, clock)
    }

    /// In-memory database (for tests).
    pub fn open_in_memory(clock: Clock) -> Result<Self> {
        Self::init(Connection::open_in_memory()?, clock)
    }

    fn init(mut conn: Connection, clock: Clock) -> Result<Self> {
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        migrate(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            clock,
        })
    }

    /// Runs `f` synchronously (command line, startup).
    pub fn with<R>(&self, f: impl FnOnce(&Db<'_>) -> Result<R>) -> Result<R> {
        // The connection is still usable after a panic.
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        f(&Db {
            conn: &conn,
            now: self.clock.now_ms(),
        })
    }

    /// Runs `f` in a blocking thread.
    pub async fn call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&Db<'_>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.with(f))
            .await
            .map_err(|e| StoreError::Other(format!("database call aborted: {e}")))?
    }
}

impl Db<'_> {
    /// Time of the call (Unix milliseconds).
    pub fn now(&self) -> i64 {
        self.now
    }
}

fn migrate(conn: &mut Connection) -> Result<()> {
    let current: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let current = usize::try_from(current).unwrap_or(usize::MAX);
    if current > MIGRATIONS.len() {
        return Err(StoreError::Other(format!(
            "The database has schema version {current}, this program only knows {}. Please use a newer version.",
            MIGRATIONS.len()
        )));
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(current) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)
            .map_err(|e| StoreError::Other(format!("Migration {}: {e}", i + 1)))?;
        tx.pragma_update(
            None,
            "user_version",
            i64::try_from(i + 1).unwrap_or(i64::MAX),
        )?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_migration_keeps_users_and_sessions() {
        let mut conn = Connection::open_in_memory().expect("db");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        for sql in &MIGRATIONS[..4] {
            conn.execute_batch(sql).expect("old schema");
        }
        conn.pragma_update(None, "user_version", 4)
            .expect("version");
        conn.execute_batch(
            "INSERT INTO users (username, password_hash, role, created_at, updated_at)
                VALUES ('boss', 'x', 'admin', 1, 1), ('reader', 'x', 'viewer', 1, 1);
             INSERT INTO sessions (id, user_id, created_at, expires_at, last_seen_at) VALUES ('s', 1, 1, 9, 1);",
        )
        .expect("data");
        migrate(&mut conn).expect("migration");
        let store = Store::init(conn, Clock::from_fn(|| 5)).expect("open");
        let (roles, session) = store
            .with(|db| Ok((db.list_users()?, db.find_session("s")?)))
            .expect("read");
        let roles: Vec<_> = roles.iter().map(|u| u.role).collect();
        assert_eq!(roles, [Role::Admin, Role::Viewer]);
        assert_eq!(session.expect("session").claims, "");
        store
            .with(|db| db.create_user("x", "x", Role::User))
            .expect("new role");
    }

    #[test]
    fn migrations_are_idempotent() {
        let mut conn = Connection::open_in_memory().expect("db");
        migrate(&mut conn).expect("first migration");
        migrate(&mut conn).expect("second migration");
        let v: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .expect("version");
        assert_eq!(usize::try_from(v).ok(), Some(MIGRATIONS.len()));
    }
}
