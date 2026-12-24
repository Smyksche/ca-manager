//! Moves of CAs between CA servers.

use ca_protocol::CaView;
use rusqlite::{OptionalExtension, Row, params};

use super::{Db, Result, StoreError};

/// Phase of a move, see `0006_ca_moves.sql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MovePhase {
    Copy,
    Activate,
    Cleanup,
}

impl MovePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Activate => "activate",
            Self::Cleanup => "cleanup",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CaMove {
    pub ca_id: String,
    pub move_id: String,
    pub source: String,
    pub target: String,
    pub port: u16,
    pub dns_names: Vec<String>,
    pub phase: MovePhase,
    /// Start the CA on the target?
    pub start: bool,
    /// Reason for the interruption.
    pub error: String,
    pub started_by: String,
    pub started_at: i64,
}

const COLUMNS: &str =
    "ca_id, move_id, source, target, port, dns_names, phase, start, error, started_by, started_at";

fn from_row(r: &Row<'_>) -> rusqlite::Result<CaMove> {
    Ok(CaMove {
        ca_id: r.get(0)?,
        move_id: r.get(1)?,
        source: r.get(2)?,
        target: r.get(3)?,
        port: r.get(4)?,
        dns_names: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default(),
        phase: match r.get::<_, String>(6)?.as_str() {
            "copy" => MovePhase::Copy,
            "cleanup" => MovePhase::Cleanup,
            _ => MovePhase::Activate,
        },
        start: r.get(7)?,
        error: r.get(8)?,
        started_by: r.get(9)?,
        started_at: r.get(10)?,
    })
}

impl Db<'_> {
    pub fn ca_moves(&self) -> Result<Vec<CaMove>> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {COLUMNS} FROM ca_moves"))?;
        let rows = stmt.query_map([], from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn ca_move(&self, ca: &str) -> Result<Option<CaMove>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM ca_moves WHERE ca_id = ?1"),
                [ca],
                from_row,
            )
            .optional()?)
    }

    /// [`StoreError::Conflict`] if the CA is already being moved.
    pub fn create_ca_move(&self, m: &CaMove) -> Result<()> {
        let dns = serde_json::to_string(&m.dns_names)
            .map_err(|e| StoreError::Other(format!("encode DNS names: {e}")))?;
        self.conn.execute(
            &format!("INSERT INTO ca_moves ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"),
            params![
                m.ca_id,
                m.move_id,
                m.source,
                m.target,
                m.port,
                dns,
                m.phase.as_str(),
                m.start,
                m.error,
                m.started_by,
                self.now
            ],
        )?;
        Ok(())
    }

    pub fn set_ca_move(&self, ca: &str, phase: MovePhase, start: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE ca_moves SET phase = ?2, start = ?3 WHERE ca_id = ?1",
            params![ca, phase.as_str(), start],
        )?;
        Ok(())
    }

    pub fn set_ca_move_error(&self, ca: &str, error: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE ca_moves SET error = ?2 WHERE ca_id = ?1",
            [ca, error],
        )?;
        Ok(())
    }

    pub fn delete_ca_move(&self, ca: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM ca_moves WHERE ca_id = ?1", [ca])?;
        Ok(())
    }

    /// From now on, the target is responsible for the CA; `None` = the local node.
    pub fn ca_moved(&self, node: Option<&str>, view: &CaView) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        self.delete_remote_ca(&view.id)?;
        if let Some(node) = node {
            self.put_remote_ca(node, view)?;
        }
        self.set_ca_move(&view.id, MovePhase::Cleanup, false)?;
        tx.commit()?;
        Ok(())
    }
}
