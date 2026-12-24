use std::collections::HashSet;

use ca_protocol::{CaView, SshFiles};
use rusqlite::{OptionalExtension, Row, params};

use super::{Db, Result, StoreError};

/// Paired remote CA server.
#[derive(Debug, Clone)]
pub struct NodeRow {
    pub id: String,
    pub name: String,
    pub address: String,
    pub version: String,
    pub hostname: String,
    /// Expiry of the control certificate (Unix milliseconds).
    pub cert_not_after: i64,
    pub last_seen_at: Option<i64>,
    pub created_at: i64,
}

/// Last known state of a CA on a remote server.
#[derive(Debug, Clone)]
pub struct RemoteCa {
    pub node_id: String,
    pub view: CaView,
}

const COLUMNS: &str =
    "id, name, address, version, hostname, cert_not_after, last_seen_at, created_at";

fn from_row(r: &Row<'_>) -> rusqlite::Result<NodeRow> {
    Ok(NodeRow {
        id: r.get(0)?,
        name: r.get(1)?,
        address: r.get(2)?,
        version: r.get(3)?,
        hostname: r.get(4)?,
        cert_not_after: r.get(5)?,
        last_seen_at: r.get(6)?,
        created_at: r.get(7)?,
    })
}

fn view_json(v: &CaView) -> Result<String> {
    serde_json::to_string(v).map_err(|e| StoreError::Other(format!("encode CA: {e}")))
}

fn changed(n: usize) -> Result<()> {
    if n == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

impl Db<'_> {
    /// Certificate (DER) and sealed key of the control CA.
    pub fn control_ca(&self) -> Result<Option<(Vec<u8>, String)>> {
        Ok(self
            .conn
            .query_row("SELECT cert, key FROM control_ca", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?)
    }

    pub fn create_control_ca(&self, cert: &[u8], key: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO control_ca (id, cert, key, created_at) VALUES (1, ?1, ?2, ?3)",
            params![cert, key, self.now],
        )?;
        Ok(())
    }

    /// Removes the control CA and all pairings. Returns the number of CA servers.
    pub fn reset_nodes(&self) -> Result<usize> {
        let tx = self.conn.unchecked_transaction()?;
        let n = tx.execute("DELETE FROM nodes", [])?;
        tx.execute("DELETE FROM control_ca", [])?;
        tx.execute("DELETE FROM ca_moves", [])?;
        tx.commit()?;
        Ok(n)
    }

    /// All paired CA servers, sorted by name.
    pub fn list_nodes(&self) -> Result<Vec<NodeRow>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM nodes ORDER BY name COLLATE NOCASE"
        ))?;
        let rows = stmt.query_map([], from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn get_node(&self, id: &str) -> Result<NodeRow> {
        Ok(self.conn.query_row(
            &format!("SELECT {COLUMNS} FROM nodes WHERE id = ?1"),
            [id],
            from_row,
        )?)
    }

    /// [`StoreError::Conflict`] if the name is taken.
    pub fn create_node(&self, n: &NodeRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO nodes (id, name, address, version, hostname, cert_not_after, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                n.id,
                n.name,
                n.address,
                n.version,
                n.hostname,
                n.cert_not_after,
                self.now
            ],
        )?;
        Ok(())
    }

    pub fn update_node(&self, id: &str, name: &str, address: &str) -> Result<()> {
        changed(self.conn.execute(
            "UPDATE nodes SET name = ?1, address = ?2 WHERE id = ?3",
            params![name, address, id],
        )?)
    }

    pub fn set_node_cert(&self, id: &str, not_after: i64) -> Result<()> {
        changed(self.conn.execute(
            "UPDATE nodes SET cert_not_after = ?1 WHERE id = ?2",
            params![not_after, id],
        )?)
    }

    pub fn delete_node(&self, id: &str) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        changed(tx.execute("DELETE FROM nodes WHERE id = ?1", [id])?)?;
        tx.execute(
            "DELETE FROM ca_moves WHERE source = ?1 OR target = ?1",
            [id],
        )?;
        Ok(tx.commit()?)
    }

    /// The node was reachable.
    pub fn node_seen(&self, id: &str, version: &str, hostname: &str) -> Result<()> {
        changed(self.conn.execute(
            "UPDATE nodes SET last_seen_at = ?1, version = ?2, hostname = ?3 WHERE id = ?4",
            params![self.now, version, hostname, id],
        )?)
    }

    /// All CAs of remote servers.
    pub fn remote_cas(&self) -> Result<Vec<RemoteCa>> {
        let mut stmt = self.conn.prepare("SELECT node_id, view FROM cas")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (node_id, view) = row?;
            out.push(remote_ca(node_id, &view)?);
        }
        Ok(out)
    }

    /// State of a CA; `None` if it is not on a remote server.
    pub fn remote_ca(&self, id: &str) -> Result<Option<RemoteCa>> {
        self.conn
            .query_row("SELECT node_id, view FROM cas WHERE id = ?1", [id], |r| {
                Ok((r.get(0)?, r.get::<_, String>(1)?))
            })
            .optional()?
            .map(|(node_id, view): (String, _)| remote_ca(node_id, &view))
            .transpose()
    }

    /// Remembers the state of a CA. `false` if the ID already belongs to
    /// another server; then nothing changes.
    pub fn put_remote_ca(&self, node_id: &str, view: &CaView) -> Result<bool> {
        let n = self.conn.execute(
            "INSERT INTO cas (id, node_id, view) VALUES (?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET view = excluded.view
             WHERE node_id = excluded.node_id",
            params![view.id, node_id, view_json(view)?],
        )?;
        Ok(n > 0)
    }

    /// Last known SSH files of a CA on a remote server.
    pub fn remote_ssh_files(&self, id: &str) -> Result<Option<SshFiles>> {
        let raw: Option<String> = self
            .conn
            .query_row("SELECT ssh_files FROM cas WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?
            .flatten();
        raw.map(|r| {
            serde_json::from_str(&r)
                .map_err(|e| StoreError::Other(format!("read stored SSH files: {e}")))
        })
        .transpose()
    }

    /// Remembers the SSH files; writes only on changes.
    pub fn put_remote_ssh_files(&self, id: &str, files: &SshFiles) -> Result<()> {
        let raw = serde_json::to_string(files)
            .map_err(|e| StoreError::Other(format!("encode SSH files: {e}")))?;
        self.conn.execute(
            "UPDATE cas SET ssh_files = ?2 WHERE id = ?1 AND ssh_files IS NOT ?2",
            params![id, raw],
        )?;
        Ok(())
    }

    pub fn delete_remote_ca(&self, id: &str) -> Result<()> {
        self.conn.execute("DELETE FROM cas WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Syncs the CAs of a server with its list. Returns IDs that are already
    /// taken by another server.
    pub fn sync_remote_cas(&self, node_id: &str, views: &[CaView]) -> Result<Vec<String>> {
        let tx = self.conn.unchecked_transaction()?;
        let keep: HashSet<&str> = views.iter().map(|v| v.id.as_str()).collect();
        let known: Vec<String> = {
            let mut stmt = tx.prepare("SELECT id FROM cas WHERE node_id = ?1")?;
            let rows = stmt.query_map([node_id], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for id in known.iter().filter(|id| !keep.contains(id.as_str())) {
            self.delete_remote_ca(id)?;
        }
        let mut foreign = Vec::new();
        for v in views {
            if !self.put_remote_ca(node_id, v)? {
                foreign.push(v.id.clone());
            }
        }
        tx.commit()?;
        Ok(foreign)
    }
}

fn remote_ca(node_id: String, view: &str) -> Result<RemoteCa> {
    let view = serde_json::from_str(view)
        .map_err(|e| StoreError::Other(format!("read stored CA: {e}")))?;
    Ok(RemoteCa { node_id, view })
}
