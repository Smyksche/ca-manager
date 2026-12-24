//! Moving a CA to another CA server. The manager controls the process,
//! see the `Move…` messages in `ca-protocol`.
//!
//! There are never two usable copies: the original is locked before copying,
//! and the new copy stays locked until [`MoveActivate`]. Both records are
//! kept in the CA's database and survive a restart.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_pki::ssh::CertType;
use ca_pki::{KeyPair, TransferKey};
use ca_protocol::*;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::backup::copy_without_secrets;
use crate::ca::{Ca, history_id, key_aad};
use crate::create::clean_dns;
use crate::db::{self, Move};
use crate::ssh::SshCa;
use crate::{Inner, R, internal, invalid, lock, now, server, webhooks};

/// Directory for unfinished copies; emptied on startup.
pub(crate) const DIR: &str = "moves";

/// Sealed values in plain text, readable only by the target while in transit.
#[derive(Serialize, Deserialize)]
struct Secrets {
    /// Purpose → PKCS#8 (base64).
    keys: BTreeMap<String, String>,
    /// Webhook ID → secret (base64).
    webhooks: BTreeMap<String, String>,
}

fn pki(e: ca_pki::Error) -> NodeError {
    internal(e.0)
}

fn io(what: &str) -> impl Fn(std::io::Error) -> NodeError + '_ {
    move |e| internal(format!("{what}: {e}"))
}

/// Binds the secrets to the move, the CA and the database copy.
fn context(move_id: &str, id: &str, sha256: &str) -> Vec<u8> {
    format!("move:{move_id}:{id}:{sha256}").into_bytes()
}

fn decode(data: &str) -> R<Vec<u8>> {
    STANDARD.decode(data).map_err(|_| invalid("Invalid data."))
}

fn hash(path: &Path) -> R<(u64, String)> {
    let bytes = std::fs::read(path).map_err(io("Reading the copy"))?;
    Ok((bytes.len() as u64, ca_pki::hex(&ca_pki::sha256(&bytes))))
}

/// Flushes the file and its directory entry to disk.
fn sync(path: &Path) -> R<()> {
    std::fs::File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(io("Syncing the copy"))
}

impl Inner {
    fn move_dir(&self, move_id: &str) -> R<PathBuf> {
        if !valid_move_id(move_id) {
            return Err(invalid("Invalid move ID."));
        }
        Ok(self.opts.dir.join(DIR).join(move_id))
    }

    fn fresh_move_dir(&self, move_id: &str) -> R<PathBuf> {
        let dir = self.move_dir(move_id)?;
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(io("Creating the directory"))?;
        Ok(dir)
    }

    /// Checks name and port on the target; `create` must be held.
    fn move_target_free(&self, id: &str, name: &str, port: u16) -> R<()> {
        if let Ok(ca) = self.ca(id)
            && ca.move_role().is_none()
        {
            return Err(invalid("The target already has a CA with this ID."));
        }
        if self.name_taken(name, Some(id)) {
            return Err(invalid(format!(
                "The target already has an active CA with the name “{name}”."
            )));
        }
        if port < 1024 {
            return Err(invalid("The port must be between 1024 and 65535."));
        }
        if self.used_ports(Some(id)).contains(&port)
            || !server::port_free(&self.opts.bind_host, port)
        {
            return Err(invalid(format!(
                "Port {port} is already in use on the target."
            )));
        }
        Ok(())
    }

    // ---- Target ----------------------------------------------------------------

    pub(crate) fn move_begin(&self, req: MoveBegin) -> R<MoveBeginReply> {
        if !valid_ca_id(&req.id) {
            return Err(invalid("Invalid CA ID."));
        }
        let dns_names = clean_dns(&req.dns_names)?;
        // Copy from an earlier attempt that was not completed.
        if let Ok(ca) = self.ca(&req.id) {
            let _op = lock(&ca.op);
            if ca.move_role() == Some(MoveRole::In) {
                self.remove_ca(&ca)?;
            }
        }
        let port = {
            let _create = lock(&self.create);
            let port = match req.port {
                0 => self.free_port()?,
                p => p,
            };
            self.move_target_free(&req.id, &req.name, port)?;
            port
        };
        self.fresh_move_dir(&req.move_id)?;
        let key = TransferKey::generate().map_err(pki)?;
        let recipient = key.public().map_err(pki)?;
        lock(&self.incoming).insert(req.move_id, Arc::new(key));
        Ok(MoveBeginReply {
            recipient,
            port,
            dns_names,
        })
    }

    pub(crate) fn move_write(&self, req: MoveWrite) -> R<()> {
        let path = self.move_dir(&req.move_id)?.join("ca.db");
        if !lock(&self.incoming).contains_key(&req.move_id) {
            return Err(interrupted());
        }
        let data = decode(&req.data)?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(io("Writing the copy"))?;
        if f.metadata().map_err(io("Writing the copy"))?.len() != req.offset {
            return Err(invalid("The transfer is incomplete."));
        }
        f.write_all(&data).map_err(io("Writing the copy"))
    }

    pub(crate) fn move_commit(&self, req: MoveCommit) -> R<()> {
        let dir = self.move_dir(&req.move_id)?;
        let key = lock(&self.incoming)
            .get(&req.move_id)
            .cloned()
            .ok_or_else(interrupted)?;
        let path = dir.join("ca.db");
        if hash(&path)? != (req.size, req.sha256.clone()) {
            return Err(invalid("The transferred data is corrupted."));
        }
        let aad = context(&req.move_id, &req.id, &req.sha256);
        let secrets = key.open(&req.secrets, &aad).map_err(pki)?;
        let secrets: Secrets =
            serde_json::from_slice(&secrets).map_err(|e| internal(e.to_string()))?;
        let name = self.adopt(&req, &path, &secrets)?;

        // Trial run: can the copy be loaded, and do the keys match?
        self.check_keys(&Ca::load(dir.clone())?)?;
        sync(&path)?;
        sync(&dir)?;

        // Locked leftover of an earlier move away from here. Lock order as
        // everywhere: first `op`, then `create`.
        let old = self.ca(&req.id).ok();
        let _op = old.as_ref().map(|ca| lock(&ca.op));
        let _create = lock(&self.create);
        self.move_target_free(&req.id, &name, req.port)?;
        if let Some(old) = &old {
            self.remove_ca(old)?;
        }
        let cas = self.opts.dir.join("cas");
        let target = cas.join(&req.id);
        std::fs::rename(&dir, &target).map_err(io("Taking over the copy"))?;
        sync(&cas)?;
        let ca = Arc::new(Ca::load(target)?);
        ca.log.info("CA taken over", &[("move", &req.move_id)]);
        tracing::info!(ca = %req.id, name = %name, port = req.port, "CA taken over, still locked");
        lock(&self.cas).insert(req.id, ca);
        lock(&self.incoming).remove(&req.move_id);
        Ok(())
    }

    /// Turns the transferred database into a CA of this node: own
    /// sealing, new address, locked. Returns the name of the CA.
    fn adopt(&self, req: &MoveCommit, path: &Path, secrets: &Secrets) -> R<String> {
        let version: i64 = Connection::open(path)
            .and_then(|c| c.query_row("PRAGMA user_version", [], |r| r.get(0)))
            .map_err(db::db_err)?;
        if usize::try_from(version).unwrap_or(usize::MAX) > db::latest_version() {
            return Err(invalid(
                "The target runs an older version than the current CA server. Please bring both to the same version.",
            ));
        }
        let c = db::open(path)?;
        let meta = db::load_meta(&c)?;
        if meta.id != req.id || meta.archived_at.is_some() {
            return Err(invalid("The transferred data does not belong to this CA."));
        }
        for (purpose, value) in &secrets.keys {
            let sealed = self
                .sbox
                .seal(&decode(value)?, &key_aad(&req.id, purpose))
                .map_err(pki)?;
            db::put_key(&c, purpose, &sealed)?;
        }
        for (hook, value) in &secrets.webhooks {
            let sealed = self
                .sbox
                .seal(&decode(value)?, &webhooks::aad(&req.id, hook))
                .map_err(pki)?;
            c.execute(
                "UPDATE webhooks SET sealed = ?2 WHERE id = ?1",
                params![hook, sealed],
            )
            .map_err(db::db_err)?;
        }
        let missing: i64 = c
            .query_row("SELECT count(*) FROM webhooks WHERE sealed = ''", [], |r| {
                r.get(0)
            })
            .map_err(db::db_err)?;
        if missing > 0 {
            return Err(internal("Webhook secrets are missing."));
        }
        let mut cfg = crate::config::CaConfig::parse(&db::get_config(&c)?)?;
        if cfg.port != req.port || cfg.dns_names != req.dns_names {
            cfg.port = req.port;
            cfg.dns_names = clean_dns(&req.dns_names)?;
            db::set_config(&c, &cfg.to_raw(), Some((&history_id(), now())))?;
        }
        db::set_move(
            &c,
            Some(&Move {
                move_id: req.move_id.clone(),
                role: Some(MoveRole::In),
                was_running: false,
            }),
        )?;
        Ok(meta.name)
    }

    /// Checks all keys against certificates and public keys.
    fn check_keys(&self, ca: &Ca) -> R<()> {
        ca.load_signer(self)?;
        if let Some(sealed) = ca.with_db(|c| db::get_key(c, "root"))? {
            let der = self
                .sbox
                .open(&sealed, &key_aad(&ca.id, "root"))
                .map_err(pki)?;
            let key = KeyPair::from_pkcs8(&der).map_err(pki)?;
            if !key.matches_spki(&ca.root().spki_der().map_err(pki)?) {
                return Err(internal("The root key does not match the certificate."));
            }
        }
        if let Some(public) = ca.meta().ssh {
            let ssh = SshCa::load(ca, &self.sbox)?;
            for (kind, line) in [(CertType::User, public.user), (CertType::Host, public.host)] {
                let own = ca_pki::ssh::PublicKey::of(ssh.key(kind)).map_err(pki)?;
                if own.line() != line {
                    return Err(internal("An SSH CA key does not match."));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn move_activate(&self, req: MoveActivate) -> R<CaView> {
        let ca = self.ca(&req.id)?;
        let _op = lock(&ca.op);
        let state = ca
            .move_state()
            .filter(|m| m.move_id == req.move_id && m.role != Some(MoveRole::Out))
            .ok_or_else(NodeError::not_found)?;
        // Already in operation: the response was lost the first time.
        if state.role.is_some() {
            ca.set_move(Some(Move {
                role: None,
                ..state.clone()
            }))?;
            if req.start
                && let Err(e) = self.start_locked(&ca)
            {
                ca.set_move(Some(state))?;
                return Err(e);
            }
            tracing::info!(ca = %ca.id, "Moved CA in operation");
        }
        Ok(ca.view(true))
    }

    pub(crate) fn move_abort(&self, req: MoveAbort) -> R<MoveAbortReply> {
        let dir = self.move_dir(&req.move_id)?;
        lock(&self.incoming).remove(&req.move_id);
        let _ = std::fs::remove_dir_all(dir);
        let mut activated = false;
        if let Ok(ca) = self.ca(&req.id) {
            let _op = lock(&ca.op);
            match ca.move_state() {
                Some(m) if m.move_id != req.move_id => {}
                Some(m) if m.role == Some(MoveRole::In) => self.remove_ca(&ca)?,
                Some(m) => activated = m.role.is_none(),
                None => {}
            }
        }
        Ok(MoveAbortReply { activated })
    }

    // ---- Source ----------------------------------------------------------------

    pub(crate) fn move_lock(&self, req: MoveLock) -> R<MoveLockReply> {
        self.move_dir(&req.move_id)?;
        let ca = self.editable_ca(&req.id)?;
        let _op = lock(&ca.op);
        if let Some(m) = ca.move_state()
            && let Some(role) = m.role
        {
            return if role == MoveRole::Out && m.move_id == req.move_id {
                Ok(MoveLockReply {
                    was_running: m.was_running,
                })
            } else {
                Err(db::moving())
            };
        }
        ca.config()?;
        let was_running = ca.running();
        Self::stop_locked(&ca);
        let locked = ca.set_move(Some(Move {
            move_id: req.move_id,
            role: Some(MoveRole::Out),
            was_running,
        }));
        if let Err(e) = locked {
            if was_running && ca.move_role().is_none() {
                let _ = self.start_locked(&ca);
            }
            return Err(e);
        }
        ca.log.info("CA locked for the move", &[]);
        Ok(MoveLockReply { was_running })
    }

    /// The original locked for this move.
    fn moving_out(&self, id: &str, move_id: &str) -> R<Arc<Ca>> {
        let ca = self.ca(id)?;
        match ca.move_state() {
            Some(m) if m.role == Some(MoveRole::Out) && m.move_id == move_id => Ok(ca),
            _ => Err(invalid("The CA is not locked for this move.")),
        }
    }

    pub(crate) fn move_export(&self, req: MoveExport) -> R<MoveExportReply> {
        let ca = self.moving_out(&req.id, &req.move_id)?;
        let path = self.fresh_move_dir(&req.move_id)?.join("out.db");
        copy_without_secrets(&ca, &path)?;
        let (size, sha256) = hash(&path)?;

        let open = |sealed: &str, aad: &[u8]| -> R<String> {
            Ok(STANDARD.encode(self.sbox.open(sealed, aad).map_err(pki)?))
        };
        let (keys, hooks) = ca.with_db(|c| Ok((db::keys(c)?, db::webhooks(c)?)))?;
        let mut secrets = Secrets {
            keys: BTreeMap::new(),
            webhooks: BTreeMap::new(),
        };
        for (purpose, sealed) in keys {
            let plain = open(&sealed, &key_aad(&ca.id, &purpose))?;
            secrets.keys.insert(purpose, plain);
        }
        for w in hooks {
            let plain = open(&w.sealed, &webhooks::aad(&ca.id, &w.id))?;
            secrets.webhooks.insert(w.id, plain);
        }
        let plain = serde_json::to_vec(&secrets).map_err(|e| internal(e.to_string()))?;
        let aad = context(&req.move_id, &req.id, &sha256);
        Ok(MoveExportReply {
            size,
            secrets: ca_pki::seal_for(&req.recipient, &plain, &aad).map_err(pki)?,
            sha256,
        })
    }

    pub(crate) fn move_read(&self, req: MoveRead) -> R<MoveData> {
        let path = self.move_dir(&req.move_id)?.join("out.db");
        let mut f = std::fs::File::open(path).map_err(|_| interrupted())?;
        let mut data = Vec::new();
        f.seek(SeekFrom::Start(req.offset))
            .and_then(|_| f.take(MOVE_CHUNK).read_to_end(&mut data))
            .map_err(io("Reading the copy"))?;
        Ok(MoveData {
            data: STANDARD.encode(data),
        })
    }

    pub(crate) fn move_unlock(&self, req: MoveUnlock) -> R<CaView> {
        let ca = self.ca(&req.id)?;
        let _op = lock(&ca.op);
        if let Some(m) = ca.move_state()
            && m.role == Some(MoveRole::Out)
        {
            if req.move_id.as_ref().is_some_and(|id| *id != m.move_id) {
                return Err(invalid("The CA is not locked for this move."));
            }
            let _ = std::fs::remove_dir_all(self.move_dir(&m.move_id)?);
            ca.set_move(None)?;
            ca.log.info("Move canceled, CA unlocked again", &[]);
            if m.was_running {
                // An error is shown in the status of the CA.
                let _ = self.start_locked(&ca);
            }
        }
        Ok(ca.view(true))
    }

    pub(crate) fn move_finish(&self, req: MoveFinish) -> R<()> {
        let _ = std::fs::remove_dir_all(self.move_dir(&req.move_id)?);
        if self.ca(&req.id).is_err() {
            return Ok(());
        }
        let ca = self.moving_out(&req.id, &req.move_id)?;
        let _op = lock(&ca.op);
        self.remove_ca(&ca)
    }
}

fn interrupted() -> NodeError {
    invalid("The transfer was interrupted. Please continue the move.")
}
