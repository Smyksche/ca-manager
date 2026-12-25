//! Backup of a CA as a ZIP file. The private keys are included as PKCS#8
//! (SSH: OpenSSH format), encrypted with the backup password; the database copy
//! contains no keys.

use std::io::{Cursor, Write};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ca_protocol::*;
use serde_json::json;
use zip::write::SimpleFileOptions;

use crate::ca::Ca;
use crate::db;
use crate::export::key_pems;
use crate::{Inner, R, internal, invalid};

const MIN_PASSWORD: usize = 12;

/// Consistent copy of the database without keys, webhook secrets and
/// move record.
pub(crate) fn copy_without_secrets(ca: &Ca, path: &Path) -> R<()> {
    ca.with_db(|c| {
        // Also during a move; the database itself does not change.
        db::set_locked(c, false)?;
        let res = c.execute("VACUUM INTO ?1", [path.to_string_lossy()]);
        db::set_locked(c, ca.move_role().is_some())?;
        res.map_err(db::db_err)
    })?;
    let copy = rusqlite::Connection::open(path).map_err(db::db_err)?;
    copy.execute_batch(
        "PRAGMA secure_delete = ON; DELETE FROM keys; UPDATE webhooks SET sealed = ''; DELETE FROM move; VACUUM;",
    )
    .map_err(db::db_err)
}

impl Inner {
    pub(crate) fn backup(&self, req: Backup) -> R<BackupReply> {
        if req.password.chars().count() < MIN_PASSWORD {
            return Err(invalid(format!(
                "The backup password must be at least {MIN_PASSWORD} characters long."
            )));
        }
        let ca = self.ca(&req.id)?;
        let view = ca.view(true);
        let meta = ca.meta();

        // Decrypt the keys and re-encrypt them with the backup password.
        let keys = ca.with_db(|c| key_pems(c, &self.sbox, &ca.id, Some(&req.password)))?;

        // Consistent copy of the database without keys.
        let unique = ca_pki::hex(&ca_pki::random_bytes::<16>().map_err(|e| internal(e.0))?);
        let tmp = std::env::temp_dir().join(format!("ca-backup-{}-{unique}.db", ca.id));
        let db_bytes = (|| -> R<Vec<u8>> {
            copy_without_secrets(&ca, &tmp)?;
            std::fs::read(&tmp).map_err(|e| internal(e.to_string()))
        })();
        let _ = std::fs::remove_file(&tmp);
        let db_bytes = db_bytes?;

        let manifest = json!({
            "format": 2,
            "createdAt": Timestamp::now(),
            "id": ca.id,
            "name": meta.name,
            "description": meta.description,
            "port": view.port,
            "dnsNames": view.dns_names,
            "keyType": meta.key_type,
            "rootFingerprint": view.root_fingerprint,
            "rootKeyStored": view.root_key_stored,
            "note": "The private keys (*_key.pem) are encrypted with the backup password (PKCS#8; \
                     the SSH CA keys ssh_*_ca_key.pem in OpenSSH format). \
                     webhook_secrets.jwe (if present) contains the webhook secrets, also encrypted with the \
                     backup password (readable with “step crypto jwe decrypt”). ca.db contains certificates, \
                     provisioners, policy, configuration and history, but no keys.",
        });

        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(0o600);
        let mut add = |name: &str, data: &[u8]| -> R<()> {
            zip.start_file(name, opts)
                .map_err(|e| internal(e.to_string()))?;
            zip.write_all(data).map_err(|e| internal(e.to_string()))
        };
        add(
            "manifest.json",
            serde_json::to_string_pretty(&manifest)
                .unwrap_or_default()
                .as_bytes(),
        )?;
        add("root_ca.crt", ca.root().to_pem().as_bytes())?;
        add("intermediate_ca.crt", ca.intermediate().to_pem().as_bytes())?;
        for (purpose, pem) in &keys {
            add(&format!("{purpose}_ca_key.pem"), pem.as_bytes())?;
        }
        let hooks = self.all_webhook_secrets(&ca)?;
        if !hooks.is_empty() {
            let text = serde_json::Value::Array(hooks).to_string();
            let jwe = ca_pki::jose::encrypt_jwe(&req.password, "json", text.as_bytes())
                .map_err(|e| internal(e.0))?;
            add("webhook_secrets.jwe", jwe.as_bytes())?;
        }
        add("config.json", ca.raw_config().as_bytes())?;
        add("ca.db", &db_bytes)?;
        let bytes = zip
            .finish()
            .map_err(|e| internal(e.to_string()))?
            .into_inner();
        ca.log
            .info("Backup created", &[("bytes", &bytes.len().to_string())]);
        Ok(BackupReply {
            zip: STANDARD.encode(bytes),
        })
    }
}
