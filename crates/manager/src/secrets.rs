//! Master key of the manager. It encrypts secrets in the database (e.g.
//! client secrets of the identity providers) with AES-256-GCM, see
//! [`SecretBox`].

use std::path::Path;

pub use ca_pki::{Error as SecretError, SecretBox, decode_key, generate_key};

/// Determines the master key in this order: value from the environment, key
/// file, default file. If the default file is missing, it is created
/// (readable only by the owner, never overwritten).
pub fn load_master_key(
    env_value: Option<&str>,
    key_file: Option<&Path>,
    default_path: &Path,
) -> Result<Vec<u8>, SecretError> {
    fn named<T>(r: Result<T, SecretError>) -> Result<T, SecretError> {
        r.map_err(|e| SecretError(format!("Master key: {e}")))
    }
    if let Some(v) = env_value {
        return named(decode_key(v));
    }
    if let Some(f) = key_file {
        return named(ca_pki::read_key_file(f).and_then(|k| {
            k.ok_or_else(|| SecretError(format!("file {} is missing", f.display())))
        }));
    }
    if let Some(k) = named(ca_pki::read_key_file(default_path))? {
        return Ok(k);
    }
    let key = named(ca_pki::create_key_file(default_path))?;
    tracing::warn!(
        path = %default_path.display(),
        "New master key generated. Back up this file separately from the data – without it, the stored secrets can no longer be decrypted."
    );
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_file_is_created_once() {
        let dir = std::env::temp_dir().join(format!("ca-manager-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("directory");
        let path = dir.join("master.key");
        let _ = std::fs::remove_file(&path);
        let k1 = load_master_key(None, None, &path).expect("create");
        let k2 = load_master_key(None, None, &path).expect("read");
        assert_eq!(k1, k2);
        SecretBox::new(&k1).expect("box");
        assert!(load_master_key(Some("short"), None, &path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
