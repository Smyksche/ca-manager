//! Encryption of stored secrets (e.g. CA keys, client secrets)
//! with a 32-byte key using AES-256-GCM.
//!
//! Format: `v1:` + base64(nonce ‖ ciphertext ‖ tag).

use std::fmt;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::Path;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::{Result, err, random_bytes};

pub const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const PREFIX: &str = "v1:";

/// Encrypts and decrypts values with a symmetric key.
pub struct SecretBox {
    key: LessSafeKey,
}

impl fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBox")
    }
}

impl SecretBox {
    /// Creates a box from a 32-byte key.
    pub fn new(key: &[u8]) -> Result<Self> {
        if key.len() != KEY_LEN {
            return Err(err(format!(
                "key must be {KEY_LEN} bytes long, got {}",
                key.len()
            )));
        }
        let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| err("invalid key"))?;
        Ok(Self {
            key: LessSafeKey::new(key),
        })
    }

    /// Encrypts `plaintext`. `aad` binds the ciphertext to a context
    /// (e.g. `idp:<id>:secret`) so that values cannot be swapped.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<String> {
        let nonce = random_bytes::<NONCE_LEN>()?;
        let mut buf = plaintext.to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| err("encryption failed"))?;
        let mut out = nonce.to_vec();
        out.append(&mut buf);
        Ok(format!("{PREFIX}{}", STANDARD.encode(out)))
    }

    /// Decrypts a value created with [`seal`](Self::seal).
    pub fn open(&self, sealed: &str, aad: &[u8]) -> Result<Vec<u8>> {
        let b64 = sealed
            .strip_prefix(PREFIX)
            .ok_or_else(|| err("unknown secret format"))?;
        let raw = STANDARD
            .decode(b64)
            .map_err(|e| err(format!("secret not readable: {e}")))?;
        if raw.len() < NONCE_LEN + TAG_LEN {
            return Err(err("secret too short"));
        }
        let (nonce, ct) = raw.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| err("secret too short"))?;
        let mut buf = ct.to_vec();
        let len = self
            .key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| err("decryption failed (wrong key?)"))?
            .len();
        buf.truncate(len);
        Ok(buf)
    }
}

/// Generates a new random key.
pub fn generate_key() -> Result<[u8; KEY_LEN]> {
    random_bytes::<KEY_LEN>()
}

/// Reads a base64-encoded key.
pub fn decode_key(s: &str) -> Result<Vec<u8>> {
    let k = STANDARD
        .decode(s.trim())
        .map_err(|e| err(format!("key is not valid base64: {e}")))?;
    if k.len() != KEY_LEN {
        return Err(err(format!(
            "key must be {KEY_LEN} bytes long, got {}",
            k.len()
        )));
    }
    Ok(k)
}

/// Reads a key file (base64). `Ok(None)` if it does not exist.
pub fn read_key_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read_to_string(path) {
        Ok(s) => decode_key(&s).map(Some),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(format!("read key file {}: {e}", path.display()))),
    }
}

/// Creates a new key file (readable by the owner only, never overwriting).
pub fn create_key_file(path: &Path) -> Result<Vec<u8>> {
    let key = generate_key()?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts
        .open(path)
        .map_err(|e| err(format!("create key file {}: {e}", path.display())))?;
    writeln!(f, "{}", STANDARD.encode(key))
        .and_then(|()| f.sync_all())
        .map_err(|e| err(format!("write key file {}: {e}", path.display())))?;
    Ok(key.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_box() -> SecretBox {
        SecretBox::new(&generate_key().expect("key")).expect("box")
    }

    #[test]
    fn roundtrip_and_aad() {
        let b = test_box();
        let sealed = b.seal(b"secret", b"idp:1:secret").expect("seal");
        assert!(sealed.starts_with("v1:"));
        assert_eq!(b.open(&sealed, b"idp:1:secret").expect("open"), b"secret");
        assert!(b.open(&sealed, b"idp:2:secret").is_err());
        assert!(test_box().open(&sealed, b"idp:1:secret").is_err());
        assert!(b.open("v2:abc", b"").is_err());
        assert!(b.open("v1:AAAA", b"").is_err());
        assert_eq!(
            b.open(&b.seal(b"", b"").expect("seal"), b"").expect("open"),
            b""
        );
    }

    #[test]
    fn key_file_is_created_once() {
        let dir = std::env::temp_dir().join(format!("ca-pki-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("directory");
        let path = dir.join("master.key");
        let _ = std::fs::remove_file(&path);
        assert_eq!(read_key_file(&path).expect("read"), None);
        let k1 = create_key_file(&path).expect("generate");
        assert!(create_key_file(&path).is_err());
        assert_eq!(read_key_file(&path).expect("read"), Some(k1));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
