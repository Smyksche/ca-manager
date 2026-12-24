//! Encryption for exactly one recipient: X25519 with a one-time sender
//! key, HKDF-SHA256 and AES-256-GCM. CA keys use this to move to another
//! CA server without CA Manager being able to read them.
//!
//! Format: base64url(public sender key) `.` [`SecretBox`] text.

use std::fmt;

use aws_lc_rs::agreement::{PrivateKey, UnparsedPublicKey, X25519, agree};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::{Error, Result, SecretBox, base64url, err, hmac_sha256};

/// Key of the recipient; it only lives in memory.
pub struct TransferKey {
    key: PrivateKey,
}

impl fmt::Debug for TransferKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransferKey")
    }
}

/// Shared key; it also depends on both public keys.
fn shared(own: &PrivateKey, peer: &[u8], sender: &[u8], recipient: &[u8]) -> Result<SecretBox> {
    let peer = UnparsedPublicKey::new(&X25519, peer);
    let key = agree(own, peer, err("Invalid transfer key."), |z| {
        // HKDF (RFC 5869) with one block of output.
        let prk = hmac_sha256(b"ca-manager transfer v1", z);
        Ok(hmac_sha256(&prk, &[sender, recipient, &[1]].concat()))
    })?;
    SecretBox::new(&key)
}

impl TransferKey {
    pub fn generate() -> Result<Self> {
        Ok(Self {
            key: PrivateKey::generate(&X25519)?,
        })
    }

    /// Public key as base64url.
    pub fn public(&self) -> Result<String> {
        Ok(base64url(self.key.compute_public_key()?.as_ref()))
    }

    pub fn open(&self, sealed: &str, aad: &[u8]) -> Result<Vec<u8>> {
        let (sender, text) = sealed
            .split_once('.')
            .ok_or_else(|| err("unknown transfer format"))?;
        let sender = decode(sender)?;
        let own = self.key.compute_public_key()?;
        shared(&self.key, &sender, &sender, own.as_ref())?.open(text, aad)
    }
}

fn decode(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| Error("Invalid transfer key.".into()))
}

/// Encrypts for the recipient with this public key. `aad`
/// binds the content to a context.
pub fn seal_for(recipient: &str, plaintext: &[u8], aad: &[u8]) -> Result<String> {
    let recipient = decode(recipient)?;
    let key = PrivateKey::generate(&X25519)?;
    let own = key.compute_public_key()?;
    let sealed = shared(&key, &recipient, own.as_ref(), &recipient)?.seal(plaintext, aad)?;
    Ok(format!("{}.{sealed}", base64url(own.as_ref())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_recipient_can_open() {
        let (a, b) = (
            TransferKey::generate().expect("a"),
            TransferKey::generate().expect("b"),
        );
        let text = seal_for(&a.public().expect("pub"), b"secret", b"context").expect("seal");
        assert_eq!(a.open(&text, b"context").expect("open"), b"secret");
        assert!(a.open(&text, b"other").is_err());
        assert!(b.open(&text, b"context").is_err());
        let other = seal_for(&a.public().expect("pub"), b"secret", b"context").expect("seal");
        assert_ne!(text, other);
        // Swapped sender.
        let mixed = format!(
            "{}.{}",
            other.split_once('.').expect("parts").0,
            text.split_once('.').expect("parts").1
        );
        assert!(a.open(&mixed, b"context").is_err());
        assert!(a.open("x", b"").is_err());
        assert!(seal_for("AAAA", b"x", b"").is_err());
        // A point of small order would result in a known key.
        assert!(seal_for(&base64url(&[0; 32]), b"x", b"").is_err());
    }
}
