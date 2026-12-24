//! Argon2id hashes in PHC format, e.g.
//! `$argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>` (base64 without padding).

use std::fmt;
use std::sync::LazyLock;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;

// OWASP recommendation for Argon2id.
const MEMORY_KIB: u32 = 64 * 1024;
const ITERATIONS: u32 = 3;
const PARALLELISM: u32 = 2;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
/// Upper limit when checking foreign hashes (protection against absurd parameters).
const MAX_MEMORY_KIB: u32 = 1024 * 1024;

pub const MIN_PASSWORD_LENGTH: usize = 12;
pub const MAX_PASSWORD_LENGTH: usize = 256;

/// The stored hash is not readable.
#[derive(Debug)]
pub struct InvalidHash;

impl fmt::Display for InvalidHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid hash format")
    }
}

impl std::error::Error for InvalidHash {}

/// Checks the password policy.
pub fn validate_password(pw: &str) -> Result<(), String> {
    let n = pw.chars().count();
    if n < MIN_PASSWORD_LENGTH {
        return Err(format!(
            "The password must be at least {MIN_PASSWORD_LENGTH} characters long."
        ));
    }
    if n > MAX_PASSWORD_LENGTH {
        return Err(format!(
            "The password must be at most {MAX_PASSWORD_LENGTH} characters long."
        ));
    }
    Ok(())
}

fn derive(
    pw: &str,
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
    out: &mut [u8],
) -> Result<(), InvalidHash> {
    let params = Params::new(m, t, p, Some(out.len())).map_err(|_| InvalidHash)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pw.as_bytes(), salt, out)
        .map_err(|_| InvalidHash)
}

/// Creates an Argon2id hash in PHC format.
pub fn hash_password(pw: &str) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let salt = super::random_bytes::<SALT_LEN>()?;
    let mut key = [0u8; KEY_LEN];
    derive(pw, &salt, MEMORY_KIB, ITERATIONS, PARALLELISM, &mut key)?;
    Ok(format!(
        "$argon2id$v=19$m={MEMORY_KIB},t={ITERATIONS},p={PARALLELISM}${}${}",
        STANDARD_NO_PAD.encode(salt),
        STANDARD_NO_PAD.encode(key)
    ))
}

/// Checks `pw` against a PHC hash in constant time.
pub fn verify_password(encoded: &str, pw: &str) -> Result<bool, InvalidHash> {
    let parts: Vec<&str> = encoded.split('$').collect();
    let ["", "argon2id", "v=19", params, salt, hash] = parts.as_slice() else {
        return Err(InvalidHash);
    };
    let (mut m, mut t, mut p) = (None, None, None);
    for kv in params.split(',') {
        let (k, v) = kv.split_once('=').ok_or(InvalidHash)?;
        let v: u32 = v.parse().map_err(|_| InvalidHash)?;
        match k {
            "m" => m = Some(v),
            "t" => t = Some(v),
            "p" => p = Some(v),
            _ => return Err(InvalidHash),
        }
    }
    let (Some(m), Some(t), Some(p)) = (m, t, p) else {
        return Err(InvalidHash);
    };
    if m > MAX_MEMORY_KIB {
        return Err(InvalidHash);
    }
    let salt = STANDARD_NO_PAD.decode(salt).map_err(|_| InvalidHash)?;
    let want = STANDARD_NO_PAD.decode(hash).map_err(|_| InvalidHash)?;
    if want.is_empty() {
        return Err(InvalidHash);
    }
    let mut got = vec![0u8; want.len()];
    derive(pw, &salt, m, t, p, &mut got)?;
    Ok(constant_time_eq(&got, &want))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Checked for unknown users, so that the response time does not reveal
/// whether a username exists.
static DUMMY_HASH: LazyLock<String> =
    LazyLock::new(|| hash_password("timing-equalizer-not-a-real-password").unwrap_or_default());

/// Runs a hash check without a result.
pub fn burn_password_check(pw: &str) {
    let _ = verify_password(&DUMMY_HASH, pw);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = hash_password("correct-horse-battery").expect("hash");
        assert!(h.starts_with("$argon2id$v=19$m=65536,t=3,p=2$"));
        assert!(verify_password(&h, "correct-horse-battery").expect("verify"));
        assert!(!verify_password(&h, "wrong").expect("verify"));
        assert!(verify_password("$argon2i$v=19$m=1,t=1,p=1$a$b", "x").is_err());
        assert!(verify_password("broken", "x").is_err());
    }

    /// The parameters are part of the hash; other values are checked as well.
    #[test]
    fn verifies_other_parameters() {
        let salt = [7u8; 16];
        let mut key = [0u8; 32];
        derive("password-password", &salt, 64, 1, 1, &mut key).expect("derive");
        let h = format!(
            "$argon2id$v=19$m=64,t=1,p=1${}${}",
            STANDARD_NO_PAD.encode(salt),
            STANDARD_NO_PAD.encode(key)
        );
        assert!(verify_password(&h, "password-password").expect("verify"));
        let huge = h.replace("m=64", "m=4194304");
        assert!(verify_password(&huge, "password-password").is_err());
    }

    #[test]
    fn policy() {
        assert!(validate_password("eleven-char").is_err());
        assert!(validate_password("twelve-chärs").is_ok());
        assert!(validate_password(&"x".repeat(257)).is_err());
    }
}
