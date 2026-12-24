//! Password hashing, session tokens and throttling of sign-ins.

mod limiter;
mod password;

pub use limiter::LoginLimiter;
pub use password::{
    InvalidHash, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, burn_password_check, hash_password,
    validate_password, verify_password,
};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub use ca_pki::hex;

/// Checks a username: 3–64 characters; allowed are letters, digits and
/// `. _ @ -`, starting with a letter or digit.
pub fn validate_username(name: &str) -> Result<(), String> {
    let ok = (3..=64).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'));
    if ok {
        Ok(())
    } else {
        Err("Username: 3–64 characters; allowed are letters, digits and . _ @ -".into())
    }
}

/// Cryptographically secure random bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], ca_pki::Error> {
    ca_pki::random_bytes()
}

/// New session token (256 bits) and its database key.
pub fn new_session_token() -> Result<(String, String), ca_pki::Error> {
    let token = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
    let id = session_id(&token);
    Ok((token, id))
}

/// Database key for a token (SHA-256, hex). The token itself is never
/// stored.
pub fn session_id(token: &str) -> String {
    hex(&ca_pki::sha256(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        for ok in ["abc", "john.doe", "a@b-c_d", &"x".repeat(64)] {
            assert!(validate_username(ok).is_ok(), "{ok}");
        }
        for bad in ["ab", "a b", ".abc", "äbc", "abc!", &"x".repeat(65)] {
            assert!(validate_username(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn session_tokens() {
        let (token, id) = new_session_token().expect("token");
        assert_eq!(token.len(), 43);
        assert_eq!(id, session_id(&token));
        assert_eq!(id.len(), 64);
        assert_ne!(new_session_token().expect("token").0, token);
        assert_eq!(
            session_id("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
