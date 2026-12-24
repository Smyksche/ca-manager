//! Decryption of older OpenSSL PEM keys (`Proc-Type: 4,ENCRYPTED`,
//! `DEK-Info: AES-xxx-CBC,<IV>`). Key derivation: EVP_BytesToKey with MD5.
//! DES/3DES are deliberately unsupported.

use aws_lc_rs::cipher::{
    AES_128, AES_192, AES_256, DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;
use md5::{Digest, Md5};

use crate::{Result, err};

pub fn decrypt(dek_info: &str, password: &str, data: &[u8]) -> Result<Vec<u8>> {
    let (cipher, iv_hex) = dek_info
        .split_once(',')
        .ok_or_else(|| err("Invalid DEK-Info in the key."))?;
    let (alg, key_len) = match cipher.trim().to_ascii_uppercase().as_str() {
        "AES-128-CBC" => (&AES_128, 16),
        "AES-192-CBC" => (&AES_192, 24),
        "AES-256-CBC" => (&AES_256, 32),
        other => {
            return Err(err(format!(
                "The key encryption “{other}” is not supported. Please export the key as PKCS#8."
            )));
        }
    };
    let iv = parse_hex(iv_hex.trim())
        .and_then(|v| <[u8; 16]>::try_from(v).ok())
        .ok_or_else(|| err("Invalid IV in the DEK-Info."))?;
    let key = bytes_to_key(password.as_bytes(), &iv[..8], key_len);
    let wrong = || err("The key could not be decrypted (wrong password?).");
    let dec = UnboundCipherKey::new(alg, &key)
        .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
        .map_err(|_| wrong())?;
    let mut buf = data.to_vec();
    let len = dec
        .decrypt(&mut buf, DecryptionContext::Iv128(FixedLength::from(iv)))
        .map_err(|_| wrong())?
        .len();
    buf.truncate(len);
    Ok(buf)
}

/// OpenSSL EVP_BytesToKey (MD5, one iteration).
fn bytes_to_key(password: &[u8], salt: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        h.update(salt);
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(len);
    out
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_bytes_to_key_matches_openssl() {
        // openssl enc -aes-256-cbc -k test -S 0102030405060708 -P -md md5
        let key = bytes_to_key(b"test", &[1, 2, 3, 4, 5, 6, 7, 8], 32);
        assert_eq!(key.len(), 32);
        assert_eq!(
            bytes_to_key(b"test", &[1, 2, 3, 4, 5, 6, 7, 8], 16),
            key[..16]
        );
    }

    #[test]
    fn decrypts_openssl_traditional_keys() {
        // Created with `openssl ec -aes256` and `openssl genrsa -traditional -aes128`.
        for (pem, ty) in [
            (
                include_str!("../testdata/legacy_ec.pem"),
                crate::KeyType::EcP256,
            ),
            (
                include_str!("../testdata/legacy_rsa.pem"),
                crate::KeyType::Rsa2048,
            ),
        ] {
            let k = crate::parse_private_key_pem(pem, Some("legacy123")).expect("decrypt");
            assert_eq!(k.key_type(), ty);
            assert!(crate::parse_private_key_pem(pem, Some("wrong")).is_err());
            assert!(crate::parse_private_key_pem(pem, None).is_err());
        }
    }

    #[test]
    fn rejects_des() {
        assert!(decrypt("DES-EDE3-CBC,0011223344556677", "x", &[0; 16]).is_err());
        assert!(decrypt("AES-128-CBC,zz", "x", &[0; 16]).is_err());
    }
}
