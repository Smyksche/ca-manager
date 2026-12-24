use crate::{Result, err};

/// Cryptographically secure random bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    aws_lc_rs::rand::fill(&mut b)?;
    Ok(b)
}

/// Random positive serial number with 127 bits (minimal DER encoding).
pub fn random_serial() -> Result<Vec<u8>> {
    let mut b = random_bytes::<16>()?;
    b[0] &= 0x7f;
    if b[0] == 0 {
        b[0] = 1;
    }
    Ok(b.to_vec())
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// HMAC-SHA256, e.g. for signing webhook requests.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    use aws_lc_rs::hmac;
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
        .as_ref()
        .to_vec()
}

/// base64url without padding.
pub fn base64url(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Constant-time comparison (for secrets).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Serial number (big-endian, positive) as a decimal number.
pub fn serial_to_decimal(bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = Vec::new(); // little-endian decimal digits
    for &b in bytes {
        let mut carry = u32::from(b);
        for d in &mut digits {
            let v = u32::from(*d) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
}

/// Decimal number → big-endian bytes without leading zeros. `None` for invalid input.
pub fn decimal_to_bytes(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() > 60 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut out: Vec<u8> = Vec::new(); // little-endian
    for c in s.bytes() {
        let mut carry = u32::from(c - b'0');
        for b in &mut out {
            let v = u32::from(*b) * 10 + carry;
            *b = (v & 0xff) as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            out.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    out.reverse();
    if out.is_empty() {
        out.push(0);
    }
    Some(out)
}

/// Unix seconds → ASN.1 time (UTCTime until 2049, then GeneralizedTime, RFC 5280).
pub(crate) fn asn1_time(secs: i64) -> Result<x509_cert::time::Time> {
    use der::asn1::{GeneralizedTime, UtcTime};
    let secs = u64::try_from(secs).map_err(|_| err("Time is before 1970."))?;
    let dt = der::DateTime::from_unix_duration(std::time::Duration::from_secs(secs))?;
    Ok(if dt.year() < 2050 {
        x509_cert::time::Time::UtcTime(UtcTime::from_date_time(dt)?)
    } else {
        x509_cert::time::Time::GeneralTime(GeneralizedTime::from_date_time(dt))
    })
}

pub(crate) fn unix(t: &x509_cert::time::Time) -> i64 {
    i64::try_from(t.to_date_time().unix_duration().as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_roundtrip() {
        for (bytes, dec) in [
            (vec![0u8], "0"),
            (vec![1], "1"),
            (vec![0x01, 0x00], "256"),
            (vec![0x7f; 16], "169473963133173273960190490760135540607"),
        ] {
            assert_eq!(serial_to_decimal(&bytes), dec);
            assert_eq!(decimal_to_bytes(dec).as_deref(), Some(bytes.as_slice()));
        }
        assert_eq!(decimal_to_bytes("12a"), None);
        assert_eq!(decimal_to_bytes(""), None);
    }

    #[test]
    fn serials_are_positive() {
        for _ in 0..100 {
            let s = random_serial().expect("random");
            assert_eq!(s.len(), 16);
            assert!(s[0] >= 1 && s[0] <= 0x7f);
        }
    }
}
