//! Control connection to remote nodes: call envelope and pairing.
//!
//! Calls go out as `POST /v1/call` over mTLS. Pairing uses the same address
//! as long as the node does not belong to a manager yet: the node then
//! presents a self-signed certificate whose fingerprint is part of the
//! [`PairingCode`].

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::NodeError;

/// Default port of the control connection.
pub const CONTROL_PORT: u16 = 9443;

pub const CALL_PATH: &str = "/v1/call";
pub const PAIR_BEGIN_PATH: &str = "/v1/pair/begin";
pub const PAIR_COMPLETE_PATH: &str = "/v1/pair/complete";

/// Name in a node's server certificate. It is tied to the node ID, not to the
/// address; a node may move without having to be paired again.
pub fn control_name(node_id: &str) -> String {
    format!("{node_id}.ca-node.internal")
}

/// Request to `/v1/call`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallRequest {
    pub op: String,
    #[serde(default)]
    pub args: Value,
}

/// Reply to every request on the control connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallReply {
    Ok(Value),
    Error(NodeError),
}

/// Starts pairing.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairBegin {
    /// Secret from the pairing code (hexadecimal).
    pub secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairBeginReply {
    pub protocol: u32,
    pub version: String,
    /// CSR (PEM) for the control port certificate.
    pub csr: String,
}

/// Completes pairing; from then on only mTLS is accepted.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairComplete {
    pub secret: String,
    pub node_id: String,
    pub certificate: String,
    /// Certificate of the manager's control CA (PEM).
    pub control_ca: String,
}

impl fmt::Debug for PairBegin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairBegin")
    }
}

impl fmt::Debug for PairComplete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PairComplete({})", self.node_id)
    }
}

/// One-time code for pairing: secret and fingerprint (SHA-256, truncated to
/// 128 bits) of the certificate the node presents during pairing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PairingCode {
    pub secret: [u8; 16],
    pub fingerprint: [u8; 16],
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingCode(***)")
    }
}

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// 256 bits in base32.
const CODE_CHARS: usize = 52;

impl fmt::Display for PairingCode {
    /// Base32 in groups of four: `abcd-efgh-…`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.secret.iter().chain(&self.fingerprint);
        let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
        let mut put = |f: &mut fmt::Formatter<'_>, v: u32| {
            if n > 0 && n.is_multiple_of(4) {
                f.write_str("-")?;
            }
            n += 1;
            write!(f, "{}", char::from(ALPHABET[(v & 31) as usize]))
        };
        for b in bytes {
            acc = (acc << 8) | u32::from(*b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                put(f, acc >> bits)?;
            }
            acc &= (1 << bits) - 1;
        }
        put(f, acc << (5 - bits))
    }
}

impl std::str::FromStr for PairingCode {
    type Err = NodeError;

    /// Parses a code; spaces, hyphens and letter case do not matter.
    fn from_str(s: &str) -> Result<Self, NodeError> {
        let invalid = || {
            NodeError::invalid(
                "The pairing code is incomplete or contains typos. Please copy the whole line.",
            )
        };
        let mut out = [0u8; 32];
        let (mut acc, mut bits, mut len, mut chars) = (0u32, 0u32, 0usize, 0usize);
        for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'-') {
            let v = match c.to_ascii_lowercase() {
                c @ b'a'..=b'z' => c - b'a',
                c @ b'2'..=b'7' => c - b'2' + 26,
                _ => return Err(invalid()),
            };
            chars += 1;
            acc = (acc << 5) | u32::from(v);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                *out.get_mut(len).ok_or_else(invalid)? = (acc >> bits) as u8;
                len += 1;
                acc &= (1 << bits) - 1;
            }
        }
        if chars != CODE_CHARS || acc != 0 {
            return Err(invalid());
        }
        let mut code = Self {
            secret: [0; 16],
            fingerprint: [0; 16],
        };
        code.secret.copy_from_slice(&out[..16]);
        code.fingerprint.copy_from_slice(&out[16..]);
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_code_roundtrip() {
        let mut code = PairingCode {
            secret: [0xff; 16],
            fingerprint: [0; 16],
        };
        for (i, b) in code.fingerprint.iter_mut().enumerate() {
            *b = (i * 17 + 3) as u8;
        }
        let text = code.to_string();
        assert_eq!(text.len(), 52 + 12, "{text}");
        assert_eq!(text.parse::<PairingCode>(), Ok(code));
        let sloppy = format!("  {} \n", text.to_uppercase().replace('-', " "));
        assert_eq!(sloppy.parse::<PairingCode>(), Ok(code));
        assert!(text[..60].parse::<PairingCode>().is_err());
        assert!(format!("{text}aaaa").parse::<PairingCode>().is_err());
        assert!("1".repeat(52).parse::<PairingCode>().is_err());
        assert!("".parse::<PairingCode>().is_err());
    }

    #[test]
    fn reply_format() {
        let ok = serde_json::to_value(CallReply::Ok(Value::Null)).expect("json");
        assert_eq!(ok, serde_json::json!({ "ok": null }));
        let e = serde_json::to_value(CallReply::Error(NodeError::invalid("x"))).expect("json");
        assert_eq!(
            e,
            serde_json::json!({ "error": { "code": "invalid", "message": "x" } })
        );
    }
}
