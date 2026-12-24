//! Read and write PEM. Unlike RFC 7468, the headers
//! (`Proc-Type`, `DEK-Info`) of older OpenSSL keys are accepted.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::{Result, err};

/// A PEM block.
#[derive(Debug, Clone)]
pub struct Block {
    pub label: String,
    pub headers: Vec<(String, String)>,
    pub der: Vec<u8>,
}

impl Block {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Reads all PEM blocks; text in between is ignored.
pub fn parse_all(text: &str) -> Result<Vec<Block>> {
    let mut out = Vec::new();
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let end = format!("-----END {label}-----");
        let (mut headers, mut body, mut closed) = (Vec::new(), String::new(), false);
        for l in lines.by_ref() {
            if l == end {
                closed = true;
                break;
            }
            if body.is_empty()
                && let Some((k, v)) = l.split_once(':')
            {
                headers.push((k.trim().to_string(), v.trim().to_string()));
                continue;
            }
            body.push_str(l);
        }
        if !closed {
            return Err(err(format!("PEM block “{label}” is not terminated.")));
        }
        let der = STANDARD
            .decode(body.as_bytes())
            .map_err(|_| err(format!("PEM block “{label}” contains invalid base64.")))?;
        out.push(Block {
            label: label.to_string(),
            headers,
            der,
        });
    }
    Ok(out)
}

/// First block with a matching label.
pub fn find(text: &str, pred: impl Fn(&str) -> bool) -> Result<Option<Block>> {
    Ok(parse_all(text)?.into_iter().find(|b| pred(&b.label)))
}

/// Encodes DER as PEM (64 characters per line, with a trailing newline).
pub fn encode(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_headers() {
        let data: Vec<u8> = (0..200u8).collect();
        let pem = encode("TEST", &data);
        assert!(pem.lines().all(|l| l.len() <= 64));
        let text = format!(
            "Preamble\n{pem}\n-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FF\n\nAAEC\n-----END EC PRIVATE KEY-----\n"
        );
        let blocks = parse_all(&text).expect("PEM");
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].der, data);
        assert_eq!(blocks[1].header("dek-info"), Some("AES-256-CBC,00FF"));
        assert_eq!(blocks[1].der, vec![0, 1, 2]);
        assert!(parse_all("-----BEGIN X-----\nAAAA\n").is_err());
    }
}
