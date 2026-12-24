//! Compiles LDAP search filters (RFC 4515) into their BER form.

use super::ber::{OCTETS, SEQUENCE, group, tlv};

const MAX_DEPTH: usize = 32;

/// Escapes a value so that it contains no special characters in the filter.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'*' | b'(' | b')' | b'\\' | b'{' | b'}' | 0..=0x1f | 0x7f.. => {
                out.push_str(&format!("\\{b:02x}"));
            }
            _ => out.push(char::from(b)),
        }
    }
    out
}

/// Inserts `{username}` and `{dn}` escaped and compiles the filter.
pub fn template(filter: &str, username: &str, dn: &str) -> Result<Vec<u8>, String> {
    compile(
        &filter
            .replace("{username}", &escape(username))
            .replace("{dn}", &escape(dn)),
    )
}

pub fn compile(filter: &str) -> Result<Vec<u8>, String> {
    let (out, rest) = parse(filter.trim(), 0)?;
    if rest.is_empty() {
        Ok(out)
    } else {
        Err(format!("unexpected characters after the filter: “{rest}”"))
    }
}

/// Reads a parenthesized filter and returns it with the rest.
fn parse(s: &str, depth: usize) -> Result<(Vec<u8>, &str), String> {
    if depth > MAX_DEPTH {
        return Err("nested too deeply".into());
    }
    let inner = s
        .strip_prefix('(')
        .ok_or("missing parenthesis “(”, e.g. (uid={username})")?;
    let (out, rest) = match inner.as_bytes().first() {
        Some(b'!') => {
            let (f, rest) = parse(inner[1..].trim_start(), depth + 1)?;
            (tlv(0xa2, &f), rest)
        }
        Some(op @ (b'&' | b'|')) => {
            let mut rest = inner[1..].trim_start();
            let mut parts = Vec::new();
            while rest.starts_with('(') {
                let (f, tail) = parse(rest, depth + 1)?;
                parts.push(f);
                rest = tail.trim_start();
            }
            if parts.is_empty() {
                return Err(format!("“{}” without conditions", char::from(*op)));
            }
            (group(if *op == b'&' { 0xa0 } else { 0xa1 }, &parts), rest)
        }
        _ => {
            let end = inner.find(['(', ')']).unwrap_or(inner.len());
            (item(&inner[..end])?, &inner[end..])
        }
    };
    let rest = rest
        .trim_start()
        .strip_prefix(')')
        .ok_or("missing parenthesis “)”")?;
    Ok((out, rest))
}

fn value(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'\\' {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            let (Some(hi), Some(lo)) = (digit(), digit()) else {
                return Err("“\\” must be followed by two hexadecimal digits".into());
            };
            out.extend(u8::try_from(hi * 16 + lo));
        } else {
            out.push(b);
        }
    }
    Ok(out)
}

fn item(s: &str) -> Result<Vec<u8>, String> {
    let bad = || format!("“{s}” is not a valid condition");
    let (left, right) = s.split_once('=').ok_or_else(bad)?;
    let simple = |tag: u8, attr: &str| -> Result<Vec<u8>, String> {
        Ok(group(
            tag,
            &[
                tlv(OCTETS, attribute(attr).ok_or_else(bad)?),
                tlv(OCTETS, &value(right)?),
            ],
        ))
    };
    if let Some(attr) = left.strip_suffix('>') {
        return simple(0xa5, attr);
    }
    if let Some(attr) = left.strip_suffix('<') {
        return simple(0xa6, attr);
    }
    if let Some(attr) = left.strip_suffix('~') {
        return simple(0xa8, attr);
    }
    if let Some(left) = left.strip_suffix(':') {
        // attr[:dn][:rule]:=value
        let mut parts = left.split(':');
        let attr = parts.next().unwrap_or_default();
        let mut rule = None;
        let mut dn = false;
        for p in parts {
            if p.eq_ignore_ascii_case("dn") && !dn && rule.is_none() {
                dn = true;
            } else if rule.is_none() {
                rule = Some(attribute(p).ok_or_else(bad)?);
            } else {
                return Err(bad());
            }
        }
        let mut out = Vec::new();
        out.extend(rule.map(|r| tlv(0x81, r)));
        if !attr.is_empty() {
            out.push(tlv(0x82, attribute(attr).ok_or_else(bad)?));
        } else if rule.is_none() {
            return Err(bad());
        }
        out.push(tlv(0x83, &value(right)?));
        if dn {
            out.push(tlv(0x84, &[0xff]));
        }
        return Ok(group(0xa9, &out));
    }
    if right == "*" {
        return Ok(tlv(0x87, attribute(left).ok_or_else(bad)?));
    }
    if right.contains('*') {
        let pieces: Vec<&str> = right.split('*').collect();
        let last = pieces.len() - 1;
        let mut parts = Vec::new();
        for (i, p) in pieces.iter().enumerate().filter(|(_, p)| !p.is_empty()) {
            let tag = match i {
                0 => 0x80,
                i if i == last => 0x82,
                _ => 0x81,
            };
            parts.push(tlv(tag, &value(p)?));
        }
        if parts.is_empty() {
            return Err(bad());
        }
        let attr = tlv(OCTETS, attribute(left).ok_or_else(bad)?);
        return Ok(group(0xa4, &[attr, group(SEQUENCE, &parts)]));
    }
    simple(0xa3, left)
}

/// Attribute name or OID, also with options (`cn;lang-de`).
fn attribute(s: &str) -> Option<&[u8]> {
    let s = s.trim();
    let ok = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b';' | b'_'));
    ok.then_some(s.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eq(attr: &str, v: &[u8]) -> Vec<u8> {
        group(0xa3, &[tlv(OCTETS, attr.as_bytes()), tlv(OCTETS, v)])
    }

    #[test]
    fn compiles_filters() {
        let ok = |f: &str, want: Vec<u8>| assert_eq!(compile(f).as_deref(), Ok(&*want), "{f}");
        ok("(uid=alice)", eq("uid", b"alice"));
        ok("(cn=a\\2ab\\c3\\a4)", eq("cn", "a*bä".as_bytes()));
        ok("(cn=a=b)", eq("cn", b"a=b"));
        ok("(objectClass=*)", tlv(0x87, b"objectClass"));
        ok(
            " (&(uid=a) (!(uid=b)) (|(uid=c)(uid=d))) ",
            group(
                0xa0,
                &[
                    eq("uid", b"a"),
                    tlv(0xa2, &eq("uid", b"b")),
                    group(0xa1, &[eq("uid", b"c"), eq("uid", b"d")]),
                ],
            ),
        );
        ok(
            "(cn=a*b*c)",
            group(
                0xa4,
                &[
                    tlv(OCTETS, b"cn"),
                    group(
                        SEQUENCE,
                        &[tlv(0x80, b"a"), tlv(0x81, b"b"), tlv(0x82, b"c")],
                    ),
                ],
            ),
        );
        ok(
            "(member:1.2.840.113556.1.4.1941:=cn=x)",
            group(
                0xa9,
                &[
                    tlv(0x81, b"1.2.840.113556.1.4.1941"),
                    tlv(0x82, b"member"),
                    tlv(0x83, b"cn=x"),
                ],
            ),
        );
        ok(
            "(n>=5)",
            group(0xa5, &[tlv(OCTETS, b"n"), tlv(OCTETS, b"5")]),
        );
        for bad in [
            "",
            "uid=a",
            "(uid=a",
            "(uid=a))",
            "(uid)",
            "(=a)",
            "(&)",
            "(&(uid=a)",
            "(uid=\\zz)",
            "(uid=\\a)",
            "(u d=a)",
            "(cn=**)",
            "(:=x)",
            "((uid=a))",
            "(!(a=b)(c=d))",
        ] {
            assert!(compile(bad).is_err(), "{bad}");
        }
        let deep = format!("{}(a=b){}", "(!".repeat(40), ")".repeat(40));
        assert!(compile(&deep).is_err());
    }

    #[test]
    fn input_cannot_change_the_filter() {
        for evil in ["*", "*)(uid=*", "a)(|(uid=*", "\\2a", "ä\0(", "x)", "{dn}"] {
            assert_eq!(
                template("(uid={username})", evil, "cn=x").as_deref(),
                Ok(&*eq("uid", evil.as_bytes())),
                "{evil}"
            );
        }
        assert_eq!(
            template("(member={dn})", "x", "cn=A\\, B (c),dc=x").as_deref(),
            Ok(&*eq("member", b"cn=A\\, B (c),dc=x"))
        );
    }
}
