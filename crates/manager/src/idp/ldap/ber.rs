//! The few BER building blocks LDAP needs (RFC 4511, section 5.1).

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const OCTETS: u8 = 0x04;
pub const ENUM: u8 = 0x0a;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.extend(u8::try_from(len));
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.extend(u8::try_from(bytes.len() - skip).map(|n| 0x80 | n));
        out.extend(&bytes[skip..]);
    }
    out.extend(content);
    out
}

/// Constructed value from finished parts.
pub fn group(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(tag, &parts.concat())
}

pub fn int(tag: u8, v: i32) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    // Drop leading bytes that only repeat the sign.
    let skip = (0..3)
        .take_while(|&i| {
            (bytes[i] == 0 && bytes[i + 1] < 0x80) || (bytes[i] == 0xff && bytes[i + 1] >= 0x80)
        })
        .count();
    tlv(tag, &bytes[skip..])
}

pub fn read_int(b: &[u8]) -> Option<i32> {
    if b.is_empty() || b.len() > 4 {
        return None;
    }
    let sign = if b[0] >= 0x80 { -1 } else { 0 };
    Some(b.iter().fold(sign, |v, x| (v << 8) | i32::from(*x)))
}

/// Reads consecutive values.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn any(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, rest) = self.0.split_first()?;
        let (&first, mut rest) = rest.split_first()?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 {
                return None;
            }
            let (bytes, tail) = rest.split_at_checked(n)?;
            rest = tail;
            bytes.iter().fold(0, |v, b| (v << 8) | usize::from(*b))
        };
        let (content, tail) = rest.split_at_checked(len)?;
        self.0 = tail;
        Some((tag, content))
    }

    pub fn get(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.any().filter(|(t, _)| *t == tag).map(|(_, c)| c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers() {
        for (v, der) in [
            (0, vec![0]),
            (127, vec![0x7f]),
            (128, vec![0, 0x80]),
            (-1, vec![0xff]),
            (-129, vec![0xff, 0x7f]),
            (i32::MAX, vec![0x7f, 0xff, 0xff, 0xff]),
        ] {
            let mut want = vec![INTEGER, u8::try_from(der.len()).expect("short")];
            want.extend(&der);
            assert_eq!(int(INTEGER, v), want, "{v}");
            assert_eq!(read_int(&der), Some(v));
        }
        assert_eq!(read_int(&[]), None);
        assert_eq!(read_int(&[1; 5]), None);
    }

    #[test]
    fn lengths() {
        for len in [0, 127, 128, 300, 70_000] {
            let content = vec![7; len];
            let der = tlv(OCTETS, &content);
            let mut r = Reader(&der);
            assert_eq!(r.get(OCTETS), Some(content.as_slice()));
            assert!(r.0.is_empty());
        }
        for bad in [
            &[][..],
            &[4],
            &[4, 2, 0],
            &[4, 0x80],
            &[4, 0x85, 0, 0, 0, 0, 1, 0],
            &[4, 0x84, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert_eq!(Reader(bad).any(), None, "{bad:?}");
        }
    }
}
