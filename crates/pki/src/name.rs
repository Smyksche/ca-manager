//! Distinguished names and subject alternative names.

use std::net::IpAddr;

use der::asn1::{Any, Ia5String, OctetString, PrintableStringRef, SetOfVec, Utf8StringRef};
use der::{Decode, Encode, Tag, Tagged};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};

use crate::{Result, err, oid};

/// Builds a name in the order C, O, CN (like Go/step).
pub fn build_name(
    common_name: &str,
    organization: Option<&str>,
    country: Option<&str>,
) -> Result<Name> {
    let mut seq = RdnSequence::default();
    let mut push = |oid, value: Any| -> Result<()> {
        let mut set = SetOfVec::new();
        set.insert(AttributeTypeAndValue { oid, value })?;
        seq.push(RelativeDistinguishedName::from(set));
        Ok(())
    };
    if let Some(c) = country.filter(|c| !c.is_empty()) {
        push(
            oid::AT_COUNTRY,
            Any::encode_from(&PrintableStringRef::new(c)?)?,
        )?;
    }
    if let Some(o) = organization.filter(|o| !o.is_empty()) {
        push(
            oid::AT_ORGANIZATION,
            Any::encode_from(&Utf8StringRef::new(o)?)?,
        )?;
    }
    if !common_name.is_empty() {
        push(
            oid::AT_COMMON_NAME,
            Any::encode_from(&Utf8StringRef::new(common_name)?)?,
        )?;
    }
    Ok(Name::from_der(&seq.to_der()?)?)
}

/// Text value of an attribute (UTF8String, PrintableString, IA5String, …).
pub(crate) fn any_to_string(v: &Any) -> String {
    match v.tag() {
        Tag::Utf8String
        | Tag::PrintableString
        | Tag::Ia5String
        | Tag::TeletexString
        | Tag::VisibleString => String::from_utf8_lossy(v.value()).into_owned(),
        Tag::BmpString => {
            let units: Vec<u16> = v
                .value()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::new(),
    }
}

/// First common name of a name.
pub(crate) fn common_name(name: &Name) -> String {
    name.iter()
        .find(|a| a.oid == oid::AT_COMMON_NAME)
        .map(|a| any_to_string(&a.value))
        .unwrap_or_default()
}

/// Formatted like Go (`pkix.Name.String()`): reverse order, e.g. `CN=x,O=y,C=DE`.
pub(crate) fn name_to_string(name: &Name) -> String {
    let mut parts = Vec::new();
    for rdn in name.iter_rdn().collect::<Vec<_>>().into_iter().rev() {
        let attrs: Vec<String> = rdn
            .iter()
            .map(|a| {
                let key = match a.oid {
                    oid::AT_COMMON_NAME => "CN".to_string(),
                    oid::AT_COUNTRY => "C".to_string(),
                    oid::AT_ORGANIZATION => "O".to_string(),
                    o if o.to_string() == "2.5.4.11" => "OU".to_string(),
                    o if o.to_string() == "2.5.4.7" => "L".to_string(),
                    o if o.to_string() == "2.5.4.8" => "ST".to_string(),
                    o if o.to_string() == "2.5.4.5" => "SERIALNUMBER".to_string(),
                    o => o.to_string(),
                };
                format!("{key}={}", escape(&any_to_string(&a.value)))
            })
            .collect();
        parts.push(attrs.join("+"));
    }
    parts.join(",")
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.chars().enumerate() {
        if matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';')
            || (i == 0 && (c == ' ' || c == '#'))
            || (i + 1 == s.chars().count() && c == ' ')
        {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A subject alternative name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum San {
    Dns(String),
    Ip(IpAddr),
    Email(String),
    Uri(String),
}

impl San {
    /// Classifies a text like step (`SplitSANs`): IP → URI (with scheme) → email → DNS.
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.is_empty() {
            return Err(err("Empty name (SAN)."));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        if let Some((scheme, _)) = s.split_once(':')
            && !scheme.is_empty()
            && scheme
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            if !s.is_ascii() || s.chars().any(char::is_whitespace) {
                return Err(err(format!("Invalid URI “{s}”.")));
            }
            return Ok(Self::Uri(s.to_string()));
        }
        if s.contains('@') {
            let (local, domain) = s.rsplit_once('@').unwrap_or_default();
            if local.is_empty()
                || !valid_dns(domain, false)
                || !s.is_ascii()
                || s.contains(char::is_whitespace)
            {
                return Err(err(format!("Invalid email address “{s}”.")));
            }
            return Ok(Self::Email(s.to_string()));
        }
        let lower = s.to_ascii_lowercase();
        if !valid_dns(&lower, true) {
            return Err(err(format!("Invalid DNS name “{s}”.")));
        }
        Ok(Self::Dns(lower))
    }

    pub(crate) fn to_general_name(&self) -> Result<GeneralName> {
        Ok(match self {
            Self::Dns(d) => GeneralName::DnsName(Ia5String::new(d)?),
            Self::Ip(IpAddr::V4(ip)) => {
                GeneralName::IpAddress(OctetString::new(ip.octets().to_vec())?)
            }
            Self::Ip(IpAddr::V6(ip)) => {
                GeneralName::IpAddress(OctetString::new(ip.octets().to_vec())?)
            }
            Self::Email(e) => GeneralName::Rfc822Name(Ia5String::new(e)?),
            Self::Uri(u) => GeneralName::UniformResourceIdentifier(Ia5String::new(u)?),
        })
    }

    pub(crate) fn from_general_name(g: &GeneralName) -> Option<Self> {
        match g {
            GeneralName::DnsName(d) => Some(Self::Dns(d.to_string())),
            GeneralName::Rfc822Name(e) => Some(Self::Email(e.to_string())),
            GeneralName::UniformResourceIdentifier(u) => Some(Self::Uri(u.to_string())),
            GeneralName::IpAddress(b) => match b.as_bytes().len() {
                4 => <[u8; 4]>::try_from(b.as_bytes())
                    .ok()
                    .map(|a| Self::Ip(IpAddr::from(a))),
                16 => <[u8; 16]>::try_from(b.as_bytes())
                    .ok()
                    .map(|a| Self::Ip(IpAddr::from(a))),
                _ => None,
            },
            _ => None,
        }
    }
}

impl std::fmt::Display for San {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dns(s) | Self::Email(s) | Self::Uri(s) => f.write_str(s),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// Converts a DNS name to its ASCII form (`müller.de` →
/// `xn--mller-kva.de`). `None` for characters that do not occur in DNS names.
pub fn dns_to_ascii(name: &str) -> Option<String> {
    let mut out = Vec::new();
    for label in name.to_lowercase().split('.') {
        if label.is_ascii() {
            out.push(label.to_string());
        } else {
            out.push(format!("xn--{}", punycode(label)?));
        }
    }
    let ascii = out.join(".");
    valid_dns(ascii.strip_prefix('.').unwrap_or(&ascii), true).then_some(ascii)
}

/// Punycode (RFC 3492). Only letters, digits and hyphens are allowed.
fn punycode(label: &str) -> Option<String> {
    let chars: Vec<u32> = label.chars().map(u32::from).collect();
    if !label.chars().all(|c| c.is_alphanumeric() || c == '-') {
        return None;
    }
    let mut out: String = label.chars().filter(char::is_ascii).collect();
    let basic = u32::try_from(out.len()).ok()?;
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias, mut handled) = (128u32, 0u32, 72u32, basic);
    while (handled as usize) < chars.len() {
        let m = chars.iter().copied().filter(|c| *c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
        n = m;
        for &c in &chars {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                for k in (36u32..).step_by(36) {
                    let t = k.saturating_sub(bias).clamp(1, 26);
                    let digit = if q < t { q } else { t + (q - t) % (36 - t) };
                    out.push(char::from(
                        b"abcdefghijklmnopqrstuvwxyz0123456789"[digit as usize],
                    ));
                    if q < t {
                        break;
                    }
                    q = (q - t) / (36 - t);
                }
                let mut d = if handled == basic {
                    delta / 700
                } else {
                    delta / 2
                };
                d += d / (handled + 1);
                let mut k = 0;
                while d > 455 {
                    d /= 35;
                    k += 36;
                }
                bias = k + 36 * d / (d + 38);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Some(out)
}

/// Checks a DNS name; `wildcard` allows a leading `*.`.
pub(crate) fn valid_dns(name: &str, wildcard: bool) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let rest = match name.strip_prefix("*.") {
        Some(r) if wildcard => r,
        _ => name,
    };
    !rest.is_empty()
        && name.len() <= 253
        && rest.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// A list of SANs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sans(pub Vec<San>);

impl Sans {
    /// Parses and deduplicates.
    pub fn parse<S: AsRef<str>>(items: &[S]) -> Result<Self> {
        let mut out: Vec<San> = Vec::new();
        for s in items {
            let san = San::parse(s.as_ref())?;
            if !out.contains(&san) {
                out.push(san);
            }
        }
        Ok(Self(out))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn strings(&self) -> Vec<String> {
        self.0.iter().map(ToString::to_string).collect()
    }

    pub(crate) fn to_der(&self) -> Result<Vec<u8>> {
        let names = self
            .0
            .iter()
            .map(San::to_general_name)
            .collect::<Result<Vec<_>>>()?;
        Ok(names.to_der()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn san_classification() {
        assert_eq!(
            San::parse("10.0.0.1").expect("ip"),
            San::Ip("10.0.0.1".parse().expect("ip"))
        );
        assert_eq!(
            San::parse("::1").expect("ip6"),
            San::Ip("::1".parse().expect("ip"))
        );
        assert_eq!(
            San::parse("spiffe://x/y").expect("uri"),
            San::Uri("spiffe://x/y".into())
        );
        assert_eq!(
            San::parse("a@b.de").expect("mail"),
            San::Email("a@b.de".into())
        );
        assert_eq!(
            San::parse("App.Example.COM").expect("dns"),
            San::Dns("app.example.com".into())
        );
        assert_eq!(
            San::parse("*.example.com").expect("wild"),
            San::Dns("*.example.com".into())
        );
        assert!(San::parse("bad name").is_err());
        assert!(San::parse("-x.de").is_err());
        assert!(San::parse("").is_err());
        assert_eq!(
            Sans::parse(&["a.de", "A.de", "b.de"])
                .expect("sans")
                .0
                .len(),
            2
        );
    }

    #[test]
    fn international_dns_names() {
        for (name, ascii) in [
            ("Example.com", "example.com"),
            ("müller.de", "xn--mller-kva.de"),
            ("Bücher.example", "xn--bcher-kva.example"),
            (".köln.de", ".xn--kln-sna.de"),
            ("例え.jp", "xn--r8jz45g.jp"),
            ("ドメイン名例.jp", "xn--eckwd4c7cu47r2wf.jp"),
        ] {
            assert_eq!(dns_to_ascii(name).as_deref(), Some(ascii), "{name}");
        }
        assert_eq!(dns_to_ascii("a b.de"), None);
        assert_eq!(dns_to_ascii("a..de"), None);
        assert_eq!(dns_to_ascii("ü ber.de"), None);
    }

    #[test]
    fn name_string_like_go() {
        let n = build_name("Test, Root CA", Some("Company"), Some("DE")).expect("name");
        assert_eq!(name_to_string(&n), "CN=Test\\, Root CA,O=Company,C=DE");
        assert_eq!(common_name(&n), "Test, Root CA");
    }
}
