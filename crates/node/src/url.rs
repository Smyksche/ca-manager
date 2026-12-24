//! Small URL parser for outgoing calls, token audiences and the policy.

/// An absolute URL with a host (`scheme://host…`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub userinfo: bool,
    /// Lowercase, IPv6 without brackets.
    pub host: String,
    pub port: Option<u16>,
    /// Path including the query; empty or starting with `/` or `?`.
    pub target: String,
}

impl Url {
    pub fn parse(s: &str) -> Option<Self> {
        if !s.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
            return None;
        }
        let (scheme, rest) = s.split_once("://")?;
        if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            || !scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            return None;
        }
        let rest = rest.split('#').next().unwrap_or_default();
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(split);
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((_, h)) => (true, h),
            None => (false, authority),
        };
        let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
            let (ip, port) = v6.split_once(']')?;
            ip.parse::<std::net::Ipv6Addr>().ok()?;
            match port {
                "" => (ip, None),
                p => (ip, Some(p.strip_prefix(':')?)),
            }
        } else {
            match hostport.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (hostport, None),
            }
        };
        Some(Self {
            scheme: scheme.to_ascii_lowercase(),
            userinfo,
            host: host.to_ascii_lowercase(),
            port: match port {
                None | Some("") => None,
                Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => Some(p.parse().ok()?),
                Some(_) => return None,
            },
            target: target.to_string(),
        })
    }

    /// Path without the query.
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }

    /// Host and port for the `Host` header.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(p) => format!("{host}:{p}"),
            None => host,
        }
    }

    /// `scheme://host:port` – without path and query, which may contain secrets.
    pub fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.authority())
    }
}

pub(crate) fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| s.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls() {
        let u =
            Url::parse("https://CA.example.com:9000/1.0/sign?x=1#x5c/B%C3%BCro%201").expect("url");
        assert_eq!(
            (u.host.as_str(), u.port, u.path()),
            ("ca.example.com", Some(9000), "/1.0/sign")
        );
        assert_eq!(percent_decode("x5c/B%C3%BCro%201%"), "x5c/Büro 1%");
        assert_eq!(u.origin(), "https://ca.example.com:9000");
        let v6 = Url::parse("https://[::1]:9000").expect("v6");
        assert_eq!((v6.host.as_str(), v6.target.as_str()), ("::1", ""));
        assert_eq!(v6.authority(), "[::1]:9000");
        // The host comes after the last @.
        let u = Url::parse("https://good.example@evil.example/").expect("userinfo");
        assert!(u.userinfo && u.host == "evil.example");
        assert_eq!(Url::parse("spiffe:///x").expect("empty").host, "");
        for bad in [
            "urn:x:y",
            "https//x",
            "https://a b/",
            "https://a:b/",
            "https://a:99999/",
            "https://[::1/",
            "https://good.example\\@evil",
        ] {
            assert_eq!(Url::parse(bad), None, "{bad}");
        }
    }
}
