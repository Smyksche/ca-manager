//! Checks whether a client controls a name (`http-01`, `dns-01`,
//! `tls-alpn-01`). Error messages never include content of the checked server.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, header};
use ca_pki::{ParsedCert, San, base64url, constant_time_eq, sha256};
use rustls::pki_types::ServerName;
use rustls::{AlertDescription, ClientConfig};
use tokio::net::TcpStream;

use super::dns;
use super::store::{Identifier, Job};
use crate::http;
use crate::url::Url;

const MAX_REDIRECTS: usize = 10;
const CONNECT: Duration = Duration::from_secs(4);
const ALPN: &[u8] = b"acme-tls/1";

/// Targets of the checks. Only tests deviate from the defaults.
#[derive(Debug, Clone)]
pub struct Net {
    pub http_port: u16,
    pub tls_port: u16,
    /// DNS servers; empty = those of the system.
    pub dns: Vec<SocketAddr>,
    /// Fixed address for all names.
    pub host: Option<IpAddr>,
    /// How long a check is retried.
    pub patience: Duration,
}

impl Default for Net {
    fn default() -> Self {
        Self {
            http_port: 80,
            tls_port: 443,
            dns: Vec::new(),
            host: None,
            patience: Duration::from_secs(30),
        }
    }
}

/// Failed check: ACME error type and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub kind: &'static str,
    pub message: String,
}

fn fail(kind: &'static str, message: impl Into<String>) -> Failure {
    Failure {
        kind,
        message: message.into(),
    }
}

pub async fn check(net: &Net, job: &Job) -> Result<(), Failure> {
    let key_auth = format!("{}.{}", job.token, job.thumbprint);
    let host = job.identifier.host();
    match job.kind.as_str() {
        "http-01" => http01(net, &host, &job.token, &key_auth).await,
        "dns-01" => dns01(net, &host, &key_auth).await,
        _ => tls_alpn01(net, &job.identifier, &key_auth).await,
    }
}

/// Addresses that are never the target of a check: metadata services of cloud
/// providers hand out credentials to anyone who contacts them from the
/// server. Private networks stay allowed, because that is what the CA is for.
fn denied(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_link_local()
                || ip == Ipv4Addr::new(100, 100, 100, 200)
                || ip == Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            let [.., a, b, c, d] = ip.octets();
            ip.is_unicast_link_local()
                || s[..4] == [0xfd00, 0xec2, 0, 0]
                || s[..4] == [0xfd00, 0xc1, 0, 0]
                // NAT64: the IPv4 address is in the last bytes.
                || ((s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] || s[..3] == [0x64, 0xff9b, 1])
                    && denied(Ipv4Addr::new(a, b, c, d).into()))
        }
    }
}

async fn connect(net: &Net, host: &str, port: u16) -> Result<TcpStream, Failure> {
    let addrs: Vec<IpAddr> = match (net.host, host.parse::<IpAddr>()) {
        (Some(ip), _) | (None, Ok(ip)) => vec![ip],
        _ => tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| fail("dns", format!("The name {host} cannot be resolved.")))?
            .map(|a| a.ip())
            .collect(),
    };
    let mut last = fail("dns", format!("The name {host} has no address."));
    for ip in addrs.into_iter().take(8) {
        let to = SocketAddr::new(ip, port);
        if denied(ip) {
            last = fail(
                "connection",
                format!("The address {ip} of {host} is blocked for checks."),
            );
            continue;
        }
        let why = match tokio::time::timeout(CONNECT, TcpStream::connect(to)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                "connection refused".to_string()
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "no response".into(),
        };
        last = fail(
            "connection",
            format!("{host} is not reachable at {to}: {why}"),
        );
    }
    Err(last)
}

// ---- http-01 -------------------------------------------------------------------

async fn http01(net: &Net, host: &str, token: &str, key_auth: &str) -> Result<(), Failure> {
    let authority = match host.parse::<Ipv6Addr>() {
        Ok(ip) => format!("[{ip}]"),
        Err(_) => host.to_string(),
    };
    let mut url = Url::parse(&format!(
        "http://{authority}/.well-known/acme-challenge/{token}"
    ))
    .ok_or_else(|| fail("malformed", "Invalid name."))?;
    for _ in 0..=MAX_REDIRECTS {
        let https = url.scheme == "https";
        let port = if https { net.tls_port } else { net.http_port };
        let at = format!("{}://{}", url.scheme, url.authority());
        let tcp = connect(net, &url.host, port).await?;
        // As with public CAs: behind a redirect the certificate does not matter,
        // since often it is only just about to be issued.
        let tls = if https { Some(tls_config(&[])?) } else { None };
        let res = http::exchange(tcp, tls.as_ref(), Method::GET, &url, &[], Vec::new())
            .await
            .map_err(|e| fail("connection", format!("Fetching {at} failed: {}", e.message)))?;
        match res.status {
            200 => {
                let body = res.body.trim_ascii();
                return constant_time_eq(body, key_auth.as_bytes())
                    .then_some(())
                    .ok_or_else(|| {
                        fail(
                            "unauthorized",
                            format!("{at} does not return the expected response under /.well-known/acme-challenge/."),
                        )
                    });
            }
            301 | 302 | 303 | 307 | 308 => {
                let location = res
                    .headers
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                url = redirect(&url, location).ok_or_else(|| {
                    fail(
                        "connection",
                        format!("{at} redirects to a target that is not allowed (only http and https on ports 80 and 443)."),
                    )
                })?;
            }
            s => {
                return Err(fail(
                    "unauthorized",
                    format!("{at} responded to the check with status {s}."),
                ));
            }
        }
    }
    Err(fail(
        "connection",
        format!("{host} redirects too many times."),
    ))
}

/// Target of a redirect, if it is allowed.
fn redirect(from: &Url, location: &str) -> Option<Url> {
    let to = if location.contains("://") {
        Url::parse(location)?
    } else if location.starts_with("//") {
        Url::parse(&format!("{}:{location}", from.scheme))?
    } else if location.starts_with('/') {
        Url::parse(&format!("{}{location}", from.origin()))?
    } else {
        return None;
    };
    let port = match to.scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    (!to.userinfo && !to.host.is_empty() && to.port.is_none_or(|p| p == port)).then_some(to)
}

// ---- dns-01 --------------------------------------------------------------------

async fn dns01(net: &Net, host: &str, key_auth: &str) -> Result<(), Failure> {
    let name = format!("_acme-challenge.{host}");
    let servers = if net.dns.is_empty() {
        dns::system_servers()
    } else {
        net.dns.clone()
    };
    let found = dns::txt(&servers, &name)
        .await
        .map_err(|e| fail("dns", format!("TXT lookup for {name} failed: {e}")))?;
    let expected = base64url(&sha256(key_auth.as_bytes()));
    if found
        .iter()
        .any(|t| constant_time_eq(t, expected.as_bytes()))
    {
        return Ok(());
    }
    Err(fail(
        "unauthorized",
        if found.is_empty() {
            format!("There is no TXT record at {name}.")
        } else {
            format!("No TXT record at {name} has the expected value.")
        },
    ))
}

// ---- tls-alpn-01 -----------------------------------------------------------------

/// Name for SNI; for IP addresses the reverse lookup name per RFC 8738.
fn sni(id: &Identifier) -> String {
    match id {
        Identifier::Dns { name, .. } => name.clone(),
        Identifier::Ip(IpAddr::V4(ip)) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        Identifier::Ip(IpAddr::V6(ip)) => {
            let mut out = String::new();
            for b in ip.octets().iter().rev() {
                out.push_str(&format!("{:x}.{:x}.", b & 15, b >> 4));
            }
            out + "ip6.arpa"
        }
    }
}

async fn tls_alpn01(net: &Net, id: &Identifier, key_auth: &str) -> Result<(), Failure> {
    let host = id.host();
    let bad = |m: &str| fail("unauthorized", format!("{host}: {m}"));
    let no_alpn = || bad("The server does not respond to acme-tls/1 on port 443.");
    let name = ServerName::try_from(sni(id)).map_err(|_| bad("The name is not valid for TLS."))?;
    let tcp = connect(net, &host, net.tls_port).await?;
    let tls = tokio_rustls::TlsConnector::from(tls_config(&[ALPN])?)
        .connect(name, tcp)
        .await
        .map_err(|e| {
            let inner = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
            match inner {
                Some(rustls::Error::AlertReceived(AlertDescription::NoApplicationProtocol)) => {
                    no_alpn()
                }
                _ => fail(
                    "tls",
                    format!("TLS connection to {host} for the check failed."),
                ),
            }
        })?;
    let conn = tls.get_ref().1;
    if conn.alpn_protocol() != Some(ALPN) {
        return Err(no_alpn());
    }
    let cert = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|c| ParsedCert::from_der(c).ok())
        .ok_or_else(|| bad("The certificate for the check is unreadable."))?;
    let same = match (cert.sans().as_slice(), id.san()) {
        ([San::Dns(a)], San::Dns(b)) => a.eq_ignore_ascii_case(&b),
        ([a], b) => *a == b,
        _ => false,
    };
    if !same {
        return Err(bad(
            "The certificate for the check must contain exactly this name.",
        ));
    }
    cert.acme_identifier()
        .is_some_and(|d| constant_time_eq(&d, &sha256(key_auth.as_bytes())))
        .then_some(())
        .ok_or_else(|| bad("The certificate for the check does not contain the expected value."))
}

/// The certificates are not verified. The proof is in the content: for
/// `http-01` in the response, for `tls-alpn-01` in an extension of the
/// self-signed certificate. It holds a value that belongs to the challenge and
/// the ACME account.
fn tls_config(alpn: &[&[u8]]) -> Result<Arc<ClientConfig>, Failure> {
    http::tls_config_any(alpn).map_err(|e| fail("serverInternal", e.message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_services_are_off_limits() {
        for ip in [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a9fe:a9fe",
            "fe80::1",
            "fd00:ec2::254",
            "fd00:c1::a9fe:a9fe",
            "100.100.100.200",
            "168.63.129.16",
        ] {
            assert!(denied(ip.parse().expect("ip")), "{ip}");
        }
        for ip in [
            "10.0.0.1",
            "192.168.1.1",
            "fd12::1",
            "64:ff9b::a00:1",
            "1.1.1.1",
        ] {
            assert!(!denied(ip.parse().expect("ip")), "{ip}");
        }
    }

    #[test]
    fn redirects() {
        let from = Url::parse("http://a.test/x").expect("url");
        let to = |l: &str| redirect(&from, l).map(|u| format!("{}{}", u.origin(), u.target));
        assert_eq!(to("/y").as_deref(), Some("http://a.test/y"));
        assert_eq!(
            to("https://b.test:443/y").as_deref(),
            Some("https://b.test:443/y")
        );
        assert_eq!(to("//b.test/y").as_deref(), Some("http://b.test/y"));
        for bad in [
            "",
            "y",
            "ftp://a.test/",
            "http://a.test:8080/",
            "https://a.test:80/",
            "http://u@a.test/",
            "http:///x",
        ] {
            assert_eq!(to(bad), None, "{bad}");
        }
    }

    #[test]
    fn sni_for_addresses() {
        let ip = |s: &str| sni(&Identifier::Ip(s.parse().expect("ip")));
        assert_eq!(ip("192.0.2.1"), "1.2.0.192.in-addr.arpa");
        assert!(ip("2001:db8::1").starts_with("1.0.0.0."));
        assert!(ip("2001:db8::1").ends_with("8.b.d.0.1.0.0.2.ip6.arpa"));
    }
}
