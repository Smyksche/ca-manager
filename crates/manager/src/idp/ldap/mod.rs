//! Sign-in to LDAP directories (Active Directory, OpenLDAP, …) with a small
//! client of our own: bind, search and StartTLS according to RFC 4511.
//!
//! Flow: find the user with the service account, check their password with a
//! bind, then read the groups with the service account again.

pub mod ber;
pub mod filter;

use std::fmt;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use self::ber::{BOOLEAN, ENUM, INTEGER, OCTETS, Reader, SEQUENCE, SET, group, int, tlv};
use super::config::{Common, GroupMode, Ldap};
use super::{Identity, TestResult};

/// Time limit per step (connect, read response).
const STEP: Duration = Duration::from_secs(10);
/// Time limit for the whole sign-in.
const TOTAL: Duration = Duration::from_secs(30);
const MAX_MESSAGE: usize = 8 << 20;
const MAX_ENTRIES: usize = 50_000;
const PAGE: i32 = 500;

const START_TLS: &[u8] = b"1.3.6.1.4.1.1466.20037";
const PAGED_RESULTS: &[u8] = b"1.2.840.113556.1.4.319";
/// Resolves nested groups in Active Directory.
const MATCHING_RULE_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

const SUCCESS: i32 = 0;
const SIZE_LIMIT_EXCEEDED: i32 = 4;
const INVALID_CREDENTIALS: i32 = 49;

/// Why a sign-in failed.
#[derive(Debug, PartialEq, Eq)]
pub enum LdapError {
    /// The user does not exist in this directory.
    NotFound,
    /// User found, wrong password.
    Credentials,
    Failed(String),
}

impl fmt::Display for LdapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "user not found",
            Self::Credentials => "wrong password",
            Self::Failed(m) => m,
        })
    }
}

impl From<String> for LdapError {
    fn from(m: String) -> Self {
        Self::Failed(m)
    }
}

// ---- Connection --------------------------------------------------------------

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Conn {
    io: Box<dyn Io>,
    last_id: i32,
}

struct Message {
    tag: u8,
    body: Vec<u8>,
    controls: Vec<u8>,
}

/// Result of an operation (`LDAPResult`).
struct Outcome {
    code: i32,
    text: String,
}

impl Outcome {
    fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader(body);
        let code = ber::read_int(r.get(ENUM)?)?;
        r.get(OCTETS)?;
        let text = String::from_utf8_lossy(r.get(OCTETS)?);
        // AD ends texts with a null byte.
        let text = text.trim_matches(|c: char| c.is_control() || c.is_whitespace());
        Some(Self {
            code,
            text: text.chars().take(300).collect(),
        })
    }

    fn check(self) -> Result<(), String> {
        if self.code == SUCCESS {
            Ok(())
        } else {
            Err(self.to_string())
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.code {
            1 => "internal error or sign-in required",
            3 | 11 => "server limit exceeded",
            4 => "too many matches",
            8 => "stronger authentication required, e.g. over TLS",
            10 => "referral to another server",
            13 => "encryption required",
            32 => "entry not found, check the base DN",
            34 => "invalid DN",
            49 => "incorrect name or password",
            50 => "insufficient permissions",
            51..=53 => "server currently unavailable or refusing the request",
            _ => "error",
        };
        write!(f, "{name} (LDAP code {})", self.code)?;
        if self.text.is_empty() {
            Ok(())
        } else {
            write!(f, ": {}", self.text)
        }
    }
}

async fn step<T>(f: impl Future<Output = std::io::Result<T>>) -> Result<T, String> {
    match tokio::time::timeout(STEP, f).await {
        Ok(r) => r.map_err(|e| e.to_string()),
        Err(_) => Err("timed out".into()),
    }
}

fn malformed() -> String {
    "The server does not respond with valid LDAP".into()
}

impl Conn {
    async fn open(c: &Ldap, common: &Common) -> Result<Self, String> {
        let url = c.server().ok_or("Server URL is invalid")?;
        let ldaps = url.scheme == "ldaps";
        let port = url.port.unwrap_or(if ldaps { 636 } else { 389 });
        let failed = |e: String| format!("Connection to {} failed: {e}", url.origin());
        let tcp = step(TcpStream::connect((url.host.as_str(), port)))
            .await
            .map_err(failed)?;
        let mut conn = Self {
            io: Box::new(tcp),
            last_id: 0,
        };
        if !c.tls() {
            return Ok(conn);
        }
        if !ldaps {
            // Exactly this one response is read. Anything injected in plain
            // text after it would make the TLS handshake fail.
            let res = conn.call(&tlv(0x77, &tlv(0x80, START_TLS)), 0x78).await;
            res.and_then(Outcome::check)
                .map_err(|e| format!("StartTLS failed: {e}"))?;
        }
        let name = ServerName::try_from(url.host.clone())
            .map_err(|_| failed("invalid host name".into()))?;
        let tls = tokio_rustls::TlsConnector::from(common.tls()?);
        let io = step(tls.connect(name, conn.io))
            .await
            .map_err(|e| format!("TLS connection to {} failed: {e}", url.origin()))?;
        Ok(Self {
            io: Box::new(io),
            last_id: conn.last_id,
        })
    }

    async fn send(&mut self, op: &[u8], controls: &[Vec<u8>]) -> Result<(), String> {
        self.last_id += 1;
        let mut parts = vec![int(INTEGER, self.last_id), op.to_vec()];
        if !controls.is_empty() {
            parts.push(group(0xa0, controls));
        }
        let msg = group(SEQUENCE, &parts);
        step(async {
            self.io.write_all(&msg).await?;
            self.io.flush().await
        })
        .await
    }

    async fn read(&mut self) -> Result<Message, String> {
        let io = &mut self.io;
        let raw = step(async {
            let bad = || std::io::Error::other(malformed());
            let mut head = [0; 2];
            io.read_exact(&mut head).await?;
            if head[0] != SEQUENCE {
                return Err(bad());
            }
            let len = if head[1] < 0x80 {
                usize::from(head[1])
            } else {
                let mut bytes = [0; 4];
                let n = usize::from(head[1] & 0x7f);
                let part = bytes.get_mut(..n).filter(|p| !p.is_empty());
                let part = part.ok_or_else(bad)?;
                io.read_exact(part).await?;
                part.iter().fold(0, |v, b| (v << 8) | usize::from(*b))
            };
            if len > MAX_MESSAGE {
                return Err(std::io::Error::other("response too large"));
            }
            let mut buf = vec![0; len];
            io.read_exact(&mut buf).await?;
            Ok(buf)
        })
        .await?;
        let mut r = Reader(&raw);
        let id = r
            .get(INTEGER)
            .and_then(ber::read_int)
            .ok_or_else(malformed)?;
        let (tag, body) = r.any().ok_or_else(malformed)?;
        if id == 0 {
            // “Notice of Disconnection”
            let why = Outcome::parse(body).map_or_else(String::new, |o| format!(": {o}"));
            return Err(format!("The server closed the connection{why}"));
        }
        if id != self.last_id {
            return Err(malformed());
        }
        Ok(Message {
            tag,
            body: body.to_vec(),
            controls: r.get(0xa0).unwrap_or_default().to_vec(),
        })
    }

    /// An operation with exactly one response.
    async fn call(&mut self, op: &[u8], reply: u8) -> Result<Outcome, String> {
        self.send(op, &[]).await?;
        let msg = self.read().await?;
        if msg.tag != reply {
            return Err(malformed());
        }
        Outcome::parse(&msg.body).ok_or_else(malformed)
    }

    async fn bind(&mut self, dn: &str, password: &str) -> Result<Outcome, String> {
        let op = group(
            0x60,
            &[
                int(INTEGER, 3),
                tlv(OCTETS, dn.as_bytes()),
                tlv(0x80, password.as_bytes()),
            ],
        );
        self.call(&op, 0x61).await
    }

    async fn bind_service(&mut self, c: &Ldap, password: &str) -> Result<(), String> {
        // Some servers would treat a bind with a DN but no password as
        // successful although nothing was checked (RFC 4513, 5.1.2).
        let res = if !c.bind_dn.is_empty() && password.is_empty() {
            Err("The password is missing".into())
        } else if c.bind_dn.is_empty() {
            self.bind("", "").await.and_then(Outcome::check)
        } else {
            self.bind(&c.bind_dn, password)
                .await
                .and_then(Outcome::check)
        };
        res.map_err(|e| format!("Service account sign-in failed: {e}"))
    }

    /// Searches the whole subtree. With `limit` at most that many entries,
    /// without (`0`) all of them, page by page.
    async fn search(
        &mut self,
        base: &str,
        filter: &[u8],
        attrs: &[&str],
        limit: i32,
    ) -> Result<Vec<Entry>, String> {
        let attrs: Vec<_> = attrs.iter().map(|a| tlv(OCTETS, a.as_bytes())).collect();
        let op = group(
            0x63,
            &[
                tlv(OCTETS, base.as_bytes()),
                int(ENUM, 2), // whole subtree
                int(ENUM, 0), // do not dereference aliases
                int(INTEGER, limit),
                int(INTEGER, i32::try_from(STEP.as_secs()).unwrap_or(10)),
                tlv(BOOLEAN, &[0]),
                filter.to_vec(),
                group(SEQUENCE, &attrs),
            ],
        );
        let mut entries = Vec::new();
        let mut cookie = Vec::new();
        loop {
            let controls = (limit == 0).then(|| paging(&cookie));
            self.send(&op, controls.as_slice()).await?;
            let done = loop {
                let msg = self.read().await?;
                match msg.tag {
                    0x64 => entries.push(Entry::parse(&msg.body).ok_or_else(malformed)?),
                    0x73 => {} // referrals to other servers
                    0x65 => break msg,
                    _ => return Err(malformed()),
                }
                if entries.len() > MAX_ENTRIES {
                    return Err("too many matches".into());
                }
            };
            let outcome = Outcome::parse(&done.body).ok_or_else(malformed)?;
            if limit == 0 || outcome.code != SIZE_LIMIT_EXCEEDED {
                outcome.check()?;
            }
            cookie = page_cookie(&done.controls).unwrap_or_default();
            if limit != 0 || cookie.is_empty() {
                return Ok(entries);
            }
        }
    }
}

/// Control for paged results (RFC 2696). It is not
/// critical: servers without support return everything at once.
fn paging(cookie: &[u8]) -> Vec<u8> {
    let value = group(SEQUENCE, &[int(INTEGER, PAGE), tlv(OCTETS, cookie)]);
    group(SEQUENCE, &[tlv(OCTETS, PAGED_RESULTS), tlv(OCTETS, &value)])
}

/// Continuation of the search from the response; empty = last page.
fn page_cookie(controls: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader(controls);
    while let Some(control) = r.get(SEQUENCE) {
        let mut c = Reader(control);
        if c.get(OCTETS)? != PAGED_RESULTS {
            continue;
        }
        let (tag, mut value) = c.any()?;
        if tag == BOOLEAN {
            value = c.get(OCTETS)?;
        }
        let mut v = Reader(Reader(value).get(SEQUENCE)?);
        v.get(INTEGER)?;
        return v.get(OCTETS).map(<[u8]>::to_vec);
    }
    None
}

// ---- Entries -----------------------------------------------------------------

struct Entry {
    dn: String,
    attrs: Vec<(String, Vec<Vec<u8>>)>,
}

impl Entry {
    fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader(body);
        let dn = String::from_utf8(r.get(OCTETS)?.to_vec()).ok()?;
        let mut list = Reader(r.get(SEQUENCE)?);
        let mut attrs = Vec::new();
        while !list.0.is_empty() {
            let mut a = Reader(list.get(SEQUENCE)?);
            let name = String::from_utf8_lossy(a.get(OCTETS)?).into_owned();
            let mut set = Reader(a.get(SET)?);
            let mut values = Vec::new();
            while !set.0.is_empty() {
                values.push(set.get(OCTETS)?.to_vec());
            }
            attrs.push((name, values));
        }
        Some(Self { dn, attrs })
    }

    fn values(&self, attr: &str) -> &[Vec<u8>] {
        self.attrs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(attr))
            .map_or(&[], |(_, v)| v)
    }

    fn text(&self, attr: &str) -> String {
        self.values(attr)
            .first()
            .map(|v| String::from_utf8_lossy(v).trim().to_string())
            .unwrap_or_default()
    }
}

/// AD stores the first three parts of a GUID in reverse byte order.
fn format_guid(b: &[u8; 16]) -> String {
    let order = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    let hex = ca_pki::hex(&order.map(|i| b[i]));
    [
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    ]
    .join("-")
}

fn external_id(attr: &str, raw: &[u8]) -> String {
    match <&[u8; 16]>::try_from(raw) {
        Ok(guid) if attr.eq_ignore_ascii_case("objectGUID") => format_guid(guid),
        _ if raw.iter().all(|b| (0x20..0x7f).contains(b)) => {
            String::from_utf8_lossy(raw).into_owned()
        }
        _ => ca_pki::hex(raw),
    }
}

async fn find_user(conn: &mut Conn, c: &Ldap, username: &str) -> Result<Entry, LdapError> {
    let mut attrs = vec![
        c.username_attr.as_str(),
        c.name_attr.as_str(),
        c.email_attr.as_str(),
    ];
    if !c.id_attr.is_empty() {
        attrs.push(&c.id_attr);
    }
    if c.group_mode == GroupMode::MemberOf {
        attrs.push("memberOf");
    }
    let failed = |e| format!("User search failed: {e}");
    let filter = filter::template(&c.user_filter, username, "").map_err(failed)?;
    let mut found = conn
        .search(&c.user_base_dn, &filter, &attrs, 2)
        .await
        .map_err(failed)?;
    match (found.pop(), found.is_empty()) {
        (None, _) => Err(LdapError::NotFound),
        // A bind without a DN would be anonymous and accept any password.
        (Some(e), true) if !e.dn.is_empty() => Ok(e),
        (Some(_), true) => Err(LdapError::Failed(failed("entry without a DN".into()))),
        (Some(_), false) => Err(LdapError::Failed(format!(
            "User filter returns several matches for “{username}”"
        ))),
    }
}

async fn identity(
    conn: &mut Conn,
    c: &Ldap,
    entry: &Entry,
    username: &str,
) -> Result<Identity, String> {
    let failed = |e| format!("Group search failed: {e}");
    let search = match (c.group_mode, c.nested_groups) {
        (GroupMode::MemberOf, false) => None,
        (GroupMode::MemberOf, true) => {
            let base = match c.group_base_dn.as_str() {
                "" => c.user_base_dn.as_str(),
                b => b,
            };
            let f = format!("(member:{MATCHING_RULE_IN_CHAIN}:={{dn}})");
            Some((base, filter::template(&f, "", &entry.dn).map_err(failed)?))
        }
        (GroupMode::Search, _) => Some((
            c.group_base_dn.as_str(),
            filter::template(&c.group_filter, username, &entry.dn).map_err(failed)?,
        )),
    };
    let groups = match search {
        None => entry
            .values("memberOf")
            .iter()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect(),
        Some((base, filter)) => conn
            .search(base, &filter, &["cn"], 0)
            .await
            .map_err(failed)?
            .into_iter()
            .map(|g| g.dn)
            .collect(),
    };
    let external_id = if c.id_attr.is_empty() {
        entry.dn.clone()
    } else {
        match entry.values(&c.id_attr).first() {
            Some(raw) if !raw.is_empty() => external_id(&c.id_attr, raw),
            _ => return Err(format!("Attribute {} is missing on the user", c.id_attr)),
        }
    };
    Identity {
        external_id,
        username: entry.text(&c.username_attr),
        name: entry.text(&c.name_attr),
        email: entry.text(&c.email_attr),
        groups,
        ..Identity::default()
    }
    .finish()
}

// ---- Public functions ----------------------------------------------------------

async fn limited<T>(f: impl Future<Output = Result<T, LdapError>>) -> Result<T, LdapError> {
    tokio::time::timeout(TOTAL, f)
        .await
        .unwrap_or_else(|_| Err(LdapError::Failed("timed out".into())))
}

/// Checks name and password against the directory and returns the identity
/// with its groups. Empty passwords are rejected without asking the server:
/// it might accept them as an anonymous sign-in.
pub async fn authenticate(
    c: &Ldap,
    common: &Common,
    bind_password: &str,
    username: &str,
    password: &str,
) -> Result<Identity, LdapError> {
    if username.is_empty() || password.is_empty() {
        return Err(LdapError::Credentials);
    }
    limited(async {
        let mut conn = Conn::open(c, common).await?;
        conn.bind_service(c, bind_password).await?;
        let entry = find_user(&mut conn, c, username).await?;
        let res = conn.bind(&entry.dn, password).await?;
        if res.code == INVALID_CREDENTIALS {
            return Err(LdapError::Credentials);
        }
        res.check()
            .map_err(|e| format!("Directory sign-in failed: {e}"))?;
        // Regular users are often not allowed to read groups.
        conn.bind_service(c, bind_password).await?;
        Ok(identity(&mut conn, c, &entry, username).await?)
    })
    .await
}

/// Checks the connection and service account. With `username`, this user is
/// also looked up, without their password.
pub async fn test(c: &Ldap, common: &Common, bind_password: &str, username: &str) -> TestResult {
    let res = limited(async {
        let mut conn = Conn::open(c, common).await?;
        conn.bind_service(c, bind_password).await?;
        if username.is_empty() {
            return Ok(TestResult::ok("The connection and service account work."));
        }
        let entry = find_user(&mut conn, c, username).await?;
        let id = identity(&mut conn, c, &entry, username).await?;
        let role = common.role(&id.groups);
        Ok(TestResult::user(id, role, entry.dn))
    })
    .await;
    res.unwrap_or_else(|e| TestResult::failed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_ids() {
        let guid = [
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(
            external_id("objectguid", &guid),
            "00112233-4455-6677-8899-aabbccddeeff"
        );
        assert_eq!(
            external_id("objectSid", &guid),
            "33221100554477668899aabbccddeeff"
        );
        assert_eq!(external_id("entryUUID", b"a-1"), "a-1");
    }
}
