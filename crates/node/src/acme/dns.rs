//! Small DNS client for the TXT lookup of `dns-01`. It queries the system's
//! (recursive) DNS servers over UDP and, if needed, over TCP.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const TIMEOUT: Duration = Duration::from_secs(3);
const TXT: u16 = 16;
const CNAME: u16 = 5;
const OPT: u16 = 41;
/// Response size over UDP that gets through without fragmentation.
const UDP_SIZE: u16 = 1232;
const MAX_ALIASES: usize = 8;

/// DNS servers from `/etc/resolv.conf`.
pub fn system_servers() -> Vec<SocketAddr> {
    parse_resolv_conf(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default())
}

fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = text
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            (words.next() == Some("nameserver"))
                .then(|| words.next()?.parse::<IpAddr>().ok())
                .flatten()
        })
        .map(|ip| SocketAddr::new(ip, 53))
        .take(3)
        .collect();
    if out.is_empty() {
        out.push((Ipv4Addr::LOCALHOST, 53).into());
    }
    out
}

/// TXT records of a name; empty if there are none.
pub async fn txt(servers: &[SocketAddr], name: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut name = name.to_string();
    for _ in 0..MAX_ALIASES {
        let answer = ask(servers, &name).await?;
        match answer.alias {
            // The server did not follow the alias itself.
            Some(alias) if answer.txt.is_empty() => name = alias,
            _ => return Ok(answer.txt),
        }
    }
    Err("too many aliases (CNAME)".into())
}

async fn ask(servers: &[SocketAddr], name: &str) -> Result<Answer, String> {
    let mut last = "no DNS server configured".to_string();
    for server in servers {
        let id = u16::from_be_bytes(ca_pki::random_bytes().map_err(|e| e.0)?);
        let query = encode(id, name).ok_or("invalid name")?;
        let res = async {
            match decode(&udp(*server, &query).await?, &query)? {
                Some(a) => Ok(a),
                None => decode(&tcp(*server, &query).await?, &query)?
                    .ok_or_else(|| "incomplete response".to_string()),
            }
        };
        match res.await {
            Ok(a) => return Ok(a),
            Err(e) => last = format!("DNS server {}: {e}", server.ip()),
        }
    }
    Err(last)
}

async fn limited<T>(f: impl Future<Output = std::io::Result<T>>) -> Result<T, String> {
    match tokio::time::timeout(TIMEOUT, f).await {
        Ok(r) => r.map_err(|e| e.to_string()),
        Err(_) => Err("no response".into()),
    }
}

async fn udp(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    limited(async {
        let local: SocketAddr = if server.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let socket = UdpSocket::bind(local).await?;
        // Once connected, the socket only accepts responses from this server.
        socket.connect(server).await?;
        socket.send(query).await?;
        let mut buf = vec![0; usize::from(UDP_SIZE)];
        loop {
            let n = socket.recv(&mut buf).await?;
            // Skip unrelated or late responses.
            if n >= 12 && buf[..2] == query[..2] {
                buf.truncate(n);
                return Ok(buf);
            }
        }
    })
    .await
}

async fn tcp(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    limited(async {
        let mut s = TcpStream::connect(server).await?;
        let len = u16::try_from(query.len()).unwrap_or(0);
        s.write_all(&[&len.to_be_bytes(), query].concat()).await?;
        let len = s.read_u16().await?;
        let mut buf = vec![0; usize::from(len)];
        s.read_exact(&mut buf).await?;
        Ok(buf)
    })
    .await
}

fn encode(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut m = id.to_be_bytes().to_vec();
    // Recursion desired; one question, one additional record (EDNS).
    m.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
    let start = m.len();
    for label in name.trim_end_matches('.').split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|l| (1..64).contains(l))?;
        m.push(len);
        m.extend(label.as_bytes());
    }
    m.push(0);
    if m.len() - start > 255 {
        return None;
    }
    m.extend(TXT.to_be_bytes());
    m.extend([0, 1]);
    m.push(0);
    m.extend(OPT.to_be_bytes());
    m.extend(UDP_SIZE.to_be_bytes());
    m.extend([0; 6]);
    Some(m)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Answer {
    txt: Vec<Vec<u8>>,
    alias: Option<String>,
}

struct Reader<'a> {
    msg: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let out = self.msg.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(out)
    }

    fn u16(&mut self) -> Option<u16> {
        self.bytes(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    /// Reads a name; pointers only point backwards, which bounds them.
    fn name(&mut self) -> Option<String> {
        let mut out = Vec::new();
        let (mut pos, mut end, mut limit) = (self.pos, None, self.pos);
        loop {
            let len = usize::from(*self.msg.get(pos)?);
            match len >> 6 {
                0 if len == 0 => break,
                0 => {
                    out.push(self.msg.get(pos + 1..pos + 1 + len)?);
                    pos += 1 + len;
                }
                3 => {
                    let target = (len & 0x3f) << 8 | usize::from(*self.msg.get(pos + 1)?);
                    end.get_or_insert(pos + 2);
                    if target >= limit {
                        return None;
                    }
                    (pos, limit) = (target, target);
                }
                _ => return None,
            }
            if out.len() > 127 {
                return None;
            }
        }
        self.pos = end.unwrap_or(pos + 1);
        Some(String::from_utf8_lossy(&out.join(&b'.')).to_lowercase())
    }
}

/// Evaluates a response; `None` if it is truncated (then TCP).
fn decode(msg: &[u8], query: &[u8]) -> Result<Option<Answer>, String> {
    let bad = || "invalid response".to_string();
    let mut r = Reader { msg, pos: 0 };
    let head = r.bytes(12).ok_or_else(bad)?;
    if head[..2] != query[..2] || head[2] & 0x80 == 0 {
        return Err(bad());
    }
    match head[3] & 0x0f {
        0 => {}
        3 => return Ok(Some(Answer::default())), // name does not exist
        2 => return Err("name resolution failed (SERVFAIL)".into()),
        5 => return Err("query refused (REFUSED)".into()),
        c => return Err(format!("error code {c}")),
    }
    if head[2] & 2 != 0 {
        return Ok(None);
    }
    let (questions, answers) = (head[5], u16::from_be_bytes([head[6], head[7]]));
    let asked = Reader {
        msg: query,
        pos: 12,
    }
    .name();
    if questions != 1 || r.name() != asked || r.u16() != Some(TXT) || r.u16() != Some(1) {
        return Err(bad());
    }
    let mut out = Answer::default();
    for _ in 0..answers {
        let mut record = || {
            r.name()?;
            let kind = r.u16()?;
            r.bytes(6)?;
            let len = usize::from(r.u16()?);
            let end = r.pos + len;
            match kind {
                TXT => {
                    // A record consists of one or more strings.
                    let mut data = r.bytes(len)?;
                    let mut text = Vec::new();
                    while let Some((&n, rest)) = data.split_first() {
                        let (part, rest) = rest.split_at_checked(usize::from(n))?;
                        text.extend_from_slice(part);
                        data = rest;
                    }
                    out.txt.push(text);
                }
                CNAME => {
                    out.alias = Some(r.name()?);
                    r.pos = end;
                }
                _ => {
                    r.bytes(len)?;
                }
            }
            Some(())
        };
        record().ok_or_else(bad)?;
    }
    Ok(Some(out))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A test server's response to a query.
    pub(crate) fn reply(query: &[u8], flags: [u8; 2], records: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let end = query.len() - 11; // without EDNS
        let mut m = query[..2].to_vec();
        m.extend(flags);
        m.extend([
            0,
            1,
            0,
            u8::try_from(records.len()).expect("count"),
            0,
            0,
            0,
            0,
        ]);
        m.extend(&query[12..end]);
        for (kind, data) in records {
            m.extend([0xc0, 12]); // pointer to the name in the question
            m.extend(kind.to_be_bytes());
            m.extend([0, 1, 0, 0, 0, 1]);
            m.extend(u16::try_from(data.len()).expect("length").to_be_bytes());
            m.extend(data);
        }
        m
    }

    pub(crate) fn text(s: &str) -> (u16, Vec<u8>) {
        let mut d = vec![u8::try_from(s.len()).expect("length")];
        d.extend(s.as_bytes());
        (TXT, d)
    }

    #[test]
    fn answers() {
        let q = encode(7, "_acme-challenge.a.test").expect("query");
        let ok = [0x81, 0x80];
        let a = decode(&reply(&q, ok, &[text("one"), text("two")]), &q);
        let a = a.expect("response").expect("complete");
        assert_eq!(a.txt, [b"one".to_vec(), b"two".to_vec()]);
        // Alias with a pointer into the name in the question (…a.test).
        let alias = (CNAME, vec![1, b'x', 0xc0, 28]);
        let a = decode(&reply(&q, ok, &[alias]), &q).expect("response");
        assert_eq!(a.expect("complete").alias.as_deref(), Some("x.a.test"));
        // Record with multiple parts.
        let a = decode(&reply(&q, ok, &[(TXT, vec![1, b'a', 2, b'b', b'c'])]), &q);
        assert_eq!(
            a.expect("response").expect("complete").txt,
            [b"abc".to_vec()]
        );

        assert_eq!(decode(&reply(&q, [0x83, 0x80], &[]), &q), Ok(None));
        let none = decode(&reply(&q, [0x81, 0x83], &[]), &q);
        assert_eq!(none, Ok(Some(Answer::default())));
        assert!(decode(&reply(&q, [0x81, 0x82], &[]), &q).is_err());
        // Different ID, different question, query instead of response.
        let other = encode(8, "_acme-challenge.a.test").expect("query");
        assert!(decode(&reply(&other, ok, &[]), &q).is_err());
        let other = encode(7, "_acme-challenge.b.test").expect("query");
        assert!(decode(&reply(&other, ok, &[]), &q).is_err());
        assert!(decode(&reply(&q, [1, 0], &[]), &q).is_err());
    }

    #[test]
    fn survives_broken_answers() {
        let q = encode(7, "a.test").expect("query");
        let good = reply(&q, [0x81, 0x80], &[text("value"), (CNAME, vec![0xc0, 12])]);
        for n in 0..good.len() {
            assert!(decode(&good[..n], &q).is_err(), "{n}");
        }
        // Pointer to itself, string too long.
        let own = u8::try_from(good.len() - 2).expect("small");
        let mut bad = good.clone();
        bad[good.len() - 1] = own;
        assert!(decode(&bad, &q).is_err());
        assert!(decode(&reply(&q, [0x81, 0x80], &[(TXT, vec![9, b'x'])]), &q).is_err());
        assert_eq!(encode(1, &"a".repeat(64)), None);
        assert_eq!(encode(1, "a..b"), None);
        assert_eq!(encode(1, &["abcdefgh"; 30].join(".")), None);
    }

    #[test]
    fn resolv_conf() {
        let text = "# x\nsearch a.test\nnameserver 10.0.0.1\nnameserver fe80::1%eth0\n nameserver ::1 # y\n";
        let got: Vec<String> = parse_resolv_conf(text)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(got, ["10.0.0.1:53", "[::1]:53"]);
        assert_eq!(parse_resolv_conf("")[0].to_string(), "127.0.0.1:53");
    }
}
