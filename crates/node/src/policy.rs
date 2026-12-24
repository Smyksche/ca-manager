//! CA-wide policy: the names for which certificates may be issued.
//!
//! Rules as in step-ca: denials take precedence; if there is any allow
//! rule, every name must be covered by an allow rule of its kind.
//! `*.example.com` covers exactly one additional level. Stricter than
//! step-ca is the handling of wildcard certificates: they always require
//! `allowWildcardNames`, and a denial also applies if the wildcard merely
//! covers the denied name.

use std::net::IpAddr;

use ca_pki::ssh::CertType;
use ca_pki::{San, dns_to_ascii};
use ca_protocol::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ca::Ca;
use crate::url::Url;
use crate::{Inner, R, db, internal, invalid, lock};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct NamesDoc {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dns: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    emails: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    uris: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    common_names: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct X509Doc {
    #[serde(skip_serializing_if = "Option::is_none")]
    allow: Option<NamesDoc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deny: Option<NamesDoc>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    allow_wildcard_names: bool,
}

/// Rules for SSH users.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SshUserNames {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    emails: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    principals: Vec<String>,
}

/// Rules for SSH hosts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SshHostNames {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dns: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    principals: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sides<T> {
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    allow: Option<T>,
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    deny: Option<T>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SshDoc {
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<Sides<SshUserNames>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<Sides<SshHostNames>>,
}

/// The policy as edited by the web UI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyDoc {
    #[serde(skip_serializing_if = "Option::is_none")]
    x509: Option<X509Doc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh: Option<SshDoc>,
}

/// IP network.
#[derive(Debug, Clone, Copy)]
struct Net {
    addr: IpAddr,
    bits: u32,
}

fn ip_bits(ip: IpAddr) -> (u128, u32) {
    match ip.to_canonical() {
        IpAddr::V4(v) => (u128::from(u32::from(v)) << 96, 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}

impl Net {
    fn parse(s: &str) -> Option<Self> {
        let (ip, bits) = s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b)));
        let addr: IpAddr = ip.trim().parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            None => max,
            Some(b) => b.trim().parse().ok().filter(|b| *b <= max)?,
        };
        Some(Self { addr, bits })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ((net, net_len), (ip, ip_len)) = (ip_bits(self.addr), ip_bits(ip));
        net_len == ip_len && (self.bits == 0 || (net ^ ip) >> (128 - self.bits) == 0)
    }
}

/// Compiled rules of one side (allowed or denied).
#[derive(Debug, Clone, Default)]
struct Names {
    dns: Vec<String>,
    ips: Vec<Net>,
    emails: Vec<String>,
    uris: Vec<String>,
    common_names: Vec<String>,
}

/// DNS rule: `host.example.com` or `*.example.com` (internally `.example.com`).
fn domain_rule(s: &str, what: &str) -> R<String> {
    let bad = |why: &str| invalid(format!("Invalid policy: {what} “{s}” {why}."));
    let v = s.trim().to_lowercase();
    if v.starts_with('.') {
        return Err(bad("must start with “*.” for subdomains"));
    }
    let v = v.strip_prefix('*').unwrap_or(&v);
    if v.contains('*') || (s.trim().starts_with('*') && !v.starts_with('.')) {
        return Err(bad("may contain “*” only as the first label"));
    }
    if what == "URI domain" && (v.contains(['/', ':', '[', ']']) || v.parse::<IpAddr>().is_ok()) {
        return Err(bad(
            "must consist of the hostname only (without scheme, port or IP address)",
        ));
    }
    dns_to_ascii(v)
        .filter(|a| !a.trim_start_matches('.').is_empty())
        .ok_or_else(|| bad("is not a valid name"))
}

fn email_rule(s: &str) -> R<String> {
    let bad = || {
        invalid(format!(
            "Invalid policy: email rule “{s}” (allowed are e.g. “@example.com” or “alice@example.com”)."
        ))
    };
    let v = s.trim().to_lowercase();
    if v.contains('*') {
        return Err(bad());
    }
    let v = v.strip_prefix('@').unwrap_or(&v);
    let (local, domain) = v.rsplit_once('@').map_or((None, v), |(l, d)| (Some(l), d));
    let domain = dns_to_ascii(domain)
        .filter(|d| !d.is_empty() && !d.starts_with('.'))
        .ok_or_else(bad)?;
    match local {
        None => Ok(domain),
        Some(l) if !l.is_empty() && !l.contains('@') => Ok(format!("{l}@{domain}")),
        Some(_) => Err(bad()),
    }
}

impl Names {
    fn compile(d: Option<&NamesDoc>) -> R<Self> {
        let Some(d) = d else {
            return Ok(Self::default());
        };
        Ok(Self {
            dns: d
                .dns
                .iter()
                .map(|s| domain_rule(s, "DNS name"))
                .collect::<R<_>>()?,
            ips: d
                .ips
                .iter()
                .map(|s| {
                    Net::parse(s.trim()).ok_or_else(|| {
                        invalid(format!(
                            "Invalid policy: “{s}” is neither an IP address nor a network (e.g. 10.0.0.0/8)."
                        ))
                    })
                })
                .collect::<R<_>>()?,
            emails: d.emails.iter().map(|s| email_rule(s)).collect::<R<_>>()?,
            uris: d
                .uris
                .iter()
                .map(|s| domain_rule(s, "URI domain"))
                .collect::<R<_>>()?,
            common_names: d
                .common_names
                .iter()
                .map(|s| match s.trim().to_lowercase() {
                    c if c.is_empty() || c == "*" => Err(invalid(format!(
                        "Invalid policy: common name “{s}” is not allowed."
                    ))),
                    c => Ok(c),
                })
                .collect::<R<_>>()?,
        })
    }

    fn is_empty(&self) -> bool {
        self.dns.is_empty()
            && self.ips.is_empty()
            && self.emails.is_empty()
            && self.uris.is_empty()
            && self.common_names.is_empty()
    }
}

/// An email rule (address or domain) matches. Denials ignore upper and
/// lower case before the @ as well (`exact: false`).
fn email_match(rules: &[String], local: &str, domain: &str, exact: bool) -> bool {
    rules.iter().any(|r| match r.rsplit_once('@') {
        Some((l, d)) => d == domain && (l == local || (!exact && l == local.to_lowercase())),
        None => r == domain,
    })
}

/// Compiled SSH rules of one side.
#[derive(Debug, Clone, Default)]
struct SshNames {
    names: Names,
    /// Principals verbatim; `*` stands for all.
    principals: Vec<String>,
}

impl SshNames {
    fn compile(names: &NamesDoc, principals: &[String]) -> R<Self> {
        Ok(Self {
            names: Names::compile(Some(names))?,
            principals: principals
                .iter()
                .map(|p| match p.trim() {
                    "" => Err(invalid("Invalid policy: a principal is empty.")),
                    p if p.contains([' ', ',']) => Err(invalid(format!(
                        "Invalid policy: the principal “{p}” contains spaces or commas."
                    ))),
                    p => Ok(p.to_string()),
                })
                .collect::<R<_>>()?,
        })
    }

    fn user(n: Option<&SshUserNames>) -> R<Self> {
        let n = n.cloned().unwrap_or_default();
        let names = NamesDoc {
            emails: n.emails,
            ..Default::default()
        };
        Self::compile(&names, &n.principals)
    }

    fn host(n: Option<&SshHostNames>) -> R<Self> {
        let n = n.cloned().unwrap_or_default();
        let names = NamesDoc {
            dns: n.dns,
            ips: n.ips,
            ..Default::default()
        };
        Self::compile(&names, &n.principals)
    }

    fn is_empty(&self) -> bool {
        self.names.is_empty() && self.principals.is_empty()
    }

    fn hit(&self, kind: CertType, name: &str, exact: bool) -> bool {
        self.principals
            .iter()
            .any(|p| p == "*" || p == name || (!exact && p.to_lowercase() == name.to_lowercase()))
            || match kind {
                CertType::User => name.rsplit_once('@').is_some_and(|(local, domain)| {
                    dns_to_ascii(domain)
                        .is_some_and(|d| email_match(&self.names.emails, local, &d, exact))
                }),
                CertType::Host => match name.parse::<IpAddr>() {
                    Ok(ip) => self.names.ips.iter().any(|n| n.contains(ip)),
                    Err(_) => dns_to_ascii(name)
                        .is_some_and(|d| self.names.dns.iter().any(|r| domain_match(&d, r, false))),
                },
            }
    }
}

/// Allowed and denied principals of a certificate type.
#[derive(Debug, Clone, Default)]
struct SshRules {
    allow: SshNames,
    deny: SshNames,
}

impl SshRules {
    fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    fn check(&self, kind: CertType, name: &str) -> Result<(), String> {
        let what = "The principal";
        if self.deny.hit(kind, name, false) {
            return Err(denied(what, name));
        }
        // ssh treats “*” and “?” in host certificates as patterns. Because
        // they can also match denied names, they must be allowed
        // verbatim.
        let allowed = if kind == CertType::Host && name.contains(['*', '?']) {
            self.allow.principals.iter().any(|p| p == name)
        } else {
            self.allow.is_empty() || self.allow.hit(kind, name, true)
        };
        if allowed {
            Ok(())
        } else {
            Err(not_allowed(what, name))
        }
    }
}

/// The rule matches the name. `cover`: a wildcard in the name stands for
/// every name on its level (for denials).
fn domain_match(name: &str, rule: &str, cover: bool) -> bool {
    let (sub, rule) = rule.strip_prefix('.').map_or((false, rule), |r| (true, r));
    let name = if sub {
        match name.split_once('.') {
            Some((first, rest)) if !first.is_empty() => rest,
            _ => return false,
        }
    } else if cover
        && let (Some(parent), Some((_, rule_parent))) =
            (name.strip_prefix("*."), rule.split_once('.'))
    {
        return parent.eq_ignore_ascii_case(rule_parent);
    } else {
        name
    };
    name.eq_ignore_ascii_case(rule)
}

/// Compiled policy.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    allow: Names,
    deny: Names,
    wildcards: bool,
    ssh_user: SshRules,
    ssh_host: SshRules,
}

impl Policy {
    pub fn compile(doc: &PolicyDoc) -> R<Self> {
        let x = doc.x509.clone().unwrap_or_default();
        let ssh = doc.ssh.clone().unwrap_or_default();
        let (user, host) = (ssh.user.unwrap_or_default(), ssh.host.unwrap_or_default());
        Ok(Self {
            ssh_user: SshRules {
                allow: SshNames::user(user.allow.as_ref())?,
                deny: SshNames::user(user.deny.as_ref())?,
            },
            ssh_host: SshRules {
                allow: SshNames::host(host.allow.as_ref())?,
                deny: SshNames::host(host.deny.as_ref())?,
            },
            allow: Names::compile(x.allow.as_ref())?,
            deny: Names::compile(x.deny.as_ref())?,
            wildcards: x.allow_wildcard_names,
        })
    }

    /// Checks the principals of an SSH certificate. If there are rules only for the
    /// other certificate type, nothing is issued, as in step-ca.
    pub fn check_ssh(&self, kind: CertType, principals: &[String]) -> Result<(), String> {
        let (rules, other, what) = match kind {
            CertType::User => (&self.ssh_user, &self.ssh_host, "users"),
            CertType::Host => (&self.ssh_host, &self.ssh_user, "hosts"),
        };
        if rules.is_empty() {
            return if other.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "The CA policy does not allow SSH certificates for {what}."
                ))
            };
        }
        principals.iter().try_for_each(|p| rules.check(kind, p))
    }

    /// Checks all names of a certificate. The error is meant for users.
    pub fn check(&self, common_name: &str, sans: &[San]) -> Result<(), String> {
        if self.allow.is_empty() && self.deny.is_empty() {
            return Ok(());
        }
        for san in sans {
            self.check_san(san)?;
        }
        self.check_common_name(common_name)
    }

    fn check_common_name(&self, cn: &str) -> Result<(), String> {
        if cn.is_empty() {
            return Ok(());
        }
        let lower = cn.to_lowercase();
        if self.deny.common_names.contains(&lower) {
            return Err(denied("The common name", cn));
        }
        if self.allow.common_names.contains(&lower) {
            return Ok(());
        }
        // Only denials for common names: everything else is unrestricted.
        let other = |n: &Names| {
            !(n.dns.is_empty() && n.ips.is_empty() && n.emails.is_empty() && n.uris.is_empty())
        };
        if self.allow.is_empty() && !other(&self.deny) {
            return Ok(());
        }
        // Otherwise the common name is treated as a DNS name, IP address, email or URI.
        San::parse(cn)
            .map_err(|_| not_allowed("The common name", cn))
            .and_then(|san| self.check_san(&san))
    }

    fn check_san(&self, san: &San) -> Result<(), String> {
        let any_allow = !self.allow.is_empty();
        let decide = |what: &str,
                      name: &str,
                      deny: bool,
                      allow: bool,
                      allow_rules: bool,
                      deny_rules: bool| {
            if deny {
                Err(denied(what, name))
            } else if allow || (!allow_rules && (deny_rules || !any_allow)) {
                Ok(())
            } else {
                Err(not_allowed(what, name))
            }
        };
        let (a, d) = (&self.allow, &self.deny);
        match san {
            San::Dns(name) => {
                let what = "The DNS name";
                let ascii = dns_to_ascii(name).ok_or_else(|| not_allowed(what, name))?;
                let hit =
                    |rules: &[String], cover| rules.iter().any(|r| domain_match(&ascii, r, cover));
                if hit(&d.dns, true) {
                    return Err(denied(what, name));
                }
                if ascii.starts_with('*') && !self.wildcards {
                    return Err(format!(
                        "The CA policy does not allow wildcard names (“{name}”)."
                    ));
                }
                decide(
                    what,
                    name,
                    false,
                    hit(&a.dns, false),
                    !a.dns.is_empty(),
                    !d.dns.is_empty(),
                )
            }
            San::Ip(ip) => {
                let hit = |rules: &[Net]| rules.iter().any(|n| n.contains(*ip));
                decide(
                    "The IP address",
                    &ip.to_string(),
                    hit(&d.ips),
                    hit(&a.ips),
                    !a.ips.is_empty(),
                    !d.ips.is_empty(),
                )
            }
            San::Email(mail) => {
                let what = "The email address";
                let (local, domain) = mail
                    .rsplit_once('@')
                    .and_then(|(l, dom)| Some((l, dns_to_ascii(dom)?)))
                    .ok_or_else(|| not_allowed(what, mail))?;
                let hit = |rules: &[String], exact| email_match(rules, local, &domain, exact);
                decide(
                    what,
                    mail,
                    hit(&d.emails, false),
                    hit(&a.emails, true),
                    !a.emails.is_empty(),
                    !d.emails.is_empty(),
                )
            }
            San::Uri(uri) => {
                let what = "The URI";
                if a.uris.is_empty() && d.uris.is_empty() {
                    return decide(what, uri, false, false, false, false);
                }
                // Only hostnames can be compared with the rules.
                let host = Url::parse(uri)
                    .map(|u| u.host)
                    .filter(|h| {
                        !h.is_empty() && !h.contains(['*', ':']) && h.parse::<IpAddr>().is_err()
                    })
                    .ok_or_else(|| not_allowed(what, uri))?;
                let host = host.trim_end_matches('.');
                let hit = |rules: &[String]| rules.iter().any(|r| domain_match(host, r, false));
                decide(
                    what,
                    uri,
                    hit(&d.uris),
                    hit(&a.uris),
                    !a.uris.is_empty(),
                    !d.uris.is_empty(),
                )
            }
        }
    }
}

fn denied(what: &str, name: &str) -> String {
    format!("{what} “{name}” is forbidden by the CA policy.")
}

fn not_allowed(what: &str, name: &str) -> String {
    format!("{what} “{name}” is not allowed by the CA policy.")
}

impl Ca {
    pub(crate) fn load_policy(c: &rusqlite::Connection) -> R<Policy> {
        match db::get_policy(c)? {
            Some(raw) => Policy::compile(&parse_stored(&raw)?),
            None => Ok(Policy::default()),
        }
    }
}

fn parse_stored(raw: &str) -> R<PolicyDoc> {
    serde_json::from_str(raw).map_err(|e| internal(format!("Stored policy: {e}")))
}

impl Inner {
    pub(crate) fn policy(&self, req: GetPolicy) -> R<Option<Value>> {
        let ca = self.ca(&req.id)?;
        ca.with_db(db::get_policy)?
            .map(|raw| serde_json::from_str(&raw).map_err(|e| internal(e.to_string())))
            .transpose()
    }

    pub(crate) fn set_policy(&self, req: SetPolicy) -> R<Value> {
        let doc: PolicyDoc = serde_json::from_value(req.policy)
            .map_err(|e| invalid(format!("Invalid policy: {e}")))?;
        let policy = Policy::compile(&doc)?;
        let ca = self.editable_ca(&req.id)?;
        let _op = lock(&ca.op);
        let value = serde_json::to_value(&doc).map_err(|e| internal(e.to_string()))?;
        ca.with_db(|c| db::set_policy(c, Some(&value.to_string())))?;
        ca.set_policy(policy);
        ca.log.info("Policy changed", &[]);
        Ok(value)
    }

    pub(crate) fn delete_policy(&self, req: DeletePolicy) -> R<()> {
        let ca = self.editable_ca(&req.id)?;
        let _op = lock(&ca.op);
        ca.with_db(|c| db::set_policy(c, None))?;
        ca.set_policy(Policy::default());
        ca.log.info("Policy removed", &[]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(v: Value) -> Policy {
        Policy::compile(&serde_json::from_value(json!({ "x509": v })).expect("doc"))
            .expect("policy")
    }

    fn ok(p: &Policy, cn: &str, sans: &[&str]) -> bool {
        // As in the token or CSR: the kind follows from the notation.
        let sans: Vec<San> = sans.iter().map(|s| San::parse(s).expect("san")).collect();
        p.check(cn, &sans).is_ok()
    }

    #[test]
    fn dns_rules() {
        let p = policy(json!({"allow": {"dns": ["*.local", "host.example.com", "*.Müller.de"]}}));
        for name in [
            "www.local",
            "WWW.LOCAL",
            "host.example.com",
            "a.xn--mller-kva.de",
        ] {
            assert!(ok(&p, "", &[name]), "{name}");
        }
        for name in [
            "www.example.com",
            "local",
            "sub.www.local",
            "evil-local",
            "host.example.com.evil",
            "*.local",
        ] {
            assert!(!ok(&p, "", &[name]), "{name}");
        }
        // An allowed name does not save a second one.
        assert!(!ok(&p, "", &["www.local", "www.example.com"]));
        // Other kinds need their own allow rule.
        for name in ["10.0.0.1", "a@www.local", "https://www.local"] {
            assert!(!ok(&p, "", &[name]), "{name}");
        }
    }

    #[test]
    fn deny_wins_and_leaves_the_rest_open() {
        let p = policy(json!({
            "allow": {"dns": ["*.example.com"]},
            "deny": {"dns": ["secret.example.com"], "ips": ["10.0.0.0/8"]},
        }));
        assert!(ok(&p, "", &["www.example.com"]));
        assert!(!ok(&p, "", &["secret.example.com"]));
        assert!(!ok(&p, "", &["10.1.2.3"]));
        // Denials for IPs: other IPs stay unrestricted even alongside allow rules (like step-ca).
        assert!(ok(&p, "", &["192.168.0.1"]));
        let p = policy(json!({"deny": {"dns": ["*.example.com"]}}));
        assert!(ok(&p, "", &["example.com", "10.0.0.1", "a@example.com"]));
        assert!(!ok(&p, "", &["www.example.com"]));
    }

    #[test]
    fn wildcards() {
        let p = policy(json!({
            "allow": {"dns": ["*.example.com", "*.test"]},
            "deny": {"dns": ["secret.example.com"]},
            "allowWildcardNames": true,
        }));
        assert!(ok(&p, "", &["*.test"]));
        // The wildcard would cover the denied name.
        assert!(!ok(&p, "", &["*.example.com"]));
        let deny_only = policy(json!({"deny": {"dns": ["*.example.com"]}}));
        assert!(!ok(&deny_only, "", &["*.example.com"]));
        assert!(!ok(&deny_only, "", &["*.test"]), "not enabled");
        assert!(ok(&Policy::default(), "", &["*.test"]));
    }

    #[test]
    fn ip_ranges() {
        let p = policy(json!({"allow": {"ips": ["10.0.0.0/8", "192.168.1.5", "fd00::/8"]}}));
        for ip in ["10.255.0.1", "192.168.1.5", "fd12::1", "::ffff:10.0.0.1"] {
            assert!(ok(&p, "", &[ip]), "{ip}");
        }
        for ip in ["11.0.0.1", "192.168.1.6", "fe80::1", "::"] {
            assert!(!ok(&p, "", &[ip]), "{ip}");
        }
        let all = policy(json!({"deny": {"ips": ["0.0.0.0/0"]}}));
        assert!(!ok(&all, "", &["1.2.3.4"]) && ok(&all, "", &["::1"]));
    }

    #[test]
    fn emails_and_uris() {
        let p = policy(json!({
            "allow": {"emails": ["@example.com", "bob@other.com"], "uris": ["*.example.com"]},
        }));
        for name in [
            "alice@example.com",
            "alice@EXAMPLE.com",
            "bob@other.com",
            "https://a.example.com:8443/x",
        ] {
            assert!(ok(&p, "", &[name]), "{name}");
        }
        for name in [
            "alice@sub.example.com",
            "eve@other.com",
            "https://example.com",
            "https://a.example.com@evil.com/",
            "https://10.0.0.1/",
            "urn:a:b",
        ] {
            assert!(!ok(&p, "", &[name]), "{name}");
        }
        let d = policy(json!({"deny": {"emails": ["root@example.com"], "uris": ["evil.com"]}}));
        for name in [
            "root@example.com",
            "ROOT@example.com",
            "https://evil.com./",
            "urn:a:b",
        ] {
            assert!(!ok(&d, "", &[name]), "{name}");
        }
        assert!(ok(&d, "", &["alice@example.com", "https://good.com"]));
    }

    #[test]
    fn common_names() {
        let p = policy(json!({"allow": {"dns": ["*.local"], "commonNames": ["My Service"]}}));
        assert!(ok(&p, "my service", &["www.local"]));
        assert!(ok(&p, "www.local", &["www.local"]));
        assert!(ok(&p, "", &["www.local"]));
        for cn in ["www.example.com", "Other Service", "10.0.0.1"] {
            assert!(!ok(&p, cn, &["www.local"]), "{cn}");
        }
        let d = policy(json!({"deny": {"commonNames": ["admin"]}}));
        assert!(ok(&d, "Freely chosen", &["www.local"]) && !ok(&d, "Admin", &["www.local"]));
        let d = policy(json!({"deny": {"commonNames": ["admin"], "dns": ["*.evil.com"]}}));
        assert!(!ok(&d, "www.evil.com", &["www.local"]));
    }

    #[test]
    fn rejects_bad_rules() {
        for v in [
            json!({"dns": [".example.com"]}),
            json!({"dns": ["a.*.com"]}),
            json!({"dns": ["*example.com"]}),
            json!({"dns": ["**.example.com"]}),
            json!({"dns": ["*"]}),
            json!({"dns": [""]}),
            json!({"dns": ["a..b"]}),
            json!({"ips": ["10.0.0.0/33"]}),
            json!({"ips": ["example.com"]}),
            json!({"emails": ["*@example.com"]}),
            json!({"emails": ["a@b@c"]}),
            json!({"emails": ["@"]}),
            json!({"emails": ["@.example.com"]}),
            json!({"uris": ["https://example.com"]}),
            json!({"uris": ["example.com:443"]}),
            json!({"uris": ["10.0.0.1"]}),
            json!({"commonNames": ["*"]}),
        ] {
            let doc: PolicyDoc =
                serde_json::from_value(json!({"x509": {"allow": v}})).expect("doc");
            assert!(Policy::compile(&doc).is_err(), "{doc:?}");
        }
        assert!(serde_json::from_value::<PolicyDoc>(json!({"x509": {"foo": 1}})).is_err());
    }
}
