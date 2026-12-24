//! OpenSSH formats: public and private keys, certificates
//! (PROTOCOL.certkeys) and revocation lists (PROTOCOL.krl). The CA keys are
//! always Ed25519.

use aws_lc_rs::cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ECDSA_P521_SHA512_FIXED, ED25519,
    ParsedPublicKey, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey, VerificationAlgorithm,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use der::asn1::{Any, BitString, ObjectIdentifier, UintRef};
use der::{Decode, Encode, Sequence};
use pkcs8::PrivateKeyInfoRef;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::cert::RsaPublicKey;
use crate::{KeyPair, KeyType, Result, err, oid, pem, random_bytes, sha256};

const CERT_SUFFIX: &str = "-cert-v01@openssh.com";
const SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";
const SK_ECDSA: &str = "sk-ecdsa-sha2-nistp256@openssh.com";

/// Key derivation rounds for private keys (OpenSSH default since 9.4).
const BCRYPT_ROUNDS: u32 = 24;

// ---- Encoding -------------------------------------------------------------------

#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn u32(&mut self, v: u32) {
        self.0.extend(v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend(v.to_be_bytes());
    }

    fn str(&mut self, b: impl AsRef<[u8]>) {
        let b = b.as_ref();
        self.u32(u32::try_from(b.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(b);
    }

    /// Positive integer without redundant zeros (`mpint`).
    fn mpint(&mut self, b: &[u8]) {
        let start = b.iter().position(|x| *x != 0).unwrap_or(b.len());
        let mut v = b[start..].to_vec();
        if v.first().is_some_and(|x| x & 0x80 != 0) {
            v.insert(0, 0);
        }
        self.str(v);
    }
}

fn truncated() -> crate::Error {
    err("The SSH data is incomplete or corrupted.")
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or_else(truncated)?;
        self.0 = rest;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?.try_into().map_err(|_| truncated())?;
        Ok(u32::from_be_bytes(b))
    }

    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?.try_into().map_err(|_| truncated())?;
        Ok(u64::from_be_bytes(b))
    }

    fn str(&mut self) -> Result<&'a [u8]> {
        let n = usize::try_from(self.u32()?).map_err(|_| truncated())?;
        self.take(n)
    }

    fn text(&mut self) -> Result<String> {
        String::from_utf8(self.str()?.to_vec()).map_err(|_| truncated())
    }

    fn mpint(&mut self) -> Result<&'a [u8]> {
        let b = self.str()?;
        match b {
            [] => Err(truncated()),
            [0, next, ..] if next & 0x80 != 0 => Ok(&b[1..]),
            [first, ..] if *first != 0 && first & 0x80 == 0 => Ok(b),
            _ => Err(truncated()),
        }
    }

    fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(truncated())
        }
    }
}

// ---- Public keys ------------------------------------------------------------------

/// A public key in OpenSSH format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    blob: Vec<u8>,
    algorithm: String,
}

/// Checks a public key, for example whether the point is on the curve.
fn check(alg: &'static dyn VerificationAlgorithm, key: &[u8]) -> Result<()> {
    ParsedPublicKey::new(alg, key)
        .map(|_| ())
        .map_err(|_| err("The public key is invalid."))
}

/// NIST curve: OID, verification algorithm.
fn curve(name: &str) -> Option<(ObjectIdentifier, &'static dyn VerificationAlgorithm)> {
    Some(match name {
        "nistp256" => (oid::SECP256R1, &ECDSA_P256_SHA256_FIXED),
        "nistp384" => (oid::SECP384R1, &ECDSA_P384_SHA384_FIXED),
        "nistp521" => (oid::SECP521R1, &ECDSA_P521_SHA512_FIXED),
        _ => return None,
    })
}

impl PublicKey {
    /// Reads a key in binary format and checks it.
    pub fn from_blob(blob: &[u8]) -> Result<Self> {
        let mut r = Reader(blob);
        let key = Self::read(&r.text()?, &mut r)?;
        r.end()?;
        // Only one spelling per key.
        (key.blob == blob).then_some(key).ok_or_else(truncated)
    }

    /// Reads the fields after the algorithm name.
    fn read(algorithm: &str, r: &mut Reader<'_>) -> Result<Self> {
        let mut w = Writer::default();
        w.str(algorithm);
        match algorithm {
            "ssh-ed25519" | SK_ED25519 => {
                let key = r.str()?;
                check(&ED25519, key)?;
                w.str(key);
            }
            "ssh-rsa" => {
                let (e, n) = (r.mpint()?, r.mpint()?);
                let bits = n.len() * 8 - n.first().map_or(0, |b| b.leading_zeros() as usize);
                if bits < 2048 {
                    return Err(err(format!(
                        "RSA keys with {bits} bits are too short (at least 2048)."
                    )));
                }
                check(&RSA_PKCS1_2048_8192_SHA256, &rsa_der(n, e)?)?;
                w.mpint(e);
                w.mpint(n);
            }
            "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" | SK_ECDSA => {
                let (name, point) = (r.text()?, r.str()?);
                let base = algorithm.trim_end_matches("@openssh.com");
                let (_, alg) = curve(&name)
                    .filter(|_| base.ends_with(&name))
                    .ok_or_else(truncated)?;
                check(alg, point)?;
                w.str(name);
                w.str(point);
            }
            "ssh-dss" => return Err(err("DSA keys are not supported.")),
            a if a.ends_with(CERT_SUFFIX) => {
                return Err(err("Please enter the public key, not a certificate."));
            }
            _ => {
                return Err(err("The type of the public key is not supported."));
            }
        }
        if algorithm.starts_with("sk-") {
            w.str(r.str()?); // application, usually “ssh:”
        }
        Ok(Self {
            blob: w.0,
            algorithm: algorithm.to_string(),
        })
    }

    /// Reads the first key line (`ssh-ed25519 AAAA… name`).
    pub fn parse(text: &str) -> Result<Self> {
        let bad =
            || err("The public key is not a valid OpenSSH line (e.g. “ssh-ed25519 AAAA… name”).");
        let line = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .ok_or_else(bad)?;
        let mut words = line.split_whitespace();
        let (algorithm, data) = (words.next().ok_or_else(bad)?, words.next().ok_or_else(bad)?);
        let blob = STANDARD.decode(data).map_err(|_| bad())?;
        if Reader(&blob).text().ok().as_deref() != Some(algorithm) {
            return Err(bad());
        }
        Self::from_blob(&blob)
    }

    pub fn of(key: &KeyPair) -> Result<Self> {
        let spki = key.spki()?;
        let raw = spki.subject_public_key.raw_bytes();
        let mut w = Writer::default();
        match key.key_type() {
            KeyType::Ed25519 => {
                w.str("ssh-ed25519");
                w.str(raw);
            }
            KeyType::EcP256 | KeyType::EcP384 => {
                let name = ec_name(key.key_type());
                w.str(format!("ecdsa-sha2-{name}"));
                w.str(name);
                w.str(raw);
            }
            KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
                let k = RsaPublicKey::from_der(raw)?;
                w.str("ssh-rsa");
                w.mpint(k.exponent.as_bytes());
                w.mpint(k.modulus.as_bytes());
            }
        }
        Self::from_blob(&w.0)
    }

    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// Name of the algorithm, e.g. `ssh-ed25519`.
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// `SHA256:…` as in `ssh-keygen -l`.
    pub fn fingerprint(&self) -> String {
        format!("SHA256:{}", STANDARD_NO_PAD.encode(sha256(&self.blob)))
    }

    /// Line for `authorized_keys`, without comment and newline.
    pub fn line(&self) -> String {
        format!("{} {}", self.algorithm, STANDARD.encode(&self.blob))
    }

    /// Key in the form used to verify tokens. FIDO keys
    /// cannot sign tokens.
    pub fn spki(&self) -> Result<SubjectPublicKeyInfoOwned> {
        let mut r = Reader(&self.blob);
        r.str()?;
        let (oid, parameters, key) = match self.algorithm.as_str() {
            "ssh-ed25519" => (oid::ED25519, None, r.str()?.to_vec()),
            "ssh-rsa" => {
                let (e, n) = (r.mpint()?, r.mpint()?);
                (oid::RSA_ENCRYPTION, Some(Any::null()), rsa_der(n, e)?)
            }
            a if a.starts_with("ecdsa-") => {
                let (id, _) = curve(&r.text()?).ok_or_else(truncated)?;
                let params = Any::encode_from::<ObjectIdentifier>(&id)?;
                (oid::EC_PUBLIC_KEY, Some(params), r.str()?.to_vec())
            }
            _ => {
                return Err(err("This key type cannot sign tokens."));
            }
        };
        Ok(SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned { oid, parameters },
            subject_public_key: BitString::from_bytes(&key)?,
        })
    }
}

fn rsa_der(n: &[u8], e: &[u8]) -> Result<Vec<u8>> {
    Ok(RsaPublicKey {
        modulus: UintRef::new(n)?,
        exponent: UintRef::new(e)?,
    }
    .to_der()?)
}

fn ec_name(t: KeyType) -> &'static str {
    if t == KeyType::EcP384 {
        "nistp384"
    } else {
        "nistp256"
    }
}

// ---- Certificates -----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertType {
    User,
    Host,
}

/// Permissions that user certificates get (default of `ssh-keygen` and step-ca).
pub const USER_EXTENSIONS: [&str; 5] = [
    "permit-X11-forwarding",
    "permit-agent-forwarding",
    "permit-port-forwarding",
    "permit-pty",
    "permit-user-rc",
];

/// Content of a new certificate. Times are Unix seconds.
#[derive(Debug, Clone)]
pub struct CertSpec {
    pub key: PublicKey,
    pub serial: u64,
    pub kind: CertType,
    pub key_id: String,
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
}

/// An SSH certificate.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub spec: CertSpec,
    pub critical_options: Vec<(String, String)>,
    pub extensions: Vec<String>,
    pub signature_key: PublicKey,
    blob: Vec<u8>,
}

impl Certificate {
    /// Issues a certificate. `ca` must be an Ed25519 key.
    /// User certificates get [`USER_EXTENSIONS`].
    pub fn create(ca: &KeyPair, spec: &CertSpec) -> Result<Self> {
        if ca.key_type() != KeyType::Ed25519 {
            return Err(err("SSH CA keys must be Ed25519 keys."));
        }
        // Without principals, a certificate would be valid for any name.
        if spec.principals.is_empty() || spec.serial == 0 {
            return Err(err(
                "The SSH certificate needs principals and a serial number.",
            ));
        }
        let key_fields = {
            let mut r = Reader(&spec.key.blob);
            r.str()?;
            r.0
        };
        let mut w = Writer::default();
        w.str(cert_algorithm(&spec.key.algorithm));
        w.str(random_bytes::<32>()?);
        w.0.extend_from_slice(key_fields);
        w.u64(spec.serial);
        w.u32(match spec.kind {
            CertType::User => 1,
            CertType::Host => 2,
        });
        w.str(&spec.key_id);
        let mut list = Writer::default();
        spec.principals.iter().for_each(|p| list.str(p));
        w.str(list.0);
        w.u64(spec.valid_after);
        w.u64(spec.valid_before);
        w.str([]); // critical options
        let mut ext = Writer::default();
        if spec.kind == CertType::User {
            for e in USER_EXTENSIONS {
                ext.str(e);
                ext.str([]);
            }
        }
        w.str(ext.0);
        w.str([]); // reserved
        w.str(PublicKey::of(ca)?.blob);
        let mut sig = Writer::default();
        sig.str("ssh-ed25519");
        sig.str(ca.sign(&w.0)?);
        w.str(sig.0);
        Self::from_blob(&w.0)
    }

    /// Reads a certificate signed with Ed25519 and verifies the signature.
    pub fn from_blob(blob: &[u8]) -> Result<Self> {
        let mut r = Reader(blob);
        let algorithm = plain_algorithm(&r.text()?)
            .ok_or_else(|| err("The data is not an SSH certificate."))?;
        r.str()?; // nonce
        let key = PublicKey::read(&algorithm, &mut r)?;
        let serial = r.u64()?;
        let kind = match r.u32()? {
            1 => CertType::User,
            2 => CertType::Host,
            _ => return Err(truncated()),
        };
        let key_id = r.text()?;
        let mut list = Reader(r.str()?);
        let mut principals = Vec::new();
        while !list.0.is_empty() {
            principals.push(list.text()?);
        }
        let (valid_after, valid_before) = (r.u64()?, r.u64()?);
        let critical_options = options(r.str()?)?;
        let extensions = options(r.str()?)?.into_iter().map(|(k, _)| k).collect();
        r.str()?; // reserved
        let signature_key = PublicKey::from_blob(r.str()?)?;
        let signed = &blob[..blob.len() - r.0.len()];
        let mut sig = Reader(r.str()?);
        r.end()?;
        let (sig_alg, signature) = (sig.text()?, sig.str()?);
        sig.end()?;
        if signature_key.algorithm != "ssh-ed25519" || sig_alg != "ssh-ed25519" {
            return Err(err(
                "The signature of the SSH certificate is not supported.",
            ));
        }
        let spki = signature_key.spki()?;
        UnparsedPublicKey::new(&ED25519, spki.subject_public_key.raw_bytes())
            .verify(signed, signature)
            .map_err(|_| err("The signature of the SSH certificate is invalid."))?;
        Ok(Self {
            spec: CertSpec {
                key,
                serial,
                kind,
                key_id,
                principals,
                valid_after,
                valid_before,
            },
            critical_options,
            extensions,
            signature_key,
            blob: blob.to_vec(),
        })
    }

    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// Content of the file `*-cert.pub`, without comment and newline.
    pub fn line(&self) -> String {
        format!(
            "{} {}",
            cert_algorithm(&self.spec.key.algorithm),
            STANDARD.encode(&self.blob)
        )
    }
}

/// `ssh-ed25519` → `ssh-ed25519-cert-v01@openssh.com`.
fn cert_algorithm(key: &str) -> String {
    format!("{}{CERT_SUFFIX}", key.trim_end_matches("@openssh.com"))
}

fn plain_algorithm(cert: &str) -> Option<String> {
    let base = cert.strip_suffix(CERT_SUFFIX)?;
    Some(if base.starts_with("sk-") {
        format!("{base}@openssh.com")
    } else {
        base.to_string()
    })
}

/// Options of a certificate; values are wrapped twice.
fn options(data: &[u8]) -> Result<Vec<(String, String)>> {
    let mut r = Reader(data);
    let mut out = Vec::new();
    while !r.0.is_empty() {
        let name = r.text()?;
        let mut value = Reader(r.str()?);
        out.push((
            name,
            if value.0.is_empty() {
                String::new()
            } else {
                value.text()?
            },
        ));
    }
    Ok(out)
}

// ---- Private keys -----------------------------------------------------------------

#[derive(Sequence)]
struct RsaPrivateKey<'a> {
    version: u8,
    n: UintRef<'a>,
    e: UintRef<'a>,
    d: UintRef<'a>,
    p: UintRef<'a>,
    q: UintRef<'a>,
    dp: UintRef<'a>,
    dq: UintRef<'a>,
    qinv: UintRef<'a>,
}

/// Exports a key in OpenSSH format; with a passphrase it is encrypted
/// (bcrypt-pbkdf and AES-256-CTR, like `ssh-keygen`).
pub fn private_key(key: &KeyPair, comment: &str, passphrase: Option<&str>) -> Result<String> {
    let public = PublicKey::of(key)?;
    let mut w = Writer::default();
    let check = u32::from_be_bytes(random_bytes::<4>()?);
    w.u32(check);
    w.u32(check);
    w.str(&public.algorithm);
    let spki = key.spki()?;
    let point = spki.subject_public_key.raw_bytes();
    match key.key_type() {
        KeyType::Ed25519 => {
            w.str(point);
            w.str([key.ed25519_seed()?.as_slice(), point].concat());
        }
        t @ (KeyType::EcP256 | KeyType::EcP384) => {
            w.str(ec_name(t));
            w.str(point);
            w.mpint(&key.ec_private_bytes()?);
        }
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
            let der = key.to_pkcs8()?;
            let k =
                RsaPrivateKey::from_der(PrivateKeyInfoRef::from_der(&der)?.private_key.as_bytes())?;
            for v in [k.n, k.e, k.d, k.qinv, k.p, k.q] {
                w.mpint(v.as_bytes());
            }
        }
    }
    w.str(comment);
    let block = if passphrase.is_some() { 16 } else { 8 };
    for i in 1u8.. {
        if w.0.len() % block == 0 {
            break;
        }
        w.0.push(i);
    }
    let mut data = w.0;

    let mut out = Writer(b"openssh-key-v1\0".to_vec());
    if let Some(pass) = passphrase {
        let salt = random_bytes::<16>()?;
        let mut derived = [0u8; 48];
        bcrypt_pbkdf::bcrypt_pbkdf(pass, &salt, BCRYPT_ROUNDS, &mut derived)
            .map_err(|_| err("The passphrase must not be empty."))?;
        let (aes, iv) = derived.split_at(32);
        let iv: [u8; 16] = iv.try_into().map_err(|_| truncated())?;
        EncryptingKey::ctr(UnboundCipherKey::new(&AES_256, aes)?)?
            .less_safe_encrypt(&mut data, EncryptionContext::Iv128(FixedLength::from(iv)))?;
        let mut kdf = Writer::default();
        kdf.str(salt);
        kdf.u32(BCRYPT_ROUNDS);
        out.str("aes256-ctr");
        out.str("bcrypt");
        out.str(kdf.0);
    } else {
        out.str("none");
        out.str("none");
        out.str([]);
    }
    out.u32(1);
    out.str(public.blob);
    out.str(data);
    Ok(pem::encode("OPENSSH PRIVATE KEY", &out.0))
}

// ---- Revocation list --------------------------------------------------------------

/// Creates a revocation list (KRL) for `RevokedKeys` in sshd: the revoked serial
/// numbers for each CA key. `generated` also serves as the version number.
pub fn create_krl(generated: u64, comment: &str, revoked: &[(&PublicKey, &[u64])]) -> Vec<u8> {
    let mut w = Writer(b"SSHKRL\n\0".to_vec());
    w.u32(1); // format version
    w.u64(generated);
    w.u64(generated);
    w.u64(0); // flags
    w.str([]);
    w.str(comment);
    for (ca, serials) in revoked {
        // Serial number 0 is not allowed in revocation lists.
        let mut serials: Vec<u64> = serials.iter().copied().filter(|s| *s != 0).collect();
        if serials.is_empty() {
            continue;
        }
        serials.sort_unstable();
        serials.dedup();
        let mut list = Writer::default();
        serials.iter().for_each(|s| list.u64(*s));
        let mut section = Writer::default();
        section.str(&ca.blob);
        section.str([]);
        section.0.push(0x20); // list of serial numbers
        section.str(list.0);
        w.0.push(1); // section for certificates
        w.str(section.0);
    }
    w.0
}

/// Random serial number (64 bits, never 0).
pub fn random_ssh_serial() -> Result<u64> {
    Ok(u64::from_be_bytes(random_bytes::<8>()?).max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(kind: CertType, key: PublicKey) -> CertSpec {
        CertSpec {
            key,
            serial: u64::MAX - 1,
            kind,
            key_id: "alice@example.com".into(),
            principals: vec!["alice".into(), "root".into()],
            valid_after: 1_700_000_000,
            valid_before: 4_000_000_000,
        }
    }

    #[test]
    fn certificates_roundtrip_for_all_key_types() {
        let ca = KeyPair::generate(KeyType::Ed25519).expect("CA");
        for ty in KeyType::ALL {
            let key = PublicKey::of(&KeyPair::generate(ty).expect("key")).expect("public");
            assert_eq!(PublicKey::parse(&key.line()).expect("line"), key);
            for kind in [CertType::User, CertType::Host] {
                let c = Certificate::create(&ca, &cert(kind, key.clone())).expect("certificate");
                assert_eq!(c.spec.key, key);
                assert_eq!((c.spec.kind, c.spec.serial), (kind, u64::MAX - 1));
                assert_eq!(c.spec.principals, ["alice", "root"]);
                assert_eq!(
                    c.extensions.len(),
                    if kind == CertType::User { 5 } else { 0 }
                );
                assert!(c.line().contains(CERT_SUFFIX), "{}", c.line());
                let mut broken = c.blob().to_vec();
                let i = broken.len() / 2;
                broken[i] ^= 1;
                assert!(Certificate::from_blob(&broken).is_err());
                assert!(PublicKey::from_blob(c.blob()).is_err());
            }
        }
    }

    #[test]
    fn principals_and_ed25519_are_required() {
        let ca = KeyPair::generate(KeyType::Ed25519).expect("CA");
        let key = PublicKey::of(&ca).expect("public");
        let mut spec = cert(CertType::User, key.clone());
        spec.principals.clear();
        assert!(Certificate::create(&ca, &spec).is_err());
        let ec = KeyPair::generate(KeyType::EcP256).expect("EC");
        assert!(Certificate::create(&ec, &cert(CertType::User, key)).is_err());
    }

    #[test]
    fn token_keys_match() {
        for ty in KeyType::ALL {
            let key = KeyPair::generate(ty).expect("key");
            let spki = PublicKey::of(&key).expect("public").spki().expect("spki");
            assert!(key.matches_spki(&spki.to_der().expect("DER")), "{ty}");
        }
    }

    #[test]
    fn rejects_bad_public_keys() {
        let blob = |parts: &[&[u8]]| {
            let mut w = Writer::default();
            parts.iter().for_each(|p| w.str(p));
            STANDARD.encode(w.0)
        };
        let ed = blob(&[b"ssh-ed25519", &[7; 32]]);
        for bad in [
            String::new(),
            "ssh-ed25519".into(),
            "ssh-ed25519 %%%".into(),
            format!("ssh-rsa {ed}"),
            format!("ssh-ed25519 {}", blob(&[b"ssh-ed25519", &[7; 31]])),
            format!("ssh-ed25519 {}", blob(&[b"ssh-ed25519", &[7; 32], b"more"])),
            format!("ssh-dss {}", blob(&[b"ssh-dss", b"x"])),
            format!("ssh-rsa {}", blob(&[b"ssh-rsa", &[3], &[0x7f; 128]])),
            format!(
                "ecdsa-sha2-nistp256 {}",
                blob(&[b"ecdsa-sha2-nistp256", b"nistp256", &[4; 65]])
            ),
        ] {
            assert!(PublicKey::parse(&bad).is_err(), "{bad}");
        }
        let sk = blob(&[SK_ED25519.as_bytes(), &[7; 32], b"ssh:"]);
        let sk = PublicKey::parse(&format!("{SK_ED25519} {sk} yubikey")).expect("FIDO");
        assert!(sk.spki().is_err());
        let ca = KeyPair::generate(KeyType::Ed25519).expect("CA");
        let c = Certificate::create(&ca, &cert(CertType::User, sk.clone())).expect("certificate");
        assert_eq!(c.spec.key, sk);
        assert!(c.line().starts_with("sk-ssh-ed25519-cert-v01@openssh.com "));
    }

    #[test]
    fn private_keys_have_openssh_layout() {
        let key = KeyPair::generate(KeyType::Ed25519).expect("key");
        for pass in [None, Some("secret123")] {
            let text = private_key(&key, "test", pass).expect("export");
            let der = pem::parse_all(&text).expect("PEM").remove(0).der;
            assert!(der.starts_with(b"openssh-key-v1\0"));
            let mut r = Reader(&der[15..]);
            let cipher = r.text().expect("cipher");
            assert_eq!(cipher, if pass.is_some() { "aes256-ctr" } else { "none" });
        }
        assert!(private_key(&key, "test", Some("")).is_err());
    }

    #[test]
    fn krl_lists_serials_per_ca() {
        let ca = PublicKey::of(&KeyPair::generate(KeyType::Ed25519).expect("CA")).expect("public");
        let empty = create_krl(5, "Test", &[(&ca, &[])]);
        assert!(empty.starts_with(b"SSHKRL\n\0"));
        assert_eq!(empty, create_krl(5, "Test", &[(&ca, &[0])]));
        let full = create_krl(5, "Test", &[(&ca, &[9, 3, 9])]);
        assert!(full.ends_with(&[0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 9]));
    }

    /// Cross-check with the real `ssh-keygen`; skipped if the program is missing.
    #[test]
    fn ssh_keygen_agrees() {
        let dir = std::env::temp_dir().join(format!("ca-pki-ssh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("directory");
        let run = |args: &[&str]| {
            std::process::Command::new("ssh-keygen")
                .args(args)
                .current_dir(&dir)
                .output()
                .map(|o| {
                    let text = [o.stdout, o.stderr].concat();
                    (
                        o.status.success(),
                        String::from_utf8_lossy(&text).into_owned(),
                    )
                })
        };
        if run(&["-l"]).is_err() {
            eprintln!("ssh-keygen not found, cross-check skipped");
            return;
        }
        let run = |args: &[&str]| run(args).expect("ssh-keygen");
        let write = |name: &str, data: &[u8]| {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.join(name);
            std::fs::write(&path, data).expect("file");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .expect("permissions");
        };
        let ca = KeyPair::generate(KeyType::Ed25519).expect("CA");
        let ca_public = PublicKey::of(&ca).expect("public");
        write("ca.pub", ca_public.line().as_bytes());
        for ty in KeyType::ALL {
            let key = KeyPair::generate(ty).expect("key");
            let public = PublicKey::of(&key).expect("public");
            for pass in ["", "a secret phrase"] {
                let pass_opt = (!pass.is_empty()).then_some(pass);
                let pem = private_key(&key, "test", pass_opt).expect("export");
                write("key", pem.as_bytes());
                // Reads the private key and prints the public one.
                let (ok, out) = run(&["-y", "-P", pass, "-f", "key"]);
                assert!(ok && out.starts_with(&public.line()), "{ty}: {out}");
            }
            let c = Certificate::create(&ca, &cert(CertType::User, public.clone())).expect("cert");
            write("cert.pub", c.line().as_bytes());
            let (ok, out) = run(&["-L", "-f", "cert.pub"]);
            assert!(ok, "{ty}: {out}");
            for want in [
                "Key ID: \"alice@example.com\"",
                "Serial: 18446744073709551614",
                "user certificate",
                "permit-pty",
                "Critical Options: (none)",
                &public.fingerprint(),
                &ca_public.fingerprint(),
            ] {
                assert!(out.contains(want), "{ty}: {want} missing in {out}");
            }
            write("empty.krl", &create_krl(1, "Test", &[(&ca_public, &[])]));
            write(
                "other.krl",
                &create_krl(1, "Test", &[(&ca_public, &[7, 1])]),
            );
            write(
                "hit.krl",
                &create_krl(1, "Test", &[(&ca_public, &[7, u64::MAX - 1])]),
            );
            assert!(run(&["-Q", "-f", "empty.krl", "cert.pub"]).0);
            assert!(run(&["-Q", "-f", "other.krl", "cert.pub"]).0);
            let (ok, out) = run(&["-Q", "-f", "hit.krl", "cert.pub"]);
            assert!(!ok && out.contains("REVOKED"), "{ty}: {out}");
        }
        std::fs::remove_dir_all(&dir).expect("clean up");
    }
}
