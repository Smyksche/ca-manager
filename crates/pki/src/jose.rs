//! JOSE as far as step CLI, OIDC and ACME need it: verify JWS, read public
//! keys (JWK) and encrypt data with a password (JWE).

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::key_wrap::{AES_128, AesKek, KeyWrap};
use aws_lc_rs::pbkdf2;
use aws_lc_rs::signature::{self as sig, UnparsedPublicKey, VerificationAlgorithm};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use der::asn1::{Any, BitString, ObjectIdentifier, UintRef};
use der::{Decode, Encode, Sequence};
use serde_json::{Map, Value, json};
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::cert::{RsaPublicKey, param_oid};
use crate::{KeyPair, KeyType, Result, err, oid, random_bytes, sha256};

/// PBKDF2 rounds, same as the step CLI.
const PBES2_ITERATIONS: u32 = 600_000;
const PBES2_ALG: &str = "PBES2-HS256+A128KW";

fn b64(s: &str) -> Option<Vec<u8>> {
    B64.decode(s).ok()
}

// ---- JWS ---------------------------------------------------------------------

/// A signed token (JWS). Before [`Jws::verify`] the
/// content is unverified.
#[derive(Debug, Clone)]
pub struct Jws {
    pub header: Map<String, Value>,
    pub payload: Value,
    signing_input: String,
    signature: Vec<u8>,
}

impl Jws {
    pub fn parse(token: &str) -> Result<Self> {
        let bad = || err("The token is not a valid JWT.");
        let (input, signature) = token.trim().rsplit_once('.').ok_or_else(bad)?;
        let (header, payload) = input.split_once('.').ok_or_else(bad)?;
        let jws = Self::build(header, payload, signature).ok_or_else(bad)?;
        jws.check_crit()?;
        jws.payload.is_object().then_some(jws).ok_or_else(bad)
    }

    /// Reads an ACME request (JWS as JSON, “flattened”). An empty payload
    /// (“POST-as-GET”) becomes [`Value::Null`].
    pub fn parse_flattened(body: &[u8]) -> Result<Self> {
        let bad = || err("The request is not a valid JWS.");
        let v: Value = serde_json::from_slice(body).map_err(|_| bad())?;
        // Only signed headers and exactly one signature are allowed.
        if v.get("header").is_some() || v.get("signatures").is_some() {
            return Err(bad());
        }
        let part = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(bad);
        let jws = Self::build(part("protected")?, part("payload")?, part("signature")?)
            .ok_or_else(bad)?;
        jws.check_crit()?;
        Ok(jws)
    }

    fn check_crit(&self) -> Result<()> {
        if self.header.contains_key("crit") {
            return Err(err("The token uses extensions that are not supported."));
        }
        Ok(())
    }

    fn build(header: &str, payload: &str, signature: &str) -> Option<Self> {
        // Strict base64 decoding allows only one spelling per token.
        let json = |part: &str| -> Option<Value> { serde_json::from_slice(&b64(part)?).ok() };
        let Value::Object(fields) = json(header)? else {
            return None;
        };
        Some(Self {
            header: fields,
            payload: match payload {
                "" => Value::Null,
                p => json(p)?,
            },
            signing_input: format!("{header}.{payload}"),
            signature: b64(signature)?,
        })
    }

    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.header.get(name)?.as_str()
    }

    /// Hash of header and content. The signature is left out: for an ECDSA
    /// signature, a second valid one can be derived without the key.
    pub fn content_hash(&self) -> [u8; 32] {
        sha256(self.signing_input.as_bytes())
    }

    /// Verifies the signature. The algorithm must match the key.
    pub fn verify(&self, key: &SubjectPublicKeyInfoOwned) -> Result<()> {
        let alg = self.header_str("alg").unwrap_or_default();
        let curve = param_oid(&key.algorithm);
        let verifier: &'static dyn VerificationAlgorithm = match (key.algorithm.oid, alg) {
            (oid::EC_PUBLIC_KEY, "ES256") if curve == Some(oid::SECP256R1) => {
                &sig::ECDSA_P256_SHA256_FIXED
            }
            (oid::EC_PUBLIC_KEY, "ES384") if curve == Some(oid::SECP384R1) => {
                &sig::ECDSA_P384_SHA384_FIXED
            }
            (oid::EC_PUBLIC_KEY, "ES512") if curve == Some(oid::SECP521R1) => {
                &sig::ECDSA_P521_SHA512_FIXED
            }
            (oid::RSA_ENCRYPTION, "RS256") => &sig::RSA_PKCS1_2048_8192_SHA256,
            (oid::RSA_ENCRYPTION, "RS384") => &sig::RSA_PKCS1_2048_8192_SHA384,
            (oid::RSA_ENCRYPTION, "RS512") => &sig::RSA_PKCS1_2048_8192_SHA512,
            (oid::RSA_ENCRYPTION, "PS256") => &sig::RSA_PSS_2048_8192_SHA256,
            (oid::RSA_ENCRYPTION, "PS384") => &sig::RSA_PSS_2048_8192_SHA384,
            (oid::RSA_ENCRYPTION, "PS512") => &sig::RSA_PSS_2048_8192_SHA512,
            (oid::ED25519, "EdDSA") => &sig::ED25519,
            _ => {
                return Err(err(format!(
                    "The token's signature algorithm “{alg}” does not match the key."
                )));
            }
        };
        UnparsedPublicKey::new(verifier, key.subject_public_key.raw_bytes())
            .verify(self.signing_input.as_bytes(), &self.signature)
            .map_err(|_| err("The signature of the token is invalid."))
    }
}

#[derive(Sequence)]
struct EcdsaSig<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

/// Signs a token – for tests and tools. `alg` is added;
/// [`Value::Null`] results in an empty payload.
pub fn sign_jws(key: &KeyPair, mut header: Map<String, Value>, payload: &Value) -> Result<String> {
    let alg = match key.key_type() {
        KeyType::EcP256 => "ES256",
        KeyType::EcP384 => "ES384",
        KeyType::Ed25519 => "EdDSA",
        _ => "RS256",
    };
    header.insert("alg".into(), alg.into());
    let input = format!(
        "{}.{}",
        B64.encode(Value::Object(header).to_string()),
        match payload {
            Value::Null => String::new(),
            p => B64.encode(p.to_string()),
        }
    );
    let mut signature = key.sign(input.as_bytes())?;
    if let KeyType::EcP256 | KeyType::EcP384 = key.key_type() {
        let len = if key.key_type() == KeyType::EcP256 {
            32
        } else {
            48
        };
        let parsed = EcdsaSig::from_der(&signature)?;
        let mut fixed = pad(parsed.r.as_bytes(), len)?;
        fixed.extend(pad(parsed.s.as_bytes(), len)?);
        signature = fixed;
    }
    Ok(format!("{input}.{}", B64.encode(signature)))
}

fn pad(b: &[u8], len: usize) -> Result<Vec<u8>> {
    let missing = len
        .checked_sub(b.len())
        .ok_or_else(|| err("A number in the key is too large."))?;
    let mut out = vec![0; missing];
    out.extend_from_slice(b);
    Ok(out)
}

// ---- JWK ---------------------------------------------------------------------

/// A public key in JSON format.
#[derive(Debug, Clone)]
pub struct Jwk {
    /// Key ID; if not given, the RFC 7638 thumbprint.
    pub kid: String,
    /// RFC 7638 thumbprint (base64url).
    pub thumbprint: String,
    pub spki: SubjectPublicKeyInfoOwned,
    /// The JSON representation including `kid`.
    pub json: Value,
}

impl Jwk {
    pub fn parse(v: &Value) -> Result<Self> {
        let bad = |what: &str| err(format!("The public key (JWK) is invalid: {what}"));
        let obj = v.as_object().ok_or_else(|| bad("not a JSON object."))?;
        if obj.contains_key("d") || obj.contains_key("k") {
            return Err(bad("It contains a secret key."));
        }
        let text = |name: &str| obj.get(name).and_then(Value::as_str).unwrap_or_default();
        let bytes = |name: &str| {
            b64(text(name))
                .filter(|b| !b.is_empty())
                .ok_or_else(|| bad(&format!("Field “{name}” is missing or malformed.")))
        };
        let (kty, crv) = (text("kty"), text("crv"));
        let (alg, params, public, thumb) = match (kty, crv) {
            ("EC", "P-256" | "P-384" | "P-521") => {
                let (curve, len) = match crv {
                    "P-256" => (oid::SECP256R1, 32),
                    "P-384" => (oid::SECP384R1, 48),
                    _ => (oid::SECP521R1, 66),
                };
                let mut point = vec![4];
                point.extend(pad(&bytes("x")?, len)?);
                point.extend(pad(&bytes("y")?, len)?);
                (
                    oid::EC_PUBLIC_KEY,
                    Some(Any::encode_from::<ObjectIdentifier>(&curve)?),
                    point,
                    json!({"crv": crv, "kty": kty, "x": text("x"), "y": text("y")}),
                )
            }
            ("RSA", _) => {
                let (n, e) = (bytes("n")?, bytes("e")?);
                let der = RsaPublicKey {
                    modulus: UintRef::new(&n)?,
                    exponent: UintRef::new(&e)?,
                }
                .to_der()?;
                (
                    oid::RSA_ENCRYPTION,
                    Some(Any::null()),
                    der,
                    json!({"e": text("e"), "kty": kty, "n": text("n")}),
                )
            }
            ("OKP", "Ed25519") => (
                oid::ED25519,
                None,
                bytes("x")?,
                json!({"crv": crv, "kty": kty, "x": text("x")}),
            ),
            _ => {
                return Err(bad(&format!("Key type “{kty} {crv}” is not supported.")));
            }
        };
        let mut json = v.clone();
        // serde_json sorts the fields; this matches the order in RFC 7638.
        let thumbprint = B64.encode(sha256(thumb.to_string().as_bytes()));
        let kid = match text("kid") {
            "" => thumbprint.clone(),
            k => k.to_string(),
        };
        json["kid"] = kid.clone().into();
        Ok(Self {
            kid,
            thumbprint,
            spki: SubjectPublicKeyInfoOwned {
                algorithm: AlgorithmIdentifierOwned {
                    oid: alg,
                    parameters: params,
                },
                subject_public_key: BitString::from_bytes(&public)?,
            },
            json,
        })
    }
}

/// Key pair of a JWK provisioner (ES256) as created by the step CLI: the public
/// key and the private key, encrypted with the password (JWE).
pub fn generate_jwk(password: &str) -> Result<(Jwk, String)> {
    let key = KeyPair::generate(KeyType::EcP256)?;
    let spki = key.spki()?;
    let point = spki.subject_public_key.raw_bytes();
    let (x, y) = match point {
        [4, xy @ ..] if xy.len() == 64 => xy.split_at(32),
        _ => return Err(err("Unexpected format of the public key.")),
    };
    let public = Jwk::parse(&json!({
        "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
        "x": B64.encode(x), "y": B64.encode(y),
    }))?;
    let mut private = public.json.clone();
    private["d"] = B64.encode(key.ec_private_bytes()?).into();
    let jwe = encrypt_jwe(password, "jwk+json", private.to_string().as_bytes())?;
    Ok((public, jwe))
}

// ---- JWE ---------------------------------------------------------------------

fn password_key(password: &str, salt: &[u8], iterations: u32) -> Result<AesKek> {
    let rounds = std::num::NonZeroU32::new(iterations).ok_or_else(|| err("Invalid JWE."))?;
    let mut full_salt = PBES2_ALG.as_bytes().to_vec();
    full_salt.push(0);
    full_salt.extend_from_slice(salt);
    let mut kek = [0u8; 16];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        rounds,
        &full_salt,
        password.as_bytes(),
        &mut kek,
    );
    Ok(AesKek::new(&AES_128, &kek)?)
}

/// Encrypts with a password (PBES2-HS256+A128KW, A256GCM). Readable with
/// `step crypto jwe decrypt`.
pub fn encrypt_jwe(password: &str, content_type: &str, data: &[u8]) -> Result<String> {
    let salt = random_bytes::<16>()?;
    let cek = random_bytes::<32>()?;
    let iv = random_bytes::<NONCE_LEN>()?;
    let kek = password_key(password, &salt, PBES2_ITERATIONS)?;
    let mut wrapped = [0u8; 40];
    let wrapped = kek.wrap(&cek, &mut wrapped)?.to_vec();
    let header = B64.encode(
        json!({
            "alg": PBES2_ALG, "enc": "A256GCM", "cty": content_type,
            "p2c": PBES2_ITERATIONS, "p2s": B64.encode(salt),
        })
        .to_string(),
    );
    let mut buf = data.to_vec();
    let tag = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &cek)?).seal_in_place_separate_tag(
        Nonce::assume_unique_for_key(iv),
        Aad::from(header.as_bytes()),
        &mut buf,
    )?;
    Ok([
        header.clone(),
        B64.encode(wrapped),
        B64.encode(iv),
        B64.encode(buf),
        B64.encode(tag.as_ref()),
    ]
    .join("."))
}

/// Decrypts a JWE from [`encrypt_jwe`] or the step CLI – for tests and tools.
pub fn decrypt_jwe(password: &str, jwe: &str) -> Result<Vec<u8>> {
    let bad = || err("Invalid JWE or wrong password.");
    let parts: Vec<&str> = jwe.trim().split('.').collect();
    let [header, wrapped, iv, body, tag] = parts[..] else {
        return Err(bad());
    };
    let h: Value = serde_json::from_slice(&b64(header).ok_or_else(bad)?).map_err(|_| bad())?;
    let gcm = match h["enc"].as_str() {
        Some("A256GCM") => &AES_256_GCM,
        Some("A128GCM") => &AES_128_GCM,
        _ => return Err(bad()),
    };
    let rounds = h["p2c"].as_u64().filter(|n| *n <= 5_000_000);
    if h["alg"] != PBES2_ALG {
        return Err(bad());
    }
    let kek = password_key(
        password,
        &h["p2s"].as_str().and_then(b64).ok_or_else(bad)?,
        rounds.and_then(|n| u32::try_from(n).ok()).ok_or_else(bad)?,
    )?;
    let mut cek = [0u8; 40];
    let cek = kek
        .unwrap(&b64(wrapped).ok_or_else(bad)?, &mut cek)
        .map_err(|_| bad())?;
    let iv: [u8; NONCE_LEN] = b64(iv).and_then(|v| v.try_into().ok()).ok_or_else(bad)?;
    let mut buf = b64(body).ok_or_else(bad)?;
    buf.extend(b64(tag).ok_or_else(bad)?);
    let plain = LessSafeKey::new(UnboundKey::new(gcm, cek).map_err(|_| bad())?)
        .open_in_place(
            Nonce::assume_unique_for_key(iv),
            Aad::from(header.as_bytes()),
            &mut buf,
        )
        .map_err(|_| bad())?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kid_header() -> Map<String, Value> {
        Map::from_iter([("kid".to_string(), json!("k1"))])
    }

    #[test]
    fn sign_verify_and_tamper() {
        for ty in [
            KeyType::EcP256,
            KeyType::EcP384,
            KeyType::Rsa2048,
            KeyType::Ed25519,
        ] {
            let key = KeyPair::generate(ty).expect("k");
            let spki = key.spki().expect("spki");
            let tok = sign_jws(&key, kid_header(), &json!({"sub": "a"})).expect("sign");
            let jws = Jws::parse(&tok).expect("parse");
            assert_eq!(jws.header_str("kid"), Some("k1"));
            jws.verify(&spki).expect("valid");
            // Another key of the same type and a different type.
            let other = KeyPair::generate(ty).expect("k").spki().expect("spki");
            assert!(jws.verify(&other).is_err());
            // Modified content.
            let parts: Vec<&str> = tok.split('.').collect();
            let forged = format!("{}.{}.{}", parts[0], B64.encode(r#"{"sub":"b"}"#), parts[2]);
            let forged = Jws::parse(&forged).expect("parse");
            assert!(forged.verify(&spki).is_err());
            assert_ne!(forged.content_hash(), jws.content_hash());
        }
    }

    #[test]
    fn rejects_unsafe_algorithms_and_spellings() {
        let key = KeyPair::generate(KeyType::EcP256).expect("k");
        let spki = key.spki().expect("spki");
        let tok = sign_jws(&key, kid_header(), &json!({"sub": "a"})).expect("sign");
        let parts: Vec<&str> = tok.split('.').collect();
        for alg in ["none", "HS256", "RS256", "ES384", ""] {
            let h = B64.encode(json!({ "alg": alg }).to_string());
            for s in ["", parts[2]] {
                let t = Jws::parse(&format!("{h}.{}.{s}", parts[1])).expect("parse");
                assert!(t.verify(&spki).is_err(), "{alg}");
            }
        }
        // Ambiguous base64 spellings, padding, wrong number of parts, crit.
        assert!(Jws::parse(&format!("{tok}=")).is_err());
        assert!(Jws::parse(&format!("{}.{}", parts[0], parts[1])).is_err());
        assert!(Jws::parse(&format!("{tok}.x")).is_err());
        let crit = B64.encode(r#"{"alg":"ES256","crit":["b64"]}"#);
        assert!(Jws::parse(&format!("{crit}.{}.{}", parts[1], parts[2])).is_err());
    }

    #[test]
    fn jwk_formats() {
        // Example from RFC 7638.
        let rsa = Jwk::parse(&json!({
            "kty": "RSA", "e": "AQAB",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        }))
        .expect("RSA");
        assert_eq!(rsa.kid, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
        assert!(Jwk::parse(&json!({"kty": "oct", "k": "AAAA"})).is_err());
        assert!(Jwk::parse(&json!({"kty": "EC", "crv": "P-256", "x": "AA"})).is_err());
    }

    #[test]
    fn provisioner_key_roundtrip() {
        let (public, jwe) = generate_jwk("secret-123456").expect("generate");
        assert!(public.json.get("d").is_none());
        assert!(decrypt_jwe("wrong", &jwe).is_err());
        let private: Value =
            serde_json::from_slice(&decrypt_jwe("secret-123456", &jwe).expect("open"))
                .expect("json");
        assert_eq!(private["kid"], public.kid);
        assert!(Jwk::parse(&private).is_err(), "private key");
        let d = B64.decode(private["d"].as_str().expect("d")).expect("b64");
        assert_eq!(d.len(), 32);
    }

    #[test]
    fn acme_requests() {
        let key = KeyPair::generate(KeyType::EcP256).expect("key");
        let flat = |payload: &Value| {
            let t = sign_jws(&key, Map::new(), payload).expect("sign");
            let p: Vec<&str> = t.split('.').collect();
            json!({"protected": p[0], "payload": p[1], "signature": p[2]})
        };
        let parse = |v: &Value| Jws::parse_flattened(v.to_string().as_bytes());
        for payload in [Value::Null, json!({}), json!({"a": 1})] {
            let jws = parse(&flat(&payload)).expect("read");
            assert_eq!(jws.payload, payload);
            jws.verify(&key.spki().expect("spki")).expect("signature");
        }
        let mut v = flat(&json!({}));
        v["payload"] = "".into();
        let jws = parse(&v).expect("read");
        assert!(jws.verify(&key.spki().expect("spki")).is_err());
        for extra in ["header", "signatures"] {
            let mut v = flat(&json!({}));
            v[extra] = json!({});
            assert!(parse(&v).is_err(), "{extra}");
        }
        // Outside of ACME an empty payload is invalid.
        assert!(Jws::parse(&sign_jws(&key, Map::new(), &Value::Null).expect("sign")).is_err());
    }
}
