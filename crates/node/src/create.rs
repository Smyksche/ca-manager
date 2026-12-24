//! Creating a CA: validate the input, generate or import keys and
//! certificates, create the database.

use std::sync::Arc;
use std::time::Duration;

use ca_pki::{CaSigner, KeyPair, KeyType, ParsedCert, build_name, parse_private_key_pem};
use ca_protocol::*;

use crate::ca::{Ca, key_aad};
use crate::config::{CaConfig, CertConfig, CrlConfig, TlsConfig};
use crate::db::{self, Meta};
use crate::provisioners::default_acme;
use crate::ssh;
use crate::{CA_KEY_TYPES, Inner, R, internal, invalid, lock, now};

const DAY: i64 = 86400;

fn import_cert(pem_text: &str, what: &str) -> R<ParsedCert> {
    let certs = ParsedCert::all_from_pem(pem_text)
        .map_err(|_| invalid(format!("{what} is not a valid PEM certificate.")))?;
    match certs.len() {
        0 => Err(invalid(format!("{what} is not a valid PEM certificate."))),
        1 => Ok(certs.into_iter().next().unwrap_or_else(|| unreachable!())),
        _ => Err(invalid(format!(
            "{what} contains several certificates; exactly one is expected."
        ))),
    }
}

fn import_key(pem_text: &str, password: &str, what: &str) -> R<KeyPair> {
    parse_private_key_pem(pem_text, Some(password)).map_err(|e| {
        if pem_text.contains("ENCRYPTED") && password.is_empty() {
            invalid(format!("{what} is encrypted – please enter the password."))
        } else if e.0.contains("not supported") {
            invalid(format!("{what}: {e}"))
        } else {
            invalid(format!(
                "{what} could not be read (incorrect password or invalid format)."
            ))
        }
    })
}

fn pki(e: ca_pki::Error) -> NodeError {
    internal(e.to_string())
}

/// Certificates and keys of a new CA.
struct Chain {
    root: ParsedCert,
    root_key: Option<KeyPair>,
    intermediate: ParsedCert,
    intermediate_key: KeyPair,
}

fn build_chain(input: &CreateInput, key_type: KeyType) -> R<Chain> {
    let t = now();
    let nb = t - 60;
    let name = input.name.trim();
    let (org, country) = (
        input.organization.trim(),
        input.country.trim().to_ascii_uppercase(),
    );
    let subject = |suffix: &str| {
        build_name(&format!("{name} {suffix}"), Some(org), Some(&country)).map_err(pki)
    };

    let (root, root_key) = match input.root_mode.as_str() {
        "generate" => {
            let key = KeyPair::generate(key_type).map_err(pki)?;
            let der = ca_pki::create_root(
                &key,
                subject("Root CA")?,
                nb,
                t + input.root_validity_days * DAY,
            )
            .map_err(pki)?;
            (ParsedCert::from_der(&der).map_err(pki)?, Some(key))
        }
        _ => {
            let cert = import_cert(&input.root_cert_pem, "The root certificate")?;
            if !cert.is_ca() {
                return Err(invalid("The root certificate is not a CA certificate."));
            }
            if t > cert.not_after() {
                return Err(invalid("The root certificate has expired."));
            }
            let key = if input.root_mode == "import-root" {
                let key = import_key(
                    &input.root_key_pem,
                    &input.root_key_password,
                    "The root key",
                )?;
                if !key.matches_spki(&cert_spki(&cert)?) {
                    return Err(invalid("The root key does not match the root certificate."));
                }
                Some(key)
            } else {
                None
            };
            (cert, key)
        }
    };

    if input.root_mode == "import-intermediate" {
        let cert = import_cert(&input.intermediate_cert_pem, "The intermediate certificate")?;
        let key = import_key(
            &input.intermediate_key_pem,
            &input.intermediate_key_password,
            "The intermediate key",
        )?;
        if !cert.is_ca() {
            return Err(invalid(
                "The intermediate certificate is not a CA certificate.",
            ));
        }
        if !key.matches_spki(&cert_spki(&cert)?) {
            return Err(invalid(
                "The intermediate key does not match the intermediate certificate.",
            ));
        }
        if ca_pki::verify_issued_by(&cert, &root).is_err() {
            return Err(invalid(
                "The intermediate certificate was not issued by this root.",
            ));
        }
        if t > cert.not_after() {
            return Err(invalid("The intermediate certificate has expired."));
        }
        return Ok(Chain {
            root,
            root_key,
            intermediate: cert,
            intermediate_key: key,
        });
    }

    let root_key = root_key.ok_or_else(|| internal("Root key is missing"))?;
    let root_signer = CaSigner::new(root.clone(), root_key).map_err(|e| invalid(e.to_string()))?;
    let int_key = KeyPair::generate(key_type).map_err(pki)?;
    let not_after = (t + input.intermediate_validity_days * DAY).min(root.not_after());
    let der = ca_pki::create_intermediate(
        &root_signer,
        int_key.spki().map_err(pki)?,
        subject("Intermediate CA")?,
        nb,
        not_after,
    )
    .map_err(pki)?;
    let intermediate = ParsedCert::from_der(&der).map_err(pki)?;
    Ok(Chain {
        root,
        root_key: Some(root_signer.into_key()),
        intermediate,
        intermediate_key: int_key,
    })
}

fn cert_spki(c: &ParsedCert) -> R<Vec<u8>> {
    c.spki_der().map_err(pki)
}

/// Normalizes and validates the DNS names of a CA.
pub(crate) fn clean_dns(names: &[String]) -> R<Vec<String>> {
    let mut dns: Vec<String> = Vec::new();
    for d in names {
        let d = d.trim().to_ascii_lowercase();
        if !d.is_empty() && !dns.contains(&d) {
            dns.push(d);
        }
    }
    if dns.is_empty() {
        return Err(invalid("At least one DNS name or IP address is required."));
    }
    for d in &dns {
        if !matches!(
            ca_pki::San::parse(d),
            Ok(ca_pki::San::Dns(_) | ca_pki::San::Ip(_))
        ) {
            return Err(invalid(format!("Invalid DNS name “{d}”.")));
        }
    }
    Ok(dns)
}

fn validate(input: &mut CreateInput) -> R<KeyType> {
    input.name = input.name.trim().to_string();
    if input.name.is_empty() || input.name.chars().count() > 64 {
        return Err(invalid("The name must be 1–64 characters long."));
    }
    if input.description.chars().count() > 500 {
        return Err(invalid(
            "The description must not be longer than 500 characters.",
        ));
    }
    input.dns_names = clean_dns(&input.dns_names)?;
    if !CA_KEY_TYPES.contains(&input.key_type.as_str()) {
        return Err(invalid(format!("Unknown key type “{}”.", input.key_type)));
    }
    let key_type: KeyType = input
        .key_type
        .parse()
        .map_err(|e: ca_pki::Error| invalid(e.0))?;
    let country = input.country.trim();
    if !country.is_empty()
        && (country.len() != 2 || !country.bytes().all(|b| b.is_ascii_alphabetic()))
    {
        return Err(invalid(
            "The country code must consist of two letters (e.g. US).",
        ));
    }
    match input.root_mode.as_str() {
        "generate" if input.root_validity_days < 1 => {
            return Err(invalid(
                "The lifetime of the root must be at least one day.",
            ));
        }
        "generate" => {}
        "import-root" => {
            if input.root_cert_pem.trim().is_empty() || input.root_key_pem.trim().is_empty() {
                return Err(invalid(
                    "The import requires the root certificate and the root key.",
                ));
            }
        }
        "import-intermediate" => {
            if input.root_cert_pem.trim().is_empty()
                || input.intermediate_cert_pem.trim().is_empty()
                || input.intermediate_key_pem.trim().is_empty()
            {
                return Err(invalid(
                    "The import requires the root certificate, the intermediate certificate and the intermediate key.",
                ));
            }
        }
        other => return Err(invalid(format!("Unknown root mode “{other}”."))),
    }
    if input.root_mode != "import-intermediate" && input.intermediate_validity_days < 1 {
        return Err(invalid(
            "The lifetime of the intermediate CA must be at least one day.",
        ));
    }
    if input.default_cert_hours * 60 < 5 {
        return Err(invalid(
            "The default lifetime for certificates must be at least 5 minutes.",
        ));
    }
    if input.max_cert_hours < input.default_cert_hours {
        return Err(invalid(
            "The maximum lifetime must not be shorter than the default lifetime.",
        ));
    }
    Ok(key_type)
}

impl Inner {
    pub(crate) fn create_ca(&self, req: CreateCa) -> R<CreateReply> {
        let CreateCa {
            id,
            created_by,
            mut input,
        } = req;
        if !valid_ca_id(&id) {
            return Err(invalid("Invalid CA ID."));
        }
        let key_type = validate(&mut input)?;
        let ca = {
            let _create = lock(&self.create);
            if self.ca(&id).is_ok() {
                return Err(invalid("A CA with this ID already exists."));
            }
            let port = match input.port {
                0 => self.free_port()?,
                p if !(1024..=65535).contains(&p) => {
                    return Err(invalid("The port must be between 1024 and 65535."));
                }
                p => {
                    let p = u16::try_from(p).map_err(|_| invalid("Invalid port."))?;
                    if self.used_ports(None).contains(&p) {
                        return Err(invalid(format!("Port {p} is already used by another CA.")));
                    }
                    p
                }
            };
            if self.name_taken(&input.name, None) {
                return Err(invalid(
                    "There is already an active CA with this name or port.",
                ));
            }
            let chain = build_chain(&input, key_type)?;
            let dir = self.opts.dir.join("cas").join(&id);
            let res = self.write_ca(&id, &created_by, &input, port, &chain, &dir);
            if let Err(e) = res {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
            let ca = Arc::new(Ca::load(dir)?);
            lock(&self.cas).insert(id.clone(), ca.clone());
            ca.log.info(
                "CA created",
                &[("name", &input.name), ("port", &port.to_string())],
            );
            tracing::info!(ca = %id, name = %input.name, port, "CA created");
            ca
        };
        let start_error = if input.start_now {
            self.start_ca(&ca).err().map(|e| e.message)
        } else {
            None
        };
        Ok(CreateReply {
            ca: ca.view(true),
            start_error,
        })
    }

    fn write_ca(
        &self,
        id: &str,
        created_by: &str,
        input: &CreateInput,
        port: u16,
        chain: &Chain,
        dir: &std::path::Path,
    ) -> R<()> {
        std::fs::create_dir_all(dir).map_err(|e| internal(format!("{}: {e}", dir.display())))?;
        let conn = db::open(&dir.join("ca.db"))?;
        let hours = |h: i64| {
            ca_protocol::format_duration(Duration::from_secs(u64::try_from(h).unwrap_or(0) * 3600))
        };
        let cfg = CaConfig {
            dns_names: input.dns_names.clone(),
            port,
            log_format: "text".into(),
            tls: TlsConfig::default(),
            certificates: CertConfig {
                min_duration: "5m".into(),
                default_duration: hours(input.default_cert_hours),
                max_duration: hours(input.max_cert_hours),
                backdate: "1m".into(),
                ..Default::default()
            },
            crl: CrlConfig::default(),
        };
        db::set_config(&conn, &cfg.to_raw(), None)?;
        let seal = |purpose: &str, key: &KeyPair| -> R<()> {
            let pkcs8 = key.to_pkcs8().map_err(pki)?;
            let sealed = self
                .sbox
                .seal(&pkcs8, &key_aad(id, purpose))
                .map_err(|e| internal(e.to_string()))?;
            db::put_key(&conn, purpose, &sealed)
        };
        if let Some(k) = &chain.root_key {
            seal("root", k)?;
        }
        seal("intermediate", &chain.intermediate_key)?;
        if input.acme {
            db::insert_provisioner(&conn, &default_acme()?)?;
        }
        let ssh = if input.ssh {
            Some(ssh::create_keys(&conn, &self.sbox, id)?)
        } else {
            None
        };
        db::insert_meta(
            &conn,
            &Meta {
                id: id.to_string(),
                name: input.name.clone(),
                description: input.description.trim().to_string(),
                key_type: chain.intermediate_key.key_type().as_str().to_string(),
                root_mode: input.root_mode.clone(),
                acme: input.acme,
                ssh,
                autostart: input.autostart,
                created_at: now(),
                created_by: created_by.to_string(),
                archived_at: None,
                root_cert: chain.root.der().to_vec(),
                intermediate_cert: chain.intermediate.der().to_vec(),
            },
        )?;
        Ok(())
    }
}
