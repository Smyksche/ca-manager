# CA Manager

[![CI](https://github.com/Smyksche/ca-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/Smyksche/ca-manager/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Smyksche/ca-manager)](https://github.com/Smyksche/ca-manager/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Run your own certificate authorities (CAs) with a web UI: for TLS certificates (X.509), ACME and SSH. Written in Rust and shipped as two
small images. Clients use the tools they already know: the [step CLI](https://smallstep.com/docs/step-cli/), ACME clients such as certbot and
Caddy, or OpenSSH.

![Certificates issued by a CA in the CA Manager web UI](docs/images/ca-certificates.png)

## Features

- **Certificates:** issue, renew and revoke through the web UI, the step CLI or ACME (`http-01`, `dns-01`, `tls-alpn-01`)
- **SSH certificates** for users and hosts, optionally with your Keycloak users
- **Provisioners** for JWK, OIDC, X5C, ACME and SSHPOP, with name policies and webhooks
- **Sign-in** with local accounts, OIDC, OAuth 2.0 or LDAP, with roles and an audit log
- **Several servers:** run CAs on separate machines and move them between servers

<details>
<summary>More screenshots</summary>

![Overview of a certificate authority with connection details](docs/images/ca-overview.png)

</details>

## How it fits together

```
Browser ──► ca-manager ── web UI, sign-in, users, audit log
              ├─ built-in CA server ──► CA 1, CA 2, …     ◄── step CLI, ACME, SSH
              └─ mTLS ──► ca-node on other machines ──► CA 3, …
```

## Quick start

```sh
git clone https://github.com/Smyksche/ca-manager.git && cd ca-manager
docker compose up -d --build
```

Then open <http://localhost:8080> and create the first administrator account. Prebuilt images and binaries for linux/amd64 come with every
[release](https://github.com/Smyksche/ca-manager/releases), see [Installation](https://github.com/Smyksche/ca-manager/wiki/Installation).

> [!IMPORTANT]
> The web UI speaks HTTP; for production, put a reverse proxy with TLS in front of it. Back up the data directory, and keep separate copies of
> `master.key` and `node.key`, see [Backup](https://github.com/Smyksche/ca-manager/wiki/Backup).

## Documentation

All guides are in the **[wiki](https://github.com/Smyksche/ca-manager/wiki)**, for example:

- [CA servers on separate machines](https://github.com/Smyksche/ca-manager/wiki/CA-servers) and [moving CAs](https://github.com/Smyksche/ca-manager/wiki/Moving-CAs)
- [Provisioners and step CLI](https://github.com/Smyksche/ca-manager/wiki/Provisioners-and-step-CLI) and [ACME](https://github.com/Smyksche/ca-manager/wiki/ACME)
- [SSH certificates](https://github.com/Smyksche/ca-manager/wiki/SSH-certificates) and [SSH with Keycloak users](https://github.com/Smyksche/ca-manager/wiki/SSH-with-Keycloak)
- [Identity providers](https://github.com/Smyksche/ca-manager/wiki/Identity-providers) and [Configuration](https://github.com/Smyksche/ca-manager/wiki/Configuration)

## Status and limits

CA Manager is maintained by one person and has **not had an independent security audit**. Take that into account before you trust it with
critical infrastructure. How it protects keys and sign-ins is described under [Security](https://github.com/Smyksche/ca-manager/wiki/Security).

Not included: keys in an HSM or KMS, high availability, SCEP, certificate templates, ARM images.

## Contributing

Bug reports and pull requests are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). Please report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). The licenses of included software are listed in `THIRD_PARTY_LICENSES.md`, which is part of
every release archive and in the images under `/usr/share/licenses/ca-manager`.

CA Manager works with the step CLI but is an independent project, not affiliated with or endorsed by Smallstep Labs, Inc.
