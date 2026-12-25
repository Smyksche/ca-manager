# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

- Fixed: the web UI could briefly show a completed move of a CA as interrupted

## [1.0.0]

First public version.

- **Certificate authorities:** create, import, configure (with history and rollback), back up, archive and delete CAs in the web UI
- **X.509 certificates:** issue, renew, rekey and revoke through the web UI, the step CLI or ACME (`http-01`, `dns-01`, `tls-alpn-01`), with CRL
- **SSH certificates** for users and hosts, with a revocation list (KRL) and a setup script for servers with Keycloak users
- **Provisioners:** JWK, OIDC, X5C, ACME and SSHPOP, with policy and webhooks
- **Sign-in:** local accounts, OpenID Connect, OAuth 2.0 and LDAP, with roles and an audit log
- **My SSH access:** users get and revoke their own SSH certificates in the browser
- **CA servers:** run CAs on separate machines with `ca-node` and move them between servers
