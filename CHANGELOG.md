# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [1.0.1]

- **Keycloak 26.8.2 and later:** the client for the servers (`sssd`) needs the client scope `kc-admin-api` as a default scope. Without it, servers no
  longer notice disabled users and changed groups. The setup script and the sync now name the missing scope; run the setup again to update the sync.
- Fixed: the web UI could briefly show a completed move of a CA as interrupted
- Fixed: backups of a CA created in the same second could interfere with each other and fail
- The images are based on Alpine 3.25 (previously 3.22)

## [1.0.0]

First public version.

- **Certificate authorities:** create, import, configure (with history and rollback), back up, archive and delete CAs in the web UI
- **X.509 certificates:** issue, renew, rekey and revoke through the web UI, the step CLI or ACME (`http-01`, `dns-01`, `tls-alpn-01`), with CRL
- **SSH certificates** for users and hosts, with a revocation list (KRL) and a setup script for servers with Keycloak users
- **Provisioners:** JWK, OIDC, X5C, ACME and SSHPOP, with policy and webhooks
- **Sign-in:** local accounts, OpenID Connect, OAuth 2.0 and LDAP, with roles and an audit log
- **My SSH access:** users get and revoke their own SSH certificates in the browser
- **CA servers:** run CAs on separate machines with `ca-node` and move them between servers
