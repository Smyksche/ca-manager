# Architecture and working notes

For contributors and coding agents: how CA Manager is built, which decisions are deliberate, and how to test it.
Keep this file up to date when you change the architecture. [CONTRIBUTING.md](CONTRIBUTING.md) covers the process.

## Principles

- **Lean:** few dependencies, short build times. A new crate needs a good reason (`default-features = false`, only the required features).
- **English** everywhere: UI, messages, logs, comments, commits.
- **The Playwright tests in `e2e/` are the contract** for the web UI. Do not restructure `web/` without a reason.
- The **README** stays short. Guides live in the [wiki](https://github.com/Smyksche/ca-manager/wiki); update the matching page when behavior changes.
- **Releases are linux/amd64 only.**
- Compatible with the **step CLI** (`step ca bootstrap`, `step ca certificate`, renew/revoke, `step ssh login` with JWK/OIDC/X5C/SSHPOP).
- **Out of scope:** SCEP, AWS/GCP/Azure/K8sSA/Nebula provisioners, device attestation, certificate templates, enriching webhooks,
  CA admins (`step ca admin`), policies per provisioner, KMS/HSM, high availability, several managers per node.
- **Private keys and their passwords stay on the node.** The only exception is moving a CA, where they go to the target node encrypted.

## Overview

CAs can run on their own servers. One repository, two binaries and images: `ca-manager` (UI, sign-in, identity providers, audit log; includes a
local node) and `ca-node` (CAs only). They talk over mTLS (internal control CA, pairing code). In code this is a "node", in the UI and in
messages a "CA server".

```
crates/protocol  messages manager <-> node (serde, camelCase = JSON of the web UI), Timestamp (RFC 3339),
                 Go-compatible durations (parse_duration/format_duration), NodeError + ErrorCode
crates/pki       cryptography via aws-lc-rs: KeyPair/KeyType, root/intermediate/leaf (own DER encoding with x509-cert
                 without its builder feature: TbsOut + manual signature), CSR, CRL, PEM, PKCS#8 (encrypted: PBKDF2-SHA256 600k +
                 AES-256-CBC), legacy OpenSSL DEK-Info, SecretBox (AES-GCM)
crates/cli       shared by ca-manager and ca-node: options, logging, bind, password prompt
crates/node      the CA itself (library) and the ca-node binary (control port, control.rs): Node (implements Transport), one directory
                 per CA, cas/<id>/ca.db (SQLite), HTTPS endpoint (axum + rustls), maintenance every 30 s (renew TLS certificate, CRL)
crates/manager   ca-manager binary: HTTP API + embedded web UI, users, sessions, audit log (SQLite),
                 api/cas.rs forwards /api/cas/* to the responsible node (permissions, audit log, HTTP error codes),
                 nodes/ manages local and remote nodes, idp/ sign-in through identity providers
web/             web UI (React, Vite, Tailwind); web/dist is embedded by build.rs
```

- Data: `<data-dir>/ca-manager.db`, `<data-dir>/master.key`, `<data-dir>/node/node.key`, `<data-dir>/node/cas/<id>/ca.db`; for `ca-node`
  directly `<data-dir>/node.key`, `control.json`, `cas/…`. Keys in the `keys` table are sealed with `node.key`
  (AAD `ca:<id>:key:<root|intermediate>`).
- Node operations are synchronous and run in `spawn_blocking`; one `op` mutex per CA serializes start, stop and changes. When stopping, wait
  for the listener to end (`Listener::close`), otherwise the port is still in use on an immediate restart.
- HTTPS endpoint of a CA: `/health`, `/roots`, `/roots.pem`, `/root/{sha}`, `/intermediates`, `/intermediates.pem`, `/crl`, `/federation`,
  `/version`, `/provisioners`, `/provisioners/{kid}/encrypted-key`, `/sign`, `/renew`, `/rekey`, `/revoke`, `/ssh/…`; the step CLI paths also
  under `/1.0`. Plus `/acme/<name>/…`.
- `status.restarts` is always 0 and `provisionerName` always empty (CAs run in-process). Both fields only exist in the JSON.
- Database schemas: migrations in `store/mod.rs` (manager) and `db.rs` (node). Never change a released migration.

## CA servers (remote nodes)

- **Control port** (`crates/node/src/control.rs`, default 9443, TLS 1.3 only): `POST /v1/call` with `{"op","args"}`, answer `{"ok"}` or
  `{"error"}`, one connection per call. The state is in `control.json` (paired) and `pairing.json` (valid code) and is read per connection, so
  `ca-node pair`/`unpair` work without a restart. Without either file, the port closes every connection.
- **Pairing:** the code (`PairingCode`, base32) contains a secret and the fingerprint of the self-signed pairing certificate. Manager:
  `/v1/pair/begin` (-> CSR), then `/v1/pair/complete` (certificate + control CA).
- **Control CA** (`crates/manager/src/nodes/control_ca.rs`): created at the first pairing, key sealed with `master.key`. Node certificates are
  valid for TLS servers **only** (`TlsUsage::Server`), so a compromised node cannot pose as the manager. The name in the certificate depends on
  the node ID, not the address. Renewal via `control_csr`/`control_install`.
- **Manager** (`crates/manager/src/nodes/mod.rs`): tables `control_ca`, `nodes`, `cas`. `cas` only contains CAs of remote nodes with their last
  known state; anything not in it is local. The node is authoritative and the list is reconciled (every 15 s and whenever lists are requested).
  `epoch` prevents a stale query from removing a CA that was just created. IDs that exist locally or on another node are ignored.
- **New operations** that change something belong in `WRITES` (`nodes/mod.rs`): if the answer is lost, the outcome is reported as unknown.
  Nothing is ever retried automatically.
- **API:** `/api/nodes` (GET/POST/PATCH/DELETE, admins only), `?node=<id>` for `POST /api/cas` and `/api/cas/defaults`. The JSON of remote CAs
  additionally has `node: {id, name, online}`; during an outage `status.state` is `unreachable`.

## Moving CAs

- **Node** (`crates/node/src/moves.rs`): `move_begin` (target checks and returns an X25519 key), `move_lock`, `move_export`,
  `move_read`/`move_write` (2 MiB chunks), `move_commit` (target verifies database and keys), `move_activate`, `move_finish` (source deletes).
  Secrets are not in the transferred database but separate and sealed for the target (`pki/src/transfer.rs`).
- **Lock:** table `move` in the CA database, enforced with `PRAGMA query_only`. It therefore covers every write path, including new ones, and
  survives restarts. Reported as `ErrorCode::Moving` (HTTP 409 `moving`, 503 at the CA itself).
- **Manager** (`crates/manager/src/nodes/moves.rs`): table `ca_moves` with the phases `copy`, `activate`, `cleanup`. `activate` is recorded
  **before** sending; from then on the CA may be in service on the target, and cancelling needs its answer. Never continue automatically.
- **Lists:** `responsible` hides copies with `moving: in` and originals that have moved (`cleanup`). Always get local CAs through `local_cas`,
  never directly through `ListCas`. The JSON has `move` instead of `moving`; phase `unknown` means locked without a record.
- **Tests:** `crates/node/src/move_tests.rs`, `crates/manager/tests/api/moves.rs` (disturbs every step before and after its execution).

## Provisioners, policy, webhooks, step CLI

- **Modules in `crates/node/src`:** `tokens.rs` (verify one-time tokens), `sign.rs` (common path to a certificate), `api.rs` (step CLI
  endpoints), `provisioners.rs`, `policy.rs`, `webhooks.rs`, `oidc.rs`, `http.rs`/`url.rs` (small HTTPS client). JWT/JWK/JWE are in
  `crates/pki/src/jose.rs`.
- **Every issuance** goes through `Inner::sign` (lifetime, policy, webhooks, storage), including those from the web UI. Connect new paths there,
  not around it. `Inner::renew` checks policy and provisioner but does not ask webhooks.
- **Tokens:** `exp` is required, 60 s tolerance, valid exactly once (table `used_tokens`; maintenance cleans up). A token is only used up after
  its signature was verified. The step CLI sends the name in `x5c/<name>` partly unencoded.
- **Renewal** only for certificates that are byte-identical in the database; via mTLS or token (`x5cInsecure`), after expiry only with
  `allowRenewalAfterExpiry`. The switches of the CA and the provisioner are ORed.
- **Provisioner JSON** is linkedca (protojson) as in step-ca. The node validates strictly (`deny_unknown_fields`); secrets leave as `********`
  and stay unchanged when written back. Webhook secrets are sealed with `node.key` (AAD `ca:<id>:webhook:<id>`); in the backup they are
  `webhook_secrets.jwe`.
- **Policy** is stricter than step-ca: wildcard names always need `allowWildcardNames`, and denials also match wildcards that cover the denied name.
- **OIDC:** discovery and keys are only loaded when saving and at the first token (cached 12 h, 24 h during an outage), never when the CA starts.

## ACME

- **Modules in `crates/node/src/acme`:** `mod.rs` (protocol: signed requests, accounts, orders, revocation), `store.rs` (tables
  `acme_accounts`, `acme_orders`, `acme_authzs`, `acme_challenges`), `checks.rs` (background checks), `verify.rs` (the three challenge types),
  `dns.rs` (small DNS client, TXT only). Only under `/acme/<name>/…`, not under `/1.0`.
- **Issuance** happens in `finalize` through `Inner::sign`. The policy applies to the order and again when issuing. If `sign` refuses, the order
  stays `ready` and the client may try again.
- **Checks** run as tasks in `Running::checks`: they end with the CA and continue at the next start. They are retried for 30 s, then the challenge
  is finally `invalid` (step-ca checks only once per request). Targets and timing are in `Net`; only tests change them (`Inner::acme_net`).
- **Error messages** of checks never reveal content of the checked server. Metadata addresses are blocked (`denied` in `verify.rs`), private
  networks deliberately are not. Certificates behind a redirect to https are not verified.
- **Nonces** live in memory only; after a restart the client gets a new one through `badNonce`.
- The **status** of an order is derived from the authorizations and expiry when reading (`store::order`); the database only stores `pending`,
  `processing` (being issued) or `valid`.
- **Links** use the host name of the request if it is one of the CA's DNS names, otherwise the address of the CA.
- `certificates.acme_account` remembers the account (also after `/renew`), `revoked_acme` the revocation through ACME.
- Not included: EAB, `key-change` (501), ARI. Accounts are never deleted automatically, orders 7 days after expiry.

## SSH

- **Formats** in `crates/pki/src/ssh.rs`: OpenSSH keys, certificates and KRL are encoded here; `bcrypt-pbkdf` only for private keys with a
  passphrase. A test verifies everything with the real `ssh-keygen`.
- **Node** (`crates/node/src/ssh`): `mod.rs` (keys, operations), `api.rs` (`/ssh/sign|renew|rekey|revoke|roots|federation`), `store.rs` (table
  `ssh_certificates`). The keys are sealed in `keys` as `ssh_user`/`ssh_host`; `Meta.ssh` says whether SSH is enabled.
- **Every issuance** goes through `Inner::sign_ssh` (lifetime, policy, webhooks, storage). `renew_ssh` checks policy and provisioner but does not
  ask webhooks. Only host certificates that are byte-identical in the database are renewed.
- **OIDC:** non-admins only get principals from their own email address, never `root`. **SSHPOP** is created when SSH is enabled.
- **Policy** `ssh.user`/`ssh.host`: if only one kind has rules, the other is denied (as in step-ca). Patterns (`*`, `?`) in host principals must be
  allowed literally as soon as there are rules.
- The **KRL** is stable: `generated` is the last revocation; it contains revoked certificates that have not expired.
- **Manager** (`api/ssh.rs`): public files under `/api/public/cas/<id>/ssh/<file>`. For remote CAs the last state is in `cas.ssh_files` (refreshed
  after enabling, revoking and on every request) and is served while the CA server is unreachable.
- **Username with OIDC:** `usernameClaim` on the provisioner (empty = from the email). A name from the claim is never transformed, otherwise two
  people could get the same one. `reserved` in `ssh/api.rs` blocks system accounts and `reservedUsernames`; deliberately not in the policy, which
  would also hit certificates issued in the web UI for the emergency account. Groups match with and without a leading `/`.
- **Person:** `ssh_certificates.person` (JSON) and `person_key` (issuer + subject), OIDC only. `ssh_revoke_person` revokes all valid certificates
  of the person a certificate belongs to.
- **Setup script** `crates/manager/src/api/ssh-setup.sh`: identical for every CA, all values are options. It changes `sshd` only at the very end.
  Embedded in it are `sync` (every 5 min: revocation list, groups, disabled users) and `principals` (called by `sshd` at every sign-in; blocks
  disabled users and protects local accounts).
- **Limits of SSSD 2.12** (provider `idp`) that `sync` compensates for: removed groups stay in its cache, even after `sss_cache -E`; only deleting
  it and restarting helps. It does not notice disabled Keycloak users. Keycloak has to use `https`.
- **Keycloak 26.8.2 and later** only answers the client of the servers if it has the client scope `kc-admin-api`. Setup and `sync` name it when it is
  missing (401); `scripts/test-ssh-keycloak.sh` works with older and newer versions.
- **UI:** the SSH rules in the "Policy" tab only appear when SSH is enabled.
- **My SSH access** (`ssh/own.rs`, manager: `api/own_ssh.rs`, `/api/me/ssh`): the manager keeps the verified claims of the ID token in
  `sessions.claims` and sends them along; the node checks them like a token with `tokens::oidc_identity` and issues through `sign_ssh_token`. The
  OIDC provisioner with the same issuer is used; admin rights never count here. Issuing requires a sign-in that is at most one hour old
  (`reauth_required`), revoking does not. Certificates of others are reported as "not found".
- Not included: `step ssh config` (templates), host inventory, bastion, X.509 identity certificates with `step ssh login`.

## Identity providers

- **Manager only.** Modules in `crates/manager/src/idp`: `config.rs` (JSON format, defaults, groups -> role), `claims.rs`, `redirect.rs` (OIDC and
  OAuth 2.0), `ldap/` (own client: `ber.rs`, `filter.rs`, `mod.rs`; the `ldap3` crate would have added 56 packages). HTTP client and TLS settings
  come from `ca_node::http`, token verification from `ca_pki::jose`.
- **API:** `api/idps.rs` (administration, `/api/idps`), `api/external.rs` (sign-in: `/api/auth/idp/<id>/start|callback`, LDAP behind the sign-in
  form; `provision` creates and updates users). Secrets are sealed with `master.key` (AAD `idp:<id>:secret`).
- **Users:** `users.idp_id`/`external_id`; `User.source` is empty for local accounts. The role is determined again at every sign-in. Disabling a
  provider deletes the sessions of its users, and `session::resolve` checks it as well.
- **Role `user`:** only their account and their own SSH access. All routes under `/cas` are behind `require_staff`; add new routes there or
  deliberately outside. The role only exists through OIDC (`userGroups`, `defaultRole: "user"`), not for local accounts (`Role::parse_local`). An
  unknown role in the database counts as `user`.
- **Emergency access:** `count_active_local_admins` only counts accounts with a local password. Someone signed in through a provider cannot delete
  (`self_delete`) or disable (`self_disable`) it.
- **Redirect:** `state` is stored as SHA-256 in `auth_flows`, is valid for 10 minutes and exactly once, and is bound to the browser by the cookie
  `ca_manager_flow`. The redirect URI only comes from `CA_MANAGER_PUBLIC_URL`.
- **OIDC cache** (`redirect::Cache`): one hour, tied to the stored configuration. If no key matches the token, the keys are reloaded, at most every
  10 s.
- **LDAP:** a bind without a password or DN is never sent (servers accept it as anonymous). StartTLS reads exactly one response, so injected
  plaintext makes the TLS handshake fail. Filters are already validated when saving.
- **Tests:** `crates/manager/tests/api/oidc.rs` and `ldap.rs` with simulated servers. Active Directory (`objectGUID`, nested groups) and Entra ID are
  only simulated, not tested against real servers.
- Not included: SAML, Kerberos, SCIM, single logout.

## Development and tests

Rust is built on Linux (toolchain from `rust-toolchain.toml`). On Windows, use WSL with Ubuntu 24.04 and prefix commands with
`wsl.exe -d Ubuntu-24.04 -- bash scripts/wsl.sh` (in Git Bash, set `MSYS_NO_PATHCONV=1`); the target directory is then `~/target/ca-manager`.

```sh
(cd web && npm ci && npm run build)      # before building the manager, which embeds web/dist
cargo fmt --all
cargo clippy --workspace --all-targets
cargo test --workspace
bash scripts/dev.sh                      # development server on port 8080; add `npm run dev` in web/
```

Tests with real clients (Linux or WSL; tools are downloaded in pinned versions with checksums to `~/.cache/ca-manager`):

```sh
cargo build --release -p ca-manager -p ca-node
bash scripts/test-step-cli.sh target/release/ca-manager     # seconds
bash scripts/test-acme.sh target/release/ca-manager         # step CLI, lego, Caddy; own network namespace, about 20 s
bash scripts/test-ssh.sh target/release/ca-manager          # step CLI, ssh, sshd; no root needed
bash scripts/test-ssh-keycloak.sh <ca-manager image>        # needs Docker, about two minutes
```

End-to-end tests (Playwright):

- Containers: `scripts/e2e-docker.ps1 -Build` builds both images and tests them in throwaway containers (port 18070).
- Local binaries: start `ca-manager serve` with a fresh data directory and `CA_MANAGER_BOOTSTRAP_ADMIN_USER`/`_PASSWORD`, set `E2E_BASE_URL`,
  `E2E_ADMIN_USER` and `E2E_ADMIN_PASSWORD`, then run `npx playwright test` in `e2e/`. Alternatively, set `E2E_MANAGER_BIN` and the tests start it.
- `nodes` and `idp` are skipped without their variables. `nodes.spec.ts` needs `E2E_NODE_BIN` (from Windows also
  `E2E_NODE_PREFIX='wsl.exe -d Ubuntu-24.04 --'`). `idp.spec.ts` needs `E2E_IDP=1`, a manager with `CA_MANAGER_PUBLIC_URL` set to the base URL, and
  `docker compose -f e2e/idp/docker-compose.yml up -d --wait` (Keycloak, OpenLDAP).
- With `CA_MANAGER_TEST_LDAP=ldap://localhost:18389`, `cargo test` also checks StartTLS and the group search against OpenLDAP.

**Dependencies:** Renovate (`renovate.json`) opens one pull request a month for minor updates and one right away for security fixes. Major versions
and minor versions of crates before 1.0 wait for approval in the dependency dashboard (an issue). Nothing is merged automatically. It also updates
the tools in `scripts/test-*.sh`, as long as version and checksum stay on the line of the `fetch` call.

**Third-party licenses:** the Docker build generates `THIRD_PARTY_LICENSES.md` for the images and the release; it is not in the repository. A package
with a license that is not in `ALLOWED` (`scripts/third-party-licenses.py`) fails the build: check the license before adding it.

**CI** (`.github/workflows/ci.yml`): one job with fmt, clippy, tests, release build, real clients and E2E against the binaries, a second one with
Docker images and E2E in containers. Documentation-only changes do not trigger it.

**Release** (`.github/workflows/release.yml`): tag `v<version from Cargo.toml>`, with a suffix (`-rc.1`) as a prerelease without `latest`. The run
tests binaries and images and only then publishes exactly those. The release notes are the section of the version in `CHANGELOG.md`.
