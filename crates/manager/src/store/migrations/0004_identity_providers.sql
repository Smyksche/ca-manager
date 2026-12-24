-- External identity providers (OIDC, OAuth 2.0, LDAP) for signing in.
CREATE TABLE identity_providers (
    id          TEXT    PRIMARY KEY,
    type        TEXT    NOT NULL CHECK (type IN ('oidc', 'oauth2', 'ldap')),
    name        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    enabled     INTEGER NOT NULL DEFAULT 1,
    position    INTEGER NOT NULL DEFAULT 0,
    config      TEXT    NOT NULL,            -- JSON, without secrets
    secret      TEXT    NOT NULL DEFAULT '', -- client secret or bind password, sealed with the master key
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
) STRICT;

-- Pending sign-ins via OIDC/OAuth 2.0. id is the SHA-256 of the state.
CREATE TABLE auth_flows (
    id             TEXT    PRIMARY KEY,
    idp_id         TEXT    NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    nonce          TEXT    NOT NULL,
    code_verifier  TEXT    NOT NULL,
    expires_at     INTEGER NOT NULL
) STRICT;
CREATE INDEX auth_flows_idp_id ON auth_flows(idp_id);

-- Origin of the users; idp_id NULL = local account. If a provider is
-- deleted, its users disappear along with their sessions.
ALTER TABLE users ADD COLUMN idp_id TEXT REFERENCES identity_providers(id) ON DELETE CASCADE;
ALTER TABLE users ADD COLUMN external_id TEXT;
CREATE UNIQUE INDEX users_external ON users(idp_id, external_id) WHERE idp_id IS NOT NULL;
