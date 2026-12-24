-- Internal control CA for the mTLS connections to remote CA servers.
-- The key is sealed with the master key.
CREATE TABLE control_ca (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    cert        BLOB    NOT NULL, -- DER
    key         TEXT    NOT NULL,
    created_at  INTEGER NOT NULL
) STRICT;

-- Paired remote CA servers. The local node is not listed here.
CREATE TABLE nodes (
    id              TEXT    PRIMARY KEY,
    name            TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    address         TEXT    NOT NULL, -- host:port of the control port
    version         TEXT    NOT NULL DEFAULT '',
    hostname        TEXT    NOT NULL DEFAULT '',
    cert_not_after  INTEGER NOT NULL, -- Unix milliseconds
    last_seen_at    INTEGER,
    created_at      INTEGER NOT NULL
) STRICT;

-- Which CA is on which remote server, with its last known state. The CA
-- server is authoritative; CAs of the local node are not listed here.
CREATE TABLE cas (
    id        TEXT    PRIMARY KEY,
    node_id   TEXT    NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    view      TEXT    NOT NULL -- JSON (CaView)
) STRICT;
CREATE INDEX cas_node_id ON cas(node_id);
