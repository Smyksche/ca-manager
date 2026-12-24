-- Running or interrupted moves. source and target: 'local' or the ID of a CA server.
-- phase: 'copy' (both copies locked, can be canceled), 'activate' (activation on the target
-- triggered, outcome possibly unknown), 'cleanup' (moved, original still to be deleted).
CREATE TABLE ca_moves (
    ca_id      TEXT PRIMARY KEY,
    move_id    TEXT NOT NULL,
    source     TEXT NOT NULL,
    target     TEXT NOT NULL,
    port       INTEGER NOT NULL,
    dns_names  TEXT NOT NULL, -- JSON
    phase      TEXT NOT NULL,
    start      INTEGER NOT NULL,
    error      TEXT NOT NULL,
    started_by TEXT NOT NULL,
    started_at INTEGER NOT NULL
);
