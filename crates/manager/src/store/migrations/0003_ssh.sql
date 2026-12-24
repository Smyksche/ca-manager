-- Public SSH files (CA keys, revocation list) of remote CAs, so that servers
-- can fetch them even when the CA server is down.
ALTER TABLE cas ADD COLUMN ssh_files TEXT; -- JSON (SshFiles)
