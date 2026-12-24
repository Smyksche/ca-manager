-- “User” role: own SSH access only. SQLite cannot change a CHECK, hence a
-- new column.
ALTER TABLE users ADD COLUMN new_role TEXT NOT NULL DEFAULT 'user' CHECK (new_role IN ('admin', 'viewer', 'user'));
UPDATE users SET new_role = role;
ALTER TABLE users DROP COLUMN role;
ALTER TABLE users RENAME COLUMN new_role TO role;

-- Verified claims of the ID token (JSON); empty for sign-ins without OIDC.
ALTER TABLE sessions ADD COLUMN claims TEXT NOT NULL DEFAULT '';
