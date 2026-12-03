-- Run once as the database owner after migrations. The control plane
-- connects as agents_app: it can read and write its working tables but can
-- only INSERT into audit, never UPDATE or DELETE it.
CREATE ROLE agents_app LOGIN;  -- set the password out of band
GRANT SELECT, INSERT, UPDATE ON agents, approvals TO agents_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON spawn_attempts TO agents_app;
GRANT USAGE ON SEQUENCE spawn_attempts_id_seq TO agents_app;
GRANT USAGE ON SEQUENCE approvals_id_seq TO agents_app;
GRANT SELECT, INSERT ON audit TO agents_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit FROM agents_app;
