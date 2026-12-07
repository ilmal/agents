-- Run as the database owner after `agents-control migrate`. The control plane
-- connects as agents_app: it can read and write its working tables but can
-- only INSERT into audit, never UPDATE or DELETE it.
-- The owner must also CREATE the schema (do not let sqlx do it as agents_app,
-- or the app would own the tables and lose the INSERT-only property on audit).
CREATE ROLE agents_app LOGIN;  -- 'already exists' on a re-run is harmless, and the grants below are idempotent
GRANT USAGE ON SCHEMA public TO agents_app;
-- A table the app creates is a table the app owns, and an owned table can be
-- altered; this file runs as the owner, so the revoke belongs here.
REVOKE CREATE ON SCHEMA public FROM agents_app;
GRANT SELECT, INSERT, UPDATE ON agents, approvals TO agents_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON spawn_attempts TO agents_app;
-- SELECT as well as USAGE: pg_dump reads last_value, and a backup that
-- cannot dump the schema is not a backup.
GRANT SELECT, USAGE ON SEQUENCE spawn_attempts_id_seq TO agents_app;
GRANT SELECT, USAGE ON SEQUENCE approvals_id_seq TO agents_app;
GRANT SELECT, INSERT ON audit TO agents_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit FROM agents_app;
GRANT SELECT ON _sqlx_migrations TO agents_app;
-- Gateway (migration 0002): tool calls are append-only like audit.
GRANT SELECT, INSERT ON tool_calls TO agents_app;
GRANT SELECT, USAGE ON SEQUENCE tool_calls_id_seq TO agents_app;
GRANT SELECT, INSERT, UPDATE ON llm_usage TO agents_app;
GRANT SELECT, INSERT ON messages TO agents_app;
GRANT SELECT, USAGE ON SEQUENCE messages_seq_seq TO agents_app;

-- The offsite backup. It needs to read everything and write nothing, so it
-- gets its own role rather than borrowing the app's write grants: a cron job
-- that ships a dump to another host is the last place to hold UPDATE rights.
CREATE ROLE agents_backup LOGIN;  -- set the password out of band
GRANT USAGE ON SCHEMA public TO agents_backup;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO agents_backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO agents_backup;
-- Tables created later (a future migration) would otherwise be invisible.
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO agents_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON SEQUENCES TO agents_backup;
