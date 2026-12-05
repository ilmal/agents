-- Run as the database owner after `agents-control migrate`. The control plane
-- connects as agents_app: it can read and write its working tables but can
-- only INSERT into audit, never UPDATE or DELETE it.
-- The owner must also CREATE the schema (do not let sqlx do it as agents_app,
-- or the app would own the tables and lose the INSERT-only property on audit).
CREATE ROLE agents_app LOGIN;  -- set the password out of band
GRANT USAGE ON SCHEMA public TO agents_app;
GRANT SELECT, INSERT, UPDATE ON agents, approvals TO agents_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON spawn_attempts TO agents_app;
GRANT USAGE ON SEQUENCE spawn_attempts_id_seq TO agents_app;
GRANT USAGE ON SEQUENCE approvals_id_seq TO agents_app;
GRANT SELECT, INSERT ON audit TO agents_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit FROM agents_app;
GRANT SELECT ON _sqlx_migrations TO agents_app;
-- Gateway (migration 0002): tool calls are append-only like audit.
GRANT SELECT, INSERT ON tool_calls TO agents_app;
GRANT USAGE ON SEQUENCE tool_calls_id_seq TO agents_app;
GRANT SELECT, INSERT, UPDATE ON llm_usage TO agents_app;
GRANT SELECT, INSERT ON messages TO agents_app;
GRANT USAGE ON SEQUENCE messages_seq_seq TO agents_app;
