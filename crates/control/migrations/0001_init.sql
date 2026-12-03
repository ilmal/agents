-- Agents the control plane has accepted (running, parked, or finished).
-- Denied spawns never get a row here; they live in the audit log.
CREATE TABLE agents (
    id               text PRIMARY KEY,
    template_id      text        NOT NULL,
    template_version integer     NOT NULL,
    tier             text        NOT NULL,
    caller           text        NOT NULL,
    status           text        NOT NULL CHECK (status IN ('parked','starting','running','done','failed','killed','denied')),
    request          jsonb       NOT NULL,
    granted          text[]      NOT NULL DEFAULT '{}',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    last_heartbeat   timestamptz
);
CREATE INDEX agents_caller_status ON agents (caller, status);

-- Every spawn attempt, allowed or not: rate limits, and the recent window
-- the semantic guard reads to spot escalation spread over several requests.
CREATE TABLE spawn_attempts (
    id      bigserial   PRIMARY KEY,
    caller  text        NOT NULL,
    at      timestamptz NOT NULL DEFAULT now(),
    request jsonb       NOT NULL,
    outcome text
);
CREATE INDEX spawn_attempts_caller_at ON spawn_attempts (caller, at);

-- Items waiting for a person: parked spawns and parked tool calls.
CREATE TABLE approvals (
    id          bigserial PRIMARY KEY,
    agent_id    text        NOT NULL REFERENCES agents(id),
    kind        text        NOT NULL CHECK (kind IN ('spawn','tool')),
    tool        text,
    args        jsonb       NOT NULL DEFAULT '{}',
    level       text        NOT NULL,
    reason      text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    decided_at  timestamptz,
    decision    text CHECK (decision IN ('approved','denied')),
    decided_by  text
);
CREATE INDEX approvals_open ON approvals (decided_at) WHERE decided_at IS NULL;

-- Hash-chained audit log. Writers get INSERT only (see deploy/roles.sql).
CREATE TABLE audit (
    seq    bigint      PRIMARY KEY,
    at     text        NOT NULL,
    source text        NOT NULL,
    agent  text,
    event  text        NOT NULL,
    detail text        NOT NULL,  -- exact JSON text the hash was computed over (jsonb would renormalize it)
    prev   text        NOT NULL,
    hash   text        NOT NULL UNIQUE
);
