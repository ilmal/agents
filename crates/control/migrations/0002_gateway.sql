-- Tool gateway: results, tool calls, model-token budgets, stall alerts.
-- Applied by the database owner (agents-control migrate), never by the app role.

ALTER TABLE agents
    ADD COLUMN result           jsonb,
    ADD COLUMN finished_at      timestamptz,
    ADD COLUMN stall_alerted_at timestamptz;

-- A parked tool call is usable once, after approval, with the exact
-- arguments that were approved.
ALTER TABLE approvals ADD COLUMN consumed_at timestamptz;

-- Every tool call the gateway saw, allowed or not. The semantic guard reads
-- an agent's recent calls to spot escalation split across harmless steps.
CREATE TABLE tool_calls (
    id          bigserial   PRIMARY KEY,
    agent_id    text        NOT NULL REFERENCES agents(id),
    at          timestamptz NOT NULL DEFAULT now(),
    tool        text        NOT NULL,
    args        jsonb       NOT NULL,
    outcome     text        NOT NULL,
    approval_id bigint      REFERENCES approvals(id)
);
CREATE INDEX tool_calls_agent_at ON tool_calls (agent_id, id);

-- Model tokens per agent. `tokens` includes reservations for calls in
-- flight, so parallel calls can't overshoot the budget.
CREATE TABLE llm_usage (
    agent_id   text        PRIMARY KEY REFERENCES agents(id),
    calls      bigint      NOT NULL DEFAULT 0,
    tokens     bigint      NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL DEFAULT now()
);
