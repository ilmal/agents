-- The transcript: everything the gateway saw for an agent, in order.
--   llm_in      messages the agent sent to the model (only those not seen before;
--               a request that rewrites earlier history is stored whole, rewrite=true)
--   llm_out     the model's replies
--   tool_call   a tool call and the gateway's decision
--   tool_result what an executed tool returned
--   answer      an interactive agent's answer for one turn
--   result      the final result
--   operator    a follow-up from a person; end: a person asked the session to finish
-- `role` on llm_in rows is what the agent claimed; only `kind` is set by the gateway.
CREATE TABLE messages (
    seq      bigserial   PRIMARY KEY,
    agent_id text        NOT NULL REFERENCES agents(id),
    at       timestamptz NOT NULL DEFAULT now(),
    role     text        NOT NULL,
    kind     text        NOT NULL,
    content  jsonb       NOT NULL
);
CREATE INDEX messages_agent_seq ON messages (agent_id, seq);

-- How much of the agent's model history is already stored, to store only what's new.
ALTER TABLE llm_usage
    ADD COLUMN msg_count integer NOT NULL DEFAULT 0,
    ADD COLUMN msg_hash  text    NOT NULL DEFAULT '';
