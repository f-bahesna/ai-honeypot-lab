-- Agents: one row per registered agent. Only a SHA-256 of the token is kept,
-- so a database dump does not hand out working agent credentials.
CREATE TABLE agents (
    id            text        PRIMARY KEY,
    kind          text        NOT NULL,
    token_sha256  bytea       NOT NULL UNIQUE,
    registered_at timestamptz NOT NULL DEFAULT now(),
    rotated_at    timestamptz,
    last_seen_at  timestamptz
);

-- Events: the primary key (agent_id, id) is the idempotency key. A retried
-- batch hits ON CONFLICT DO NOTHING, so each event is stored exactly once.
-- Scoping it per agent means one agent cannot "pre-claim" another agent's IDs.
CREATE TABLE events (
    agent_id      text        NOT NULL REFERENCES agents (id),
    id            uuid        NOT NULL,
    type          text        NOT NULL,
    severity      text        NOT NULL,
    severity_rank smallint    NOT NULL,
    source        text        NOT NULL,
    occurred_at   timestamptz NOT NULL,
    received_at   timestamptz NOT NULL DEFAULT now(),
    summary       text        NOT NULL,
    attributes    jsonb       NOT NULL DEFAULT '{}',
    PRIMARY KEY (agent_id, id)
);

CREATE INDEX events_occurred_at_idx ON events (occurred_at DESC);
CREATE INDEX events_severity_occurred_at_idx ON events (severity_rank, occurred_at DESC);
