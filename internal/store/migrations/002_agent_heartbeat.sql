-- Heartbeats: the latest one per agent is enough to compute its status.
-- History is not kept; the events table is the record of what happened.
ALTER TABLE agents
    ADD COLUMN last_heartbeat_at timestamptz,
    ADD COLUMN heartbeat         jsonb;
