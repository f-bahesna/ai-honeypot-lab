-- Incidents: the lasting record of what the rules found. The rules recompute
-- incidents from events every time; this table remembers what a person decided
-- (resolved or not) and whether an alert was sent.
-- last_seen is the newest event behind the incident. A resolved incident opens
-- again only when a newer event arrives.
CREATE TABLE incidents (
    id              text        PRIMARY KEY,
    rule            text        NOT NULL,
    severity        text        NOT NULL,
    title           text        NOT NULL,
    status          text        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    first_seen      timestamptz NOT NULL,
    last_seen       timestamptz NOT NULL,
    event_count     integer     NOT NULL,
    opened_at       timestamptz NOT NULL DEFAULT now(),
    resolved_at     timestamptz,
    resolution_note text        NOT NULL DEFAULT '',
    reopen_count    integer     NOT NULL DEFAULT 0,
    notified_at     timestamptz
);

CREATE INDEX incidents_status_last_seen_idx ON incidents (status, last_seen DESC);
