// Package store keeps agents and events in PostgreSQL.
//
// WHAT: the central database of the lab.
// WHY:  agents are many and short-lived; the record of what they saw must
//
//	survive them, be queryable, and contain each event exactly once.
//
// HOW:  every agent request ends in one transaction here. Events use
//
//	INSERT ... ON CONFLICT DO NOTHING on (agent_id, id), so a batch the
//	agent re-sends after a timeout is harmless.
package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/fleet"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrAgentExists  = errors.New("agent id already registered")
	errEmptyAgentID = errors.New("agent id required")
)

// Agent is a registered agent as an administrator sees it.
type Agent struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	RegisteredAt time.Time  `json:"registered_at"`
	RotatedAt    *time.Time `json:"rotated_at,omitempty"`
	LastSeenAt   *time.Time `json:"last_seen_at,omitempty"`
	EventCount   int64      `json:"event_count"`
	// Latest heartbeat; nil if the agent never sent one.
	LastHeartbeatAt *time.Time       `json:"last_heartbeat_at,omitempty"`
	Heartbeat       *fleet.Heartbeat `json:"heartbeat,omitempty"`
}

// StoredEvent is an event plus the time the API received it. The gap between
// occurred_at and received_at shows how long an agent was offline.
type StoredEvent struct {
	events.Event
	ReceivedAt time.Time `json:"received_at"`
}

// EventFilter selects events. Zero values mean "no filter".
type EventFilter struct {
	AgentID     string
	Type        events.Type
	MinSeverity events.Severity
	Since       time.Time
	Limit       int // caller must bound it; the store does not
}

// Postgres is the store backed by a connection pool.
type Postgres struct {
	pool *pgxpool.Pool
}

// Open connects, checks the connection and applies pending migrations.
func Open(ctx context.Context, url string) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		// pgx's error can echo the URL, which contains the password.
		return nil, errors.New("DATABASE_URL: cannot parse (check the format; value not shown)")
	}
	cfg.MaxConns = 10
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	p := &Postgres{pool: pool}
	if err := p.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect: %w", err)
	}
	if err := p.migrate(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return p, nil
}

func (p *Postgres) Close()                         { p.pool.Close() }
func (p *Postgres) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

//go:embed migrations/*.sql
var migrationFiles embed.FS

// migrate applies migrations/*.sql in name order, each once. An advisory lock
// makes two API instances starting together take turns instead of racing.
func (p *Postgres) migrate(ctx context.Context) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7426373)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
			name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
			return err
		}
		names, err := fs.Glob(migrationFiles, "migrations/*.sql")
		if err != nil {
			return err
		}
		sort.Strings(names)
		for _, name := range names {
			tag, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1) ON CONFLICT DO NOTHING`, name)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue // already applied
			}
			sql, err := migrationFiles.ReadFile(name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		return nil
	})
}

// RegisterAgent stores a new agent with the hash of its token.
// With allowRotate=false an existing id returns ErrAgentExists.
// With allowRotate=true an existing id gets the new token (the old one stops
// working at once) and rotated=true is returned.
func (p *Postgres) RegisterAgent(ctx context.Context, id, kind string, tokenHash []byte, allowRotate bool) (rotated bool, err error) {
	if id == "" {
		return false, errEmptyAgentID
	}
	if !allowRotate {
		tag, err := p.pool.Exec(ctx, `INSERT INTO agents (id, kind, token_sha256) VALUES ($1, $2, $3)
			ON CONFLICT (id) DO NOTHING`, id, kind, tokenHash)
		if err != nil {
			return false, err
		}
		if tag.RowsAffected() == 0 {
			return false, ErrAgentExists
		}
		return false, nil
	}
	err = p.pool.QueryRow(ctx, `INSERT INTO agents (id, kind, token_sha256) VALUES ($1, $2, $3)
		ON CONFLICT (id) DO UPDATE SET kind = EXCLUDED.kind, token_sha256 = EXCLUDED.token_sha256, rotated_at = now()
		RETURNING rotated_at IS NOT NULL`, id, kind, tokenHash).Scan(&rotated)
	return rotated, err
}

// AgentIDByToken returns the agent that owns the token hash, or ErrNotFound.
func (p *Postgres) AgentIDByToken(ctx context.Context, tokenHash []byte) (string, error) {
	var id string
	err := p.pool.QueryRow(ctx, `SELECT id FROM agents WHERE token_sha256 = $1`, tokenHash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// InsertEvents stores events for one agent in one transaction and returns
// how many were new. Already-stored IDs are skipped, not errors.
// Callers must have validated the events and checked they belong to agentID.
func (p *Postgres) InsertEvents(ctx context.Context, agentID string, evs []events.Event) (inserted int, err error) {
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		inserted = 0
		batch := &pgx.Batch{}
		for _, e := range evs {
			attrs, err := json.Marshal(nonNil(e.Attributes))
			if err != nil {
				return err
			}
			batch.Queue(`INSERT INTO events (agent_id, id, type, severity, severity_rank, source, occurred_at, summary, attributes)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (agent_id, id) DO NOTHING`,
				agentID, e.ID, string(e.Type), string(e.Severity), e.Severity.Rank(), e.Source, e.OccurredAt, e.Summary, attrs)
		}
		batch.Queue(`UPDATE agents SET last_seen_at = now() WHERE id = $1`, agentID)
		results := tx.SendBatch(ctx, batch)
		for range evs {
			tag, err := results.Exec()
			if err != nil {
				results.Close()
				return err
			}
			inserted += int(tag.RowsAffected())
		}
		if _, err := results.Exec(); err != nil {
			results.Close()
			return err
		}
		return results.Close()
	})
	return inserted, err
}

// ListEvents returns matching events, newest first.
func (p *Postgres) ListEvents(ctx context.Context, f EventFilter) ([]StoredEvent, error) {
	var where []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if f.AgentID != "" {
		add("agent_id = $%d", f.AgentID)
	}
	if f.Type != "" {
		add("type = $%d", string(f.Type))
	}
	if f.MinSeverity != "" {
		add("severity_rank >= $%d", f.MinSeverity.Rank())
	}
	if !f.Since.IsZero() {
		add("occurred_at >= $%d", f.Since)
	}
	q := `SELECT agent_id, id::text, type, severity, source, occurred_at, summary, attributes, received_at FROM events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, f.Limit)
	q += fmt.Sprintf(" ORDER BY occurred_at DESC, id LIMIT $%d", len(args))

	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	out := []StoredEvent{}
	for rows.Next() {
		var e StoredEvent
		var typ, sev string
		if err := rows.Scan(&e.AgentID, &e.ID, &typ, &sev, &e.Source, &e.OccurredAt, &e.Summary, &e.Attributes, &e.ReceivedAt); err != nil {
			rows.Close()
			return nil, err
		}
		e.Type, e.Severity = events.Type(typ), events.Severity(sev)
		e.OccurredAt, e.ReceivedAt = e.OccurredAt.UTC(), e.ReceivedAt.UTC()
		if len(e.Attributes) == 0 {
			e.Attributes = nil
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecordHeartbeat stores an agent's latest heartbeat, replacing the previous one.
func (p *Postgres) RecordHeartbeat(ctx context.Context, agentID string, hb fleet.Heartbeat) error {
	tag, err := p.pool.Exec(ctx, `UPDATE agents SET last_heartbeat_at = now(), last_seen_at = now(), heartbeat = $2 WHERE id = $1`, agentID, hb)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// ListAgents returns every agent with its stored event count, by id.
func (p *Postgres) ListAgents(ctx context.Context) ([]Agent, error) {
	rows, err := p.pool.Query(ctx, `SELECT a.id, a.kind, a.registered_at, a.rotated_at, a.last_seen_at,
			(SELECT count(*) FROM events e WHERE e.agent_id = a.id), a.last_heartbeat_at, a.heartbeat
		FROM agents a ORDER BY a.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Agent, error) {
		var a Agent
		err := r.Scan(&a.ID, &a.Kind, &a.RegisteredAt, &a.RotatedAt, &a.LastSeenAt, &a.EventCount, &a.LastHeartbeatAt, &a.Heartbeat)
		a.RegisteredAt, a.RotatedAt, a.LastSeenAt = a.RegisteredAt.UTC(), utc(a.RotatedAt), utc(a.LastSeenAt)
		a.LastHeartbeatAt = utc(a.LastHeartbeatAt)
		return a, err
	})
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
