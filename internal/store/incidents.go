package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

// IncidentStatus is where a person stands with an incident.
type IncidentStatus string

const (
	IncidentOpen     IncidentStatus = "open"
	IncidentResolved IncidentStatus = "resolved"
)

// Incident is the stored record of an incident the rules found.
type Incident struct {
	ID             string          `json:"id"`
	Rule           string          `json:"rule"`
	Severity       events.Severity `json:"severity"`
	Title          string          `json:"title"`
	Status         IncidentStatus  `json:"status"`
	FirstSeen      time.Time       `json:"first_seen"`
	LastSeen       time.Time       `json:"last_seen"`
	EventCount     int             `json:"event_count"`
	OpenedAt       time.Time       `json:"opened_at"`
	ResolvedAt     *time.Time      `json:"resolved_at,omitempty"`
	ResolutionNote string          `json:"resolution_note,omitempty"`
	ReopenCount    int             `json:"reopen_count"`
	NotifiedAt     *time.Time      `json:"notified_at,omitempty"`
}

const incidentColumns = `id, rule, severity, title, status, first_seen, last_seen, event_count,
	opened_at, resolved_at, resolution_note, reopen_count, notified_at`

func scanIncident(r pgx.CollectableRow) (Incident, error) {
	var i Incident
	err := r.Scan(&i.ID, &i.Rule, &i.Severity, &i.Title, &i.Status, &i.FirstSeen, &i.LastSeen, &i.EventCount,
		&i.OpenedAt, &i.ResolvedAt, &i.ResolutionNote, &i.ReopenCount, &i.NotifiedAt)
	i.FirstSeen, i.LastSeen, i.OpenedAt = i.FirstSeen.UTC(), i.LastSeen.UTC(), i.OpenedAt.UTC()
	i.ResolvedAt, i.NotifiedAt = utc(i.ResolvedAt), utc(i.NotifiedAt)
	return i, err
}

// UpsertIncidents records what the rules found just now. Only the fields a
// rule sets are read from incs. A resolved incident with a newer event opens
// again and is due for a new alert.
func (p *Postgres) UpsertIncidents(ctx context.Context, incs []Incident) error {
	if len(incs) == 0 {
		return nil
	}
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		batch := &pgx.Batch{}
		for _, i := range incs {
			batch.Queue(`INSERT INTO incidents AS cur (id, rule, severity, title, first_seen, last_seen, event_count)
				VALUES ($1, $2, $3, $4, $5, $6, $7)
				ON CONFLICT (id) DO UPDATE SET
					severity = EXCLUDED.severity, title = EXCLUDED.title, event_count = EXCLUDED.event_count,
					first_seen = LEAST(cur.first_seen, EXCLUDED.first_seen),
					last_seen = GREATEST(cur.last_seen, EXCLUDED.last_seen),
					status = CASE WHEN cur.status = 'resolved' AND EXCLUDED.last_seen > cur.last_seen THEN 'open' ELSE cur.status END,
					reopen_count = cur.reopen_count + CASE WHEN cur.status = 'resolved' AND EXCLUDED.last_seen > cur.last_seen THEN 1 ELSE 0 END,
					resolved_at = CASE WHEN EXCLUDED.last_seen > cur.last_seen THEN NULL ELSE cur.resolved_at END,
					notified_at = CASE WHEN cur.status = 'resolved' AND EXCLUDED.last_seen > cur.last_seen THEN NULL ELSE cur.notified_at END`,
				i.ID, i.Rule, string(i.Severity), i.Title, i.FirstSeen, i.LastSeen, i.EventCount)
		}
		return tx.SendBatch(ctx, batch).Close()
	})
}

// ListIncidents returns incidents, most recent activity first. An empty
// status means all. The caller must bound limit.
func (p *Postgres) ListIncidents(ctx context.Context, status IncidentStatus, limit int) ([]Incident, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+incidentColumns+` FROM incidents
		WHERE $1 = '' OR status = $1 ORDER BY last_seen DESC, id LIMIT $2`, string(status), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanIncident)
}

// SetIncidentStatus resolves or reopens an incident and returns it, or
// ErrNotFound. Setting the status it already has changes nothing, so a
// repeated request is harmless and keeps the first note and time.
func (p *Postgres) SetIncidentStatus(ctx context.Context, id string, status IncidentStatus, note string) (Incident, error) {
	if _, err := p.pool.Exec(ctx, `UPDATE incidents SET status = $2, resolution_note = $3,
			resolved_at = CASE WHEN $2 = 'resolved' THEN now() END
		WHERE id = $1 AND status <> $2`, id, string(status), note); err != nil {
		return Incident{}, err
	}
	rows, err := p.pool.Query(ctx, `SELECT `+incidentColumns+` FROM incidents WHERE id = $1`, id)
	if err != nil {
		return Incident{}, err
	}
	inc, err := pgx.CollectExactlyOneRow(rows, scanIncident)
	if errors.Is(err, pgx.ErrNoRows) {
		return Incident{}, ErrNotFound
	}
	return inc, err
}

// ResolvedIncidents tells which of ids are resolved, with the time of the
// newest event each one had then.
func (p *Postgres) ResolvedIncidents(ctx context.Context, ids []string) (map[string]time.Time, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, last_seen FROM incidents WHERE status = 'resolved' AND id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	var id string
	var last time.Time
	_, err = pgx.ForEachRow(rows, []any{&id, &last}, func() error {
		out[id] = last.UTC()
		return nil
	})
	return out, err
}

// PendingAlerts returns open critical incidents active since the given time
// that nobody was told about yet, oldest first.
func (p *Postgres) PendingAlerts(ctx context.Context, since time.Time, limit int) ([]Incident, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+incidentColumns+` FROM incidents
		WHERE status = 'open' AND severity = 'critical' AND notified_at IS NULL AND last_seen >= $1
		ORDER BY last_seen, id LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanIncident)
}

// MarkNotified records that the alert for an incident was delivered.
func (p *Postgres) MarkNotified(ctx context.Context, id string) error {
	_, err := p.pool.Exec(ctx, `UPDATE incidents SET notified_at = now() WHERE id = $1`, id)
	return err
}
