package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/fleet"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store/storetest"
)

// openTest returns a store on an empty test database.
// The tests need TEST_DATABASE_URL (make test-db sets it from .env).
func openTest(t *testing.T) *Postgres {
	t.Helper()
	p, err := Open(context.Background(), storetest.URL(t))
	if err != nil {
		t.Fatalf("open: %v (is the lab database running? make db-start)", err)
	}
	t.Cleanup(p.Close)
	return p
}

func event(agent, id string, sev events.Severity, typ events.Type, at time.Time) events.Event {
	return events.Event{ID: id, AgentID: agent, Type: typ, Severity: sev, Source: "test", OccurredAt: at, Summary: "s " + id[:4]}
}

func TestOpen_Errors(t *testing.T) {
	ctx := context.Background()
	_, err := Open(ctx, "postgres://lab:s3cret@%zz/db")
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("bad URL must fail without echoing the password, got %v", err)
	}
	if _, err := Open(ctx, "postgres://lab:x@127.0.0.1:1/db?connect_timeout=1"); err == nil {
		t.Fatal("unreachable database must fail")
	}
}

func TestOpen_MigrationsRunOnce(t *testing.T) {
	p := openTest(t)
	p2, err := Open(context.Background(), os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("second open must skip applied migrations: %v", err)
	}
	p2.Close()
	var n int
	if err := p.pool.QueryRow(context.Background(), `SELECT count(*) FROM schema_migrations`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("migrations recorded = %d, err %v", n, err)
	}
}

func TestRegisterAgent(t *testing.T) {
	p := openTest(t)
	ctx := context.Background()

	if rotated, err := p.RegisterAgent(ctx, "hp-01", "honeypot", []byte("hash-1"), false); err != nil || rotated {
		t.Fatalf("new agent: rotated=%v err=%v", rotated, err)
	}
	if _, err := p.RegisterAgent(ctx, "hp-01", "honeypot", []byte("hash-2"), false); !errors.Is(err, ErrAgentExists) {
		t.Fatalf("existing id without rotate: %v", err)
	}
	if id, err := p.AgentIDByToken(ctx, []byte("hash-1")); err != nil || id != "hp-01" {
		t.Fatalf("lookup: %q %v", id, err)
	}
	if rotated, err := p.RegisterAgent(ctx, "hp-01", "honeypot", []byte("hash-3"), true); err != nil || !rotated {
		t.Fatalf("rotate: rotated=%v err=%v", rotated, err)
	}
	if _, err := p.AgentIDByToken(ctx, []byte("hash-1")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old token must stop working, got %v", err)
	}
	if id, _ := p.AgentIDByToken(ctx, []byte("hash-3")); id != "hp-01" {
		t.Fatalf("new token lookup: %q", id)
	}
	if rotated, err := p.RegisterAgent(ctx, "hp-02", "honeypot", []byte("hash-4"), true); err != nil || rotated {
		t.Fatalf("admin creating a new agent: rotated=%v err=%v", rotated, err)
	}
	if _, err := p.RegisterAgent(ctx, "", "honeypot", []byte("h"), false); err == nil {
		t.Fatal("empty id must fail")
	}
	// Two agents may not share a token hash.
	if _, err := p.RegisterAgent(ctx, "hp-03", "honeypot", []byte("hash-4"), false); err == nil {
		t.Fatal("duplicate token hash must fail")
	}
}

func TestInsertEvents_Idempotent(t *testing.T) {
	p := openTest(t)
	ctx := context.Background()
	if _, err := p.RegisterAgent(ctx, "hp-01", "honeypot", []byte("h1"), false); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	a := event("hp-01", events.NewID(), events.SeverityHigh, events.TypeHoneypotCommand, now)
	a.Attributes = map[string]string{"indicator": "jndi_lookup"}
	b := event("hp-01", events.NewID(), events.SeverityLow, events.TypeFileCreated, now.Add(-time.Minute))

	if n, err := p.InsertEvents(ctx, "hp-01", []events.Event{a, b}); err != nil || n != 2 {
		t.Fatalf("first send: inserted %d err %v", n, err)
	}
	// The agent timed out and sends the same batch again, plus one new event.
	c := event("hp-01", events.NewID(), events.SeverityMedium, events.TypeHoneypotConnection, now.Add(-2*time.Minute))
	if n, err := p.InsertEvents(ctx, "hp-01", []events.Event{a, b, c}); err != nil || n != 1 {
		t.Fatalf("retry: inserted %d err %v, want 1", n, err)
	}

	agents, err := p.ListAgents(ctx)
	if err != nil || len(agents) != 1 || agents[0].EventCount != 3 || agents[0].LastSeenAt == nil || agents[0].LastSeenAt.Location() != time.UTC {
		t.Fatalf("agents: %+v err %v", agents, err)
	}

	got, err := p.ListEvents(ctx, EventFilter{Limit: 10})
	if err != nil || len(got) != 3 {
		t.Fatalf("list: %d err %v", len(got), err)
	}
	if got[0].ID != a.ID || got[2].ID != c.ID {
		t.Error("want newest first")
	}
	if got[0].Attributes["indicator"] != "jndi_lookup" || got[1].Attributes != nil {
		t.Errorf("attributes round trip: %+v / %+v", got[0].Attributes, got[1].Attributes)
	}
	if !got[0].OccurredAt.Equal(now) || got[0].ReceivedAt.IsZero() {
		t.Errorf("times: occurred %v received %v", got[0].OccurredAt, got[0].ReceivedAt)
	}
}

func TestInsertEvents_UnknownAgentFails(t *testing.T) {
	p := openTest(t)
	e := event("ghost", events.NewID(), events.SeverityLow, events.TypeFileCreated, time.Now())
	if _, err := p.InsertEvents(context.Background(), "ghost", []events.Event{e}); err == nil {
		t.Fatal("events for an unregistered agent must fail")
	}
	// A batch with only the last_seen update still works for a known agent.
	if _, err := p.RegisterAgent(context.Background(), "hp-01", "honeypot", []byte("h"), false); err != nil {
		t.Fatal(err)
	}
	if n, err := p.InsertEvents(context.Background(), "hp-01", nil); err != nil || n != 0 {
		t.Fatalf("empty batch: %d %v", n, err)
	}
}

func TestListEvents_Filters(t *testing.T) {
	p := openTest(t)
	ctx := context.Background()
	for _, id := range []string{"hp-01", "hp-02"} {
		if _, err := p.RegisterAgent(ctx, id, "honeypot", []byte(id), false); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	_, _ = p.InsertEvents(ctx, "hp-01", []events.Event{
		event("hp-01", events.NewID(), events.SeverityHigh, events.TypeHoneypotCommand, now),
		event("hp-01", events.NewID(), events.SeverityLow, events.TypeHoneypotConnection, now.Add(-2*time.Hour)),
	})
	_, _ = p.InsertEvents(ctx, "hp-02", []events.Event{
		event("hp-02", events.NewID(), events.SeverityMedium, events.TypeFileModified, now.Add(-time.Minute)),
	})

	cases := []struct {
		name string
		f    EventFilter
		want int
	}{
		{"all", EventFilter{Limit: 50}, 3},
		{"limit", EventFilter{Limit: 2}, 2},
		{"agent", EventFilter{AgentID: "hp-02", Limit: 50}, 1},
		{"type", EventFilter{Type: events.TypeHoneypotCommand, Limit: 50}, 1},
		{"min severity medium", EventFilter{MinSeverity: events.SeverityMedium, Limit: 50}, 2},
		{"since 1h", EventFilter{Since: now.Add(-time.Hour), Limit: 50}, 2},
		{"combined", EventFilter{AgentID: "hp-01", MinSeverity: events.SeverityHigh, Since: now.Add(-time.Hour), Limit: 50}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := p.ListEvents(ctx, tc.f)
			if err != nil || len(got) != tc.want {
				t.Fatalf("got %d err %v, want %d", len(got), err, tc.want)
			}
		})
	}
}

func TestClosedPool_ReturnsErrors(t *testing.T) {
	p := openTest(t)
	p.Close()
	ctx := context.Background()
	if _, err := p.RegisterAgent(ctx, "hp-01", "x", []byte("h"), false); err == nil {
		t.Error("register")
	}
	if _, err := p.RegisterAgent(ctx, "hp-01", "x", []byte("h"), true); err == nil {
		t.Error("rotate")
	}
	if _, err := p.AgentIDByToken(ctx, []byte("h")); err == nil || errors.Is(err, ErrNotFound) {
		t.Error("lookup must report the real error, not not-found")
	}
	if _, err := p.InsertEvents(ctx, "hp-01", nil); err == nil {
		t.Error("insert")
	}
	if _, err := p.ListEvents(ctx, EventFilter{Limit: 1}); err == nil {
		t.Error("list events")
	}
	if _, err := p.ListAgents(ctx); err == nil {
		t.Error("list agents")
	}
	if err := p.RecordHeartbeat(ctx, "hp-01", fleet.Heartbeat{}); err == nil || errors.Is(err, ErrNotFound) {
		t.Error("heartbeat")
	}
}

func TestRecordHeartbeat(t *testing.T) {
	p := openTest(t)
	ctx := context.Background()
	if _, err := p.RegisterAgent(ctx, "hp-01", "honeypot", []byte("h1"), false); err != nil {
		t.Fatal(err)
	}
	agents, _ := p.ListAgents(ctx)
	if agents[0].Heartbeat != nil || agents[0].LastHeartbeatAt != nil {
		t.Fatalf("no heartbeat yet: %+v", agents[0])
	}
	hb := fleet.Heartbeat{Version: "dev", UptimeSeconds: 5, IntervalSeconds: 30, BacklogBytes: 120,
		Components: map[string]string{"ssh": "ok", "fim": "scan failed: x"}}
	if err := p.RecordHeartbeat(ctx, "hp-01", hb); err != nil {
		t.Fatal(err)
	}
	hb.UptimeSeconds = 35
	if err := p.RecordHeartbeat(ctx, "hp-01", hb); err != nil {
		t.Fatal(err)
	}
	agents, err := p.ListAgents(ctx)
	a := agents[0]
	if err != nil || a.Heartbeat == nil || a.Heartbeat.UptimeSeconds != 35 || a.Heartbeat.Components["fim"] != "scan failed: x" ||
		a.LastHeartbeatAt == nil || a.LastHeartbeatAt.Location() != time.UTC || a.LastSeenAt == nil {
		t.Fatalf("%+v err %v", a, err)
	}
	if err := p.RecordHeartbeat(ctx, "ghost", hb); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown agent: %v", err)
	}
}

// A migration that fails leaves nothing half-applied and stops startup.
func TestOpen_FailedMigrationRollsBack(t *testing.T) {
	url := storetest.URL(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `CREATE TABLE agents (x int)`); err != nil { // clashes with 001
		t.Fatal(err)
	}
	_, err = Open(ctx, url)
	if err == nil || !strings.Contains(err.Error(), "001_agents_events.sql") {
		t.Fatalf("want migration error naming the file, got %v", err)
	}
	var exists bool
	_ = conn.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists)
	if exists {
		t.Fatal("the failed migration must roll back completely")
	}
}
