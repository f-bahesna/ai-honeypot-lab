package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

func TestIncidents_Lifecycle(t *testing.T) {
	p := openTest(t)
	ctx := context.Background()
	t0 := time.Now().Add(-time.Hour).Truncate(time.Microsecond).UTC()
	const id = "canary_used-0123456789ab"
	at := func(d time.Duration, n int) []Incident {
		return []Incident{{ID: id, Rule: "canary_used", Severity: events.SeverityCritical, Title: "stolen", FirstSeen: t0, LastSeen: t0.Add(d), EventCount: n}}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pending := func() int {
		t.Helper()
		l, err := p.PendingAlerts(ctx, t0, 10)
		must(err)
		return len(l)
	}
	one := func() Incident {
		t.Helper()
		l, err := p.ListIncidents(ctx, "", 10)
		must(err)
		if len(l) != 1 {
			t.Fatalf("incidents %+v", l)
		}
		return l[0]
	}

	must(p.UpsertIncidents(ctx, nil))
	must(p.UpsertIncidents(ctx, at(0, 2)))
	must(p.UpsertIncidents(ctx, []Incident{{ID: "honeypot_attacker-0123456789ab", Rule: "honeypot_attacker", Severity: events.SeverityHigh, Title: "x", FirstSeen: t0, LastSeen: t0, EventCount: 3}}))
	if n := pending(); n != 1 {
		t.Fatalf("only the critical one is due: %d", n)
	}
	if l, _ := p.PendingAlerts(ctx, t0.Add(time.Second), 10); len(l) != 0 {
		t.Error("incidents older than the window are not announced")
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM incidents WHERE rule = 'honeypot_attacker'`)
	must(err)
	must(p.MarkNotified(ctx, id))
	must(p.UpsertIncidents(ctx, at(time.Minute, 3)))
	if i := one(); pending() != 0 || i.EventCount != 3 || !i.LastSeen.Equal(t0.Add(time.Minute)) || i.NotifiedAt == nil {
		t.Errorf("more events of an open incident must not repeat the alert: %+v", i)
	}

	got, err := p.SetIncidentStatus(ctx, id, IncidentResolved, "my own test")
	must(err)
	if got.Status != IncidentResolved || got.ResolvedAt == nil || got.ResolutionNote != "my own test" {
		t.Errorf("resolved %+v", got)
	}
	again, err := p.SetIncidentStatus(ctx, id, IncidentResolved, "second click")
	must(err)
	if again.ResolutionNote != "my own test" || !again.ResolvedAt.Equal(*got.ResolvedAt) {
		t.Errorf("a repeated resolve must change nothing: %+v", again)
	}
	if m, err := p.ResolvedIncidents(ctx, []string{id, "other"}); err != nil || len(m) != 1 || !m[id].Equal(t0.Add(time.Minute)) {
		t.Errorf("resolved %v %v", m, err)
	}

	// The rules find the same old events again: stays resolved.
	must(p.UpsertIncidents(ctx, at(time.Minute, 3)))
	if l, _ := p.ListIncidents(ctx, IncidentOpen, 10); len(l) != 0 || one().ReopenCount != 0 {
		t.Errorf("reopened without a new event: %+v", l)
	}
	// A newer event: open again, with a new alert.
	must(p.UpsertIncidents(ctx, at(2*time.Minute, 4)))
	if i := one(); i.Status != IncidentOpen || i.ReopenCount != 1 || i.ResolvedAt != nil || pending() != 1 {
		t.Errorf("reopened %+v pending %d", i, pending())
	}

	_, err = p.SetIncidentStatus(ctx, id, IncidentResolved, "")
	must(err)
	if back, err := p.SetIncidentStatus(ctx, id, IncidentOpen, ""); err != nil || back.Status != IncidentOpen || back.ResolvedAt != nil {
		t.Errorf("reopen by hand %+v %v", back, err)
	}
	if _, err := p.SetIncidentStatus(ctx, "nope", IncidentResolved, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: %v", err)
	}
}

func TestIncidents_DatabaseErrors(t *testing.T) {
	p := openTest(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e1 := p.ListIncidents(ctx, "", 1)
	_, e2 := p.SetIncidentStatus(ctx, "x", IncidentOpen, "")
	_, e3 := p.ResolvedIncidents(ctx, []string{"x"})
	_, e4 := p.PendingAlerts(ctx, time.Now(), 1)
	for i, err := range []error{e1, e2, e3, e4, p.MarkNotified(ctx, "x"), p.UpsertIncidents(ctx, []Incident{{ID: "x"}})} {
		if err == nil {
			t.Errorf("call %d: want error", i+1)
		}
	}
}
