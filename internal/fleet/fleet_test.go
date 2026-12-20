package fleet

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func ago(d time.Duration) *time.Time { t := now.Add(-d); return &t }

func good() Heartbeat {
	return Heartbeat{Version: "dev", UptimeSeconds: 60, IntervalSeconds: 30, BacklogBytes: 0,
		Components: map[string]string{"ssh": "ok", "http": "ok"}}
}

func TestValidate(t *testing.T) {
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	many := map[string]string{}
	for i := 0; i < MaxComponents+1; i++ {
		many["c"+strings.Repeat("x", i%5)+string(rune('a'+i))] = "ok"
	}
	cases := map[string]func(h *Heartbeat){
		"negative uptime":  func(h *Heartbeat) { h.UptimeSeconds = -1 },
		"negative backlog": func(h *Heartbeat) { h.BacklogBytes = -1 },
		"interval too low": func(h *Heartbeat) { h.IntervalSeconds = 1 },
		"interval too big": func(h *Heartbeat) { h.IntervalSeconds = 7200 },
		"bad name":         func(h *Heartbeat) { h.Components["SSH Server"] = "ok" },
		"empty status":     func(h *Heartbeat) { h.Components["fim"] = "" },
		"too many":         func(h *Heartbeat) { h.Components = many },
	}
	for name, mutate := range cases {
		h := good()
		mutate(&h)
		if h.Validate() == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestNormalize(t *testing.T) {
	h := good()
	h.Version = "v1\x1b[31m" + strings.Repeat("x", 50)
	h.Components["fim"] = "scan failed\n" + strings.Repeat("y", 500)
	h.Normalize()
	if strings.ContainsAny(h.Version, "\x1b\n") || len(h.Version) > 32 || len(h.Components["fim"]) > MaxComponentText || strings.Contains(h.Components["fim"], "\n") {
		t.Fatalf("%+v", h)
	}
}

func TestAssess(t *testing.T) {
	hb := good()
	cases := []struct {
		name, status, reason string
		last                 *time.Time
		hb                   *Heartbeat
		seen                 *time.Time
	}{
		{"never", StatusUnknown, "never sent a heartbeat", nil, nil, nil},
		{"never but events", StatusUnknown, "last events 2m0s ago", nil, nil, ago(2 * time.Minute)},
		{"on time", StatusOnline, "last heartbeat 12s ago", ago(12 * time.Second), &hb, nil},
		{"2 missed is still online", StatusOnline, "last heartbeat 1m30s ago", ago(90 * time.Second), &hb, nil},
		{"3 missed", StatusOffline, "no heartbeat for 1m31s (expected every 30s)", ago(91 * time.Second), &hb, nil},
	}
	for _, c := range cases {
		got := Assess(c.last, c.hb, c.seen, now)
		if got.Status != c.status || !strings.Contains(got.Reason, c.reason) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	bad := good()
	bad.Components["fim"] = "scan failed: permission denied"
	bad.Components["shipper"] = "error: connection refused"
	got := Assess(ago(time.Second), &bad, nil, now)
	if got.Status != StatusDegraded || got.Reason != "fim: scan failed: permission denied; shipper: error: connection refused" {
		t.Errorf("degraded: %+v", got)
	}
	// Offline wins over degraded: an old problem report says nothing about now.
	if got := Assess(ago(time.Hour), &bad, nil, now); got.Status != StatusOffline {
		t.Errorf("offline: %+v", got)
	}
}

func TestAgo(t *testing.T) {
	if Ago(now, now.Add(time.Second)) != "just now" || Ago(now, now.Add(-1500*time.Millisecond)) != "2s ago" {
		t.Fatal(Ago(now, now.Add(-1500*time.Millisecond)))
	}
}
