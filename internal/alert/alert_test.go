package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

var now = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

// fakeStore keeps incidents in memory. fail names the call that returns an error.
type fakeStore struct {
	mu       sync.Mutex
	evs      []store.StoredEvent
	filter   store.EventFilter
	incs     map[string]store.Incident
	notified map[string]bool
	fail     string
	rounds   int
}

func (f *fakeStore) err(call string) error {
	if f.fail == call {
		return errors.New(call + " broke")
	}
	return nil
}

func (f *fakeStore) ListEvents(_ context.Context, flt store.EventFilter) ([]store.StoredEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.filter = flt
	f.rounds++
	return f.evs, f.err("list")
}

func (f *fakeStore) UpsertIncidents(_ context.Context, incs []store.Incident) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, i := range incs {
		f.incs[i.ID] = i
	}
	return f.err("upsert")
}

func (f *fakeStore) PendingAlerts(context.Context, time.Time, int) ([]store.Incident, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.Incident
	for id, i := range f.incs {
		if i.Severity == events.SeverityCritical && !f.notified[id] {
			out = append(out, i)
		}
	}
	return out, f.err("pending")
}

func (f *fakeStore) MarkNotified(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notified[id] = true
	return f.err("mark")
}

// newStore holds one file tamper (high) and one critical CVE on a target
// whose name tries to ping everyone in a chat.
func newStore() *fakeStore {
	ev := func(typ events.Type, sev events.Severity, attrs map[string]string) store.StoredEvent {
		return store.StoredEvent{Event: events.Event{ID: events.NewID(), AgentID: "hp-01", Type: typ, Severity: sev, OccurredAt: now, Attributes: attrs}}
	}
	return &fakeStore{incs: map[string]store.Incident{}, notified: map[string]bool{}, evs: []store.StoredEvent{
		ev(events.TypeFileCreated, events.SeverityHigh, map[string]string{"path": "shell.php"}),
		ev(events.TypeProbeFinding, events.SeverityCritical, map[string]string{"target": "<!channel>", "cve": "CVE-2021-41773"}),
	}}
}

func monitor(s Store, url string) (*Monitor, *bytes.Buffer) {
	var log bytes.Buffer
	return &Monitor{Store: s, WebhookURL: url, Interval: 5 * time.Millisecond, Now: func() time.Time { return now },
		Log: slog.New(slog.NewTextHandler(&log, nil))}, &log
}

func TestRound_AlertsOncePerCriticalIncident(t *testing.T) {
	var bodies []string
	status := http.StatusInternalServerError
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request %s %v", r.Method, r.Header)
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	s := newStore()
	m, _ := monitor(s, srv.URL)

	if err := m.Round(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 500") || len(s.notified) != 0 {
		t.Fatalf("a failed delivery must stay due: %v %v", err, s.notified)
	}
	status = http.StatusNoContent
	for range 2 {
		if err := m.Round(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(bodies) != 2 {
		t.Fatalf("want 1 failed and 1 delivered request, got %d", len(bodies))
	}
	var got struct {
		Text     string
		Incident store.Incident
	}
	if err := json.Unmarshal([]byte(bodies[1]), &got); err != nil || !strings.HasPrefix(got.Text, "[CRITICAL] &lt;!channel&gt; runs") || got.Incident.Rule != "vulnerable_service" {
		t.Errorf("payload %s", bodies[1])
	}
	if len(s.incs) != 2 || !s.filter.Since.Equal(now.Add(-Window)) || s.filter.Limit != MaxEvents {
		t.Errorf("incidents %+v filter %+v", s.incs, s.filter)
	}
}

func TestRound_WithoutWebhookOnlyStores(t *testing.T) {
	s := newStore()
	m, _ := monitor(s, "")
	if err := m.Round(context.Background()); err != nil || len(s.incs) != 2 || len(s.notified) != 0 {
		t.Errorf("%v %+v", err, s)
	}
}

func TestRound_ErrorsNeverShowTheWebhookURL(t *testing.T) {
	redirect := httptest.NewServer(http.RedirectHandler("https://example.com/", http.StatusFound))
	defer redirect.Close()
	ok := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer ok.Close()
	for _, tc := range []struct{ name, fail, url, want string }{
		{"events", "list", ok.URL, "read events"},
		{"upsert", "upsert", ok.URL, "store incidents"},
		{"pending", "pending", ok.URL, "read pending"},
		{"mark", "mark", ok.URL, "mark alert"},
		{"redirect", "", redirect.URL + "/s3cret", "HTTP 302"},
		{"unreachable", "", "http://127.0.0.1:1/s3cret", "refused"},
		{"bad url", "", "http://127.0.0.1:x/s3cret", "bad URL"},
	} {
		s := newStore()
		s.fail = tc.fail
		m, _ := monitor(s, tc.url)
		err := m.Round(context.Background())
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestRun_KeepsGoingAfterAnError(t *testing.T) {
	s := newStore()
	s.fail = "list"
	m, log := monitor(s, "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		s.mu.Lock()
		n := s.rounds
		s.mu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the loop stopped")
		}
	}
	cancel()
	<-done
	if !strings.Contains(log.String(), "will retry") {
		t.Errorf("log %q", log.String())
	}
}
