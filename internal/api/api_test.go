package api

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

	"github.com/f-bahesna/ai-honeypot-lab/internal/analyzer"
	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

const (
	adminTok  = "admin-token-0123456789abcdef"
	enrollTok = "enroll-token-0123456789abcdef"
)

var fixed = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

// fakeStore is an in-memory Store. failWith makes every call return that error.
type fakeStore struct {
	mu       sync.Mutex
	agents   map[string][]byte // id -> token hash
	events   map[string]events.Event
	lastF    store.EventFilter
	failWith error
}

func newFake() *fakeStore {
	return &fakeStore{agents: map[string][]byte{}, events: map[string]events.Event{}}
}

func (f *fakeStore) RegisterAgent(_ context.Context, id, _ string, h []byte, rotate bool) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWith != nil {
		return false, f.failWith
	}
	_, exists := f.agents[id]
	if exists && !rotate {
		return false, store.ErrAgentExists
	}
	f.agents[id] = h
	return exists, nil
}

func (f *fakeStore) AgentIDByToken(_ context.Context, h []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWith != nil {
		return "", f.failWith
	}
	for id, got := range f.agents {
		if bytes.Equal(got, h) {
			return id, nil
		}
	}
	return "", store.ErrNotFound
}

func (f *fakeStore) InsertEvents(_ context.Context, agentID string, evs []events.Event) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWith != nil {
		return 0, f.failWith
	}
	n := 0
	for _, e := range evs {
		if _, dup := f.events[agentID+e.ID]; !dup {
			f.events[agentID+e.ID] = e
			n++
		}
	}
	return n, nil
}

func (f *fakeStore) ListEvents(_ context.Context, flt store.EventFilter) ([]store.StoredEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastF = flt
	if f.failWith != nil {
		return nil, f.failWith
	}
	out := []store.StoredEvent{}
	for _, e := range f.events {
		out = append(out, store.StoredEvent{Event: e, ReceivedAt: fixed})
	}
	return out, nil
}

func (f *fakeStore) ListAgents(context.Context) ([]store.Agent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWith != nil {
		return nil, f.failWith
	}
	out := []store.Agent{}
	for id := range f.agents {
		out = append(out, store.Agent{ID: id, Kind: "honeypot"})
	}
	return out, nil
}

func newTestHandler(s Store) http.Handler {
	return NewHandler(Config{
		Store: s, AdminToken: adminTok, EnrollToken: enrollTok,
		Now: func() time.Time { return fixed }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

// do sends one request and decodes the JSON answer into out (if not nil).
func do(t *testing.T, h http.Handler, method, path, token, body string, out any) int {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: decode %q: %v", method, path, rec.Body.String(), err)
		}
	}
	return rec.Code
}

func register(t *testing.T, h http.Handler, id string) string {
	t.Helper()
	var res registerResponse
	if code := do(t, h, "POST", "/v1/agents/register", enrollTok, `{"agent_id":"`+id+`","kind":"honeypot"}`, &res); code != http.StatusCreated {
		t.Fatalf("register %s: %d", id, code)
	}
	return res.Token
}

func batch(evs ...events.Event) string {
	b, _ := json.Marshal(ingestRequest{Events: evs})
	return string(b)
}

func ev(agent string) events.Event {
	return events.Event{ID: events.NewID(), AgentID: agent, Type: events.TypeHoneypotConnection,
		Severity: events.SeverityLow, Source: "honeypot:http", OccurredAt: fixed.Add(-time.Minute), Summary: "GET /"}
}

func TestHealthz(t *testing.T) {
	srv := httptest.NewServer(newTestHandler(newFake()))
	defer srv.Close()

	res, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing nosniff header")
	}
	var body map[string]string
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "ok" || body["time"] != "2026-12-20T10:00:00Z" {
		t.Fatalf("body %v", body)
	}
}

func TestUnknownRouteAndMethod(t *testing.T) {
	h := newTestHandler(newFake())
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/nope", http.StatusNotFound},
		{"POST", "/healthz", http.StatusMethodNotAllowed},
		{"DELETE", "/v1/events", http.StatusMethodNotAllowed},
	} {
		if got := do(t, h, tc.method, tc.path, "", "", nil); got != tc.want {
			t.Errorf("%s %s: got %d want %d", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestRegister(t *testing.T) {
	fs := newFake()
	h := newTestHandler(fs)
	body := `{"agent_id":"hp-01","kind":"honeypot"}`

	var first registerResponse
	if code := do(t, h, "POST", "/v1/agents/register", enrollTok, body, &first); code != 201 || len(first.Token) != 64 || first.Rotated {
		t.Fatalf("enroll: %d %+v", code, first)
	}
	if !bytes.Equal(fs.agents["hp-01"], hashToken(first.Token)) {
		t.Fatal("store must receive the token hash, not the token")
	}
	// The shared enroll token cannot take over an existing id.
	if code := do(t, h, "POST", "/v1/agents/register", enrollTok, body, nil); code != http.StatusConflict {
		t.Fatalf("re-enroll: %d, want 409", code)
	}
	// The admin can rotate it; the new token differs.
	var rot registerResponse
	if code := do(t, h, "POST", "/v1/agents/register", adminTok, body, &rot); code != 201 || !rot.Rotated || rot.Token == first.Token {
		t.Fatalf("rotate: %d %+v", code, rot)
	}

	cases := []struct {
		name, token, body string
		want              int
	}{
		{"no token", "", body, 401},
		{"wrong token", "guess", body, 401},
		{"agent token is not an enroll token", rot.Token, `{"agent_id":"hp-09","kind":"honeypot"}`, 401},
		{"bad agent id", enrollTok, `{"agent_id":"HP 01!","kind":"honeypot"}`, 400},
		{"bad kind", enrollTok, `{"agent_id":"hp-02","kind":"X"}`, 400},
		{"unknown field", enrollTok, `{"agent_id":"hp-02","kind":"honeypot","admin":true}`, 400},
		{"not json", enrollTok, `{`, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out map[string]string
			if got := do(t, h, "POST", "/v1/agents/register", tc.token, tc.body, &out); got != tc.want || out["error"] == "" {
				t.Fatalf("got %d %v, want %d with an error message", got, out, tc.want)
			}
		})
	}
}

func TestIngest_StoresOnceAndReportsBadEvents(t *testing.T) {
	fs := newFake()
	h := newTestHandler(fs)
	tok := register(t, h, "hp-01")
	register(t, h, "hp-02")

	good := ev("hp-01")
	badSev := ev("hp-01")
	badSev.Severity = "apocalyptic"
	spoofed := ev("hp-02") // valid event, but claims to come from another agent
	tooOld := ev("hp-01")
	tooOld.OccurredAt = fixed.Add(-8 * 24 * time.Hour)

	var res ingestResponse
	if code := do(t, h, "POST", "/v1/events", tok, batch(good, badSev, spoofed, tooOld), &res); code != 200 {
		t.Fatalf("status %d", code)
	}
	if res.Accepted != 1 || res.Duplicates != 0 || len(res.Rejected) != 3 {
		t.Fatalf("first send: %+v", res)
	}
	if res.Rejected[1].Index != 2 || !strings.Contains(res.Rejected[1].Error, "does not match the token") {
		t.Errorf("spoofed agent_id: %+v", res.Rejected[1])
	}

	// Same event again (agent retry after a timeout): stored once.
	if code := do(t, h, "POST", "/v1/events", tok, batch(good), &res); code != 200 || res.Accepted != 0 || res.Duplicates != 1 {
		t.Fatalf("retry: %d %+v", code, res)
	}
	if len(fs.events) != 1 {
		t.Fatalf("stored %d events, want 1", len(fs.events))
	}
}

func TestIngest_CleansAttackerText(t *testing.T) {
	fs := newFake()
	h := newTestHandler(fs)
	tok := register(t, h, "hp-01")
	e := ev("hp-01")
	e.Summary = "login root\x1b[31m\nFAKE LOG LINE"
	if code := do(t, h, "POST", "/v1/events", tok, batch(e), nil); code != 200 {
		t.Fatalf("status %d", code)
	}
	for _, got := range fs.events {
		if got.Summary != "login root[31mFAKE LOG LINE" {
			t.Fatalf("stored summary %q: control characters must be removed by the API too", got.Summary)
		}
	}
}

func TestIngest_RequestErrors(t *testing.T) {
	h := newTestHandler(newFake())
	tok := register(t, h, "hp-01")
	many := make([]events.Event, MaxBatchEvents+1)
	for i := range many {
		many[i] = ev("hp-01")
	}
	huge := `{"events":[{"summary":"` + strings.Repeat("a", MaxBodyBytes) + `"}]}`

	cases := []struct {
		name, token, body string
		want              int
	}{
		{"no token", "", batch(ev("hp-01")), 401},
		{"unknown token", "nope", batch(ev("hp-01")), 401},
		{"admin token is not an agent token", adminTok, batch(ev("hp-01")), 401},
		{"empty batch", tok, `{"events":[]}`, 400},
		{"batch too large", tok, batch(many...), 400},
		{"body too large", tok, huge, 413},
		{"unknown field", tok, `{"events":[],"x":1}`, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := do(t, h, "POST", "/v1/events", tc.token, tc.body, nil); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestListEvents(t *testing.T) {
	fs := newFake()
	h := newTestHandler(fs)
	tok := register(t, h, "hp-01")
	do(t, h, "POST", "/v1/events", tok, batch(ev("hp-01"), ev("hp-01")), nil)

	var out struct{ Events []store.StoredEvent }
	if code := do(t, h, "GET", "/v1/events?agent_id=hp-01&type=honeypot.connection&min_severity=medium&since=2026-12-20T00:00:00Z&limit=10", adminTok, "", &out); code != 200 {
		t.Fatalf("status %d", code)
	}
	want := store.EventFilter{AgentID: "hp-01", Type: events.TypeHoneypotConnection, MinSeverity: events.SeverityMedium,
		Since: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), Limit: 10}
	if fs.lastF != want {
		t.Fatalf("filter %+v, want %+v", fs.lastF, want)
	}
	if len(out.Events) != 2 {
		t.Fatalf("events %d", len(out.Events))
	}
	do(t, h, "GET", "/v1/events", adminTok, "", nil)
	if fs.lastF.Limit != DefaultPageSize {
		t.Errorf("default limit %d", fs.lastF.Limit)
	}

	for _, q := range []string{"agent_id=BAD!", "min_severity=meh", "since=yesterday", "limit=0", "limit=501", "limit=x"} {
		var e map[string]string
		if code := do(t, h, "GET", "/v1/events?"+q, adminTok, "", &e); code != 400 || e["error"] == "" {
			t.Errorf("%s: got %d %v, want 400", q, code, e)
		}
	}
	if code := do(t, h, "GET", "/v1/events", tok, "", nil); code != 401 {
		t.Errorf("agent token must not read events: %d", code)
	}
	if code := do(t, h, "GET", "/v1/events", enrollTok, "", nil); code != 401 {
		t.Errorf("enroll token must not read events: %d", code)
	}
}

func TestListAgents(t *testing.T) {
	h := newTestHandler(newFake())
	register(t, h, "hp-01")
	var out struct{ Agents []store.Agent }
	if code := do(t, h, "GET", "/v1/agents", adminTok, "", &out); code != 200 || len(out.Agents) != 1 {
		t.Fatalf("%d %+v", code, out)
	}
	if code := do(t, h, "GET", "/v1/agents", "", "", nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
}

func TestStoreErrors_Return500WithoutDetails(t *testing.T) {
	fs := newFake()
	h := newTestHandler(fs)
	tok := register(t, h, "hp-01")
	fs.failWith = errors.New("connection refused: password=hunter2")

	for _, tc := range []struct{ method, path, token, body string }{
		{"POST", "/v1/agents/register", enrollTok, `{"agent_id":"hp-02","kind":"honeypot"}`},
		{"POST", "/v1/events", tok, batch(ev("hp-01"))},
		{"GET", "/v1/events", adminTok, ""},
		{"GET", "/v1/agents", adminTok, ""},
	} {
		var out map[string]string
		if code := do(t, h, tc.method, tc.path, tc.token, tc.body, &out); code != 500 || out["error"] != "internal error" {
			t.Errorf("%s %s: %d %v", tc.method, tc.path, code, out)
		}
	}
	// Insert fails after the token lookup succeeded.
	fs.failWith = nil
	h2 := newTestHandler(&failInsert{fs})
	if code := do(t, h2, "POST", "/v1/events", tok, batch(ev("hp-01")), nil); code != 500 {
		t.Errorf("insert failure: %d", code)
	}
}

type failInsert struct{ *fakeStore }

func (failInsert) InsertEvents(context.Context, string, []events.Event) (int, error) {
	return 0, errors.New("disk full")
}

func TestBearerParsing(t *testing.T) {
	for in, want := range map[string]string{
		"Bearer abc":   "abc",
		"bearer  abc ": "abc",
		"Basic abc":    "",
		"Bearer":       "",
		"":             "",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", in)
		if got := bearer(r); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestReport(t *testing.T) {
	fs := newFake()
	h := NewHandler(Config{
		Store: fs, Analyzer: &analyzer.Analyzer{LLM: analyzer.Mock{}}, AdminToken: adminTok, EnrollToken: enrollTok,
		Now: func() time.Time { return fixed }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	tok := register(t, h, "hp-01")
	var evs []events.Event
	for i := 0; i < 3; i++ {
		e := ev("hp-01")
		e.Attributes = map[string]string{"remote_ip": "192.0.2.9", "service": "http"}
		evs = append(evs, e)
	}
	do(t, h, "POST", "/v1/events", tok, batch(evs...), nil)

	var rep analyzer.Report
	if code := do(t, h, "GET", "/v1/report?since=6h", adminTok, "", &rep); code != 200 {
		t.Fatalf("status %d", code)
	}
	if rep.EventsAnalyzed != 3 || len(rep.Incidents) != 1 || rep.Incidents[0].AI.Provider != "mock" || !rep.Since.Equal(fixed.Add(-6*time.Hour)) {
		t.Fatalf("report %+v", rep)
	}
	if fs.lastF.Limit != MaxReportEvents || !fs.lastF.Since.Equal(fixed.Add(-6*time.Hour)) {
		t.Errorf("filter %+v", fs.lastF)
	}
	do(t, h, "GET", "/v1/report", adminTok, "", &rep)
	if !rep.Since.Equal(fixed.Add(-DefaultReportWindow)) {
		t.Errorf("default window: %v", rep.Since)
	}

	for _, q := range []string{"since=soon", "since=30s", "since=200h"} {
		if code := do(t, h, "GET", "/v1/report?"+q, adminTok, "", nil); code != 400 {
			t.Errorf("%s: %d", q, code)
		}
	}
	for _, k := range []string{"", tok, enrollTok} {
		if code := do(t, h, "GET", "/v1/report", k, "", nil); code != 401 {
			t.Errorf("token %q: %d, want 401", k, code)
		}
	}
	fs.failWith = errors.New("db down")
	if code := do(t, h, "GET", "/v1/report", adminTok, "", nil); code != 500 {
		t.Errorf("store error: %d", code)
	}
	if code := do(t, newTestHandler(newFake()), "GET", "/v1/report", adminTok, "", nil); code != 503 {
		t.Errorf("no analyzer: %d", code)
	}
}
