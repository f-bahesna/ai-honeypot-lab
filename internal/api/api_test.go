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
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/analyzer"
	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/fleet"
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
	beats    map[string]fleet.Heartbeat
	beatAt   map[string]time.Time
	incs     map[string]store.Incident
	failInc  error // only the incident calls fail
}

func newFake() *fakeStore {
	return &fakeStore{agents: map[string][]byte{}, events: map[string]events.Event{},
		beats: map[string]fleet.Heartbeat{}, beatAt: map[string]time.Time{}, incs: map[string]store.Incident{}}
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
		a := store.Agent{ID: id, Kind: "honeypot"}
		if hb, ok := f.beats[id]; ok {
			at := f.beatAt[id]
			a.Heartbeat, a.LastHeartbeatAt = &hb, &at
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (f *fakeStore) RecordHeartbeat(_ context.Context, id string, hb fleet.Heartbeat) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWith != nil {
		return f.failWith
	}
	f.beats[id], f.beatAt[id] = hb, fixed.Add(-10*time.Second)
	return nil
}

func (f *fakeStore) ListIncidents(_ context.Context, status store.IncidentStatus, limit int) ([]store.Incident, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.Incident
	for _, i := range f.incs {
		if (status == "" || i.Status == status) && len(out) < limit {
			out = append(out, i)
		}
	}
	return out, f.failInc
}

func (f *fakeStore) SetIncidentStatus(_ context.Context, id string, status store.IncidentStatus, note string) (store.Incident, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failInc != nil {
		return store.Incident{}, f.failInc
	}
	i, ok := f.incs[id]
	if !ok {
		return i, store.ErrNotFound
	}
	i.Status, i.ResolutionNote = status, note
	f.incs[id] = i
	return i, nil
}

func (f *fakeStore) ResolvedIncidents(_ context.Context, ids []string) (map[string]time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]time.Time{}
	for _, id := range ids {
		if i, ok := f.incs[id]; ok && i.Status == store.IncidentResolved {
			out[id] = i.LastSeen
		}
	}
	return out, f.failInc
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
	// The report shows what a person decided, until newer events arrive.
	inc := rep.Incidents[0]
	for _, tc := range []struct {
		last time.Time
		want string
	}{{inc.LastSeen, "resolved"}, {inc.LastSeen.Add(-time.Second), "open"}} {
		fs.incs[inc.ID] = store.Incident{ID: inc.ID, Status: store.IncidentResolved, LastSeen: tc.last}
		do(t, h, "GET", "/v1/report", adminTok, "", &rep)
		if rep.Incidents[0].Status != tc.want {
			t.Errorf("resolved up to %v: status %q, want %q", tc.last, rep.Incidents[0].Status, tc.want)
		}
	}
	fs.failInc = errors.New("db down")
	if code := do(t, h, "GET", "/v1/report", adminTok, "", nil); code != 500 {
		t.Errorf("status lookup fails: %d", code)
	}
	fs.failInc = nil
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

func TestHeartbeat(t *testing.T) {
	fs := newFake()
	h := newTestHandler(fs)
	tok := register(t, h, "hp-01")
	register(t, h, "probe-01")
	good := `{"version":"dev","uptime_seconds":60,"interval_seconds":30,"backlog_bytes":12,"components":{"ssh":"ok","fim":"scan failed: \u001b[31mdenied"}}`

	for name, c := range map[string]struct {
		token, body string
		want        int
	}{
		"no token":       {"", good, 401},
		"admin token":    {adminTok, good, 401},
		"enroll token":   {enrollTok, good, 401},
		"bad interval":   {tok, `{"interval_seconds":1}`, 400},
		"unknown field":  {tok, `{"interval_seconds":30,"status":"online"}`, 400},
		"bad component":  {tok, `{"interval_seconds":30,"components":{"Bad Name":"ok"}}`, 400},
		"good heartbeat": {tok, good, 200},
	} {
		if code := do(t, h, "POST", "/v1/agents/heartbeat", c.token, c.body, nil); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
	}
	if got := fs.beats["hp-01"].Components["fim"]; got != "scan failed: [31mdenied" {
		t.Errorf("component text must be cleaned: %q", got)
	}

	var res struct {
		Agents []struct {
			ID              string
			Status          string     `json:"status"`
			Reason          string     `json:"status_reason"`
			LastHeartbeatAt *time.Time `json:"last_heartbeat_at"`
			Heartbeat       *fleet.Heartbeat
		}
	}
	if code := do(t, h, "GET", "/v1/agents", adminTok, "", &res); code != 200 || len(res.Agents) != 2 {
		t.Fatalf("%d %+v", code, res)
	}
	hp, probe := res.Agents[0], res.Agents[1]
	if hp.Status != fleet.StatusDegraded || !strings.Contains(hp.Reason, "fim: scan failed") || hp.Heartbeat.BacklogBytes != 12 || hp.LastHeartbeatAt == nil {
		t.Errorf("hp-01: %+v", hp)
	}
	if probe.Status != fleet.StatusUnknown || probe.Heartbeat != nil {
		t.Errorf("probe-01: %+v", probe)
	}

	fs.failWith = errors.New("db down")
	if code := do(t, h, "POST", "/v1/agents/heartbeat", tok, good, nil); code != 500 {
		t.Errorf("store error on token lookup: %d", code)
	}
}

func TestHeartbeat_StoreFailsAfterAuth(t *testing.T) {
	fs := &failingBeatStore{fakeStore: newFake()}
	h := newTestHandler(fs)
	tok := register(t, h, "hp-01")
	if code := do(t, h, "POST", "/v1/agents/heartbeat", tok, `{"interval_seconds":30}`, nil); code != 500 {
		t.Fatalf("%d", code)
	}
}

type failingBeatStore struct{ *fakeStore }

func (failingBeatStore) RecordHeartbeat(context.Context, string, fleet.Heartbeat) error {
	return errors.New("disk full")
}

func TestDashboard(t *testing.T) {
	h := newTestHandler(newFake())
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec
	}
	if rec := get("/"); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/dashboard/" {
		t.Errorf("root: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	for path, want := range map[string]string{
		"/dashboard/":          "text/html",
		"/dashboard/app.js":    "text/javascript",
		"/dashboard/style.css": "text/css",
	} {
		rec := get(path)
		if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), want) {
			t.Errorf("%s: %d %q", path, rec.Code, rec.Header().Get("Content-Type"))
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("%s: CSP %q", path, csp)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: headers %v", path, rec.Header())
		}
	}
	page := get("/dashboard/").Body.String()
	if strings.Contains(page, "<script>") || strings.Contains(page, "style=") || strings.Contains(page, "http") && strings.Contains(page, "://") {
		t.Error("the page must not have inline script/style or load anything from another site")
	}
	js := get("/dashboard/app.js").Body.String()
	if strings.Contains(js, "innerHTML") || strings.Contains(js, "localStorage") {
		t.Error("app.js must not use innerHTML or localStorage")
	}
	if rec := get("/dashboard/missing.js"); rec.Code != 404 {
		t.Errorf("missing file: %d", rec.Code)
	}
	if rec := get("/v1/agents"); rec.Header().Get("Content-Security-Policy") != "default-src 'none'" {
		t.Error("API answers keep the strict CSP")
	}
}
