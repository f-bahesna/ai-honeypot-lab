package shipper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/fleet"
)

// fakeAPI imitates the two endpoints the shipper uses.
type fakeAPI struct {
	mu          sync.Mutex
	stored      map[string]bool
	batches     int
	registers   int
	ingestCode  int // 0 = normal 200 answer
	registerRes string
	registerCod int
	rejectAll   bool
	beats       []fleet.Heartbeat
	beatCode    int // 0 = normal 200 answer
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/v1/agents/register":
		f.registers++
		if r.Header.Get("Authorization") != "Bearer enroll" {
			w.WriteHeader(401)
			return
		}
		code, body := 201, `{"agent_id":"hp-01","token":"agent-secret"}`
		if f.registerCod != 0 {
			code, body = f.registerCod, f.registerRes
		}
		w.WriteHeader(code)
		io.WriteString(w, body)
	case "/v1/agents/heartbeat":
		if r.Header.Get("Authorization") != "Bearer agent-secret" {
			w.WriteHeader(401)
			return
		}
		var hb fleet.Heartbeat
		_ = json.NewDecoder(r.Body).Decode(&hb)
		if f.beatCode != 0 {
			w.WriteHeader(f.beatCode)
			return
		}
		f.beats = append(f.beats, hb)
		io.WriteString(w, `{"status":"ok"}`)
	case "/v1/events":
		if r.Header.Get("Authorization") != "Bearer agent-secret" {
			w.WriteHeader(401)
			return
		}
		if f.ingestCode != 0 {
			w.WriteHeader(f.ingestCode)
			io.WriteString(w, `{"error":"boom"}`)
			return
		}
		var req struct{ Events []events.Event }
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.batches++
		res := map[string]any{"accepted": 0, "duplicates": 0, "rejected": []map[string]any{}}
		acc, dup := 0, 0
		var rej []map[string]any
		for i, e := range req.Events {
			switch {
			case f.rejectAll:
				rej = append(rej, map[string]any{"index": i, "id": e.ID, "error": "nope"})
			case f.stored[e.ID]:
				dup++
			default:
				f.stored[e.ID] = true
				acc++
			}
		}
		res["accepted"], res["duplicates"] = acc, dup
		if rej != nil {
			res["rejected"] = rej
		}
		_ = json.NewEncoder(w).Encode(res)
	default:
		w.WriteHeader(404)
	}
}

func (f *fakeAPI) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.stored)
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func setup(t *testing.T) (*Shipper, *fakeAPI, *httptest.Server, *logBuf) {
	t.Helper()
	api := &fakeAPI{stored: map[string]bool{}}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	logs := &logBuf{}
	s := &Shipper{
		APIURL: srv.URL, AgentID: "hp-01", Kind: "honeypot", EnrollToken: "enroll",
		EventsFile: filepath.Join(dir, "events.jsonl"), OffsetFile: filepath.Join(dir, "shipped.offset"),
		TokenFile: filepath.Join(dir, "agent-token"), Interval: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(logs, nil)),
	}
	return s, api, srv, logs
}

func appendEvents(t *testing.T, path string, n int) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sink := events.NewJSONLines(f)
	for i := 0; i < n; i++ {
		_ = sink.Emit(events.Event{ID: events.NewID(), AgentID: "hp-01", Type: events.TypeHoneypotConnection,
			Severity: events.SeverityLow, Source: "test", OccurredAt: time.Now(), Summary: "x"})
	}
}

func appendRaw(t *testing.T, path, s string) {
	t.Helper()
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func offset(t *testing.T, s *Shipper) string {
	b, _ := os.ReadFile(s.OffsetFile)
	return string(b)
}

func TestShipOnce_RegistersThenShipsEachLineOnce(t *testing.T) {
	s, api, _, _ := setup(t)
	appendEvents(t, s.EventsFile, 3)

	if _, err := s.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.count() != 3 || api.registers != 1 {
		t.Fatalf("stored %d, registers %d", api.count(), api.registers)
	}
	fi, err := os.Stat(s.TokenFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", fi, err)
	}
	size, _ := os.Stat(s.EventsFile)
	if offset(t, s) != itoa(size.Size()) {
		t.Fatalf("offset %q, file size %d", offset(t, s), size.Size())
	}
	// Nothing new: no request at all.
	if _, err := s.ShipOnce(context.Background()); err != nil || api.batches != 1 {
		t.Fatalf("second round: batches %d err %v", api.batches, err)
	}
	// A restarted agent reads the saved token instead of registering again.
	s2 := *s
	s2.token = ""
	appendEvents(t, s.EventsFile, 1)
	if _, err := s2.ShipOnce(context.Background()); err != nil || api.registers != 1 || api.count() != 4 {
		t.Fatalf("restart: registers %d stored %d err %v", api.registers, api.count(), err)
	}
}

func TestShipOnce_APIDownLosesNothing(t *testing.T) {
	s, api, srv, _ := setup(t)
	appendEvents(t, s.EventsFile, 2)
	if _, err := s.ShipOnce(context.Background()); err != nil { // registers + ships 2
		t.Fatal(err)
	}
	before := offset(t, s)

	appendEvents(t, s.EventsFile, 2)
	api.mu.Lock()
	api.ingestCode = 503
	api.mu.Unlock()
	if _, err := s.ShipOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("want 503 error, got %v", err)
	}
	if offset(t, s) != before {
		t.Fatal("offset must not move when the API fails")
	}

	srv.Close() // API completely gone
	if _, err := s.ShipOnce(context.Background()); err == nil {
		t.Fatal("want connection error")
	}

	// API back: the 2 waiting events arrive.
	srv2 := httptest.NewServer(api)
	defer srv2.Close()
	s.APIURL = srv2.URL
	api.mu.Lock()
	api.ingestCode = 0
	api.mu.Unlock()
	if _, err := s.ShipOnce(context.Background()); err != nil || api.count() != 4 {
		t.Fatalf("after recovery: stored %d err %v", api.count(), err)
	}
}

func TestShipOnce_ResendIsHarmless(t *testing.T) {
	s, api, _, _ := setup(t)
	appendEvents(t, s.EventsFile, 2)
	if _, err := s.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after the API answered but before the offset was saved.
	_ = os.Remove(s.OffsetFile)
	if _, err := s.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.batches != 2 || api.count() != 2 {
		t.Fatalf("batches %d stored %d: the resend must not create duplicates", api.batches, api.count())
	}
}

func TestShipOnce_LineHandling(t *testing.T) {
	s, api, _, logs := setup(t)
	appendEvents(t, s.EventsFile, 1)
	appendRaw(t, s.EventsFile, "this is not json\n")
	appendRaw(t, s.EventsFile, `{"id":"half-writ`) // writer still busy

	if _, err := s.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.count() != 1 || !strings.Contains(logs.String(), "skipping unreadable line") {
		t.Fatalf("stored %d logs %s", api.count(), logs.String())
	}
	raw, _ := os.ReadFile(s.EventsFile)
	if offset(t, s) != itoa(int64(len(raw)-len(`{"id":"half-writ`))) {
		t.Fatal("the half-written line must wait for the next round")
	}

	// Only bad lines in the new part: the offset still moves past them.
	appendRaw(t, s.EventsFile, "\n"+strings.Repeat("x", maxLineBytes+1)+"\n")
	if _, err := s.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(s.EventsFile)
	if offset(t, s) != itoa(int64(len(raw))) || !strings.Contains(logs.String(), "oversized line") {
		t.Fatalf("offset %s, size %d", offset(t, s), len(raw))
	}
}

func TestShipOnce_BatchesAndRejected(t *testing.T) {
	s, api, _, logs := setup(t)
	s.MaxBatch = 2
	appendEvents(t, s.EventsFile, 3)
	more, err := s.ShipOnce(context.Background())
	if err != nil || !more || api.count() != 2 {
		t.Fatalf("first: more=%v stored %d err %v", more, api.count(), err)
	}
	more, err = s.ShipOnce(context.Background())
	if err != nil || more || api.count() != 3 {
		t.Fatalf("second: more=%v stored %d err %v", more, api.count(), err)
	}

	api.mu.Lock()
	api.rejectAll = true
	api.mu.Unlock()
	appendEvents(t, s.EventsFile, 1)
	if _, err := s.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(s.EventsFile)
	if offset(t, s) != itoa(int64(len(raw))) || !strings.Contains(logs.String(), "API rejected event") {
		t.Fatal("rejected events are logged and skipped, not retried forever")
	}
}

func TestShipOnce_FileShrankOrOffsetBroken(t *testing.T) {
	s, api, _, logs := setup(t)
	appendEvents(t, s.EventsFile, 2)
	_, _ = s.ShipOnce(context.Background())

	_ = os.WriteFile(s.EventsFile, nil, 0o600) // file replaced
	appendEvents(t, s.EventsFile, 1)
	if _, err := s.ShipOnce(context.Background()); err != nil || api.count() != 3 {
		t.Fatalf("stored %d err %v", api.count(), err)
	}
	if !strings.Contains(logs.String(), "shorter than the shipped offset") {
		t.Error("want a warning")
	}

	_ = os.WriteFile(s.OffsetFile, []byte("garbage"), 0o600)
	if _, err := s.ShipOnce(context.Background()); err != nil || !strings.Contains(logs.String(), "offset file is unreadable") {
		t.Fatalf("err %v", err)
	}
}

func TestShipOnce_NoEventsFileYet(t *testing.T) {
	s, api, _, _ := setup(t)
	if _, err := s.ShipOnce(context.Background()); err != nil || api.batches != 0 {
		t.Fatalf("batches %d err %v", api.batches, err)
	}
}

func TestShipOnce_TokenProblems(t *testing.T) {
	t.Run("no enroll token", func(t *testing.T) {
		s, _, _, _ := setup(t)
		s.EnrollToken = ""
		if _, err := s.ShipOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "AGENT_ENROLL_TOKEN") {
			t.Fatal(err)
		}
	})
	t.Run("id taken", func(t *testing.T) {
		s, api, _, _ := setup(t)
		api.registerCod, api.registerRes = 409, `{"error":"taken"}`
		if _, err := s.ShipOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "make agent-rotate") {
			t.Fatal(err)
		}
	})
	t.Run("register fails", func(t *testing.T) {
		s, api, _, _ := setup(t)
		api.registerCod, api.registerRes = 500, `{"error":"internal error"}`
		if _, err := s.ShipOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "500") {
			t.Fatal(err)
		}
	})
	t.Run("register answer without token", func(t *testing.T) {
		s, api, _, _ := setup(t)
		api.registerCod, api.registerRes = 201, `{}`
		if _, err := s.ShipOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "no token") {
			t.Fatal(err)
		}
	})
	t.Run("token rejected by API", func(t *testing.T) {
		s, _, _, _ := setup(t)
		_ = os.WriteFile(s.TokenFile, []byte("rotated-away\n"), 0o600)
		appendEvents(t, s.EventsFile, 1)
		if _, err := s.ShipOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "rotated") {
			t.Fatal(err)
		}
		// The admin writes a new token (make agent-rotate): picked up without a restart.
		_ = os.WriteFile(s.TokenFile, []byte("agent-secret\n"), 0o600)
		if _, err := s.ShipOnce(context.Background()); err != nil {
			t.Fatalf("after rotation: %v", err)
		}
	})
	t.Run("token file unreadable", func(t *testing.T) {
		s, _, _, _ := setup(t)
		_ = os.Mkdir(s.TokenFile, 0o700)
		if _, err := s.ShipOnce(context.Background()); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("token file not writable", func(t *testing.T) {
		s, _, _, _ := setup(t)
		s.TokenFile = filepath.Join(t.TempDir(), "missing-dir", "agent-token")
		if _, err := s.ShipOnce(context.Background()); err == nil {
			t.Fatal("want error")
		}
	})
}

func TestShipOnce_BadAnswersAndPaths(t *testing.T) {
	t.Run("200 with garbage", func(t *testing.T) {
		s, _, _, _ := setup(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/agents/register" {
				w.WriteHeader(201)
				io.WriteString(w, `{"token":"t"}`)
				return
			}
			io.WriteString(w, "not json")
		}))
		defer srv.Close()
		s.APIURL = srv.URL
		appendEvents(t, s.EventsFile, 1)
		if _, err := s.ShipOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "bad answer") {
			t.Fatal(err)
		}
	})
	t.Run("bad api url", func(t *testing.T) {
		s, _, _, _ := setup(t)
		s.APIURL = "http://bad host"
		if _, err := s.ShipOnce(context.Background()); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("events path is a dir", func(t *testing.T) {
		s, _, _, _ := setup(t)
		_ = os.Mkdir(s.EventsFile, 0o700)
		if _, err := s.ShipOnce(context.Background()); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("events file unreadable", func(t *testing.T) {
		s, _, _, _ := setup(t)
		appendEvents(t, s.EventsFile, 1)
		_ = os.Chmod(s.EventsFile, 0o000)
		defer os.Chmod(s.EventsFile, 0o600)
		if _, err := s.ShipOnce(context.Background()); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("offset path is a dir", func(t *testing.T) {
		s, _, _, _ := setup(t)
		_ = os.Mkdir(s.OffsetFile, 0o700)
		if _, err := s.ShipOnce(context.Background()); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("offset not writable", func(t *testing.T) {
		s, _, _, _ := setup(t)
		appendEvents(t, s.EventsFile, 1)
		_, _ = s.ShipOnce(context.Background()) // registers and creates the token file
		s.OffsetFile = filepath.Join(t.TempDir(), "missing-dir", "offset")
		appendEvents(t, s.EventsFile, 1)
		if _, err := s.ShipOnce(context.Background()); err == nil {
			t.Fatal("want error")
		}
	})
}

func TestRun_ShipsRetriesAndStops(t *testing.T) {
	s, api, _, logs := setup(t)
	s.MaxBatch = 2
	api.ingestCode = 500
	appendEvents(t, s.EventsFile, 5)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	waitFor(t, func() bool { return strings.Count(logs.String(), "ship failed") >= 3 })
	api.mu.Lock()
	api.ingestCode = 0
	api.mu.Unlock()
	waitFor(t, func() bool { return api.count() == 5 })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRun_DefaultsAndCancelledContext(t *testing.T) {
	s := &Shipper{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if s.MaxBatch != DefaultMaxBatch || s.MaxBackoff != DefaultMaxBackoff || s.Interval != 2*time.Second || s.Client == nil {
		t.Fatalf("defaults %+v", s)
	}
}

// The context is cancelled while a request is in flight: Run returns nil
// without logging the cancellation as a failure.
func TestRun_CancelDuringRequest(t *testing.T) {
	s, _, _, logs := setup(t)
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body) // the server notices a client hang-up only after the body is read
		close(started)
		<-r.Context().Done()
	}))
	defer srv.Close()
	s.APIURL = srv.URL
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	<-started
	cancel()
	if err := <-done; err != nil || strings.Contains(logs.String(), "ship failed") {
		t.Fatalf("err %v logs %s", err, logs.String())
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timeout")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func (f *fakeAPI) lastBeat() (fleet.Heartbeat, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.beats) == 0 {
		return fleet.Heartbeat{}, 0
	}
	return f.beats[len(f.beats)-1], len(f.beats)
}

func TestHeartbeat_Content(t *testing.T) {
	s, api, _, _ := setup(t)
	s.HeartbeatEvery, s.Version = 30*time.Second, "v1.2.3"
	s.Health = func() map[string]string { return map[string]string{"ssh": "ok", "fim": "scan failed: x"} }
	appendEvents(t, s.EventsFile, 3)
	fi, _ := os.Stat(s.EventsFile)

	if err := s.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	hb, n := api.lastBeat()
	if n != 1 || hb.Version != "v1.2.3" || hb.IntervalSeconds != 30 || hb.UptimeSeconds != 0 || hb.BacklogBytes != fi.Size() ||
		hb.Components["ssh"] != "ok" || hb.Components["fim"] != "scan failed: x" || hb.Components["shipper"] != "ok" {
		t.Fatalf("before shipping: %+v", hb)
	}
	if _, err := s.ShipOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.lastErr = errors.New("POST /v1/events: HTTP 500")
	_ = s.Heartbeat(context.Background())
	hb, _ = api.lastBeat()
	if hb.BacklogBytes != 0 || hb.Components["shipper"] != "error: POST /v1/events: HTTP 500" {
		t.Fatalf("after shipping: %+v", hb)
	}
	os.Remove(s.EventsFile)
	if s.backlog() != 0 {
		t.Error("no events file: backlog 0")
	}
}

func TestHeartbeat_Failures(t *testing.T) {
	s, api, srv, _ := setup(t)
	s.HeartbeatEvery = 30 * time.Second

	api.beatCode = 500
	if err := s.Heartbeat(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("500: %v", err)
	}
	api.beatCode = 0
	os.WriteFile(s.TokenFile, []byte("rotated-away\n"), 0o600)
	s.token = ""
	if err := s.Heartbeat(context.Background()); err == nil || !strings.Contains(err.Error(), "rotated") || s.token != "" {
		t.Fatalf("401: %v token %q", err, s.token)
	}
	os.Remove(s.TokenFile)
	s.EnrollToken = ""
	if err := s.Heartbeat(context.Background()); err == nil {
		t.Fatal("no token and no enroll token")
	}
	s.EnrollToken = "enroll"
	srv.Close()
	os.WriteFile(s.TokenFile, []byte("agent-secret\n"), 0o600)
	if err := s.Heartbeat(context.Background()); err == nil {
		t.Fatal("API down")
	}
}

func TestRun_SendsHeartbeats(t *testing.T) {
	s, api, _, logs := setup(t)
	s.HeartbeatEvery = 50 * time.Millisecond
	s.Interval = time.Hour // heartbeats must not wait for the ship interval
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	waitFor(t, func() bool { _, n := api.lastBeat(); return n >= 3 })
	hb, _ := api.lastBeat()
	if hb.Components["shipper"] != "ok" {
		t.Errorf("%+v", hb)
	}
	api.mu.Lock()
	api.beatCode = 503
	api.mu.Unlock()
	waitFor(t, func() bool { return strings.Contains(logs.String(), "heartbeat failed") })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
