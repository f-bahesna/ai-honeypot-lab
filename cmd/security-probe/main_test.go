package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/api"
	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/mocktarget"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store/storetest"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// noDNS fails every lookup; tests use IP targets only.
func noDNS(context.Context, string, string) ([]netip.Addr, error) {
	return nil, net.UnknownNetworkError("no dns")
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// mock starts the mock target and returns its two targets.
func mock(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sshLn, _ := net.Listen("tcp", "127.0.0.1:0")
	httpLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go mocktarget.ServeSSH(ctx, sshLn, quiet)
	go mocktarget.ServeHTTP(ctx, httpLn, quiet)
	return "ssh://" + sshLn.Addr().String() + ",http://" + httpLn.Addr().String()
}

func baseEnv(t *testing.T, targets string) map[string]string {
	return map[string]string{
		"PROBE_TARGETS": targets, "PROBE_FEED": "../../data/cve-feed.json",
		"LAB_DATA_DIR": filepath.Join(t.TempDir(), "lab"), "PROBE_TIMEOUT": "1s",
	}
}

func run(t *testing.T, m map[string]string, out io.Writer, log *slog.Logger) int {
	t.Helper()
	return start(context.Background(), func(k string) string { return m[k] }, noDNS, out, log)
}

func parse(t *testing.T, s string) []events.Event {
	t.Helper()
	var out []events.Event
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		var e events.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

func TestProbe_FindsMockTargetCVEs(t *testing.T) {
	env := baseEnv(t, mock(t))
	var out bytes.Buffer
	if code := run(t, env, &out, quiet); code != 0 {
		t.Fatalf("exit %d", code)
	}
	evs := parse(t, out.String())
	var critical, kev int
	for _, e := range evs {
		if e.Severity == events.SeverityCritical {
			critical++
		}
		if e.Attributes["kev"] == "true" {
			kev++
		}
	}
	if len(evs) != 5 || critical != 2 || kev != 2 {
		t.Fatalf("events %d critical %d kev %d", len(evs), critical, kev)
	}
	dir := filepath.Join(env["LAB_DATA_DIR"], "probe")
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "events.jsonl"): 0o600} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v", path, fi, err)
		}
	}
}

// A downloaded CISA KEV file replaces the feed's own flags.
func TestProbe_UsesDownloadedKEV(t *testing.T) {
	env := baseEnv(t, mock(t))
	_ = os.MkdirAll(env["LAB_DATA_DIR"], 0o700)
	_ = os.WriteFile(filepath.Join(env["LAB_DATA_DIR"], "kev.json"), []byte(`{"vulnerabilities":[{"cveID":"CVE-2023-48795"}]}`), 0o600)
	var out bytes.Buffer
	if code := run(t, env, &out, quiet); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, e := range parse(t, out.String()) {
		if want := e.Attributes["cve"] == "CVE-2023-48795"; (e.Attributes["kev"] == "true") != want {
			t.Errorf("%s kev=%s", e.Attributes["cve"], e.Attributes["kev"])
		}
	}
}

// Security boundary: one target outside the allowlist stops the run before
// any connection, including to the valid targets.
func TestProbe_RefusedTargetMeansNoConnections(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- struct{}{}
			c.Close()
		}
	}()
	env := baseEnv(t, "ssh://"+ln.Addr().String()+",ssh://93.184.215.14:22")
	if code := run(t, env, io.Discard, quiet); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	select {
	case <-accepted:
		t.Fatal("the valid target was contacted although the list had a refused entry")
	case <-time.After(200 * time.Millisecond):
	}
	if _, err := os.Stat(filepath.Join(env["LAB_DATA_DIR"], "probe")); err == nil {
		t.Error("nothing should be written when the run is refused")
	}
}

func TestProbe_StartupFailures(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(blocker, nil, 0o600)
	badKEV := filepath.Join(t.TempDir(), "lab")
	_ = os.MkdirAll(badKEV, 0o700)
	_ = os.WriteFile(filepath.Join(badKEV, "kev.json"), []byte("{"), 0o600)
	eventsDir := filepath.Join(t.TempDir(), "lab")
	_ = os.MkdirAll(filepath.Join(eventsDir, "probe", "events.jsonl"), 0o700)

	for name, over := range map[string]map[string]string{
		"bad config":        {"PROBE_TIMEOUT": "never"},
		"missing feed":      {"PROBE_FEED": "nope.json"},
		"corrupt kev":       {"LAB_DATA_DIR": badKEV},
		"data dir blocked":  {"LAB_DATA_DIR": filepath.Join(blocker, "lab")},
		"events file a dir": {"LAB_DATA_DIR": eventsDir},
	} {
		t.Run(name, func(t *testing.T) {
			env := baseEnv(t, "ssh://127.0.0.1:1")
			for k, v := range over {
				env[k] = v
			}
			if code := run(t, env, io.Discard, quiet); code != 1 {
				t.Fatalf("exit %d, want 1", code)
			}
		})
	}
}

// The API being down does not fail the probe; the findings wait in the file.
func TestProbe_APIDownStillSucceeds(t *testing.T) {
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := closed.Addr().String()
	closed.Close()
	env := baseEnv(t, mock(t))
	env["API_URL"], env["AGENT_ENROLL_TOKEN"] = "http://"+addr, "enroll"
	logs := &logBuf{}
	if code := run(t, env, io.Discard, slog.New(slog.NewTextHandler(logs, nil))); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(logs.String(), "go out with the next run") {
		t.Fatalf("logs: %s", logs.String())
	}
}

// Probe -> API -> Postgres, as agent probe-01 of kind "probe".
func TestProbe_ShipsToAPI(t *testing.T) {
	db, err := store.Open(context.Background(), storetest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := httptest.NewServer(api.NewHandler(api.Config{Store: db, AdminToken: "admin-0123456789abcdef0123",
		EnrollToken: "enroll-0123456789abcdef012", Now: time.Now, Log: quiet}))
	defer srv.Close()

	env := baseEnv(t, mock(t))
	env["API_URL"], env["AGENT_ENROLL_TOKEN"] = srv.URL, "enroll-0123456789abcdef012"
	for i := 0; i < 2; i++ { // second run: new findings, same agent token
		if code := run(t, env, io.Discard, quiet); code != 0 {
			t.Fatalf("run %d: exit %d", i+1, code)
		}
	}
	agents, err := db.ListAgents(context.Background())
	if err != nil || len(agents) != 1 || agents[0].ID != "probe-01" || agents[0].Kind != "probe" || agents[0].EventCount != 10 {
		t.Fatalf("agents %+v err %v", agents, err)
	}
	crit, _ := db.ListEvents(context.Background(), store.EventFilter{MinSeverity: events.SeverityCritical, Limit: 50})
	if len(crit) != 4 || crit[0].Attributes["kev"] != "true" {
		t.Fatalf("critical findings %d", len(crit))
	}
}

// Many findings are sent in several full batches.
func TestShip_LoopsOverFullBatches(t *testing.T) {
	db, err := store.Open(context.Background(), storetest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := httptest.NewServer(api.NewHandler(api.Config{Store: db, AdminToken: "admin-0123456789abcdef0123",
		EnrollToken: "enroll-0123456789abcdef012", Now: time.Now, Log: quiet}))
	defer srv.Close()

	env := baseEnv(t, mock(t))
	env["API_URL"], env["AGENT_ENROLL_TOKEN"] = srv.URL, "enroll-0123456789abcdef012"
	for i := 0; i < 21; i++ { // 21 offline runs x 5 findings = 105 lines, more than one batch of 100
		m := map[string]string{}
		for k, v := range env {
			m[k] = v
		}
		m["API_URL"] = ""
		if code := run(t, m, io.Discard, quiet); code != 0 {
			t.Fatal(code)
		}
	}
	if code := run(t, env, io.Discard, quiet); code != 0 {
		t.Fatal(code)
	}
	agents, _ := db.ListAgents(context.Background())
	if len(agents) != 1 || agents[0].EventCount != 110 {
		t.Fatalf("agents %+v", agents)
	}
}
