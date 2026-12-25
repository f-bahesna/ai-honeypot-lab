package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/api"
	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store/storetest"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func parseEvents(t *testing.T, out string) []events.Event {
	t.Helper()
	var evs []events.Event
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		var e events.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		evs = append(evs, e)
	}
	return evs
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// End to end: start the agent, hit the HTTP honeypot, drop a file into the
// watched dir, and find both events in stdout and in the private events file.
func TestAgent_EndToEnd(t *testing.T) {
	data := filepath.Join(t.TempDir(), "lab")
	httpAddr := freeAddr(t)
	env := envMap(map[string]string{
		"HONEYPOT_SSH_ADDR": freeAddr(t), "HONEYPOT_HTTP_ADDR": httpAddr,
		"LAB_DATA_DIR": data, "FIM_INTERVAL": "1s",
	})
	var stdout syncBuf
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- start(ctx, nil, env, &stdout, quiet) }()

	waitFor(t, "http honeypot", func() bool {
		res, err := http.Get("http://" + httpAddr + "/.env")
		if err == nil {
			res.Body.Close()
		}
		return err == nil
	})
	if err := os.WriteFile(filepath.Join(data, "watched", "webshell.php"), []byte("<?php system($_GET['c']);"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "fim event", func() bool { return strings.Contains(stdout.String(), "file.created") })
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d", code)
	}

	evs := parseEvents(t, stdout.String())
	var sawHTTP, sawFile bool
	for _, e := range evs {
		sawHTTP = sawHTTP || e.Attributes["indicator"] == "sensitive_path"
		sawFile = sawFile || (e.Type == events.TypeFileCreated && e.Attributes["path"] == "webshell.php" && e.Severity == events.SeverityHigh)
	}
	if !sawHTTP || !sawFile {
		t.Fatalf("http=%v file=%v events=%+v", sawHTTP, sawFile, evs)
	}
	raw, _ := os.ReadFile(filepath.Join(data, "events.jsonl"))
	if len(parseEvents(t, string(raw))) != len(evs) {
		t.Error("file and stdout differ")
	}
	for path, want := range map[string]os.FileMode{data: 0o700, filepath.Join(data, "events.jsonl"): 0o600, filepath.Join(data, "baseline.json"): 0o600, filepath.Join(data, "canary.key"): 0o600} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v err %v, want %v", path, fi.Mode().Perm(), err, want)
		}
	}
}

func TestAgent_BaselineCommand(t *testing.T) {
	data := filepath.Join(t.TempDir(), "lab")
	env := envMap(map[string]string{"LAB_DATA_DIR": data})
	if code := start(context.Background(), []string{"baseline"}, env, io.Discard, quiet); code != 0 {
		t.Fatalf("exit %d", code)
	}
	_ = os.WriteFile(filepath.Join(data, "watched", "a.txt"), []byte("a"), 0o600)
	if code := start(context.Background(), []string{"baseline"}, env, io.Discard, quiet); code != 0 {
		t.Fatalf("exit %d", code)
	}
	raw, _ := os.ReadFile(filepath.Join(data, "baseline.json"))
	if !strings.Contains(string(raw), `"a.txt"`) {
		t.Fatalf("baseline not updated: %s", raw)
	}
}

func TestAgent_StartupFailures(t *testing.T) {
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	blocker := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(blocker, nil, 0o600)

	corrupt := filepath.Join(t.TempDir(), "lab")
	_ = os.MkdirAll(filepath.Join(corrupt, "watched"), 0o700)
	_ = os.WriteFile(filepath.Join(corrupt, "baseline.json"), []byte("{bad"), 0o600)

	eventsIsDir := filepath.Join(t.TempDir(), "lab")
	_ = os.MkdirAll(filepath.Join(eventsIsDir, "events.jsonl"), 0o700)

	badCanary := filepath.Join(t.TempDir(), "lab")
	_ = os.MkdirAll(badCanary, 0o700)
	_ = os.WriteFile(filepath.Join(badCanary, "canary.key"), []byte("short"), 0o600)

	unwritableBase := filepath.Join(t.TempDir(), "lab")
	_ = os.MkdirAll(filepath.Join(unwritableBase, "baseline.json", "x"), 0o700) // rename onto non-empty dir fails

	cases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"public bind", nil, map[string]string{"HONEYPOT_SSH_ADDR": "0.0.0.0:2222"}},
		{"data dir blocked", nil, map[string]string{"LAB_DATA_DIR": filepath.Join(blocker, "lab")}},
		{"corrupt baseline", nil, map[string]string{"LAB_DATA_DIR": corrupt}},
		{"baseline cmd fails", []string{"baseline"}, map[string]string{"LAB_DATA_DIR": unwritableBase}},
		{"events file is dir", nil, map[string]string{"LAB_DATA_DIR": eventsIsDir}},
		{"damaged canary key", nil, map[string]string{"LAB_DATA_DIR": badCanary}},
		{"broken rules file", nil, map[string]string{"HONEYPOT_RULES": filepath.Join(corrupt, "baseline.json")}},
		{"ssh port in use", nil, map[string]string{"HONEYPOT_SSH_ADDR": busy.Addr().String()}},
		{"http port in use", nil, map[string]string{"HONEYPOT_SSH_ADDR": "127.0.0.1:0", "HONEYPOT_HTTP_ADDR": busy.Addr().String()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env["LAB_DATA_DIR"] == "" {
				tc.env["LAB_DATA_DIR"] = filepath.Join(t.TempDir(), "lab")
			}
			if code := start(context.Background(), tc.args, envMap(tc.env), io.Discard, quiet); code != 1 {
				t.Fatalf("exit %d, want 1", code)
			}
		})
	}
}

// Agent -> API -> Postgres: an attack on the honeypot ends up in the central
// database, the agent registered itself, and its token file is private.
func TestAgent_ShipsToAPI(t *testing.T) {
	dbURL := storetest.URL(t) // skips without TEST_DATABASE_URL
	db, err := store.Open(context.Background(), dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const admin, enroll = "admin-0123456789abcdef0123", "enroll-0123456789abcdef012"
	apiSrv := httptest.NewServer(api.NewHandler(api.Config{Store: db, AdminToken: admin, EnrollToken: enroll, Now: time.Now, Log: quiet}))
	defer apiSrv.Close()

	data := filepath.Join(t.TempDir(), "lab")
	httpAddr := freeAddr(t)
	env := envMap(map[string]string{
		"HONEYPOT_SSH_ADDR": freeAddr(t), "HONEYPOT_HTTP_ADDR": httpAddr, "LAB_DATA_DIR": data,
		"API_URL": apiSrv.URL, "AGENT_ENROLL_TOKEN": enroll, "SHIP_INTERVAL": "100ms", "HEARTBEAT_INTERVAL": "5s",
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- start(ctx, nil, env, io.Discard, quiet) }()

	waitFor(t, "http honeypot", func() bool {
		res, err := http.Get("http://" + httpAddr + "/.git/config")
		if err == nil {
			res.Body.Close()
		}
		return err == nil
	})
	waitFor(t, "event in database", func() bool {
		got, err := db.ListEvents(context.Background(), store.EventFilter{AgentID: "honeypot-01", Limit: 10})
		return err == nil && len(got) > 0 && got[0].Attributes["indicator"] == "sensitive_path"
	})
	waitFor(t, "heartbeat with every part ok", func() bool {
		agents, err := db.ListAgents(context.Background())
		if err != nil || len(agents) != 1 || agents[0].Heartbeat == nil {
			return false
		}
		c := agents[0].Heartbeat.Components
		return c["ssh"] == "ok" && c["http"] == "ok" && c["fim"] == "ok" && c["shipper"] == "ok" && agents[0].Heartbeat.IntervalSeconds == 5
	})
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d", code)
	}
	for path, want := range map[string]os.FileMode{filepath.Join(data, "agent-token"): 0o600, filepath.Join(data, "shipped.offset"): 0o600} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", path, fi, err, want)
		}
	}
}
