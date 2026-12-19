package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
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

// End to end: start the agent, hit the HTTP honeypot, and find the event in
// both stdout and the events file with private permissions.
func TestAgent_EndToEnd(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "sub", "events.jsonl")
	httpAddr := freeAddr(t)
	var stdout syncBuf

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- start(ctx, envMap(map[string]string{
			"HONEYPOT_SSH_ADDR": freeAddr(t), "HONEYPOT_HTTP_ADDR": httpAddr, "EVENTS_FILE": file,
		}), &stdout, quiet)
	}()

	var res *http.Response
	deadline := time.Now().Add(3 * time.Second)
	for {
		var err error
		if res, err = http.Get("http://" + httpAddr + "/.env"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	res.Body.Close()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d", code)
	}

	var e events.Event
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout.String())), &e); err != nil {
		t.Fatalf("stdout %q: %v", stdout.String(), err)
	}
	if e.Attributes["indicator"] != "sensitive_path" || e.AgentID != "honeypot-01" {
		t.Errorf("event %+v", e)
	}
	raw, _ := os.ReadFile(file)
	if !strings.Contains(string(raw), e.ID) {
		t.Error("event missing from file")
	}
	fi, _ := os.Stat(file)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestAgent_StartupFailures(t *testing.T) {
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	notADir := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(notADir, nil, 0o600)

	cases := map[string]map[string]string{
		"public bind":     {"HONEYPOT_SSH_ADDR": "0.0.0.0:2222"},
		"dir blocked":     {"EVENTS_FILE": filepath.Join(notADir, "x", "events.jsonl")},
		"file is a dir":   {"EVENTS_FILE": t.TempDir()},
		"ssh port in use": {"EVENTS_FILE": "", "HONEYPOT_SSH_ADDR": busy.Addr().String()},
		"http port busy":  {"EVENTS_FILE": "", "HONEYPOT_SSH_ADDR": "127.0.0.1:0", "HONEYPOT_HTTP_ADDR": busy.Addr().String()},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			if env["EVENTS_FILE"] == "" {
				env["EVENTS_FILE"] = filepath.Join(t.TempDir(), "e.jsonl")
			}
			if code := start(context.Background(), envMap(env), io.Discard, quiet); code != 1 {
				t.Fatalf("exit %d, want 1", code)
			}
		})
	}
}
