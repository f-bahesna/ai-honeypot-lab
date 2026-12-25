package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/api"
	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store/storetest"
)

func handler() http.Handler {
	return api.NewHandler(api.Config{Now: time.Now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
}

func TestRun_ServesAndShutsDownGracefully(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, ln, handler(), slog.New(slog.NewTextHandler(io.Discard, nil))) }()

	deadline := time.Now().Add(2 * time.Second)
	for healthcheck(ln.Addr().String()) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("server never became healthy")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("shutdown error: %v", err)
	}
}

func TestRun_ReturnsServeError(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ln.Close() // Serve on a closed listener fails at once
	if err := run(context.Background(), ln, handler(), slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("want error")
	}
}

func TestHealthcheck_Failures(t *testing.T) {
	// Nothing listening.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if healthcheck(addr) != 1 {
		t.Error("closed port must be unhealthy")
	}
	// Listening but unhealthy.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	if healthcheck(srv.Listener.Addr().String()) != 1 {
		t.Error("503 must be unhealthy")
	}
}

// apiEnv is a valid API environment plus overrides.
func apiEnv(dbURL string, over map[string]string) func(string) string {
	full := map[string]string{
		"DATABASE_URL": dbURL, "API_ADMIN_TOKEN": "admin-0123456789abcdef0123", "AGENT_ENROLL_TOKEN": "enroll-0123456789abcdef012",
	}
	for k, v := range over {
		full[k] = v
	}
	return func(k string) string { return full[k] }
}

// Cases that end before the database is touched; they run without Postgres.
func TestStart_ConfigAndHealthcheck(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := closed.Addr().String()
	closed.Close()
	healthy := httptest.NewServer(handler())
	defer healthy.Close()

	cases := []struct {
		name string
		args []string
		env  map[string]string
		want int
	}{
		{"public bind refused", nil, map[string]string{"API_ADDR": "0.0.0.0:8080"}, 1},
		{"missing tokens", nil, map[string]string{"API_ADMIN_TOKEN": ""}, 1},
		{"healthcheck, nothing listening", []string{"healthcheck"}, map[string]string{"API_ADDR": closedAddr}, 1},
		{"healthcheck, healthy server", []string{"healthcheck"}, map[string]string{"API_ADDR": healthy.Listener.Addr().String()}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := start(context.Background(), tc.args, apiEnv("postgres://unused", tc.env), quiet); got != tc.want {
				t.Fatalf("exit code %d, want %d", got, tc.want)
			}
		})
	}
}

func TestStart_DatabaseAndPortFailures(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	dbURL := storetest.URL(t) // skips without TEST_DATABASE_URL
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()

	for name, over := range map[string]map[string]string{
		"database unreachable": {"API_ADDR": "127.0.0.1:0", "DATABASE_URL": "postgres://lab:x@127.0.0.1:1/db?connect_timeout=1"},
		"port already in use":  {"API_ADDR": busy.Addr().String(), "LLM_PROVIDER": "anthropic"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := start(context.Background(), nil, apiEnv(dbURL, over), quiet); got != 1 {
				t.Fatalf("exit code %d, want 1", got)
			}
		})
	}
}

// Full path through the real binary code and the real database:
// start, register an agent, send one event twice, read it back, stop.
func TestStart_ServesWithDatabase(t *testing.T) {
	dbURL := storetest.URL(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	vals := map[string]string{
		"API_ADDR": addr, "API_ADMIN_TOKEN": "admin-0123456789abcdef0123", "AGENT_ENROLL_TOKEN": "enroll-0123456789abcdef012",
		"INCIDENT_INTERVAL": "1s",
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- start(ctx, nil, apiEnv(dbURL, vals), slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	deadline := time.Now().Add(5 * time.Second)
	for healthcheck(addr) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("server never became healthy")
		}
		time.Sleep(20 * time.Millisecond)
	}

	call := func(method, path, token, body string, out any) int {
		req, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if out != nil {
			_ = json.NewDecoder(res.Body).Decode(out)
		}
		return res.StatusCode
	}
	var reg struct{ Token string }
	if code := call("POST", "/v1/agents/register", vals["AGENT_ENROLL_TOKEN"], `{"agent_id":"hp-01","kind":"honeypot"}`, &reg); code != 201 {
		t.Fatalf("register %d", code)
	}
	e := events.Event{ID: events.NewID(), AgentID: "hp-01", Type: events.TypeHoneypotAuthAttempt, Severity: events.SeverityMedium,
		Source: "honeypot:ssh", OccurredAt: time.Now(), Summary: "ssh login root",
		Attributes: map[string]string{"remote_ip": "192.0.2.1", "indicator": "canary_used", "canary_id": "aaaaaaaa"}}
	body, _ := json.Marshal(map[string]any{"events": []events.Event{e}})
	for i, want := range []int{1, 0} {
		var res struct{ Accepted int }
		if code := call("POST", "/v1/events", reg.Token, string(body), &res); code != 200 || res.Accepted != want {
			t.Fatalf("send %d: %d accepted %d, want %d", i+1, code, res.Accepted, want)
		}
	}
	var list struct{ Events []events.Event }
	if code := call("GET", "/v1/events", vals["API_ADMIN_TOKEN"], "", &list); code != 200 || len(list.Events) != 1 || list.Events[0].ID != e.ID {
		t.Fatalf("list %d %+v", code, list)
	}

	var rep struct {
		Provider  string
		Incidents []any
	}
	if code := call("GET", "/v1/report", vals["API_ADMIN_TOKEN"], "", &rep); code != 200 || rep.Provider != "mock" {
		t.Fatalf("report %d %+v", code, rep)
	}

	// The background check stores the incident without anyone asking.
	var incs struct{ Incidents []store.Incident }
	for deadline := time.Now().Add(10 * time.Second); len(incs.Incidents) == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no stored incident")
		}
		call("GET", "/v1/incidents?status=open", vals["API_ADMIN_TOKEN"], "", &incs)
	}
	if incs.Incidents[0].Rule != "canary_used" {
		t.Errorf("incidents %+v", incs)
	}

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d", code)
	}
}
