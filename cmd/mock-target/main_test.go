package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestStart(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if code := start(cancelled, env(map[string]string{"MOCK_SSH_ADDR": "127.0.0.1:0", "MOCK_HTTP_ADDR": "127.0.0.1:0"}), quiet); code != 0 {
		t.Fatalf("clean start/stop: %d", code)
	}
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	for name, m := range map[string]map[string]string{
		"public bind":    {"MOCK_SSH_ADDR": "0.0.0.0:9022"},
		"ssh port busy":  {"MOCK_SSH_ADDR": busy.Addr().String(), "MOCK_HTTP_ADDR": "127.0.0.1:0"},
		"http port busy": {"MOCK_SSH_ADDR": "127.0.0.1:0", "MOCK_HTTP_ADDR": busy.Addr().String()},
	} {
		if code := start(context.Background(), env(m), quiet); code != 1 {
			t.Errorf("%s: exit %d, want 1", name, code)
		}
	}
}

func TestRun_OneServiceFailsStopsBoth(t *testing.T) {
	broken, _ := net.Listen("tcp", "127.0.0.1:0")
	broken.Close()
	ok, _ := net.Listen("tcp", "127.0.0.1:0")
	if code := run(context.Background(), broken, ok, quiet); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}
