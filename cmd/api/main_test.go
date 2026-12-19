package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRun_ServesAndShutsDownGracefully(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, ln, slog.New(slog.NewTextHandler(io.Discard, nil))) }()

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
	if err := run(context.Background(), ln, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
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

func TestStart_ExitCodes(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	cases := []struct {
		name string
		args []string
		env  map[string]string
		want int
	}{
		{"public bind refused", nil, map[string]string{"API_ADDR": "0.0.0.0:8080"}, 1},
		{"healthcheck with nothing listening", []string{"healthcheck"}, map[string]string{"API_ADDR": busy.Addr().String() + "0"}, 1},
		{"port already in use", nil, map[string]string{"API_ADDR": busy.Addr().String()}, 1},
		{"clean start and stop", nil, map[string]string{"API_ADDR": "127.0.0.1:0"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := start(cancelled, tc.args, env(tc.env), quiet); got != tc.want {
				t.Fatalf("exit code %d, want %d", got, tc.want)
			}
		})
	}
}
