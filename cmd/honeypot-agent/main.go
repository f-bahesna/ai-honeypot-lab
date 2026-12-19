// Command honeypot-agent runs the decoy services and writes every observation
// as one JSON line to stdout and to EVENTS_FILE. Logs go to stderr, so
// `honeypot-agent | jq` shows only events.
//
// Phase 4 adds sending these events to the central API.
package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/f-bahesna/ai-honeypot-lab/internal/config"
	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/honeypot"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := start(ctx, os.Getenv, os.Stdout, slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	stop()
	os.Exit(code)
}

// start is main without process side effects. It returns the exit code.
func start(ctx context.Context, getenv func(string) string, stdout io.Writer, log *slog.Logger) int {
	cfg, err := config.LoadHoneypot(getenv)
	if err != nil {
		log.Error("config", "err", err)
		return 1
	}

	out := stdout
	if cfg.EventsFile != "" {
		// 0700/0600: the file holds attacker data and usernames; keep it private.
		if err := os.MkdirAll(filepath.Dir(cfg.EventsFile), 0o700); err != nil {
			log.Error("events dir", "err", err)
			return 1
		}
		f, err := os.OpenFile(cfg.EventsFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			log.Error("events file", "err", err)
			return 1
		}
		defer f.Close()
		out = io.MultiWriter(stdout, f)
	}
	rec := &honeypot.Recorder{AgentID: cfg.AgentID, Sink: events.NewJSONLines(out), Log: log}

	hostKey, err := honeypot.NewEphemeralHostKey()
	if err != nil {
		log.Error("host key", "err", err)
		return 1
	}
	sshLn, err := net.Listen("tcp", cfg.SSHAddr)
	if err != nil {
		log.Error("listen ssh", "err", err)
		return 1
	}
	httpLn, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		sshLn.Close()
		log.Error("listen http", "err", err)
		return 1
	}
	log.Info("honeypot running", "agent_id", cfg.AgentID, "ssh", sshLn.Addr().String(),
		"http", httpLn.Addr().String(), "events_file", cfg.EventsFile)

	// If either service fails, stop the other one too.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- (&honeypot.SSH{Rec: rec, HostKey: hostKey}).Serve(ctx, sshLn) }()
	go func() { errs <- (&honeypot.HTTP{Rec: rec}).Serve(ctx, httpLn) }()
	code := 0
	for range 2 {
		if err := <-errs; err != nil {
			log.Error("service stopped", "err", err)
			code = 1
			cancel()
		}
	}
	log.Info("honeypot stopped")
	return code
}
