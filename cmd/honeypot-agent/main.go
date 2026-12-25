// Command honeypot-agent runs the decoy services and the file integrity
// monitor. Every observation is written as one JSON line to stdout and to
// <LAB_DATA_DIR>/events.jsonl. Logs go to stderr, so
// `honeypot-agent | jq` shows only events.
//
// When API_URL is set, a shipper sends new lines of events.jsonl to the
// central API. The API being down never stops the honeypot.
//
// Usage:
//
//	honeypot-agent           run honeypot + file monitor (+ shipper)
//	honeypot-agent baseline  (re)create the file baseline and exit
package main

import (
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/f-bahesna/ai-honeypot-lab/internal/config"
	"github.com/f-bahesna/ai-honeypot-lab/internal/detection"
	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/honeypot"
	"github.com/f-bahesna/ai-honeypot-lab/internal/shipper"
)

// version is set at build time: -ldflags "-X main.version=v1.0.0".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := start(ctx, os.Args[1:], os.Getenv, os.Stdout, slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	stop()
	os.Exit(code)
}

// start is main without process side effects. It returns the exit code.
func start(ctx context.Context, args []string, getenv func(string) string, stdout io.Writer, log *slog.Logger) int {
	cfg, err := config.LoadHoneypot(getenv)
	if err != nil {
		log.Error("config", "err", err)
		return 1
	}
	// 0700: the data dir holds attacker data, usernames and file hashes.
	if err := os.MkdirAll(cfg.WatchedDir(), 0o700); err != nil {
		log.Error("data dir", "err", err)
		return 1
	}

	if len(args) > 0 && args[0] == "baseline" {
		snap, err := makeBaseline(cfg)
		if err != nil {
			log.Error("baseline", "err", err)
			return 1
		}
		log.Info("baseline saved", "file", cfg.BaselineFile(), "files", len(snap))
		return 0
	}

	baseline, err := detection.LoadBaseline(cfg.BaselineFile())
	if errors.Is(err, fs.ErrNotExist) {
		// First run: trust what is there now. Documented in Module 2.
		baseline, err = makeBaseline(cfg)
		log.Info("no baseline found; created one from the current files", "files", len(baseline))
	}
	if err != nil {
		log.Error("baseline", "err", err)
		return 1
	}

	f, err := os.OpenFile(cfg.EventsFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Error("events file", "err", err)
		return 1
	}
	defer f.Close()
	rec := &events.Recorder{AgentID: cfg.AgentID, Sink: events.NewJSONLines(io.MultiWriter(stdout, f)), Log: log}

	hostKey, err := honeypot.NewEphemeralHostKey()
	if err != nil {
		log.Error("host key", "err", err)
		return 1
	}
	rules, err := honeypot.LoadRules(cfg.RulesFile)
	if err != nil {
		log.Error("attack rules", "err", err)
		return 1
	}
	canary, err := honeypot.LoadCanary(cfg.CanaryFile())
	if err != nil {
		log.Error("canary", "err", err)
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
	log.Info("agent running", "agent_id", cfg.AgentID, "ssh", sshLn.Addr().String(),
		"http", httpLn.Addr().String(), "watched_dir", cfg.WatchedDir(), "rules", len(rules), "fim_interval", cfg.FIMInterval.String(),
		"api", cmp.Or(cfg.APIURL, "offline (API_URL not set)"))

	// If any service fails, stop the others too.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	mon := &detection.Monitor{Dir: cfg.WatchedDir(), Baseline: baseline, Interval: cfg.FIMInterval, Rec: rec}
	services := []func() error{
		func() error { return (&honeypot.SSH{Rec: rec, HostKey: hostKey, Canary: canary}).Serve(ctx, sshLn) },
		func() error { return (&honeypot.HTTP{Rec: rec, Canary: canary, Rules: rules}).Serve(ctx, httpLn) },
		func() error { return mon.Run(ctx) },
	}
	if cfg.APIURL != "" {
		sh := &shipper.Shipper{
			APIURL: cfg.APIURL, AgentID: cfg.AgentID, Kind: "honeypot", EnrollToken: cfg.EnrollToken,
			EventsFile: cfg.EventsFile(), OffsetFile: cfg.OffsetFile(), TokenFile: cfg.TokenFile(),
			Interval: cfg.ShipInterval, Log: log,
			// The listeners stop the whole agent if they fail, so while it runs they are ok.
			HeartbeatEvery: cfg.HeartbeatInterval, Version: version,
			Health: func() map[string]string {
				return map[string]string{"ssh": "ok", "http": "ok", "fim": mon.Health()}
			},
		}
		services = append(services, func() error { return sh.Run(ctx) })
	}
	errs := make(chan error, len(services))
	for _, svc := range services {
		go func() { errs <- svc() }()
	}
	code := 0
	for range services {
		if err := <-errs; err != nil {
			log.Error("service stopped", "err", err)
			code = 1
			cancel()
		}
	}
	log.Info("agent stopped")
	return code
}

func makeBaseline(cfg config.Honeypot) (detection.Snapshot, error) {
	snap, err := detection.Scan(cfg.WatchedDir())
	if err != nil {
		return nil, err
	}
	return snap, detection.SaveBaseline(cfg.BaselineFile(), snap)
}
