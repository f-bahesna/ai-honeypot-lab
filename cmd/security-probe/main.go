// Command security-probe checks the lab's own services once and reports
// known CVEs for the versions they announce.
//
// Every result is one probe.finding event, written as a JSON line to stdout
// and to <LAB_DATA_DIR>/probe/events.jsonl. With API_URL set, the events are
// also sent to the central API as agent "probe-01". Logs go to stderr.
//
// Targets come from PROBE_TARGETS and must pass the allowlist in
// internal/probe; one bad target stops the whole run before any connection.
package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/config"
	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/intel"
	"github.com/f-bahesna/ai-honeypot-lab/internal/probe"
	"github.com/f-bahesna/ai-honeypot-lab/internal/shipper"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := start(ctx, os.Getenv, net.DefaultResolver.LookupNetIP, os.Stdout, slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	stop()
	os.Exit(code)
}

// shipTimeout bounds the final upload; unsent events stay in the file and
// go out with the next run.
var shipTimeout = 15 * time.Second

func start(ctx context.Context, getenv func(string) string, resolve probe.Resolver, stdout io.Writer, log *slog.Logger) int {
	cfg, err := config.LoadProbe(getenv)
	if err != nil {
		log.Error("config", "err", err)
		return 1
	}
	feed, err := intel.LoadFeed(cfg.FeedFile)
	if err != nil {
		log.Error("cve feed", "err", err)
		return 1
	}
	kev, err := intel.LoadKEV(cfg.KEVFile())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		kev = nil
		log.Info("no KEV catalog downloaded; using the KEV flags in the feed (make intel-update to refresh)")
	case err != nil:
		log.Error("kev catalog", "err", err)
		return 1
	default:
		log.Info("using CISA KEV catalog", "file", cfg.KEVFile(), "cves", len(kev))
	}
	targets, err := probe.ParseTargets(ctx, cfg.Targets, cfg.AllowedHosts, resolve)
	if err != nil {
		log.Error("targets refused; nothing was probed", "err", err)
		return 1
	}
	if err := os.MkdirAll(cfg.Dir(), 0o700); err != nil {
		log.Error("data dir", "err", err)
		return 1
	}
	f, err := os.OpenFile(cfg.EventsFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Error("events file", "err", err)
		return 1
	}
	defer f.Close()

	p := &probe.Prober{
		Feed: feed, KEV: kev, Timeout: cfg.Timeout,
		Rec: &events.Recorder{AgentID: cfg.AgentID, Sink: events.NewJSONLines(io.MultiWriter(stdout, f)), Log: log},
	}
	res := p.Run(ctx, targets)
	log.Info("probe finished", "targets", res.Targets, "findings", res.Findings, "unreachable", res.Unreachable, "unrecognized", res.Unknown)

	if cfg.APIURL != "" {
		ship(ctx, cfg, log)
	}
	return 0
}

func ship(ctx context.Context, cfg config.Probe, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, shipTimeout)
	defer cancel()
	s := &shipper.Shipper{
		APIURL: cfg.APIURL, AgentID: cfg.AgentID, Kind: "probe", EnrollToken: cfg.EnrollToken,
		EventsFile: cfg.EventsFile(), OffsetFile: cfg.OffsetFile(), TokenFile: cfg.TokenFile(), Log: log,
	}
	for {
		more, err := s.ShipOnce(ctx)
		if err != nil {
			log.Warn("could not send findings to the API; they stay in the file and go out with the next run", "err", err)
			return
		}
		if !more {
			return
		}
	}
}
