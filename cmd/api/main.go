// Command api is the central server: agents register here and send their
// events, which are stored in PostgreSQL and can be queried by the admin.
//
// Usage:
//
//	api              run the server
//	api healthcheck  exit 0 if the local server answers /healthz (used by Docker)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/alert"
	"github.com/f-bahesna/ai-honeypot-lab/internal/analyzer"
	"github.com/f-bahesna/ai-honeypot-lab/internal/api"
	"github.com/f-bahesna/ai-honeypot-lab/internal/config"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := start(ctx, os.Args[1:], os.Getenv, slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	stop()
	os.Exit(code)
}

// start is main without process side effects, so tests can drive it.
// It returns the process exit code.
func start(ctx context.Context, args []string, getenv func(string) string, log *slog.Logger) int {
	cfg, err := config.LoadAPI(getenv)
	if err != nil {
		log.Error("config", "err", err)
		return 1
	}
	if len(args) > 0 && args[0] == "healthcheck" {
		return healthcheck(cfg.Addr)
	}
	openCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	db, err := store.Open(openCtx, cfg.DatabaseURL)
	cancel()
	if err != nil {
		log.Error("database", "err", err)
		return 1
	}
	defer db.Close()
	var llm analyzer.LLM = analyzer.Mock{}
	if cfg.LLMProvider == "anthropic" {
		llm = analyzer.NewAnthropic(cfg.LLMModel)
	}
	log.Info("report explanations", "llm", llm.Name())
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		log.Error("listen", "err", err)
		return 1
	}
	monCtx, stopMon := context.WithCancel(ctx)
	monDone := make(chan struct{})
	mon := &alert.Monitor{Store: db, WebhookURL: cfg.AlertWebhookURL, Interval: cfg.IncidentInterval, Now: time.Now, Log: log}
	go func() { defer close(monDone); mon.Run(monCtx) }()
	defer func() { stopMon(); <-monDone }() // before db.Close
	log.Info("incident monitor", "interval", cfg.IncidentInterval.String(), "alerts", cfg.AlertWebhookURL != "")
	h := api.NewHandler(api.Config{
		Store: db, Analyzer: &analyzer.Analyzer{LLM: llm},
		AdminToken: cfg.AdminToken, EnrollToken: cfg.EnrollToken, Now: time.Now, Log: log,
	})
	if err := run(ctx, ln, h, log); err != nil {
		log.Error("server stopped", "err", err)
		return 1
	}
	return 0
}

// run serves on ln until ctx is cancelled, then shuts down gracefully.
// The listener is passed in so tests can use a random free port.
func run(ctx context.Context, ln net.Listener, h http.Handler, log *slog.Logger) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second, // slowloris protection
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      90 * time.Second, // a report may wait for up to 3 rounds of LLM calls (60 s)
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("api listening", "addr", ln.Addr().String(), "version", api.Version)
		errCh <- srv.Serve(ln)
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errCh; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func healthcheck(addr string) int {
	_, port, _ := net.SplitHostPort(addr) // already validated by config
	c := http.Client{Timeout: 2 * time.Second}
	res, err := c.Get(fmt.Sprintf("http://127.0.0.1:%s/healthz", port))
	if err != nil {
		return 1
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
