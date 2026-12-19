// Command api is the central server: it will receive events from agents,
// store them, and serve reports. Phase 1: health endpoint only.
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

	"github.com/f-bahesna/ai-honeypot-lab/internal/api"
	"github.com/f-bahesna/ai-honeypot-lab/internal/config"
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
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		log.Error("listen", "err", err)
		return 1
	}
	if err := run(ctx, ln, log); err != nil {
		log.Error("server stopped", "err", err)
		return 1
	}
	return 0
}

// run serves on ln until ctx is cancelled, then shuts down gracefully.
// The listener is passed in so tests can use a random free port.
func run(ctx context.Context, ln net.Listener, log *slog.Logger) error {
	srv := &http.Server{
		Handler:           api.NewHandler(time.Now),
		ReadHeaderTimeout: 5 * time.Second, // slowloris protection
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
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
