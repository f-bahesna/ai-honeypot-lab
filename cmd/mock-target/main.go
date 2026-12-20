// Command mock-target pretends to be outdated software so the security
// probe has something to find. It only sends banners; see internal/mocktarget.
//
// Listens on 127.0.0.1:9022 (SSH banner) and 127.0.0.1:9080 (HTTP).
package main

import (
	"context"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/f-bahesna/ai-honeypot-lab/internal/config"
	"github.com/f-bahesna/ai-honeypot-lab/internal/mocktarget"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := start(ctx, os.Getenv, slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	stop()
	os.Exit(code)
}

func start(ctx context.Context, getenv func(string) string, log *slog.Logger) int {
	cfg, err := config.LoadMock(getenv)
	if err != nil {
		log.Error("config", "err", err)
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
	log.Info("mock target running", "ssh", sshLn.Addr().String(), "ssh_banner", mocktarget.SSHBanner,
		"http", httpLn.Addr().String(), "http_server", mocktarget.HTTPServer)
	return run(ctx, sshLn, httpLn, log)
}

// run serves both listeners until ctx ends; if one fails, both stop.
func run(ctx context.Context, sshLn, httpLn net.Listener, log *slog.Logger) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- mocktarget.ServeSSH(ctx, sshLn, log) }()
	go func() { errs <- mocktarget.ServeHTTP(ctx, httpLn, log) }()
	code := 0
	for range 2 {
		if err := <-errs; err != nil {
			log.Error("service stopped", "err", err)
			code = 1
			cancel()
		}
	}
	return code
}
