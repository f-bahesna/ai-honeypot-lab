// Package mocktarget is a fake "old server" for the probe to look at.
//
// It only announces outdated versions (OpenSSH 9.1, Apache httpd 2.4.49);
// behind the banners there is no SSH protocol and no file serving at all,
// so there is nothing to exploit. It exists so the probe has a known-bad
// target without anyone running real vulnerable software.
package mocktarget

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// What the mock pretends to run.
const (
	SSHBanner  = "SSH-2.0-OpenSSH_9.1"
	HTTPServer = "Apache/2.4.49 (Unix)"
)

// ServeSSH writes the banner to each connection and closes it.
func ServeSSH(ctx context.Context, ln net.Listener, log *slog.Logger) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		log.Info("mock ssh: connection", "from", conn.RemoteAddr().String())
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, SSHBanner+"\r\n")
		conn.Close()
	}
}

// Handler answers every request with the old Server header and a short note.
func Handler(log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Info("mock http: request", "from", r.RemoteAddr, "method", r.Method, "path", r.URL.Path)
		w.Header().Set("Server", HTTPServer)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ai-honeypot-lab mock target: it only claims to be "+HTTPServer+". Nothing here is vulnerable.\n")
	})
}

// ServeHTTP serves Handler on ln until ctx is cancelled.
func ServeHTTP(ctx context.Context, ln net.Listener, log *slog.Logger) error {
	srv := &http.Server{Handler: Handler(log), ReadHeaderTimeout: 2 * time.Second, MaxHeaderBytes: 8 << 10}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
