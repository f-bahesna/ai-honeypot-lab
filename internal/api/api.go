// Package api is the central server's HTTP layer.
//
// Phase 1 ships only the health endpoint. Later phases add agent
// registration, event ingestion, queries and reports to this same router.
package api

import (
	"encoding/json"
	"net/http"
	"time"
)

// Version is overridden at build time with -ldflags "-X github.com/f-bahesna/ai-honeypot-lab/internal/api.Version=...".
var Version = "dev"

// NewHandler builds the router.
func NewHandler(now func() time.Time) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"version": Version,
			"time":    now().UTC().Format(time.RFC3339),
		})
	})
	return securityHeaders(mux)
}

// securityHeaders sets headers that cost nothing and remove whole classes of
// browser-side mistakes if someone opens the API in a browser.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
