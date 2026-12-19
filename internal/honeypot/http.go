package honeypot

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

const (
	maxHTTPBody = 8 << 10
	fakeServer  = "Apache/2.4.41 (Ubuntu)" // a believable, old-looking banner
)

const loginPage = `<!doctype html><html><head><title>Admin Login</title></head><body>
<h1>Device Administration</h1>{{msg}}
<form method="post" action="/login">
<input name="username" placeholder="Username"><input name="password" type="password" placeholder="Password">
<button>Sign in</button></form></body></html>`

// HTTP is a fake admin panel. Every request becomes one event.
type HTTP struct{ Rec *events.Recorder }

// Handler returns the honeypot handler. It deliberately does not use
// http.ServeMux, which would clean "../" out of paths before we can see it.
func (h *HTTP) Handler() http.Handler { return http.HandlerFunc(h.serve) }

func (h *HTTP) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", fakeServer)
	r.Body = http.MaxBytesReader(w, r.Body, maxHTTPBody)

	ip, port := splitAddr(r.RemoteAddr)
	query, _ := url.QueryUnescape(r.URL.RawQuery)
	attrs := map[string]string{
		"service": "http", "remote_ip": ip, "remote_port": port,
		"method": r.Method, "path": r.URL.Path, "user_agent": r.UserAgent(),
	}
	if query != "" {
		attrs["query"] = query
	}

	if r.Method == http.MethodPost && r.URL.Path == "/login" {
		_ = r.ParseForm()
		user := r.PostForm.Get("username")
		// Never store the password itself: a real person who typed the wrong
		// host would leak a real credential into our logs. Length is enough
		// to spot empty or dictionary-style attempts.
		attrs["username"] = user
		attrs["password_len"] = strconv.Itoa(len(r.PostForm.Get("password")))
		h.Rec.Record(events.TypeHoneypotAuthAttempt, events.SeverityMedium, "honeypot:http",
			"HTTP login attempt user="+user, attrs)
		writeHTML(w, http.StatusUnauthorized, `<p>Invalid username or password.</p>`)
		return
	}

	body, _ := io.ReadAll(r.Body)
	if len(body) > 0 {
		decoded, err := url.QueryUnescape(string(body))
		if err != nil {
			decoded = string(body)
		}
		attrs["body"] = decoded
	}
	ind := Classify(r.URL.Path + "?" + query + " " + attrs["body"] + " " + r.UserAgent())
	summary := "HTTP " + r.Method + " " + r.URL.Path
	if ind.Name != "" {
		attrs["indicator"] = ind.Name
		summary = ind.Name + ": " + summary
	}
	h.Rec.Record(ind.Type, ind.Severity, "honeypot:http", summary, attrs)

	switch r.URL.Path {
	case "/", "/admin", "/login":
		writeHTML(w, http.StatusOK, "")
	default:
		http.Error(w, "Not Found", http.StatusNotFound)
	}
}

func writeHTML(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, strings.Replace(loginPage, "{{msg}}", msg, 1))
}

// Serve runs the HTTP honeypot on ln until ctx is cancelled.
func (h *HTTP) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           h.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	stop := context.AfterFunc(ctx, func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	})
	defer stop()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
