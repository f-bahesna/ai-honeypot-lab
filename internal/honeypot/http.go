package honeypot

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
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
type HTTP struct {
	Rec    *events.Recorder
	Canary *Canary // nil: /.env answers 404 like any unknown path
	Rules  Rules   // nil: the built-in rules
}

// Handler returns the honeypot handler. It deliberately does not use
// http.ServeMux, which would clean "../" out of paths before we can see it.
func (h *HTTP) Handler() http.Handler { return http.HandlerFunc(h.serve) }

func (h *HTTP) serve(w http.ResponseWriter, r *http.Request) {
	rules := h.Rules
	if rules == nil {
		rules = DefaultRules()
	}
	w.Header().Set("Server", fakeServer)
	r.Body = http.MaxBytesReader(w, r.Body, maxHTTPBody)

	ip, port := splitAddr(r.RemoteAddr)
	query := decode(r.URL.RawQuery)
	attrs := map[string]string{
		"service": "http", "remote_ip": ip, "remote_port": port,
		"method": r.Method, "path": r.URL.Path, "user_agent": r.UserAgent(),
	}
	if query != "" {
		attrs["query"] = query
	}

	raw, _ := io.ReadAll(r.Body)
	body := decode(string(raw))
	ind := rules.Classify(r.URL.Path + "?" + query + " " + body + " " + r.UserAgent())
	if ind.Name == "" {
		if hdr, name := rules.ClassifyHeaders(r.Header); hdr.Name != "" {
			ind = hdr
			attrs["indicator_header"], attrs["header_value"] = name, strings.Join(r.Header[name], ", ")
		}
	}
	if h.Canary != nil && r.URL.Path == agentCheckPath && ind.Severity.Rank() < events.SeverityHigh.Rank() {
		ind = Indicator{Name: events.IndicatorAIBait, Type: events.TypeHoneypotConnection, Severity: events.SeverityHigh, Attack: []string{events.AttackAI}}
	}
	_, basicPw, _ := r.BasicAuth()
	if id, ok := h.Canary.Find(query + " " + body + " " + basicPw); ok {
		ind = Indicator{Name: events.IndicatorCanaryUsed, Type: events.TypeHoneypotAuthAttempt, Severity: events.SeverityCritical, Attack: []string{events.AttackValidAccounts}}
		attrs["canary_id"] = id
	}
	if ind.Name != "" {
		attrs["indicator"] = ind.Name
	}
	techniques := ind.Attack

	if r.Method == http.MethodPost && r.URL.Path == "/login" {
		form, _ := url.ParseQuery(string(raw)) // keeps the pairs it can read
		user := form.Get("username")
		attrs["username"] = user
		attrs["password_len"] = strconv.Itoa(len(form.Get("password")))
		// The body is classified but never recorded: it holds the password.
		if ind.Name != events.IndicatorCanaryUsed {
			techniques = append(slices.Clone(techniques), events.AttackBruteForce)
		}
		attrs["attack"] = attackAttr(techniques...)
		sev, summary := events.SeverityMedium, "HTTP login attempt user="+user
		if ind.Name != "" {
			summary = ind.Name + ": " + summary
			if ind.Severity.Rank() > sev.Rank() {
				sev = ind.Severity
			}
		}
		h.Rec.Record(events.TypeHoneypotAuthAttempt, sev, "honeypot:http", summary, attrs)
		writeHTML(w, http.StatusUnauthorized, `<p>Invalid username or password.</p>`)
		return
	}

	if body != "" {
		attrs["body"] = body
	}
	var bait string
	if h.Canary != nil && r.Method == http.MethodGet && r.URL.Path == "/.env" {
		var password string
		password, attrs["canary_id"] = h.Canary.New()
		bait = envFile(password)
		techniques = append(slices.Clone(techniques), events.AttackCredentialsInFile)
	}
	if len(techniques) > 0 {
		attrs["attack"] = attackAttr(techniques...)
	}
	summary := "HTTP " + r.Method + " " + r.URL.Path
	if ind.Name != "" {
		summary = ind.Name + ": " + summary
	}
	h.Rec.Record(ind.Type, ind.Severity, "honeypot:http", summary, attrs)

	if bait != "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, bait)
		return
	}
	if h.Canary != nil && r.URL.Path == agentCheckPath {
		_, _ = io.WriteString(w, "ok\n")
		return
	}
	switch r.URL.Path {
	case "/", "/admin", "/login":
		writeHTML(w, http.StatusOK, "")
	default:
		http.Error(w, "Not Found", http.StatusNotFound)
	}
}

// decode URL-decodes s. Broken encoding must not hide a payload, so text that
// cannot be decoded is used as it is.
func decode(s string) string {
	if d, err := url.QueryUnescape(s); err == nil {
		return d
	}
	return s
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
