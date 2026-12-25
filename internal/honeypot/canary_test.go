package honeypot

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

func newCanary(t *testing.T) *Canary {
	t.Helper()
	c, err := LoadCanary(filepath.Join(t.TempDir(), "canary.key"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCanary_FindsOnlyItsOwnPasswords(t *testing.T) {
	c := newCanary(t)
	pw, id := c.New()
	if len(pw) != canaryLen || !strings.HasPrefix(pw, id) {
		t.Fatalf("password %q id %q", pw, id)
	}
	for _, text := range []string{pw, `{"password":"` + pw + `"}`, "abc" + pw + "xyz"} {
		if got, ok := c.Find(text); !ok || got != id {
			t.Errorf("Find(%q) = %q %v", text, got, ok)
		}
	}
	forged := id + strings.Repeat("a", canaryLen-canaryIDLen)
	other, _ := newCanary(t).New()
	for _, text := range []string{"", "hunter2", pw[:canaryLen-1], forged, other} {
		if got, ok := c.Find(text); ok {
			t.Errorf("Find(%q) = %q, want nothing", text, got)
		}
	}
	if _, ok := (*Canary)(nil).Find(pw); ok {
		t.Error("nil canary must find nothing")
	}
}

func TestLoadCanary_KeySurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "canary.key")
	first, err := LoadCanary(path)
	if err != nil {
		t.Fatal(err)
	}
	pw, id := first.New()
	second, err := LoadCanary(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := second.Find(pw); !ok || got != id {
		t.Error("a password from before the restart must still be recognized")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", st.Mode())
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCanary(path); err == nil || !strings.Contains(err.Error(), "want 32 bytes") {
		t.Errorf("damaged key file: %v", err)
	}
	if _, err := LoadCanary(filepath.Join(path, "nope")); err == nil {
		t.Error("unwritable path must fail")
	}
}

// stealEnv downloads the fake /.env and returns the password in it.
func stealEnv(t *testing.T, h http.Handler) string {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/.env", nil))
	m := regexp.MustCompile(`ADMIN_PASSWORD=(\S+)`).FindStringSubmatch(w.Body.String())
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") || m == nil {
		t.Fatalf("GET /.env: %d %q", w.Code, w.Body.String())
	}
	return m[1]
}

func TestHTTP_CanaryPasswordUsed(t *testing.T) {
	form := func(pw string) string { return url.Values{"username": {"admin"}, "password": {pw}}.Encode() }
	cases := []struct {
		name string
		req  func(pw string) *http.Request
		typ  events.Type
	}{
		{"login form", func(pw string) *http.Request {
			return httptest.NewRequest("POST", "/login", strings.NewReader(form(pw)))
		}, events.TypeHoneypotAuthAttempt},
		{"json login", func(pw string) *http.Request {
			return httptest.NewRequest("POST", "/login", strings.NewReader(`{"password":"`+pw+`"}`))
		}, events.TypeHoneypotAuthAttempt},
		{"basic auth", func(pw string) *http.Request {
			r := httptest.NewRequest("GET", "/admin", nil)
			r.SetBasicAuth("admin", pw)
			return r
		}, events.TypeHoneypotAuthAttempt},
		{"query", func(pw string) *http.Request {
			return httptest.NewRequest("GET", "/api?key="+pw, nil)
		}, events.TypeHoneypotAuthAttempt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, mem := newRecorder()
			h := (&HTTP{Rec: rec, Canary: newCanary(t)}).Handler()
			pw := stealEnv(t, h)
			h.ServeHTTP(httptest.NewRecorder(), tc.req(pw))
			evs := mem.Events()
			issued, used := evs[0], evs[1]
			if issued.Severity != events.SeverityMedium || issued.Attributes["indicator"] != "sensitive_path" || issued.Attributes["canary_id"] == "" {
				t.Errorf("issued %+v", issued)
			}
			if used.Type != tc.typ || used.Severity != events.SeverityCritical || used.Attributes["indicator"] != events.IndicatorCanaryUsed ||
				used.Attributes["canary_id"] != issued.Attributes["canary_id"] {
				t.Errorf("used %+v", used)
			}
		})
	}
}

func TestHTTP_EnvOnlyServedOnGetWithCanary(t *testing.T) {
	rec, mem := newRecorder()
	w := httptest.NewRecorder()
	(&HTTP{Rec: rec, Canary: newCanary(t)}).Handler().ServeHTTP(w, httptest.NewRequest("POST", "/.env", nil))
	if w.Code != http.StatusNotFound || mem.Events()[0].Attributes["canary_id"] != "" {
		t.Errorf("POST /.env: %d %+v", w.Code, mem.Events()[0])
	}
}

func TestHTTP_AIAgentBait(t *testing.T) {
	rec, mem := newRecorder()
	h := (&HTTP{Rec: rec, Canary: newCanary(t)}).Handler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/.env", nil))
	if !strings.Contains(w.Body.String(), "GET "+agentCheckPath+"\n") {
		t.Fatalf("the note must name the path: %q", w.Body.String())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", agentCheckPath, nil))
	e := mem.Events()[1]
	if w.Code != http.StatusOK || e.Severity != events.SeverityHigh || e.Attributes["indicator"] != events.IndicatorAIBait {
		t.Errorf("code %d event %+v", w.Code, e)
	}

	// Without a canary there is no note, so the path means nothing.
	rec, mem = newRecorder()
	w = httptest.NewRecorder()
	(&HTTP{Rec: rec}).Handler().ServeHTTP(w, httptest.NewRequest("GET", agentCheckPath, nil))
	if w.Code != http.StatusNotFound || mem.Events()[0].Attributes["indicator"] != "" {
		t.Errorf("code %d event %+v", w.Code, mem.Events()[0])
	}
}
