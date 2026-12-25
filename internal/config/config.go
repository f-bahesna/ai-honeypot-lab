// Package config loads settings from environment variables and enforces the
// lab's first security boundary: services listen on loopback by default.
//
// WHY: a honeypot lab that accidentally listens on 0.0.0.0 is a real,
// internet-reachable target on some networks. Failing closed is cheaper
// than remembering to check.
package config

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

// MinTokenLen is the shortest accepted admin or enroll token.
// `make .env` generates 48 hex characters.
const MinTokenLen = 24

// API holds the central API settings.
type API struct {
	Addr string
	// AllowPublicBind permits a non-loopback listen address. Only the Docker
	// setup sets it, because inside a container the process must listen on
	// 0.0.0.0 while Compose publishes the port on 127.0.0.1 of the host.
	AllowPublicBind bool
	DatabaseURL     string
	AdminToken      string
	EnrollToken     string
	// LLMProvider explains incidents in reports: mock (default, offline)
	// or anthropic (Claude; credentials from ANTHROPIC_API_KEY or `ant auth login`).
	LLMProvider string
	LLMModel    string
	// AlertWebhookURL receives new critical incidents. Empty: no alerts.
	AlertWebhookURL string
	// IncidentInterval is how often the rules run to update the incident list.
	IncidentInterval time.Duration
}

// LoadAPI reads API settings. getenv is injected so tests need no real env.
// There are no default tokens: a server that starts with a guessable key is
// worse than one that refuses to start.
func LoadAPI(getenv func(string) string) (API, error) {
	cfg := API{
		Addr:        envOr(getenv, "API_ADDR", "127.0.0.1:8080"),
		DatabaseURL: getenv("DATABASE_URL"),
		AdminToken:  getenv("API_ADMIN_TOKEN"),
		EnrollToken: getenv("AGENT_ENROLL_TOKEN"),
		LLMProvider: envOr(getenv, "LLM_PROVIDER", "mock"),
		LLMModel:    getenv("LLM_MODEL"),
	}
	var err error
	if cfg.AllowPublicBind, err = envBool(getenv, "API_ALLOW_PUBLIC_BIND"); err != nil {
		return API{}, err
	}
	if cfg.LLMProvider != "mock" && cfg.LLMProvider != "anthropic" {
		return API{}, fmt.Errorf("LLM_PROVIDER %q: mock or anthropic", cfg.LLMProvider)
	}
	if err := CheckBind(cfg.Addr, cfg.AllowPublicBind); err != nil {
		return API{}, err
	}
	if cfg.DatabaseURL == "" {
		return API{}, fmt.Errorf("DATABASE_URL: required (see .env.example)")
	}
	for name, tok := range map[string]string{"API_ADMIN_TOKEN": cfg.AdminToken, "AGENT_ENROLL_TOKEN": cfg.EnrollToken} {
		if err := checkToken(name, tok); err != nil {
			return API{}, err
		}
	}
	if cfg.AdminToken == cfg.EnrollToken {
		return API{}, fmt.Errorf("API_ADMIN_TOKEN and AGENT_ENROLL_TOKEN must differ: agents must never hold the admin key")
	}
	if cfg.AlertWebhookURL, err = checkWebhook(getenv("ALERT_WEBHOOK_URL")); err != nil {
		return API{}, err
	}
	every, err := time.ParseDuration(envOr(getenv, "INCIDENT_INTERVAL", "30s"))
	if err != nil || every < time.Second || every > time.Hour {
		return API{}, fmt.Errorf("INCIDENT_INTERVAL %q: a duration between 1s and 1h", getenv("INCIDENT_INTERVAL"))
	}
	cfg.IncidentInterval = every
	return cfg, nil
}

// checkWebhook accepts https anywhere and plain http only on this machine.
// Errors never show the URL: anyone who knows it can post to it.
func checkWebhook(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil ||
		(u.Scheme != "https" && !(u.Scheme == "http" && IsLoopbackHost(u.Hostname()))) {
		return "", fmt.Errorf("ALERT_WEBHOOK_URL: use https://host/path, or http:// on 127.0.0.1 only (value not shown)")
	}
	return raw, nil
}

func checkToken(name, tok string) error {
	if len(tok) < MinTokenLen || strings.HasPrefix(tok, "replace-with") {
		return fmt.Errorf("%s: required, at least %d characters (make .env generates one)", name, MinTokenLen)
	}
	return nil
}

// Honeypot holds the honeypot agent settings.
type Honeypot struct {
	AgentID  string
	SSHAddr  string
	HTTPAddr string
	// DataDir is the only directory the agent writes to or monitors.
	// The watched directory is always DataDir/watched and cannot be pointed
	// anywhere else, so the file monitor can never scan host files.
	DataDir         string
	FIMInterval     time.Duration
	AllowPublicBind bool
	// APIURL is the central API. Empty means offline: events go to the file only.
	APIURL       string
	EnrollToken  string
	ShipInterval time.Duration
	// HeartbeatInterval is how often the agent tells the API it is alive.
	// The API calls it offline after 3 missed heartbeats.
	HeartbeatInterval time.Duration
	// RulesFile adds attack signatures to the built-in ones. Empty: built-in only.
	RulesFile string
}

func (h Honeypot) EventsFile() string   { return filepath.Join(h.DataDir, "events.jsonl") }
func (h Honeypot) WatchedDir() string   { return filepath.Join(h.DataDir, "watched") }
func (h Honeypot) BaselineFile() string { return filepath.Join(h.DataDir, "baseline.json") }
func (h Honeypot) TokenFile() string    { return filepath.Join(h.DataDir, "agent-token") }
func (h Honeypot) CanaryFile() string   { return filepath.Join(h.DataDir, "canary.key") }
func (h Honeypot) OffsetFile() string   { return filepath.Join(h.DataDir, "shipped.offset") }

// LoadHoneypot reads honeypot agent settings.
func LoadHoneypot(getenv func(string) string) (Honeypot, error) {
	cfg := Honeypot{
		AgentID:   envOr(getenv, "AGENT_ID", "honeypot-01"),
		SSHAddr:   envOr(getenv, "HONEYPOT_SSH_ADDR", "127.0.0.1:2222"),
		HTTPAddr:  envOr(getenv, "HONEYPOT_HTTP_ADDR", "127.0.0.1:8081"),
		DataDir:   filepath.Clean(envOr(getenv, "LAB_DATA_DIR", "lab-data")),
		RulesFile: getenv("HONEYPOT_RULES"),
	}
	if !events.ValidAgentID(cfg.AgentID) {
		return Honeypot{}, fmt.Errorf("AGENT_ID %q: 3-64 chars, lowercase letters, digits, dash", cfg.AgentID)
	}
	if err := checkDataDir(cfg.DataDir); err != nil {
		return Honeypot{}, err
	}
	interval, err := time.ParseDuration(envOr(getenv, "FIM_INTERVAL", "5s"))
	if err != nil || interval < time.Second || interval > time.Hour {
		return Honeypot{}, fmt.Errorf("FIM_INTERVAL %q: a duration between 1s and 1h", getenv("FIM_INTERVAL"))
	}
	cfg.FIMInterval = interval
	if cfg.AllowPublicBind, err = envBool(getenv, "HONEYPOT_ALLOW_PUBLIC_BIND"); err != nil {
		return Honeypot{}, err
	}
	for _, addr := range []string{cfg.SSHAddr, cfg.HTTPAddr} {
		if err := CheckBind(addr, cfg.AllowPublicBind); err != nil {
			return Honeypot{}, err
		}
	}
	ship, err := time.ParseDuration(envOr(getenv, "SHIP_INTERVAL", "2s"))
	if err != nil || ship < 100*time.Millisecond || ship > time.Hour {
		return Honeypot{}, fmt.Errorf("SHIP_INTERVAL %q: a duration between 100ms and 1h", getenv("SHIP_INTERVAL"))
	}
	cfg.ShipInterval = ship
	beat, err := time.ParseDuration(envOr(getenv, "HEARTBEAT_INTERVAL", "30s"))
	if err != nil || beat < 5*time.Second || beat > time.Hour {
		return Honeypot{}, fmt.Errorf("HEARTBEAT_INTERVAL %q: a duration between 5s and 1h", getenv("HEARTBEAT_INTERVAL"))
	}
	cfg.HeartbeatInterval = beat
	cfg.EnrollToken = getenv("AGENT_ENROLL_TOKEN")
	if cfg.APIURL, err = loadAPIURL(getenv); err != nil {
		return Honeypot{}, err
	}
	return cfg, nil
}

// Probe holds the security probe settings.
type Probe struct {
	AgentID string
	// Targets are proto://host:port entries; the probe package validates
	// them against the allowlist before any connection is made.
	Targets      []string
	AllowedHosts []string
	FeedFile     string
	DataDir      string
	Timeout      time.Duration
	APIURL       string
	EnrollToken  string
}

// DefaultProbeTargets are the mock target and the lab's own honeypot.
const DefaultProbeTargets = "ssh://127.0.0.1:9022,http://127.0.0.1:9080,ssh://127.0.0.1:2222,http://127.0.0.1:8081"

func (p Probe) dir() string        { return filepath.Join(p.DataDir, "probe") }
func (p Probe) EventsFile() string { return filepath.Join(p.dir(), "events.jsonl") }
func (p Probe) TokenFile() string  { return filepath.Join(p.dir(), "agent-token") }
func (p Probe) OffsetFile() string { return filepath.Join(p.dir(), "shipped.offset") }
func (p Probe) KEVFile() string    { return filepath.Join(p.DataDir, "kev.json") }
func (p Probe) Dir() string        { return p.dir() }

// LoadProbe reads security probe settings.
func LoadProbe(getenv func(string) string) (Probe, error) {
	cfg := Probe{
		AgentID:      envOr(getenv, "PROBE_AGENT_ID", "probe-01"),
		Targets:      splitList(envOr(getenv, "PROBE_TARGETS", DefaultProbeTargets)),
		AllowedHosts: splitList(getenv("PROBE_ALLOWED_HOSTS")),
		FeedFile:     envOr(getenv, "PROBE_FEED", "data/cve-feed.json"),
		DataDir:      filepath.Clean(envOr(getenv, "LAB_DATA_DIR", "lab-data")),
		EnrollToken:  getenv("AGENT_ENROLL_TOKEN"),
	}
	if !events.ValidAgentID(cfg.AgentID) {
		return Probe{}, fmt.Errorf("PROBE_AGENT_ID %q: 3-64 chars, lowercase letters, digits, dash", cfg.AgentID)
	}
	if err := checkDataDir(cfg.DataDir); err != nil {
		return Probe{}, err
	}
	timeout, err := time.ParseDuration(envOr(getenv, "PROBE_TIMEOUT", "3s"))
	if err != nil || timeout < 100*time.Millisecond || timeout > 30*time.Second {
		return Probe{}, fmt.Errorf("PROBE_TIMEOUT %q: a duration between 100ms and 30s", getenv("PROBE_TIMEOUT"))
	}
	cfg.Timeout = timeout
	if cfg.APIURL, err = loadAPIURL(getenv); err != nil {
		return Probe{}, err
	}
	return cfg, nil
}

// Mock holds the mock target settings.
type Mock struct {
	SSHAddr, HTTPAddr string
	AllowPublicBind   bool
}

// LoadMock reads mock target settings.
func LoadMock(getenv func(string) string) (Mock, error) {
	cfg := Mock{
		SSHAddr:  envOr(getenv, "MOCK_SSH_ADDR", "127.0.0.1:9022"),
		HTTPAddr: envOr(getenv, "MOCK_HTTP_ADDR", "127.0.0.1:9080"),
	}
	var err error
	if cfg.AllowPublicBind, err = envBool(getenv, "MOCK_ALLOW_PUBLIC_BIND"); err != nil {
		return Mock{}, err
	}
	for _, addr := range []string{cfg.SSHAddr, cfg.HTTPAddr} {
		if err := CheckBind(addr, cfg.AllowPublicBind); err != nil {
			return Mock{}, err
		}
	}
	return cfg, nil
}

func checkDataDir(dir string) error {
	if dir == "/" || dir == "." {
		return fmt.Errorf("LAB_DATA_DIR %q: use a dedicated directory such as lab-data", dir)
	}
	return nil
}

// loadAPIURL reads API_URL. Empty means offline.
func loadAPIURL(getenv func(string) string) (string, error) {
	raw := strings.TrimRight(getenv("API_URL"), "/")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return "", fmt.Errorf("API_URL %q: use http(s)://host:port with no user, password or query", raw)
	}
	return raw, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// CheckBind returns an error when addr would listen beyond loopback and
// allowPublic is false.
func CheckBind(addr string, allowPublic bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("listen address %q: bad port", addr)
	}
	if allowPublic || IsLoopbackHost(host) {
		return nil
	}
	return fmt.Errorf("listen address %q is not loopback; set the matching *_ALLOW_PUBLIC_BIND=true only inside an isolated container", addr)
}

// IsLoopbackHost reports whether host is "localhost" or a loopback IP.
// An empty host means "all interfaces" and is not loopback.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func envOr(getenv func(string) string, key, def string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return def
}

func envBool(getenv func(string) string, key string) (bool, error) {
	v := getenv(key)
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s: %w", key, err)
	}
	return b, nil
}
