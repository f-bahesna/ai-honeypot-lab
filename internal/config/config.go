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
	}
	var err error
	if cfg.AllowPublicBind, err = envBool(getenv, "API_ALLOW_PUBLIC_BIND"); err != nil {
		return API{}, err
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
	return cfg, nil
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
}

func (h Honeypot) EventsFile() string   { return filepath.Join(h.DataDir, "events.jsonl") }
func (h Honeypot) WatchedDir() string   { return filepath.Join(h.DataDir, "watched") }
func (h Honeypot) BaselineFile() string { return filepath.Join(h.DataDir, "baseline.json") }
func (h Honeypot) TokenFile() string    { return filepath.Join(h.DataDir, "agent-token") }
func (h Honeypot) OffsetFile() string   { return filepath.Join(h.DataDir, "shipped.offset") }

// LoadHoneypot reads honeypot agent settings.
func LoadHoneypot(getenv func(string) string) (Honeypot, error) {
	cfg := Honeypot{
		AgentID:  envOr(getenv, "AGENT_ID", "honeypot-01"),
		SSHAddr:  envOr(getenv, "HONEYPOT_SSH_ADDR", "127.0.0.1:2222"),
		HTTPAddr: envOr(getenv, "HONEYPOT_HTTP_ADDR", "127.0.0.1:8081"),
		DataDir:  filepath.Clean(envOr(getenv, "LAB_DATA_DIR", "lab-data")),
	}
	if !events.ValidAgentID(cfg.AgentID) {
		return Honeypot{}, fmt.Errorf("AGENT_ID %q: 3-64 chars, lowercase letters, digits, dash", cfg.AgentID)
	}
	if cfg.DataDir == "/" || cfg.DataDir == "." {
		return Honeypot{}, fmt.Errorf("LAB_DATA_DIR %q: use a dedicated directory such as lab-data", cfg.DataDir)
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
	cfg.APIURL = strings.TrimRight(getenv("API_URL"), "/")
	cfg.EnrollToken = getenv("AGENT_ENROLL_TOKEN")
	if cfg.APIURL != "" {
		u, err := url.Parse(cfg.APIURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" {
			return Honeypot{}, fmt.Errorf("API_URL %q: use http(s)://host:port with no user, password or query", cfg.APIURL)
		}
	}
	return cfg, nil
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
