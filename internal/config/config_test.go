package config

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// apiEnv is a valid API environment plus overrides.
func apiEnv(over map[string]string) func(string) string {
	m := map[string]string{
		"DATABASE_URL":       "postgres://lab:pw@127.0.0.1:55432/db",
		"API_ADMIN_TOKEN":    "admin-0123456789abcdef0123",
		"AGENT_ENROLL_TOKEN": "enroll-0123456789abcdef012",
	}
	for k, v := range over {
		m[k] = v
	}
	return env(m)
}

func TestLoadAPI_DefaultsToLoopback(t *testing.T) {
	cfg, err := LoadAPI(apiEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "127.0.0.1:8080" || cfg.AllowPublicBind || cfg.DatabaseURL == "" || cfg.LLMProvider != "mock" || cfg.LLMModel != "" {
		t.Fatalf("unexpected default %+v", cfg)
	}
}

// Security boundary: no default or weak keys, and agents never get the admin key.
func TestLoadAPI_TokensAndDatabase(t *testing.T) {
	cases := map[string]map[string]string{
		"no database":         {"DATABASE_URL": ""},
		"no admin token":      {"API_ADMIN_TOKEN": ""},
		"short enroll token":  {"AGENT_ENROLL_TOKEN": "short"},
		"placeholder token":   {"API_ADMIN_TOKEN": "replace-with-random-admin-token"},
		"same token for both": {"AGENT_ENROLL_TOKEN": "admin-0123456789abcdef0123"},
		"unknown llm":         {"LLM_PROVIDER": "openai"},
	}
	for name, m := range cases {
		if _, err := LoadAPI(apiEnv(m)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// Security boundary: the API refuses to listen publicly unless explicitly told.
func TestLoadAPI_RefusesPublicBindByDefault(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8080", ":8080", "[::]:8080", "192.168.1.10:8080", "example.com:8080"} {
		if _, err := LoadAPI(apiEnv(map[string]string{"API_ADDR": addr})); err == nil {
			t.Errorf("%s: want refusal", addr)
		}
	}
}

func TestLoadAPI_AllowsPublicBindWhenOptedIn(t *testing.T) {
	cfg, err := LoadAPI(apiEnv(map[string]string{"API_ADDR": "0.0.0.0:8080", "API_ALLOW_PUBLIC_BIND": "true"}))
	if err != nil || !cfg.AllowPublicBind {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
}

func TestLoadAPI_BadInput(t *testing.T) {
	cases := map[string]map[string]string{
		"bad bool":    {"API_ALLOW_PUBLIC_BIND": "maybe"},
		"no port":     {"API_ADDR": "127.0.0.1"},
		"port range":  {"API_ADDR": "127.0.0.1:70000"},
		"port letter": {"API_ADDR": "127.0.0.1:http"},
	}
	for name, m := range cases {
		if _, err := LoadAPI(apiEnv(m)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1": true, "127.5.5.5": true, "::1": true, "LOCALHOST": true,
		"": false, "0.0.0.0": false, "10.0.0.1": false, "localhost.evil.com": false,
	} {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("%q: got %v want %v", host, got, want)
		}
	}
}

func TestCheckBind_ErrorMentionsFix(t *testing.T) {
	err := CheckBind("0.0.0.0:8080", false)
	if err == nil || !strings.Contains(err.Error(), "_ALLOW_PUBLIC_BIND") {
		t.Fatalf("got %v", err)
	}
}

func TestLoadHoneypot_Defaults(t *testing.T) {
	cfg, err := LoadHoneypot(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := Honeypot{AgentID: "honeypot-01", SSHAddr: "127.0.0.1:2222", HTTPAddr: "127.0.0.1:8081", DataDir: "lab-data",
		FIMInterval: 5 * time.Second, ShipInterval: 2 * time.Second, HeartbeatInterval: 30 * time.Second}
	if cfg != want {
		t.Fatalf("got %+v", cfg)
	}
	if cfg.EventsFile() != "lab-data/events.jsonl" || cfg.WatchedDir() != "lab-data/watched" || cfg.BaselineFile() != "lab-data/baseline.json" ||
		cfg.TokenFile() != "lab-data/agent-token" || cfg.OffsetFile() != "lab-data/shipped.offset" || cfg.CanaryFile() != "lab-data/canary.key" {
		t.Errorf("paths %s %s %s %s %s", cfg.EventsFile(), cfg.WatchedDir(), cfg.BaselineFile(), cfg.TokenFile(), cfg.OffsetFile())
	}
}

func TestLoadHoneypot_APIURL(t *testing.T) {
	cfg, err := LoadHoneypot(env(map[string]string{"API_URL": "http://api:8080/", "AGENT_ENROLL_TOKEN": "e", "SHIP_INTERVAL": "500ms"}))
	if err != nil || cfg.APIURL != "http://api:8080" || cfg.EnrollToken != "e" || cfg.ShipInterval != 500*time.Millisecond {
		t.Fatalf("cfg %+v err %v", cfg, err)
	}
}

// Security boundary: each honeypot listener is checked, not just the first.
func TestLoadHoneypot_RefusesPublicBind(t *testing.T) {
	for _, m := range []map[string]string{
		{"HONEYPOT_SSH_ADDR": "0.0.0.0:2222"},
		{"HONEYPOT_HTTP_ADDR": ":8081"},
	} {
		if _, err := LoadHoneypot(env(m)); err == nil {
			t.Errorf("%v: want refusal", m)
		}
	}
	if _, err := LoadHoneypot(env(map[string]string{"HONEYPOT_SSH_ADDR": "0.0.0.0:2222", "HONEYPOT_ALLOW_PUBLIC_BIND": "1"})); err != nil {
		t.Errorf("opt-in should allow: %v", err)
	}
}

func TestLoadHoneypot_BadInput(t *testing.T) {
	for name, m := range map[string]map[string]string{
		"bad agent id":  {"AGENT_ID": "Bad Agent"},
		"bad bool":      {"HONEYPOT_ALLOW_PUBLIC_BIND": "yes please"},
		"root data dir": {"LAB_DATA_DIR": "/"},
		"cwd data dir":  {"LAB_DATA_DIR": "./"},
		"bad interval":  {"FIM_INTERVAL": "soon"},
		"too fast":      {"FIM_INTERVAL": "10ms"},
		"too slow":      {"FIM_INTERVAL": "2h"},
		"bad ship":      {"SHIP_INTERVAL": "1ms"},
		"bad heartbeat": {"HEARTBEAT_INTERVAL": "1s"},
		"ftp api url":   {"API_URL": "ftp://api:21"},
		"api url creds": {"API_URL": "http://user:pw@api:8080"},
		"api url query": {"API_URL": "http://api:8080?x=1"},
		"api url bad":   {"API_URL": "http://%zz"},
		"api url host":  {"API_URL": "http://"},
	} {
		if _, err := LoadHoneypot(env(m)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestLoadProbe(t *testing.T) {
	cfg, err := LoadProbe(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentID != "probe-01" || len(cfg.Targets) != 4 || cfg.AllowedHosts != nil || cfg.FeedFile != "data/cve-feed.json" ||
		cfg.Timeout != 3*time.Second || cfg.APIURL != "" {
		t.Fatalf("defaults %+v", cfg)
	}
	if cfg.Dir() != "lab-data/probe" || cfg.EventsFile() != "lab-data/probe/events.jsonl" || cfg.TokenFile() != "lab-data/probe/agent-token" ||
		cfg.OffsetFile() != "lab-data/probe/shipped.offset" || cfg.KEVFile() != "lab-data/kev.json" {
		t.Errorf("paths %s %s %s %s", cfg.EventsFile(), cfg.TokenFile(), cfg.OffsetFile(), cfg.KEVFile())
	}
	cfg, err = LoadProbe(env(map[string]string{
		"PROBE_TARGETS": " ssh://127.0.0.1:22 ,, http://mock-target:80 ", "PROBE_ALLOWED_HOSTS": "mock-target",
		"API_URL": "http://api:8080", "PROBE_TIMEOUT": "500ms",
	}))
	if err != nil || len(cfg.Targets) != 2 || cfg.AllowedHosts[0] != "mock-target" || cfg.APIURL != "http://api:8080" || cfg.Timeout != 500*time.Millisecond {
		t.Fatalf("cfg %+v err %v", cfg, err)
	}
	for name, m := range map[string]map[string]string{
		"bad agent id": {"PROBE_AGENT_ID": "Probe!"},
		"root dir":     {"LAB_DATA_DIR": "/"},
		"bad timeout":  {"PROBE_TIMEOUT": "forever"},
		"long timeout": {"PROBE_TIMEOUT": "1m"},
		"bad api url":  {"API_URL": "ftp://x"},
	} {
		if _, err := LoadProbe(env(m)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestLoadMock(t *testing.T) {
	cfg, err := LoadMock(env(nil))
	if err != nil || cfg.SSHAddr != "127.0.0.1:9022" || cfg.HTTPAddr != "127.0.0.1:9080" {
		t.Fatalf("cfg %+v err %v", cfg, err)
	}
	for name, m := range map[string]map[string]string{
		"public ssh": {"MOCK_SSH_ADDR": "0.0.0.0:9022"},
		"public web": {"MOCK_HTTP_ADDR": ":9080"},
		"bad bool":   {"MOCK_ALLOW_PUBLIC_BIND": "sure"},
	} {
		if _, err := LoadMock(env(m)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := LoadMock(env(map[string]string{"MOCK_SSH_ADDR": "0.0.0.0:9022", "MOCK_ALLOW_PUBLIC_BIND": "true"})); err != nil {
		t.Errorf("opt-in: %v", err)
	}
}

func TestLoadAPI_Anthropic(t *testing.T) {
	cfg, err := LoadAPI(apiEnv(map[string]string{"LLM_PROVIDER": "anthropic", "LLM_MODEL": "claude-sonnet-5-5"}))
	if err != nil || cfg.LLMProvider != "anthropic" || cfg.LLMModel != "claude-sonnet-5-5" {
		t.Fatalf("cfg %+v err %v", cfg, err)
	}
}

func TestLoadAPI_Alerts(t *testing.T) {
	cfg, err := LoadAPI(apiEnv(nil))
	if err != nil || cfg.AlertWebhookURL != "" || cfg.IncidentInterval != 30*time.Second {
		t.Fatalf("defaults %+v %v", cfg, err)
	}
	for _, u := range []string{"https://hooks.example.com/T0/s3cret", "http://127.0.0.1:9999/hook", "http://localhost/hook"} {
		if cfg, err := LoadAPI(apiEnv(map[string]string{"ALERT_WEBHOOK_URL": u})); err != nil || cfg.AlertWebhookURL != u {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"http://hooks.example.com/s3cret", "https:///s3cret", "ftp://127.0.0.1/s3cret", "https://user:s3cret@example.com/", "https://%zz/s3cret"} {
		if _, err := LoadAPI(apiEnv(map[string]string{"ALERT_WEBHOOK_URL": u})); err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: must be refused without echoing it, got %v", u, err)
		}
	}
	for _, d := range []string{"soon", "10ms", "2h"} {
		if _, err := LoadAPI(apiEnv(map[string]string{"INCIDENT_INTERVAL": d})); err == nil {
			t.Errorf("interval %s: want error", d)
		}
	}
}
