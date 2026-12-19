package config

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadAPI_DefaultsToLoopback(t *testing.T) {
	cfg, err := LoadAPI(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "127.0.0.1:8080" || cfg.AllowPublicBind {
		t.Fatalf("unexpected default %+v", cfg)
	}
}

// Security boundary: the API refuses to listen publicly unless explicitly told.
func TestLoadAPI_RefusesPublicBindByDefault(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8080", ":8080", "[::]:8080", "192.168.1.10:8080", "example.com:8080"} {
		if _, err := LoadAPI(env(map[string]string{"API_ADDR": addr})); err == nil {
			t.Errorf("%s: want refusal", addr)
		}
	}
}

func TestLoadAPI_AllowsPublicBindWhenOptedIn(t *testing.T) {
	cfg, err := LoadAPI(env(map[string]string{"API_ADDR": "0.0.0.0:8080", "API_ALLOW_PUBLIC_BIND": "true"}))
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
		if _, err := LoadAPI(env(m)); err == nil {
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
	want := Honeypot{AgentID: "honeypot-01", SSHAddr: "127.0.0.1:2222", HTTPAddr: "127.0.0.1:8081", DataDir: "lab-data", FIMInterval: 5 * time.Second}
	if cfg != want {
		t.Fatalf("got %+v", cfg)
	}
	if cfg.EventsFile() != "lab-data/events.jsonl" || cfg.WatchedDir() != "lab-data/watched" || cfg.BaselineFile() != "lab-data/baseline.json" {
		t.Errorf("paths %s %s %s", cfg.EventsFile(), cfg.WatchedDir(), cfg.BaselineFile())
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
	} {
		if _, err := LoadHoneypot(env(m)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}
