package intel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func feed(t *testing.T) *Feed {
	t.Helper()
	f, err := LoadFeed("../../data/cve-feed.json")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func ids(cs []CVE) string {
	var s []string
	for _, c := range cs {
		s = append(s, c.ID)
	}
	return strings.Join(s, ",")
}

func TestCompareVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"9.3", "9.3p2", -1},
		{"9.3p1", "9.3p2", -1},
		{"9.3p2", "9.3p2", 0},
		{"9.10", "9.9", 1},
		{"2.4.49", "2.4.50", -1},
		{"2.4", "2.4.0", 0},
		{"10.0p1", "9.9p1", 1},
	} {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("%s vs %s: got %d want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

// The shipped feed, checked against the versions each CVE names.
func TestMatch_ShippedFeed(t *testing.T) {
	f := feed(t)
	cases := []struct {
		product, version, want string
	}{
		{"openssh", "9.1", "CVE-2023-38408,CVE-2024-6387,CVE-2023-48795"},
		{"openssh", "8.2p1", "CVE-2023-38408,CVE-2023-48795"}, // before regreSSHion's 8.5p1
		{"openssh", "8.5p1", "CVE-2023-38408,CVE-2024-6387,CVE-2023-48795"},
		{"openssh", "9.3p2", "CVE-2024-6387,CVE-2023-48795"},
		{"openssh", "9.8p1", ""}, // first fixed regreSSHion release
		{"openssh", "4.3", "CVE-2023-38408,CVE-2024-6387,CVE-2023-48795"},
		{"apache_http_server", "2.4.49", "CVE-2021-41773,CVE-2021-42013"},
		{"apache_http_server", "2.4.50", "CVE-2021-42013"},
		{"apache_http_server", "2.4.51", ""},
		{"apache_http_server", "2.4.41", ""},
		{"nginx", "1.18.0", ""},
		{"openssh", "not-a-version", ""},
	}
	for _, tc := range cases {
		if got := ids(f.Match(tc.product, tc.version, nil)); got != tc.want {
			t.Errorf("%s %s: got %q want %q", tc.product, tc.version, got, tc.want)
		}
	}
}

func TestMatch_KEVOverride(t *testing.T) {
	f := feed(t)
	got := f.Match("apache_http_server", "2.4.49", nil)
	if !got[0].KEV {
		t.Fatal("feed marks CVE-2021-41773 as KEV")
	}
	got = f.Match("apache_http_server", "2.4.49", map[string]bool{"CVE-2021-42013": true})
	for _, c := range got {
		if c.KEV != (c.ID == "CVE-2021-42013") {
			t.Errorf("%s: kev=%v; a loaded KEV list must win over the feed", c.ID, c.KEV)
		}
	}
	if !f.Match("apache_http_server", "2.4.49", nil)[0].KEV {
		t.Error("Match must not modify the feed")
	}
}

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadFeed_Rejects(t *testing.T) {
	cases := map[string]string{
		"bad json":     `{`,
		"bad id":       `{"cves":[{"id":"CVE-1","product":"openssh","affected":[{"below":"1.0"}],"cvss":5}]}`,
		"bad product":  `{"cves":[{"id":"CVE-2024-0001","product":"Open SSH","affected":[{"below":"1.0"}],"cvss":5}]}`,
		"cvss range":   `{"cves":[{"id":"CVE-2024-0001","product":"openssh","affected":[{"below":"1.0"}],"cvss":11}]}`,
		"no ranges":    `{"cves":[{"id":"CVE-2024-0001","product":"openssh","cvss":5}]}`,
		"bad version":  `{"cves":[{"id":"CVE-2024-0001","product":"openssh","affected":[{"below":"latest"}],"cvss":5}]}`,
		"empty range":  `{"cves":[{"id":"CVE-2024-0001","product":"openssh","affected":[{"from":"2.0","below":"1.0"}],"cvss":5}]}`,
		"missing file": "",
	}
	for name, body := range cases {
		path := filepath.Join(t.TempDir(), "missing.json")
		if body != "" {
			path = write(t, body)
		}
		if _, err := LoadFeed(path); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// Every problem is listed, not just the first.
	_, err := LoadFeed(write(t, `{"cves":[{"id":"x","product":"Y","affected":[],"cvss":-1}]}`))
	if err == nil || strings.Count(err.Error(), "\n") < 3 {
		t.Errorf("want 4 joined errors, got %v", err)
	}
}

func TestLoadKEV(t *testing.T) {
	kev, err := LoadKEV(write(t, `{"catalogVersion":"2026.12.18","vulnerabilities":[{"cveID":"CVE-2021-41773"},{"cveID":"junk"}]}`))
	if err != nil || !kev["CVE-2021-41773"] || len(kev) != 1 {
		t.Fatalf("kev %v err %v", kev, err)
	}
	if _, err := LoadKEV(write(t, `{"vulnerabilities":[]}`)); err == nil {
		t.Error("empty catalog must fail")
	}
	if _, err := LoadKEV(write(t, `[`)); err == nil {
		t.Error("bad json must fail")
	}
}

func TestReadJSON_SizeLimitAndDir(t *testing.T) {
	big := filepath.Join(t.TempDir(), "big.json")
	f, _ := os.Create(big)
	_ = f.Truncate(MaxFileBytes + 1)
	f.Close()
	if _, err := LoadFeed(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("got %v", err)
	}
	if _, err := LoadFeed(t.TempDir()); err == nil {
		t.Fatal("a directory must fail")
	}
}
