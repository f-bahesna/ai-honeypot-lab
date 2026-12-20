package probe

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/intel"
	"github.com/f-bahesna/ai-honeypot-lab/internal/mocktarget"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakeDNS answers from a fixed table and never touches the network.
func fakeDNS(table map[string][]string) Resolver {
	return func(_ context.Context, _, host string) ([]netip.Addr, error) {
		ips, ok := table[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		var out []netip.Addr
		for _, s := range ips {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
}

// Security boundary: the probe can only reach services you own.
func TestParseTargets_Allowlist(t *testing.T) {
	dns := fakeDNS(map[string][]string{
		"mock-target":  {"172.28.0.5"},
		"evil-rebind":  {"10.0.0.2", "93.184.215.14"}, // one private, one public
		"public-site":  {"93.184.215.14"},
		"mapped-local": {"::ffff:127.0.0.1"},
	})
	allowed := []string{"mock-target", "evil-rebind", "public-site", "mapped-local", "nxdomain"}

	ok := map[string]string{
		"ssh://127.0.0.1:9022":   "127.0.0.1:9022",
		"http://127.5.5.5:80/":   "127.5.5.5:80",
		"http://[::1]:9080":      "[::1]:9080",
		"ssh://localhost:22":     "127.0.0.1:22",
		"http://mock-target:80":  "172.28.0.5:80",
		"ssh://mapped-local:22":  "127.0.0.1:22",
		" ssh://127.0.0.1:2222 ": "127.0.0.1:2222",
	}
	for raw, wantAddr := range ok {
		got, err := ParseTargets(context.Background(), []string{raw}, allowed, dns)
		if err != nil || len(got) != 1 || got[0].Addr != wantAddr {
			t.Errorf("%q: got %+v err %v, want addr %s", raw, got, err, wantAddr)
		}
	}

	refused := map[string]string{
		"ssh://8.8.8.8:22":              "loopback",
		"ssh://192.168.1.10:22":         "loopback", // private IP literals too: name them in the allowlist instead
		"http://[::ffff:8.8.8.8]:80":    "loopback",
		"http://public-site:80":         "neither loopback nor private",
		"http://evil-rebind:80":         "neither loopback nor private",
		"http://example.com:80":         "PROBE_ALLOWED_HOSTS",
		"http://nxdomain:80":            "cannot resolve",
		"ftp://127.0.0.1:21":            "ssh or http",
		"ssh://127.0.0.1":               "explicit port",
		"ssh://127.0.0.1:0":             "explicit port",
		"ssh://127.0.0.1:70000":         "explicit port",
		"http://127.0.0.1:80/admin":     "no user, path",
		"http://u:p@127.0.0.1:80":       "no user, path",
		"http://127.0.0.1:80/?x=1":      "no user, path",
		"http://127.0.0.1:80/#frag":     "no user, path",
		"127.0.0.1:22":                  "not a URL",
		"http://127.0.0.1:%zz":          "not a URL",
		"ssh://127.0.0.1:22-1024":       "not a URL",     // no port ranges
		"http://127.0.0.0/8:80":         "no user, path", // no CIDR ranges
		"http://169.254.169.254:80":     "loopback",      // cloud metadata endpoint
		"http://localhost.example.:80/": "PROBE_ALLOWED_HOSTS",
	}
	for raw, want := range refused {
		_, err := ParseTargets(context.Background(), []string{raw}, allowed, dns)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want error containing %q", raw, err, want)
		}
	}
}

func TestParseTargets_ListRules(t *testing.T) {
	ctx := context.Background()
	if _, err := ParseTargets(ctx, nil, nil, nil); err == nil {
		t.Error("empty list must fail")
	}
	many := make([]string, MaxTargets+1)
	for i := range many {
		many[i] = "ssh://127.0.0.1:22"
	}
	if _, err := ParseTargets(ctx, many, nil, nil); err == nil || !strings.Contains(err.Error(), "not a scanner") {
		t.Errorf("too many: %v", err)
	}
	got, err := ParseTargets(ctx, []string{"ssh://127.0.0.1:22", "ssh://127.0.0.1:22/", "ssh://8.8.8.8:22", "ftp://x:1"}, nil, nil)
	if len(got) != 1 || err == nil || strings.Count(err.Error(), "\n") != 1 {
		t.Errorf("want 1 deduplicated target and 2 joined errors, got %+v / %v", got, err)
	}
}

func TestIdentify(t *testing.T) {
	cases := []struct {
		proto, banner   string
		product, v, ext string
		ok              bool
	}{
		{"ssh", "SSH-2.0-OpenSSH_9.1", "openssh", "9.1", "", true},
		{"ssh", "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", "openssh", "8.2p1", "Ubuntu-4ubuntu0.5", true},
		{"ssh", "SSH-2.0-OpenSSH_for_Windows_8.1", "", "", "", false},
		{"ssh", "SSH-2.0-dropbear_2022.83", "", "", "", false},
		{"http", "Apache/2.4.49 (Unix)", "apache_http_server", "2.4.49", "Unix", true},
		{"http", "Apache/2.4.41 (Ubuntu)", "apache_http_server", "2.4.41", "Ubuntu", true},
		{"http", "nginx/1.18.0", "nginx", "1.18.0", "", true},
		{"http", "Apache", "", "", "", false}, // ServerTokens Prod hides the version
		{"http", "", "", "", "", false},
		{"ftp", "Apache/2.4.49", "", "", "", false},
	}
	for _, tc := range cases {
		s, ok := Identify(tc.proto, tc.banner)
		if ok != tc.ok || s.Product != tc.product || s.Version != tc.v || s.Extra != tc.ext {
			t.Errorf("%s %q: got %+v ok=%v", tc.proto, tc.banner, s, ok)
		}
	}
}

func TestSeverity(t *testing.T) {
	cases := []struct {
		cvss float64
		kev  bool
		weak bool
		want events.Severity
	}{
		{9.8, false, false, events.SeverityCritical},
		{8.1, false, false, events.SeverityHigh},
		{5.9, false, false, events.SeverityMedium},
		{3.1, false, false, events.SeverityLow},
		{5.9, true, false, events.SeverityHigh},   // exploited in the wild beats a medium score
		{9.8, true, true, events.SeverityHigh},    // weak evidence: one level down
		{5.9, false, true, events.SeverityLow},    // medium -> low
		{3.1, false, true, events.SeverityLow},    // never below low
		{9.8, false, true, events.SeverityHigh},   // CVE-2023-38408 on a server banner
		{8.1, false, true, events.SeverityMedium}, // regreSSHion on an Ubuntu banner
	}
	for _, tc := range cases {
		if got := Severity(intel.CVE{CVSS: tc.cvss, KEV: tc.kev}, tc.weak); got != tc.want {
			t.Errorf("cvss %.1f kev %v weak %v: got %s want %s", tc.cvss, tc.kev, tc.weak, got, tc.want)
		}
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func target(t *testing.T, raw string) Target {
	t.Helper()
	got, err := ParseTargets(context.Background(), []string{raw}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return got[0]
}

// serveOnce runs fn for one accepted connection.
func serveOnce(t *testing.T, fn func(net.Conn)) string {
	ln := listen(t)
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fn(c)
	}()
	return ln.Addr().String()
}

func TestGrab_Failures(t *testing.T) {
	ctx := context.Background()
	closed := listen(t)
	addr := closed.Addr().String()
	closed.Close()
	if _, err := Grab(ctx, target(t, "ssh://"+addr), time.Second); err == nil {
		t.Error("closed port")
	}
	silent := serveOnce(t, func(c net.Conn) { time.Sleep(time.Second) })
	start := time.Now()
	if _, err := Grab(ctx, target(t, "ssh://"+silent), 100*time.Millisecond); err == nil || time.Since(start) > 900*time.Millisecond {
		t.Errorf("silent server must time out quickly: %v after %v", err, time.Since(start))
	}
	notHTTP := serveOnce(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_9.1\r\n") })
	if _, err := Grab(ctx, target(t, "http://"+notHTTP), time.Second); err == nil {
		t.Error("non-HTTP answer")
	}
	hangUp := serveOnce(t, func(c net.Conn) { c.(*net.TCPConn).SetLinger(0) })
	if _, err := Grab(ctx, target(t, "http://"+hangUp), time.Second); err == nil {
		t.Error("connection reset before writing")
	}
}

// The HTTP check sends exactly one HEAD request and nothing else.
func TestGrab_HTTPSendsOnlyHEAD(t *testing.T) {
	got := make(chan string, 1)
	addr := serveOnce(t, func(c net.Conn) {
		buf := make([]byte, 1024)
		n, _ := c.Read(buf)
		got <- string(buf[:n])
		io.WriteString(c, "HTTP/1.0 200 OK\r\nServer: nginx/1.18.0\r\n\r\n")
	})
	banner, err := Grab(context.Background(), target(t, "http://"+addr), time.Second)
	if err != nil || banner != "nginx/1.18.0" {
		t.Fatalf("banner %q err %v", banner, err)
	}
	req := <-got
	if !strings.HasPrefix(req, "HEAD / HTTP/1.0\r\n") || !strings.Contains(req, "User-Agent: "+userAgent) {
		t.Fatalf("request %q", req)
	}
}

func TestRun_AgainstMockTarget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sshLn, httpLn := listen(t), listen(t)
	go mocktarget.ServeSSH(ctx, sshLn, quiet)
	go mocktarget.ServeHTTP(ctx, httpLn, quiet)

	ubuntu := serveOnce(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n") })
	patched := serveOnce(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_9.9\r\n") })
	odd := serveOnce(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-dropbear_2022.83\r\n") })
	gone := listen(t)
	goneAddr := gone.Addr().String()
	gone.Close()

	feed, err := intel.LoadFeed("../../data/cve-feed.json")
	if err != nil {
		t.Fatal(err)
	}
	var raws []string
	for _, r := range []string{"ssh://" + sshLn.Addr().String(), "http://" + httpLn.Addr().String(),
		"ssh://" + ubuntu, "ssh://" + patched, "ssh://" + odd, "ssh://" + goneAddr} {
		raws = append(raws, r)
	}
	targets, err := ParseTargets(ctx, raws, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mem := &events.Memory{}
	p := &Prober{Feed: feed, Rec: &events.Recorder{AgentID: "probe-01", Sink: mem, Log: quiet}, Timeout: time.Second}
	res := p.Run(ctx, targets)
	if res != (Result{Targets: 6, Unreachable: 1, Unknown: 1, Findings: 7}) {
		t.Fatalf("result %+v", res)
	}

	type row struct {
		sev        events.Severity
		confidence string
	}
	got := map[string]row{}
	for _, e := range mem.Events() {
		if e.Type != events.TypeProbeFinding || e.AgentID != "probe-01" {
			t.Fatalf("bad event %+v", e)
		}
		key := e.Attributes["target"] + " " + e.Attributes["cve"]
		got[key] = row{e.Severity, e.Attributes["confidence"]}
	}
	mockSSH, mockHTTP := raws[0], raws[1]
	want := map[string]row{
		mockSSH + " CVE-2023-38408":  {events.SeverityHigh, "low"},      // 9.8, but client-only
		mockSSH + " CVE-2024-6387":   {events.SeverityHigh, "medium"},   // 8.1
		mockSSH + " CVE-2023-48795":  {events.SeverityMedium, "medium"}, // 5.9
		mockHTTP + " CVE-2021-41773": {events.SeverityCritical, "medium"},
		mockHTTP + " CVE-2021-42013": {events.SeverityCritical, "medium"},
		raws[2] + " CVE-2023-38408":  {events.SeverityHigh, "low"},
		raws[2] + " CVE-2023-48795":  {events.SeverityLow, "low"}, // Ubuntu may have backported the fix
		raws[3] + " ":                {events.SeverityInfo, ""},   // patched: no CVE
		raws[4] + " ":                {events.SeverityInfo, ""},   // unrecognized
		raws[5] + " ":                {events.SeverityInfo, ""},   // unreachable
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %+v want %+v", k, got[k], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d distinct results, want %d: %+v", len(got), len(want), got)
	}

	// A cancelled run stops before touching any target.
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	if r := p.Run(cancelled, targets); r.Unreachable+r.Unknown+r.Findings != 0 {
		t.Errorf("cancelled run did work: %+v", r)
	}
}
