package probe

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/intel"
)

const (
	maxBannerBytes = 256
	maxHTTPBytes   = 16 << 10
	userAgent      = "ai-honeypot-lab-probe/1 (own services only)"
)

// Grab opens one connection to t and returns what the service announces:
// the SSH identification line, or the HTTP Server header.
func Grab(ctx context.Context, t Target, timeout time.Duration) (string, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", t.Addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if t.Proto == "ssh" {
		// An SSH server speaks first; we only listen.
		line, err := bufio.NewReader(io.LimitReader(conn, maxBannerBytes)).ReadString('\n')
		if err != nil && line == "" {
			return "", fmt.Errorf("no SSH banner: %w", err)
		}
		return strings.TrimSpace(line), nil
	}
	req := "HEAD / HTTP/1.0\r\nHost: " + t.Host + "\r\nUser-Agent: " + userAgent + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return "", err
	}
	res, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, maxHTTPBytes)), nil)
	if err != nil {
		return "", fmt.Errorf("no HTTP response: %w", err)
	}
	res.Body.Close()
	return res.Header.Get("Server"), nil
}

// Service is what a banner says is running.
type Service struct {
	Product string // as named in the CVE feed, e.g. openssh
	Label   string // for people, e.g. OpenSSH
	Version string
	Extra   string // text after the version, e.g. Ubuntu-4ubuntu0.5
}

var (
	sshBanner    = regexp.MustCompile(`^SSH-2\.0-OpenSSH_(\d+(?:\.\d+)*(?:p\d+)?)(?:[ _-](.*))?$`)
	apacheBanner = regexp.MustCompile(`^Apache/(\d+(?:\.\d+)*)(?: (.*))?$`)
	nginxBanner  = regexp.MustCompile(`^nginx/(\d+(?:\.\d+)*)(?: (.*))?$`)
	// Distribution packages often backport security fixes without changing
	// the upstream version, so "OpenSSH_8.2p1 Ubuntu-4ubuntu0.5" may be patched.
	distroHint = regexp.MustCompile(`(?i)ubuntu|debian|deb\d|el\d|rhel|centos|fedora|alpine|suse|freebsd`)
)

type bannerRule struct {
	re             *regexp.Regexp
	product, label string
}

var rulesByProto = map[string][]bannerRule{
	"ssh":  {{sshBanner, "openssh", "OpenSSH"}},
	"http": {{apacheBanner, "apache_http_server", "Apache httpd"}, {nginxBanner, "nginx", "nginx"}},
}

// Identify parses a banner. ok is false for anything it does not know.
func Identify(proto, banner string) (Service, bool) {
	for _, r := range rulesByProto[proto] {
		if m := r.re.FindStringSubmatch(banner); m != nil {
			return Service{Product: r.product, Label: r.label, Version: m[1], Extra: strings.Trim(m[2], " ()")}, true
		}
	}
	return Service{}, false
}

// Severity turns a match into a priority. Rules, in order:
//  1. CVSS sets the start: >= 9 critical, >= 7 high, >= 4 medium, else low.
//  2. On the CISA KEV list (exploited in the wild): at least high.
//  3. Weak evidence (distro backports, client-only flaw): one level lower, never below low.
func Severity(c intel.CVE, weak bool) events.Severity {
	sev := events.SeverityLow
	switch {
	case c.CVSS >= 9:
		sev = events.SeverityCritical
	case c.CVSS >= 7:
		sev = events.SeverityHigh
	case c.CVSS >= 4:
		sev = events.SeverityMedium
	}
	if c.KEV && sev.Rank() < events.SeverityHigh.Rank() {
		sev = events.SeverityHigh
	}
	if weak {
		order := []events.Severity{events.SeverityLow, events.SeverityLow, events.SeverityLow, events.SeverityMedium, events.SeverityHigh}
		sev = order[sev.Rank()]
	}
	return sev
}

// Prober runs checks and records every outcome as a probe.finding event.
type Prober struct {
	Feed    *intel.Feed
	KEV     map[string]bool // optional; replaces the feed's KEV flags
	Rec     *events.Recorder
	Timeout time.Duration
}

// Result counts what one run found.
type Result struct {
	Targets, Unreachable, Unknown, Findings int
}

// Run checks each target once, one after the other.
func (p *Prober) Run(ctx context.Context, targets []Target) Result {
	res := Result{Targets: len(targets)}
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		source := "probe:" + t.Raw
		banner, err := Grab(ctx, t, p.Timeout)
		if err != nil {
			res.Unreachable++
			p.Rec.Record(events.TypeProbeFinding, events.SeverityInfo, source,
				"probe: "+t.Raw+" unreachable", map[string]string{"target": t.Raw, "reason": err.Error()})
			continue
		}
		svc, ok := Identify(t.Proto, banner)
		if !ok {
			res.Unknown++
			p.Rec.Record(events.TypeProbeFinding, events.SeverityInfo, source,
				"probe: "+t.Raw+" unrecognized banner", map[string]string{"target": t.Raw, "banner": banner})
			continue
		}
		base := map[string]string{"target": t.Raw, "banner": banner, "product": svc.Product, "version": svc.Version}
		matches := p.Feed.Match(svc.Product, svc.Version, p.KEV)
		if len(matches) == 0 {
			p.Rec.Record(events.TypeProbeFinding, events.SeverityInfo, source,
				fmt.Sprintf("probe: %s %s on %s: no CVE in the local feed", svc.Label, svc.Version, t.Raw), base)
			continue
		}
		for _, c := range matches {
			res.Findings++
			var weak []string
			if svc.Extra != "" && distroHint.MatchString(svc.Extra) {
				weak = append(weak, "distribution package ("+svc.Extra+") may include a backported fix")
			}
			if c.ClientOnly {
				weak = append(weak, "flaw is in client software ("+c.Component+"); a server banner cannot show it")
			}
			attrs := map[string]string{
				"cve": c.ID, "cvss": strconv.FormatFloat(c.CVSS, 'f', 1, 64), "kev": strconv.FormatBool(c.KEV),
				"component": c.Component, "confidence": "medium", "reason": "version in banner is inside the affected range",
			}
			if len(weak) > 0 {
				attrs["confidence"], attrs["reason"] = "low", strings.Join(weak, "; ")
			}
			for k, v := range base {
				attrs[k] = v
			}
			label := c.ID
			if c.Name != "" {
				label += " " + c.Name
			}
			kev := ""
			if c.KEV {
				kev = ", KEV"
			}
			p.Rec.Record(events.TypeProbeFinding, Severity(c, len(weak) > 0), source,
				fmt.Sprintf("%s (CVSS %.1f%s): %s %s on %s", label, c.CVSS, kev, svc.Label, svc.Version, t.Raw), attrs)
		}
	}
	return res
}
