// Package probe looks at services you own and reports known CVEs for the
// versions they announce.
//
// WHAT: for each allowed target, open ONE connection, read the greeting
//
//	(SSH banner or HTTP Server header), close it, and match the version
//	against the local CVE feed.
//
// WHY:  attackers do exactly this first. Doing it to yourself shows what
//
//	they see, and which of your services to patch first.
//
// HOW:  safety first, in code:
//   - targets are an explicit list of proto://host:port (no ranges, no port
//     scanning) of at most MaxTargets entries;
//   - an IP must be loopback; a hostname must be on an allowlist AND resolve
//     only to loopback or private addresses;
//   - the resolved IP is what gets dialled, so DNS cannot change the target
//     between the check and the connection;
//   - nothing is sent except one plain HTTP HEAD request; no login attempts,
//     no exploit payloads.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// MaxTargets caps one run. A lab has a handful of services; a long list is
// more likely a mistake (or an attempt to turn the probe into a scanner).
const MaxTargets = 16

// Target is one validated service to look at.
type Target struct {
	Raw   string // as configured, e.g. ssh://127.0.0.1:9022
	Proto string // ssh or http
	Host  string // as configured, sent as the HTTP Host header
	Addr  string // resolved ip:port that is actually dialled
}

// Resolver looks up a host name. net.DefaultResolver.LookupNetIP fits.
type Resolver func(ctx context.Context, network, host string) ([]netip.Addr, error)

// ParseTargets validates every entry and returns all problems at once.
// allowedHosts lists host names (not IPs) that may be used, such as a
// Docker service name. An IP literal is accepted only if it is loopback.
func ParseTargets(ctx context.Context, raw []string, allowedHosts []string, resolve Resolver) ([]Target, error) {
	if len(raw) == 0 {
		return nil, errors.New("no targets")
	}
	if len(raw) > MaxTargets {
		return nil, fmt.Errorf("%d targets; at most %d (this is a probe for your own services, not a scanner)", len(raw), MaxTargets)
	}
	var out []Target
	var errs []error
	seen := map[string]bool{}
	for _, r := range raw {
		r = strings.TrimSpace(r)
		t, err := parseTarget(ctx, r, allowedHosts, resolve)
		if err != nil {
			errs = append(errs, fmt.Errorf("%q: %w", r, err))
			continue
		}
		if !seen[t.Raw] {
			seen[t.Raw] = true
			out = append(out, t)
		}
	}
	return out, errors.Join(errs...)
}

func parseTarget(ctx context.Context, raw string, allowedHosts []string, resolve Resolver) (Target, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Target{}, errors.New("not a URL; use ssh://host:port or http://host:port")
	}
	if u.Scheme != "ssh" && u.Scheme != "http" {
		return Target{}, errors.New("protocol must be ssh or http")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return Target{}, errors.New("only proto://host:port; no user, path or query")
	}
	host, port := u.Hostname(), u.Port()
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return Target{}, errors.New("an explicit port 1-65535 is required")
	}
	ip, err := allowedIP(ctx, host, allowedHosts, resolve)
	if err != nil {
		return Target{}, err
	}
	return Target{
		Raw:   u.Scheme + "://" + net.JoinHostPort(host, port),
		Proto: u.Scheme, Host: host,
		Addr: net.JoinHostPort(ip.String(), port),
	}, nil
}

func allowedIP(ctx context.Context, host string, allowedHosts []string, resolve Resolver) (netip.Addr, error) {
	if strings.EqualFold(host, "localhost") {
		return netip.MustParseAddr("127.0.0.1"), nil // never trust /etc/hosts for this one
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Unmap().IsLoopback() {
			return netip.Addr{}, errors.New("IP targets must be loopback (127.0.0.0/8 or ::1)")
		}
		return ip.Unmap(), nil
	}
	if !slices.Contains(allowedHosts, host) {
		return netip.Addr{}, errors.New("host not in PROBE_ALLOWED_HOSTS")
	}
	ips, err := resolve(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("cannot resolve: %v", err)
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsLoopback() && !ip.IsPrivate() {
			return netip.Addr{}, fmt.Errorf("resolves to %s, which is neither loopback nor private", ip)
		}
	}
	return ips[0].Unmap(), nil
}
