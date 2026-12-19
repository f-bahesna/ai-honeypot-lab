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
	"strconv"
	"strings"
)

// API holds the central API settings.
type API struct {
	Addr string
	// AllowPublicBind permits a non-loopback listen address. Only the Docker
	// setup sets it, because inside a container the process must listen on
	// 0.0.0.0 while Compose publishes the port on 127.0.0.1 of the host.
	AllowPublicBind bool
}

// LoadAPI reads API settings. getenv is injected so tests need no real env.
func LoadAPI(getenv func(string) string) (API, error) {
	cfg := API{Addr: "127.0.0.1:8080"}
	if v := getenv("API_ADDR"); v != "" {
		cfg.Addr = v
	}
	if v := getenv("API_ALLOW_PUBLIC_BIND"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return API{}, fmt.Errorf("API_ALLOW_PUBLIC_BIND: %w", err)
		}
		cfg.AllowPublicBind = b
	}
	if err := CheckBind(cfg.Addr, cfg.AllowPublicBind); err != nil {
		return API{}, err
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
	return fmt.Errorf("listen address %q is not loopback; set API_ALLOW_PUBLIC_BIND=true only inside an isolated container", addr)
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
