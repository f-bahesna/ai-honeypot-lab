// Package fleet is central agent management: heartbeats and health status.
//
// WHAT: every running agent sends a small heartbeat ("I am alive, these are
//
//	my parts, this much is waiting to be sent") at a fixed interval.
//	The server turns the last heartbeat into one status per agent.
//
// WHY:  silence is not safety. An agent that stopped sending events may be
//
//	idle, or it may be dead or disabled by an attacker. Only a regular
//	"I am alive" signal lets the server tell the two apart.
//
// HOW:  the agent pushes; the server never connects to agents. The agent
//
//	says how often it will report, and the server calls it offline after
//	3 missed heartbeats. Status is computed on read, so it is never stale.
package fleet

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

// Status values.
const (
	StatusOnline   = "online"   // heartbeat on time, every component ok
	StatusDegraded = "degraded" // heartbeat on time, a component reports a problem
	StatusOffline  = "offline"  // heartbeats stopped
	StatusUnknown  = "unknown"  // never sent a heartbeat (for example the one-shot probe)
)

// Limits on a heartbeat.
const (
	MinInterval      = 5 * time.Second
	MaxInterval      = time.Hour
	MissedBeforeDown = 3
	MaxComponents    = 16
	MaxComponentText = 200
	ComponentOK      = "ok"
)

var componentName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// Heartbeat is what an agent sends to POST /v1/agents/heartbeat.
type Heartbeat struct {
	Version         string            `json:"version"`
	UptimeSeconds   int64             `json:"uptime_seconds"`
	IntervalSeconds int               `json:"interval_seconds"` // when the next heartbeat is due
	BacklogBytes    int64             `json:"backlog_bytes"`    // events written but not yet confirmed by the API
	Components      map[string]string `json:"components"`       // name -> "ok" or a short problem
}

// Normalize cleans text the same way as event text.
func (h *Heartbeat) Normalize() {
	h.Version = events.CleanText(h.Version, 32)
	for k, v := range h.Components {
		h.Components[k] = events.CleanText(v, MaxComponentText)
	}
}

// Validate checks a heartbeat after Normalize.
func (h Heartbeat) Validate() error {
	var errs []error
	if h.UptimeSeconds < 0 {
		errs = append(errs, errors.New("uptime_seconds: must be >= 0"))
	}
	if h.BacklogBytes < 0 {
		errs = append(errs, errors.New("backlog_bytes: must be >= 0"))
	}
	iv := time.Duration(h.IntervalSeconds) * time.Second
	if iv < MinInterval || iv > MaxInterval {
		errs = append(errs, errors.New("interval_seconds: 5 to 3600"))
	}
	if len(h.Components) > MaxComponents {
		errs = append(errs, fmt.Errorf("components: at most %d", MaxComponents))
	}
	for name, st := range h.Components {
		if !componentName.MatchString(name) {
			errs = append(errs, fmt.Errorf("components: name %q: lowercase letters, digits, underscore, max 32", events.CleanText(name, 40)))
		}
		if st == "" {
			errs = append(errs, fmt.Errorf("components: %s: status required", name))
		}
	}
	return errors.Join(errs...)
}

// Health is the computed status of one agent.
type Health struct {
	Status string `json:"status"`
	Reason string `json:"status_reason"`
}

// Assess turns the last heartbeat into a status at time now.
// lastSeen (last event batch) only adds context when there is no heartbeat.
func Assess(lastHeartbeat *time.Time, hb *Heartbeat, lastSeen *time.Time, now time.Time) Health {
	if lastHeartbeat == nil || hb == nil {
		reason := "never sent a heartbeat"
		if lastSeen != nil {
			reason += "; last events " + Ago(now, *lastSeen) + " (one-shot tools like the probe only send events)"
		}
		return Health{StatusUnknown, reason}
	}
	interval := time.Duration(hb.IntervalSeconds) * time.Second
	age := now.Sub(*lastHeartbeat)
	if age > MissedBeforeDown*interval {
		return Health{StatusOffline, fmt.Sprintf("no heartbeat for %s (expected every %s)", round(age), interval)}
	}
	var problems []string
	for name, st := range hb.Components {
		if st != ComponentOK {
			problems = append(problems, name+": "+st)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return Health{StatusDegraded, strings.Join(problems, "; ")}
	}
	return Health{StatusOnline, "last heartbeat " + Ago(now, *lastHeartbeat)}
}

// Ago formats "12s ago", "3m10s ago". A time in the future reads "just now".
func Ago(now, t time.Time) string {
	d := now.Sub(t)
	if d < time.Second {
		return "just now"
	}
	return round(d).String() + " ago"
}

func round(d time.Duration) time.Duration { return d.Round(time.Second) }
