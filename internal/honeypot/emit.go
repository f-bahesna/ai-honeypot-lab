// Package honeypot implements low-interaction decoy services.
//
// WHAT: fake SSH and HTTP services with no real users. Anyone who connects is
// by definition suspicious, so every interaction becomes a security event.
// WHY:  low interaction keeps the risk near zero: nothing the attacker sends
// is ever executed, and there is no real shell or file system to take over.
// HOW:  each service records what it sees (connection, credentials, request)
// and answers with a believable rejection.
package honeypot

import (
	"log/slog"
	"net"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

// Recorder turns observations into validated events. Shared by both services.
type Recorder struct {
	AgentID string
	Sink    events.Sink
	Log     *slog.Logger
}

func (r *Recorder) record(t events.Type, sev events.Severity, source, summary string, attrs map[string]string) {
	now := time.Now()
	ev := events.Event{
		ID: events.NewID(), AgentID: r.AgentID, Type: t, Severity: sev,
		Source: source, OccurredAt: now, Summary: summary, Attributes: attrs,
	}
	ev.Normalize()
	if err := ev.Validate(now); err != nil {
		r.Log.Error("dropping invalid event", "type", t, "err", err)
		return
	}
	if err := r.Sink.Emit(ev); err != nil {
		r.Log.Error("emit event", "id", ev.ID, "err", err)
	}
}

func splitAddr(a string) (ip, port string) {
	ip, port, err := net.SplitHostPort(a)
	if err != nil {
		return a, ""
	}
	return ip, port
}
