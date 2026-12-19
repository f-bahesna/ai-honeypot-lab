package events

import (
	"log/slog"
	"time"
)

// Recorder turns one observation into a cleaned, validated event and emits
// it. Every producer (honeypot, file monitor, probe) goes through it, so no
// producer can skip Normalize or Validate.
type Recorder struct {
	AgentID string
	Sink    Sink
	Log     *slog.Logger
}

// Record builds and emits an event. Invalid events and sink errors are
// logged, not returned: a monitoring agent keeps running when one event fails.
func (r *Recorder) Record(t Type, sev Severity, source, summary string, attrs map[string]string) {
	now := time.Now()
	ev := Event{
		ID: NewID(), AgentID: r.AgentID, Type: t, Severity: sev,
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
