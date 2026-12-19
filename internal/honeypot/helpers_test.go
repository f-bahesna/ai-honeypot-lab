package honeypot

import (
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

func newRecorder() (*Recorder, *events.Memory) {
	mem := &events.Memory{}
	return &Recorder{AgentID: "honeypot-test", Sink: mem, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, mem
}

func byType(evs []events.Event, t events.Type) []events.Event {
	var out []events.Event
	for _, e := range evs {
		if e.Type == t {
			out = append(out, e)
		}
	}
	return out
}

type failSink struct{}

func (failSink) Emit(events.Event) error { return errors.New("sink down") }

func TestRecorder_DropsInvalidAndSurvivesSinkErrors(t *testing.T) {
	var logs strings.Builder
	r := &Recorder{AgentID: "BAD ID", Sink: failSink{}, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	r.record(events.TypeHoneypotConnection, events.SeverityLow, "honeypot:ssh", "x", nil)
	if !strings.Contains(logs.String(), "dropping invalid event") {
		t.Errorf("want invalid-event log, got %q", logs.String())
	}
	r.AgentID = "honeypot-test"
	r.record(events.TypeHoneypotConnection, events.SeverityLow, "honeypot:ssh", "x", nil)
	if !strings.Contains(logs.String(), "sink down") {
		t.Errorf("want sink error log, got %q", logs.String())
	}
}

func TestSplitAddr(t *testing.T) {
	if ip, port := splitAddr("127.0.0.1:5000"); ip != "127.0.0.1" || port != "5000" {
		t.Errorf("got %s %s", ip, port)
	}
	if ip, port := splitAddr("pipe"); ip != "pipe" || port != "" {
		t.Errorf("got %s %s", ip, port)
	}
}
