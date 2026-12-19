package honeypot

import (
	"io"
	"log/slog"
	"testing"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

func newRecorder() (*events.Recorder, *events.Memory) {
	mem := &events.Memory{}
	return &events.Recorder{AgentID: "honeypot-test", Sink: mem, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, mem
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

func TestSplitAddr(t *testing.T) {
	if ip, port := splitAddr("127.0.0.1:5000"); ip != "127.0.0.1" || port != "5000" {
		t.Errorf("got %s %s", ip, port)
	}
	if ip, port := splitAddr("pipe"); ip != "pipe" || port != "" {
		t.Errorf("got %s %s", ip, port)
	}
}
