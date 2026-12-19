package events

import (
	"errors"
	"log/slog"
	"strings"
	"testing"
)

type failSink struct{}

func (failSink) Emit(Event) error { return errors.New("sink down") }

func TestRecorder_EmitsValidEvent(t *testing.T) {
	mem := &Memory{}
	r := &Recorder{AgentID: "fim-01", Sink: mem, Log: slog.Default()}
	r.Record(TypeFileCreated, SeverityLow, "fim:a.txt", "file created\x1b[2J", map[string]string{"path": "a.txt"})
	evs := mem.Events()
	if len(evs) != 1 || evs[0].Summary != "file created[2J" || evs[0].AgentID != "fim-01" {
		t.Fatalf("got %+v", evs)
	}
}

func TestRecorder_DropsInvalidAndSurvivesSinkErrors(t *testing.T) {
	var logs strings.Builder
	r := &Recorder{AgentID: "BAD ID", Sink: failSink{}, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	r.Record(TypeHoneypotConnection, SeverityLow, "honeypot:ssh", "x", nil)
	if !strings.Contains(logs.String(), "dropping invalid event") {
		t.Errorf("want invalid-event log, got %q", logs.String())
	}
	r.AgentID = "honeypot-test"
	r.Record(TypeHoneypotConnection, SeverityLow, "honeypot:ssh", "x", nil)
	if !strings.Contains(logs.String(), "sink down") {
		t.Errorf("want sink error log, got %q", logs.String())
	}
}
