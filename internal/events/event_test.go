package events

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func validEvent() Event {
	return Event{
		ID:         "3f1c2a8e-5b7d-4c1e-9a2b-0d4e6f8a1b2c",
		AgentID:    "honeypot-01",
		Type:       TypeHoneypotAuthAttempt,
		Severity:   SeverityMedium,
		Source:     "honeypot:ssh",
		OccurredAt: now.Add(-time.Minute),
		Summary:    "login attempt user=root",
		Attributes: map[string]string{"remote_ip": "172.28.0.5", "username": "root"},
	}
}

func TestValidate_AcceptsValidEvent(t *testing.T) {
	e := validEvent()
	if err := e.Validate(now); err != nil {
		t.Fatalf("want valid, got %v", err)
	}
}

func TestValidate_RejectsBadFields(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Event)
		want   string
	}{
		{"id not uuid", func(e *Event) { e.ID = "123" }, "id:"},
		{"id uppercase", func(e *Event) { e.ID = strings.ToUpper(e.ID) }, "id:"},
		{"agent id with slash", func(e *Event) { e.AgentID = "../etc" }, "agent_id:"},
		{"agent id too short", func(e *Event) { e.AgentID = "ab" }, "agent_id:"},
		{"unknown type", func(e *Event) { e.Type = "rm.rf" }, "type:"},
		{"unknown severity", func(e *Event) { e.Severity = "urgent" }, "severity:"},
		{"empty source", func(e *Event) { e.Source = "  " }, "source:"},
		{"empty summary", func(e *Event) { e.Summary = "" }, "summary:"},
		{"zero time", func(e *Event) { e.OccurredAt = time.Time{} }, "occurred_at: required"},
		{"future time", func(e *Event) { e.OccurredAt = now.Add(10 * time.Minute) }, "future"},
		{"stale time", func(e *Event) { e.OccurredAt = now.Add(-8 * 24 * time.Hour) }, "older"},
		{"bad attr key", func(e *Event) { e.Attributes["Remote IP"] = "x" }, "bad key"},
		{"too many attrs", func(e *Event) {
			for i := 0; i <= MaxAttributes; i++ {
				e.Attributes[strings.Repeat("k", i+1)] = "v"
			}
		}, "at most"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validEvent()
			tc.mutate(&e)
			err := e.Validate(now)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestValidate_ReportsAllErrorsAtOnce(t *testing.T) {
	err := (&Event{}).Validate(now)
	for _, field := range []string{"id:", "agent_id:", "type:", "severity:", "source:", "summary:", "occurred_at:"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("missing %s in %v", field, err)
		}
	}
}

func TestValidate_ClockSkewBoundary(t *testing.T) {
	e := validEvent()
	e.OccurredAt = now.Add(MaxClockSkew)
	if err := e.Validate(now); err != nil {
		t.Fatalf("exactly at skew limit should pass: %v", err)
	}
}

func TestNormalize_StripsAttackerControlledEscapes(t *testing.T) {
	e := validEvent()
	// An SSH username carrying an ANSI escape plus a fake log line.
	e.Attributes["username"] = "root\x1b[2J\nINFO fake log line"
	e.Summary = "  hi\tthere\r\n"
	e.OccurredAt = now.In(time.FixedZone("WIB", 7*3600))
	e.Normalize()

	if got := e.Attributes["username"]; got != "root[2JINFO fake log line" {
		t.Errorf("username = %q", got)
	}
	if e.Summary != "hi there" {
		t.Errorf("summary = %q", e.Summary)
	}
	if e.OccurredAt.Location() != time.UTC {
		t.Errorf("occurred_at not UTC")
	}
}

func TestNormalize_DoesNotFixIdentifiers(t *testing.T) {
	e := validEvent()
	e.AgentID = "agent\x00evil"
	e.Normalize()
	if e.AgentID != "agent\x00evil" {
		t.Fatal("Normalize must not rewrite identifiers")
	}
	if e.Validate(now) == nil {
		t.Fatal("bad agent id must be rejected")
	}
}

func TestCleanText(t *testing.T) {
	cases := []struct {
		name, in string
		max      int
		want     string
	}{
		{"short unchanged", "hello", 10, "hello"},
		{"invalid utf8 replaced", "a\xffb", 10, "a\uFFFDb"},
		{"line separator removed", "a\u2028b", 10, "ab"},
		{"truncated with marker", strings.Repeat("a", 40), 20, "aaaaaa" + truncationSuffix},
		// "é" is 2 bytes. max 21 puts the raw cut at byte 7, inside the 4th "é";
		// the cut must step back to byte 6 instead of splitting it.
		{"truncate on rune boundary", strings.Repeat("é", 20), 21, "ééé" + truncationSuffix},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CleanText(tc.in, tc.max)
			if got != tc.want {
				t.Errorf("CleanText(%q,%d) = %q, want %q", tc.in, tc.max, got, tc.want)
			}
			if len(got) > tc.max {
				t.Errorf("len %d > max %d", len(got), tc.max)
			}
		})
	}
}

func TestNewID_IsValidAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := NewID()
		if !idPattern.MatchString(id) {
			t.Fatalf("bad id %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}

func TestSeverityRank(t *testing.T) {
	if !(SeverityCritical.Rank() > SeverityHigh.Rank() && SeverityLow.Rank() > SeverityInfo.Rank()) {
		t.Fatal("severity order wrong")
	}
	if Severity("nope").Rank() != -1 {
		t.Fatal("unknown severity must rank -1")
	}
}

// The sample file is documentation; this test keeps it honest.
func TestSampleEventsFileIsValid(t *testing.T) {
	raw, err := os.ReadFile("../../examples/sample-events.json")
	if err != nil {
		t.Fatal(err)
	}
	var evs []Event
	if err := json.Unmarshal(raw, &evs); err != nil {
		t.Fatal(err)
	}
	if len(evs) == 0 {
		t.Fatal("no sample events")
	}
	for _, e := range evs {
		// Samples are fixed in time; validate against a clock just after the last one.
		if err := e.Validate(time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)); err != nil {
			t.Errorf("sample %s: %v", e.ID, err)
		}
	}
}
