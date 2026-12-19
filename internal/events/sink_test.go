package events

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestJSONLines_OneObjectPerLine(t *testing.T) {
	var buf bytes.Buffer
	s := NewJSONLines(&buf)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = s.Emit(validEvent()) }()
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 50 {
		t.Fatalf("got %d lines", len(lines))
	}
	for _, l := range lines {
		var e Event
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("line %q: %v", l, err)
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestJSONLines_ReturnsWriteError(t *testing.T) {
	if err := NewJSONLines(failWriter{}).Emit(validEvent()); err == nil {
		t.Fatal("want error")
	}
}

func TestJSONLines_ReturnsMarshalError(t *testing.T) {
	e := validEvent()
	e.OccurredAt = e.OccurredAt.AddDate(20000, 0, 0) // year > 9999 cannot be marshaled
	if err := NewJSONLines(&bytes.Buffer{}).Emit(e); err == nil {
		t.Fatal("want error")
	}
}

func TestMemory_ReturnsCopy(t *testing.T) {
	var m Memory
	_ = m.Emit(validEvent())
	got := m.Events()
	got[0].ID = "changed"
	if m.Events()[0].ID == "changed" {
		t.Fatal("Events must return a copy")
	}
}
