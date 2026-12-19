package events

import (
	"encoding/json"
	"io"
	"sync"
)

// Sink receives finished events. Phase 2 writes them as JSON Lines;
// Phase 4 adds a sink that spools and sends them to the API.
type Sink interface {
	Emit(Event) error
}

// JSONLines writes one JSON object per line. Safe for concurrent use.
type JSONLines struct {
	mu sync.Mutex
	w  io.Writer
}

func NewJSONLines(w io.Writer) *JSONLines { return &JSONLines{w: w} }

func (s *JSONLines) Emit(e Event) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.w.Write(append(b, '\n'))
	return err
}

// Memory keeps events in a slice. Used by tests.
type Memory struct {
	mu     sync.Mutex
	events []Event
}

func (m *Memory) Emit(e Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
	return nil
}

// Events returns a copy of everything emitted so far.
func (m *Memory) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}
