// Package shipper sends an agent's events to the central API.
//
// WHAT: it reads lab-data/events.jsonl from the last acknowledged position
//
//	and POSTs new lines in batches to /v1/events.
//
// WHY:  the events file is already the agent's durable record, so the
//
//	shipper needs no second queue. If the API is down, lines simply
//	wait in the file; nothing is lost and the honeypot keeps running.
//
// HOW:  a small offset file stores "bytes of events.jsonl the API has
//
//	confirmed". It moves forward only after a 200 answer. A crash
//	between the answer and the offset write sends a batch twice; the
//	API stores each event ID once, so that is harmless.
//	This is called at-least-once delivery with idempotent storage.
package shipper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/fleet"
)

// Defaults for zero-valued fields.
const (
	DefaultMaxBatch   = 100 // the API's limit per request
	DefaultMaxBackoff = time.Minute
	maxLineBytes      = 256 << 10
)

// Shipper moves events from the local file to the API.
type Shipper struct {
	APIURL      string // e.g. http://127.0.0.1:8080
	AgentID     string
	Kind        string // e.g. honeypot
	EnrollToken string // used once, only if TokenFile does not exist yet

	EventsFile string // read
	OffsetFile string // written: bytes of EventsFile confirmed by the API
	TokenFile  string // written once: this agent's own token

	Interval   time.Duration // how often to look for new lines
	MaxBatch   int
	MaxBackoff time.Duration
	Client     *http.Client
	Log        *slog.Logger

	// Heartbeats (0 = off): every HeartbeatEvery, tell the API this agent is
	// alive, with Version, the parts Health reports, and the backlog.
	HeartbeatEvery time.Duration
	Version        string
	Health         func() map[string]string

	token    string
	started  time.Time
	nextBeat time.Time
	lastErr  error
}

// Run ships until ctx is cancelled. Failures are logged and retried with a
// growing wait (Interval, 2x, 4x ... up to MaxBackoff); they never stop the agent.
func (s *Shipper) Run(ctx context.Context) error {
	s.defaults()
	s.Log.Info("shipping events", "api", s.APIURL, "every", s.Interval.String(), "heartbeat_every", s.HeartbeatEvery.String())
	s.started = time.Now()
	s.nextBeat = s.started.Add(time.Second) // let the agent's parts finish their first check
	wait, backoff := time.Duration(0), time.Duration(0)
	for {
		if s.HeartbeatEvery > 0 {
			wait = min(wait, max(0, time.Until(s.nextBeat))) // never sleep past a due heartbeat
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		more, err := s.ShipOnce(ctx)
		s.lastErr = err
		s.beatIfDue(ctx)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil:
			backoff = min(max(2*backoff, s.Interval), s.MaxBackoff)
			s.Log.Warn("ship failed; will retry", "in", backoff.String(), "err", err)
			wait = backoff
		case more:
			backoff, wait = 0, 0 // a full batch was sent: there may be more right now
		default:
			backoff, wait = 0, s.Interval
		}
	}
}

func (s *Shipper) beatIfDue(ctx context.Context) {
	if s.HeartbeatEvery <= 0 || time.Now().Before(s.nextBeat) {
		return
	}
	s.nextBeat = time.Now().Add(s.HeartbeatEvery)
	if err := s.Heartbeat(ctx); err != nil && ctx.Err() == nil {
		s.Log.Warn("heartbeat failed; will retry", "in", s.HeartbeatEvery.String(), "err", err)
	}
}

// Heartbeat sends one heartbeat now.
func (s *Shipper) Heartbeat(ctx context.Context) error {
	s.defaults()
	token, err := s.ensureToken(ctx)
	if err != nil {
		return err
	}
	parts := map[string]string{}
	if s.Health != nil {
		for k, v := range s.Health() {
			parts[k] = v
		}
	}
	parts["shipper"] = fleet.ComponentOK
	if s.lastErr != nil {
		parts["shipper"] = events.CleanText("error: "+s.lastErr.Error(), fleet.MaxComponentText)
	}
	uptime := int64(0)
	if !s.started.IsZero() {
		uptime = int64(time.Since(s.started).Seconds())
	}
	body, _ := json.Marshal(fleet.Heartbeat{
		Version: s.Version, UptimeSeconds: uptime, IntervalSeconds: int(s.HeartbeatEvery / time.Second),
		BacklogBytes: s.backlog(), Components: parts,
	})
	res, status, err := s.post(ctx, "/v1/agents/heartbeat", token, body)
	switch {
	case err != nil:
		return err
	case status == http.StatusUnauthorized:
		s.token = ""
		return errors.New("the API rejected this agent's token (was it rotated?)")
	case status != http.StatusOK:
		return fmt.Errorf("POST /v1/agents/heartbeat: HTTP %d: %s", status, events.CleanText(string(res), 200))
	}
	return nil
}

// backlog is how many bytes of the events file the API has not confirmed yet.
func (s *Shipper) backlog() int64 {
	fi, err := os.Stat(s.EventsFile)
	if err != nil {
		return 0
	}
	off, _ := s.readOffset()
	return max(0, fi.Size()-off)
}

func (s *Shipper) defaults() {
	if s.MaxBatch <= 0 {
		s.MaxBatch = DefaultMaxBatch
	}
	if s.MaxBackoff <= 0 {
		s.MaxBackoff = DefaultMaxBackoff
	}
	if s.Interval <= 0 {
		s.Interval = 2 * time.Second
	}
	if s.Client == nil {
		s.Client = &http.Client{Timeout: 10 * time.Second}
	}
}

// ShipOnce sends at most one batch. more is true when the batch was full.
func (s *Shipper) ShipOnce(ctx context.Context) (more bool, err error) {
	s.defaults()
	token, err := s.ensureToken(ctx)
	if err != nil {
		return false, err
	}
	offset, err := s.readOffset()
	if err != nil {
		return false, err
	}
	evs, next, err := s.readBatch(offset)
	if err != nil || next == offset {
		return false, err
	}
	if len(evs) > 0 {
		if err := s.send(ctx, token, evs); err != nil {
			return false, err
		}
	}
	return len(evs) == s.MaxBatch, writeFileAtomic(s.OffsetFile, []byte(strconv.FormatInt(next, 10)))
}

// readBatch returns up to MaxBatch events starting at offset, and the offset
// just after the last complete line it consumed. A half-written last line is
// left for the next round. Lines that are not valid JSON are skipped (and
// logged): retrying them would block every later event forever.
func (s *Shipper) readBatch(offset int64) ([]events.Event, int64, error) {
	f, err := os.Open(s.EventsFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, offset, nil
	}
	if err != nil {
		return nil, offset, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, offset, err
	}
	if fi.Size() < offset {
		// The file was replaced or truncated. Start over; the API drops
		// anything it already has, so this cannot create duplicates.
		s.Log.Warn("events file is shorter than the shipped offset; resending from the start", "offset", offset, "size", fi.Size())
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, err
	}
	r := bufio.NewReader(f)
	next := offset
	var evs []events.Event
	for len(evs) < s.MaxBatch {
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) { // no complete line left
			break
		}
		if err != nil {
			return nil, offset, err
		}
		next += int64(len(line))
		var e events.Event
		if len(line) > maxLineBytes {
			s.Log.Warn("skipping oversized line in events file", "bytes", len(line))
			continue
		}
		if err := json.Unmarshal(bytes.TrimSpace(line), &e); err != nil {
			s.Log.Warn("skipping unreadable line in events file", "err", err)
			continue
		}
		evs = append(evs, e)
	}
	return evs, next, nil
}

type ingestResponse struct {
	Accepted   int `json:"accepted"`
	Duplicates int `json:"duplicates"`
	Rejected   []struct {
		Index int    `json:"index"`
		ID    string `json:"id"`
		Error string `json:"error"`
	} `json:"rejected"`
}

func (s *Shipper) send(ctx context.Context, token string, evs []events.Event) error {
	body, err := json.Marshal(map[string]any{"events": evs})
	if err != nil {
		return err
	}
	res, status, err := s.post(ctx, "/v1/events", token, body)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized:
		s.token = "" // re-read the token file next round, so a rotated token is picked up without a restart
		return fmt.Errorf("the API rejected this agent's token (was it rotated?); an admin can issue a new one: make agent-rotate")
	default:
		return fmt.Errorf("POST /v1/events: HTTP %d: %s", status, events.CleanText(string(res), 200))
	}
	var out ingestResponse
	if err := json.Unmarshal(res, &out); err != nil {
		return fmt.Errorf("POST /v1/events: bad answer: %w", err)
	}
	// Rejected events are invalid and resending them will not help, so they
	// are logged and the offset still moves past them.
	for _, r := range out.Rejected {
		s.Log.Warn("API rejected event", "id", r.ID, "err", r.Error)
	}
	s.Log.Info("events shipped", "accepted", out.Accepted, "duplicates", out.Duplicates, "rejected", len(out.Rejected))
	return nil
}

// ensureToken returns this agent's token, registering once if needed.
func (s *Shipper) ensureToken(ctx context.Context) (string, error) {
	if s.token != "" {
		return s.token, nil
	}
	b, err := os.ReadFile(s.TokenFile)
	if err == nil && strings.TrimSpace(string(b)) != "" {
		s.token = strings.TrimSpace(string(b))
		return s.token, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if s.EnrollToken == "" {
		return "", errors.New("no agent token yet and AGENT_ENROLL_TOKEN is empty: cannot register")
	}
	reqBody, _ := json.Marshal(map[string]string{"agent_id": s.AgentID, "kind": s.Kind})
	res, status, err := s.post(ctx, "/v1/agents/register", s.EnrollToken, reqBody)
	if err != nil {
		return "", err
	}
	switch status {
	case http.StatusCreated:
	case http.StatusConflict:
		return "", fmt.Errorf("agent id %q is already registered but %s is missing; an admin can issue a new token: make agent-rotate", s.AgentID, s.TokenFile)
	default:
		return "", fmt.Errorf("register: HTTP %d: %s", status, events.CleanText(string(res), 200))
	}
	var out struct{ Token string }
	if err := json.Unmarshal(res, &out); err != nil || out.Token == "" {
		return "", fmt.Errorf("register: answer has no token")
	}
	if err := writeFileAtomic(s.TokenFile, []byte(out.Token+"\n")); err != nil {
		return "", err
	}
	s.Log.Info("agent registered", "agent_id", s.AgentID, "token_file", s.TokenFile)
	s.token = out.Token
	return s.token, nil
}

func (s *Shipper) post(ctx context.Context, path, token string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.APIURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := s.Client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return b, res.StatusCode, err
}

func (s *Shipper) readOffset() (int64, error) {
	b, err := os.ReadFile(s.OffsetFile)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n < 0 {
		s.Log.Warn("offset file is unreadable; resending from the start", "file", s.OffsetFile)
		return 0, nil
	}
	return n, nil
}

// writeFileAtomic writes via a temp file and rename, mode 0600, so a crash
// never leaves a half-written token or offset.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
