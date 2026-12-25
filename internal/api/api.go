// Package api is the central server's HTTP layer.
//
// Endpoints (all JSON):
//
//	GET  /healthz              public   liveness
//	POST /v1/agents/register   enroll or admin token   register an agent, get its own token
//	POST /v1/agents/heartbeat  agent token             "I am alive": version, parts, backlog
//	POST /v1/events            agent token             send a batch of events
//	GET  /v1/events            admin token             query stored events
//	GET  /v1/agents            admin token             list agents with their health status
//	GET  /v1/report            admin token             incidents found by rules, explained by an LLM
//	GET  /v1/incidents         admin token             stored incidents, ?status=open
//	POST /v1/incidents/{id}/resolve, /reopen   admin token   record a person's decision
//	GET  /dashboard/           public page; it asks for the admin token and calls the endpoints above
//
// Three kinds of key, three levels of power:
//
//	enroll token  shared by agents, can only create a NEW agent id
//	agent token   one per agent, can only send events as that agent
//	admin token   the operator: read everything, rotate an agent's token
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/analyzer"
	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/fleet"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

// Version is overridden at build time with -ldflags "-X github.com/f-bahesna/ai-honeypot-lab/internal/api.Version=...".
var Version = "dev"

// Limits on what one request may carry.
const (
	MaxBatchEvents  = 100
	MaxBodyBytes    = 1 << 20 // 1 MiB
	DefaultPageSize = 50
	MaxPageSize     = 500
)

var kindPattern = regexp.MustCompile(`^[a-z]{3,32}$`)

// Store is what the API needs from the database. *store.Postgres implements it.
type Store interface {
	RegisterAgent(ctx context.Context, id, kind string, tokenHash []byte, allowRotate bool) (bool, error)
	AgentIDByToken(ctx context.Context, tokenHash []byte) (string, error)
	InsertEvents(ctx context.Context, agentID string, evs []events.Event) (int, error)
	ListEvents(ctx context.Context, f store.EventFilter) ([]store.StoredEvent, error)
	ListAgents(ctx context.Context) ([]store.Agent, error)
	RecordHeartbeat(ctx context.Context, agentID string, hb fleet.Heartbeat) error
	ListIncidents(ctx context.Context, status store.IncidentStatus, limit int) ([]store.Incident, error)
	SetIncidentStatus(ctx context.Context, id string, status store.IncidentStatus, note string) (store.Incident, error)
	ResolvedIncidents(ctx context.Context, ids []string) (map[string]time.Time, error)
}

// Reporter builds the incident report. *analyzer.Analyzer implements it.
type Reporter interface {
	Report(ctx context.Context, evs []store.StoredEvent, since, now time.Time) analyzer.Report
}

// Report limits.
const (
	DefaultReportWindow = 24 * time.Hour
	MaxReportWindow     = events.MaxEventAge
	MaxReportEvents     = 5000
)

// Config wires the handler.
type Config struct {
	Store       Store
	Analyzer    Reporter // nil: GET /v1/report answers 503
	AdminToken  string
	EnrollToken string
	Now         func() time.Time
	Log         *slog.Logger
}

type server struct {
	Config
	adminHash, enrollHash [32]byte
}

// NewHandler builds the router.
func NewHandler(cfg Config) http.Handler {
	s := &server{Config: cfg, adminHash: sha256.Sum256([]byte(cfg.AdminToken)), enrollHash: sha256.Sum256([]byte(cfg.EnrollToken))}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("POST /v1/agents/register", s.register)
	mux.HandleFunc("POST /v1/agents/heartbeat", s.heartbeat)
	mux.HandleFunc("POST /v1/events", s.ingest)
	mux.HandleFunc("GET /v1/events", s.requireAdmin(s.listEvents))
	mux.HandleFunc("GET /v1/agents", s.requireAdmin(s.listAgents))
	mux.HandleFunc("GET /v1/report", s.requireAdmin(s.report))
	mux.HandleFunc("GET /v1/incidents", s.requireAdmin(s.listIncidents))
	mux.HandleFunc("POST /v1/incidents/{id}/resolve", s.requireAdmin(s.resolveIncident))
	mux.HandleFunc("POST /v1/incidents/{id}/reopen", s.requireAdmin(s.reopenIncident))
	mux.Handle("GET /dashboard/", dashboardHandler())
	mux.Handle("GET /{$}", http.RedirectHandler("/dashboard/", http.StatusFound))
	return securityHeaders(mux)
}

func (s *server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"version": Version,
		"time":    s.Now().UTC().Format(time.RFC3339),
	})
}

// --- registration ---

type registerRequest struct {
	AgentID string `json:"agent_id"`
	Kind    string `json:"kind"`
}

type registerResponse struct {
	AgentID string `json:"agent_id"`
	Token   string `json:"token"`
	Rotated bool   `json:"rotated"`
}

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	isAdmin := s.matches(r, s.adminHash)
	if !isAdmin && !s.matches(r, s.enrollHash) {
		unauthorized(w)
		return
	}
	var req registerRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if !events.ValidAgentID(req.AgentID) {
		writeError(w, http.StatusBadRequest, "agent_id: 3-64 chars, lowercase letters, digits, dash")
		return
	}
	if !kindPattern.MatchString(req.Kind) {
		writeError(w, http.StatusBadRequest, "kind: 3-32 lowercase letters, e.g. honeypot")
		return
	}
	token := newToken()
	// Only the admin may replace an existing agent's token. Otherwise anyone
	// holding the shared enroll token could take over another agent's id.
	rotated, err := s.Store.RegisterAgent(r.Context(), req.AgentID, req.Kind, hashToken(token), isAdmin)
	if errors.Is(err, store.ErrAgentExists) {
		writeError(w, http.StatusConflict, "agent_id already registered; an admin can rotate its token")
		return
	}
	if err != nil {
		s.internalError(w, "register agent", err)
		return
	}
	s.Log.Info("agent registered", "agent_id", req.AgentID, "kind", req.Kind, "rotated", rotated, "by_admin", isAdmin)
	writeJSON(w, http.StatusCreated, registerResponse{AgentID: req.AgentID, Token: token, Rotated: rotated})
}

// --- heartbeat ---

func (s *server) heartbeat(w http.ResponseWriter, r *http.Request) {
	agentID, ok := s.agentFromToken(w, r)
	if !ok {
		return
	}
	var hb fleet.Heartbeat
	if !decodeBody(w, r, &hb) {
		return
	}
	hb.Normalize()
	if err := hb.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.RecordHeartbeat(r.Context(), agentID, hb); err != nil {
		s.internalError(w, "record heartbeat", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- ingestion ---

type ingestRequest struct {
	Events []events.Event `json:"events"`
}

type rejected struct {
	Index int    `json:"index"`
	ID    string `json:"id,omitempty"`
	Error string `json:"error"`
}

type ingestResponse struct {
	Accepted   int        `json:"accepted"`   // newly stored
	Duplicates int        `json:"duplicates"` // valid, but already stored earlier
	Rejected   []rejected `json:"rejected"`   // invalid; resending will not help
}

// ingest stores a batch. Each event is checked on its own: one bad event is
// reported back and the rest are still stored, so a single broken line can
// never block an agent's queue forever.
func (s *server) ingest(w http.ResponseWriter, r *http.Request) {
	agentID, ok := s.agentFromToken(w, r)
	if !ok {
		return
	}
	var req ingestRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if len(req.Events) == 0 || len(req.Events) > MaxBatchEvents {
		writeError(w, http.StatusBadRequest, "events: send 1 to "+strconv.Itoa(MaxBatchEvents)+" events")
		return
	}
	now := s.Now()
	res := ingestResponse{Rejected: []rejected{}}
	valid := make([]events.Event, 0, len(req.Events))
	for i, e := range req.Events {
		// Never trust the client: the agent already did this, but an attacker
		// with a stolen agent token would not.
		e.Normalize()
		err := e.Validate(now)
		if err == nil && e.AgentID != agentID {
			err = errors.New("agent_id: does not match the token")
		}
		if err != nil {
			res.Rejected = append(res.Rejected, rejected{Index: i, ID: events.CleanText(e.ID, 64), Error: err.Error()})
			continue
		}
		valid = append(valid, e)
	}
	if len(valid) > 0 {
		n, err := s.Store.InsertEvents(r.Context(), agentID, valid)
		if err != nil {
			s.internalError(w, "insert events", err)
			return
		}
		res.Accepted, res.Duplicates = n, len(valid)-n
	}
	writeJSON(w, http.StatusOK, res)
}

// --- queries (admin) ---

func (s *server) listEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.EventFilter{AgentID: q.Get("agent_id"), Type: events.Type(q.Get("type")), Limit: DefaultPageSize}
	var errs []string
	if f.AgentID != "" && !events.ValidAgentID(f.AgentID) {
		errs = append(errs, "agent_id: invalid")
	}
	if v := q.Get("min_severity"); v != "" {
		f.MinSeverity = events.Severity(v)
		if f.MinSeverity.Rank() < 0 {
			errs = append(errs, "min_severity: one of info, low, medium, high, critical")
		}
	}
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			errs = append(errs, "since: RFC 3339 time, e.g. 2026-01-02T15:04:05Z")
		}
		f.Since = t
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxPageSize {
			errs = append(errs, "limit: 1 to "+strconv.Itoa(MaxPageSize))
		}
		f.Limit = n
	}
	if len(errs) > 0 {
		writeError(w, http.StatusBadRequest, strings.Join(errs, "; "))
		return
	}
	list, err := s.Store.ListEvents(r.Context(), f)
	if err != nil {
		s.internalError(w, "list events", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": list})
}

func (s *server) listAgents(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListAgents(r.Context())
	if err != nil {
		s.internalError(w, "list agents", err)
		return
	}
	type agentView struct {
		store.Agent
		fleet.Health
	}
	now := s.Now()
	out := make([]agentView, 0, len(list))
	for _, a := range list {
		out = append(out, agentView{a, fleet.Assess(a.LastHeartbeatAt, a.Heartbeat, a.LastSeenAt, now)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": out})
}

// report correlates recent events. ?since=6h sets the window (1m to 7 days).
func (s *server) report(w http.ResponseWriter, r *http.Request) {
	if s.Analyzer == nil {
		writeError(w, http.StatusServiceUnavailable, "analyzer not configured")
		return
	}
	window := DefaultReportWindow
	if v := r.URL.Query().Get("since"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute || d > MaxReportWindow {
			writeError(w, http.StatusBadRequest, "since: a duration from 1m to 168h, e.g. 6h")
			return
		}
		window = d
	}
	now := s.Now()
	since := now.Add(-window)
	evs, err := s.Store.ListEvents(r.Context(), store.EventFilter{Since: since, Limit: MaxReportEvents})
	if err != nil {
		s.internalError(w, "report events", err)
		return
	}
	rep := s.Analyzer.Report(r.Context(), evs, since, now)
	ids := make([]string, 0, len(rep.Incidents))
	for _, inc := range rep.Incidents {
		ids = append(ids, inc.ID)
	}
	resolved, err := s.Store.ResolvedIncidents(r.Context(), ids)
	if err != nil {
		s.internalError(w, "report incident status", err)
		return
	}
	for i := range rep.Incidents {
		inc := &rep.Incidents[i]
		inc.Status = string(store.IncidentOpen)
		// Newer events than the ones that were resolved: open again.
		if last, ok := resolved[inc.ID]; ok && !inc.LastSeen.After(last) {
			inc.Status = string(store.IncidentResolved)
		}
	}
	writeJSON(w, http.StatusOK, rep)
}

// --- auth helpers ---

// bearer returns the token from "Authorization: Bearer <token>".
func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// matches compares hashes in constant time, so response timing does not
// reveal how many leading characters of a guess were right.
func (s *server) matches(r *http.Request, want [32]byte) bool {
	tok := bearer(r)
	got := sha256.Sum256([]byte(tok))
	return tok != "" && subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func (s *server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.matches(r, s.adminHash) {
			unauthorized(w)
			return
		}
		next(w, r)
	}
}

func (s *server) agentFromToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	tok := bearer(r)
	if tok == "" {
		unauthorized(w)
		return "", false
	}
	id, err := s.Store.AgentIDByToken(r.Context(), hashToken(tok))
	if errors.Is(err, store.ErrNotFound) {
		unauthorized(w)
		return "", false
	}
	if err != nil {
		s.internalError(w, "token lookup", err)
		return "", false
	}
	return id, true
}

// newToken returns 32 random bytes as hex. That much randomness cannot be
// guessed, so a plain SHA-256 is enough to store it (slow password hashes
// like bcrypt exist for low-entropy, human-chosen passwords).
func newToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func hashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// --- response helpers ---

// decodeBody reads a size-limited JSON body with no unknown fields.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "body larger than 1 MiB")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+events.CleanText(err.Error(), 200))
		return false
	}
	return true
}

func (s *server) internalError(w http.ResponseWriter, what string, err error) {
	s.Log.Error(what, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="ai-honeypot-lab"`)
	writeError(w, http.StatusUnauthorized, "missing or invalid token")
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// securityHeaders sets headers that cost nothing and remove whole classes of
// browser-side mistakes if someone opens the API in a browser.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
