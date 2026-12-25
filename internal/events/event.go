// Package events defines the security event: the one data shape every
// component in the lab produces or consumes.
//
// WHAT: a typed, versioned record of "something security-relevant happened".
// WHY:  agents, the API, the analyzer and the reports all speak this shape, so
//
//	the contract lives in one place and is validated in one place.
//
// HOW:  agents build an Event, call Normalize then Validate, and send it.
//
//	The API calls the same two functions again, because it must never
//	trust a client (an attacker can talk to the API too).
package events

import (
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Type says what kind of thing happened.
type Type string

const (
	TypeHoneypotConnection  Type = "honeypot.connection"
	TypeHoneypotAuthAttempt Type = "honeypot.auth_attempt"
	TypeHoneypotCommand     Type = "honeypot.command"
	TypeFileCreated         Type = "file.created"
	TypeFileModified        Type = "file.modified"
	TypeFileDeleted         Type = "file.deleted"
	TypeProbeFinding        Type = "probe.finding"
)

var knownTypes = map[Type]bool{
	TypeHoneypotConnection: true, TypeHoneypotAuthAttempt: true, TypeHoneypotCommand: true,
	TypeFileCreated: true, TypeFileModified: true, TypeFileDeleted: true,
	TypeProbeFinding: true,
}

// IndicatorCanaryUsed is the "indicator" attribute of a request that carries a
// password from the honeypot's fake /.env. It cannot happen by accident.
const IndicatorCanaryUsed = "canary_used"

// IndicatorAIBait is the "indicator" attribute of a request to the path that
// only the note for AI agents in the fake /.env mentions.
const IndicatorAIBait = "ai_bait_followed"

// Severity is the producer's first guess at impact. The analyzer may raise or
// lower it later; the original value is kept for audit.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

var severityRank = map[Severity]int{
	SeverityInfo: 0, SeverityLow: 1, SeverityMedium: 2, SeverityHigh: 3, SeverityCritical: 4,
}

// Rank orders severities so callers can filter with ">= medium".
// Unknown severities rank -1.
func (s Severity) Rank() int {
	if r, ok := severityRank[s]; ok {
		return r
	}
	return -1
}

// Limits. Free text from a honeypot is attacker-controlled, so every field
// has a hard upper bound.
const (
	MaxSummaryLen    = 512
	MaxSourceLen     = 128
	MaxAttributes    = 32
	MaxAttrValueLen  = 1024
	MaxClockSkew     = 5 * time.Minute    // events from the future beyond this are rejected
	MaxEventAge      = 7 * 24 * time.Hour // older events are rejected (stale replay)
	truncationSuffix = "...[truncated]"
)

var (
	idPattern      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	agentIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,63}$`)
	attrKeyPattern = regexp.MustCompile(`^[a-z0-9_.]{1,64}$`)
)

// Event is one security-relevant observation.
type Event struct {
	// ID is a random UUIDv4 chosen by the agent. It is the idempotency key:
	// a retried send carries the same ID, so the API can drop duplicates.
	ID         string            `json:"id"`
	AgentID    string            `json:"agent_id"`
	Type       Type              `json:"type"`
	Severity   Severity          `json:"severity"`
	Source     string            `json:"source"` // e.g. "honeypot:ssh", "fim:watched/config.yml"
	OccurredAt time.Time         `json:"occurred_at"`
	Summary    string            `json:"summary"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// ValidAgentID reports whether id is an acceptable agent identifier.
func ValidAgentID(id string) bool { return agentIDPattern.MatchString(id) }

// NewID returns a random UUIDv4 string.
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error on supported platforms
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Normalize cleans free-text fields in place. It strips control characters
// (stops terminal-escape and log-injection tricks hidden in, for example, an
// SSH username) and truncates long text. It never touches identifiers:
// a bad ID is rejected by Validate, not silently "fixed".
func (e *Event) Normalize() {
	e.Summary = CleanText(e.Summary, MaxSummaryLen)
	e.Source = CleanText(e.Source, MaxSourceLen)
	for k, v := range e.Attributes {
		e.Attributes[k] = CleanText(v, MaxAttrValueLen)
	}
	e.OccurredAt = e.OccurredAt.UTC()
}

// Validate rejects structurally wrong events. It reports every problem at
// once (joined), so a client can fix them all in one round trip.
func (e *Event) Validate(now time.Time) error {
	var errs []error
	if !idPattern.MatchString(e.ID) {
		errs = append(errs, errors.New("id: must be a lowercase UUIDv4"))
	}
	if !ValidAgentID(e.AgentID) {
		errs = append(errs, errors.New("agent_id: 3-64 chars, lowercase letters, digits, dash"))
	}
	if !knownTypes[e.Type] {
		errs = append(errs, fmt.Errorf("type: unknown %q", e.Type))
	}
	if e.Severity.Rank() < 0 {
		errs = append(errs, fmt.Errorf("severity: unknown %q", e.Severity))
	}
	if strings.TrimSpace(e.Source) == "" {
		errs = append(errs, errors.New("source: required"))
	}
	if strings.TrimSpace(e.Summary) == "" {
		errs = append(errs, errors.New("summary: required"))
	}
	switch {
	case e.OccurredAt.IsZero():
		errs = append(errs, errors.New("occurred_at: required"))
	case e.OccurredAt.After(now.Add(MaxClockSkew)):
		errs = append(errs, errors.New("occurred_at: too far in the future"))
	case e.OccurredAt.Before(now.Add(-MaxEventAge)):
		errs = append(errs, errors.New("occurred_at: older than 7 days"))
	}
	if len(e.Attributes) > MaxAttributes {
		errs = append(errs, fmt.Errorf("attributes: at most %d keys", MaxAttributes))
	}
	for k := range e.Attributes {
		if !attrKeyPattern.MatchString(k) {
			errs = append(errs, fmt.Errorf("attributes: bad key %q", CleanText(k, 64)))
		}
	}
	return errors.Join(errs...)
}

// CleanText removes control and invalid UTF-8 characters and cuts the text to
// at most max bytes (on a rune boundary), marking the cut.
func CleanText(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	cut := max - len(truncationSuffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + truncationSuffix
}
