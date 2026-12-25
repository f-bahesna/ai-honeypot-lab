package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

// Limits on what an LLM may write into the report.
const (
	MaxSummaryLen  = 600
	MaxWhyLen      = 600
	MaxExplained   = 10 // more incidents are listed, but only the top ones get an LLM call
	ExplainTimeout = 20 * time.Second
	ExplainWorkers = 4 // LLM calls at the same time; 10 calls take at most 3 rounds (60 s)
)

// Explanation is the only part of an incident an LLM writes.
type Explanation struct {
	Provider     string `json:"provider"`
	Status       string `json:"status"` // ok, fallback (LLM failed; rule text used), skipped
	Summary      string `json:"summary"`
	WhyItMatters string `json:"why_it_matters"`
	Note         string `json:"note,omitempty"`
}

// LLM explains one incident. Implementations must not take any action.
type LLM interface {
	Name() string
	Explain(ctx context.Context, inc Incident) (Explanation, error)
}

// Validate checks an LLM answer: both fields present, within limits.
// Text is cleaned the same way as event text (no control characters).
func (e *Explanation) Validate() error {
	e.Summary = events.CleanText(e.Summary, MaxSummaryLen)
	e.WhyItMatters = events.CleanText(e.WhyItMatters, MaxWhyLen)
	if e.Summary == "" || e.WhyItMatters == "" {
		return errors.New("summary and why_it_matters are required")
	}
	return nil
}

// Mock is the default LLM: fixed sentences built from the rule's facts.
// It needs no network and no key, and always gives the same text.
type Mock struct{}

func (Mock) Name() string { return "mock" }

func (Mock) Explain(_ context.Context, inc Incident) (Explanation, error) {
	f := inc.Facts
	var sum, why string
	span := inc.LastSeen.Sub(inc.FirstSeen).Round(time.Second)
	switch inc.Rule {
	case RuleHoneypotAttacker:
		sum = fmt.Sprintf("Address %s sent %d requests to the fake server over %s, at these stages: %s.",
			f["remote_ip"], inc.EventCount, span, strings.ReplaceAll(f["stages"], ",", ", "))
		why = "Nobody has a reason to use a honeypot, so every request is hostile. " +
			"Moving from looking around to trying logins or sending attack code suggests a tool or a person working through a checklist."
	case RuleFileTamper:
		sum = fmt.Sprintf("%d file(s) changed in a way the rules call high risk on %s: %s.",
			inc.EventCount, f["agent_id"], strings.ReplaceAll(f["paths"], ",", ", "))
		why = "New scripts, executable files and changes to login or startup files are how intruders keep access. " +
			"A legitimate deployment would usually explain the change; if none does, assume it is not yours."
	case RuleVulnerableService:
		sum = fmt.Sprintf("%s announces %s %s, which falls in the affected range of %s.",
			f["target"], f["product"], f["version"], strings.ReplaceAll(f["cves"], ",", ", "))
		why = "Known weaknesses with public details are the first thing automated attacks try."
		if f["kev_cves"] != "" {
			why += " " + strings.ReplaceAll(f["kev_cves"], ",", ", ") + " are on the CISA list of weaknesses already used in real attacks."
		}
	case RuleAttackThenChange:
		sum = fmt.Sprintf("Address %s attacked %s, and %s second(s) later high-risk files changed there: %s.",
			f["remote_ip"], f["agent_id"], f["gap_seconds"], strings.ReplaceAll(f["paths"], ",", ", "))
		why = "Each signal alone is common. Together, in this order and this close in time, they are the classic pattern of a break-in followed by persistence."
	case RuleCanaryUsed:
		sum = fmt.Sprintf("Address %s logged in on %s with a password that exists only in the fake /.env file", f["used_by"], f["agent_id"])
		if f["taken_by"] != "" {
			sum += ", downloaded by " + f["taken_by"]
		}
		sum += ". The login was rejected."
		why = "Nobody can guess this password, so this is not a false alarm: someone stole a file and is now using what was inside. " +
			"The same person will try stolen passwords on real servers too."
	case RuleAIAgent:
		sum = fmt.Sprintf("Address %s looks like an AI agent, with %s confidence, because %s.", f["remote_ip"], f["confidence"], signalText(f["signals"]))
		why = "An AI agent reads each answer and picks its next step, so it adapts where a normal scanner repeats a fixed list. " +
			"It also works without breaks, which leaves less time to react."
	default:
		return Explanation{}, fmt.Errorf("mock: no template for rule %q", inc.Rule)
	}
	return Explanation{Provider: "mock", Status: "ok", Summary: sum, WhyItMatters: why}, nil
}

// Report is what GET /v1/report returns.
type Report struct {
	GeneratedAt    time.Time  `json:"generated_at"`
	Since          time.Time  `json:"since"`
	EventsAnalyzed int        `json:"events_analyzed"`
	Provider       string     `json:"provider"`
	Incidents      []Incident `json:"incidents"`
	Notice         string     `json:"notice"`
}

const notice = "Severity, evidence and actions come from fixed rules. " +
	"The AI text only explains them; it cannot change them and takes no action. Check the evidence before acting."

// Analyzer builds reports.
type Analyzer struct {
	LLM LLM
}

// Report correlates evs and asks the LLM to explain the most severe incidents.
// An LLM failure never fails the report: that incident gets the mock text
// with status "fallback" instead.
func (a *Analyzer) Report(ctx context.Context, evs []store.StoredEvent, since, now time.Time) Report {
	incs := Correlate(evs)
	sem := make(chan struct{}, ExplainWorkers)
	var wg sync.WaitGroup
	for i := range incs {
		if i >= MaxExplained {
			incs[i].AI = &Explanation{Provider: a.LLM.Name(), Status: "skipped", Note: "only the first 10 incidents are explained"}
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			incs[i].AI = a.explain(ctx, incs[i])
		}()
	}
	wg.Wait()
	if incs == nil {
		incs = []Incident{}
	}
	return Report{
		GeneratedAt: now.UTC(), Since: since.UTC(), EventsAnalyzed: len(evs),
		Provider: a.LLM.Name(), Incidents: incs, Notice: notice,
	}
}

func (a *Analyzer) explain(ctx context.Context, inc Incident) *Explanation {
	ctx, cancel := context.WithTimeout(ctx, ExplainTimeout)
	defer cancel()
	ex, err := a.LLM.Explain(ctx, inc)
	if err == nil {
		err = ex.Validate()
	}
	if err == nil {
		ex.Provider, ex.Status = a.LLM.Name(), "ok"
		return &ex
	}
	fb, ferr := Mock{}.Explain(ctx, inc)
	if ferr != nil {
		return &Explanation{Provider: a.LLM.Name(), Status: "fallback", Note: events.CleanText(err.Error(), 200)}
	}
	fb.Provider, fb.Status = a.LLM.Name(), "fallback"
	fb.Note = events.CleanText(err.Error(), 200)
	return &fb
}

// promptFacts is the only incident data an LLM receives. It is built from
// rule output, never from raw events, and is sent as JSON data.
func promptFacts(inc Incident) string {
	b, _ := json.Marshal(map[string]any{
		"rule": inc.Rule, "title": inc.Title, "severity": inc.Severity,
		"event_count": inc.EventCount, "first_seen": inc.FirstSeen.UTC().Format(time.RFC3339),
		"last_seen": inc.LastSeen.UTC().Format(time.RFC3339), "facts": inc.Facts,
		"recommended_actions": inc.Actions,
	})
	return string(b)
}
