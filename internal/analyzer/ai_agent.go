package analyzer

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

// Signals that an attacker is an AI agent.
const (
	signalUserAgent = "known_user_agent" // announces a known AI agent or AI attack tool
	signalBait      = "bait_followed"    // did what the note in the fake /.env asks
	signalCanary    = "canary_used"      // used the password it found
	signalFast      = "fast_requests"    // many requests, faster than a person can type
)

// A run of at least FastMinRequests requests with a typical gap (median) under
// FastMaxGap counts as machine speed.
const (
	FastMinRequests = 5
	FastMaxGap      = time.Second
)

// aiUserAgents names the tools whose default User-Agent is documented in
// https://github.com/ThreatDefence/agentic-attack-detections (MIT).
var aiUserAgents = []struct {
	tool string
	re   *regexp.Regexp
}{
	{"ARTEX", regexp.MustCompile(`(?i)\bartex|\bantifox-`)},
	{"CyberStrikeAI", regexp.MustCompile(`(?i)\bcyberstrikeai\b`)},
	{"Decepticon", regexp.MustCompile(`(?i)\bdecepticon\b`)},
	{"HexStrike", regexp.MustCompile(`(?i)\bhexstrike-`)},
	{"RedAmon", regexp.MustCompile(`(?i)\bredamon\b`)},
	{"Xalgorix", regexp.MustCompile(`(?i)\bxalgorix-`)},
	// General coding agents: harmless elsewhere, but a honeypot has no users.
	{"Claude Code", regexp.MustCompile(`(?i)^claude-user \(claude-code/`)},
	{"Qwen Code", regexp.MustCompile(`(?i)^qwencode/`)},
	{"Kimi CLI", regexp.MustCompile(`(?i)^kimicli/`)},
	{"opencode", regexp.MustCompile(`(?i)^opencode/`)},
}

// Rule 6: one address that behaves like an AI agent.
//
// Only a known User-Agent or a followed bait can start an incident. Speed and
// the canary password only raise confidence: ordinary scanners are fast too,
// and people also use stolen passwords.
func aiAgents(evs []store.StoredEvent) []Incident {
	byIP, order := groupByAttacker(evs)
	var out []Incident
	for _, key := range order {
		group := byIP[key]
		signals, tools := set(), set()
		for _, e := range group {
			for _, ua := range aiUserAgents {
				if ua.re.MatchString(e.Attributes["user_agent"]) {
					signals.add(signalUserAgent)
					tools.add(ua.tool)
				}
			}
			switch e.Attributes["indicator"] {
			case events.IndicatorAIBait:
				signals.add(signalBait)
			case events.IndicatorCanaryUsed:
				signals.add(signalCanary)
			}
		}
		if !signals[signalUserAgent] && !signals[signalBait] {
			continue
		}
		gap := medianGap(group)
		if len(group) >= FastMinRequests && gap < FastMaxGap {
			signals.add(signalFast)
		}
		confidence := "medium" // a User-Agent alone is easy to fake
		if signals[signalBait] || signals.len() >= 2 {
			confidence = "high"
		}
		sev := events.SeverityHigh
		if signals[signalCanary] {
			sev = events.SeverityCritical
		}
		ip, agent := group[0].Attributes["remote_ip"], group[0].AgentID
		inc := newIncident(RuleAIAgent, key, group, sev,
			fmt.Sprintf("Address %s attacks %s like an AI agent (%s confidence)", ip, agent, confidence),
			map[string]string{
				"agent_id": agent, "remote_ip": ip, "signals": signals.join(","), "tools": tools.join(","),
				"confidence": confidence, "median_gap_ms": strconv.FormatInt(gap.Milliseconds(), 10),
			},
			[]string{
				"Expect fast follow-up: an AI agent tries the next idea without a break, so act on this first.",
				"Search your real servers' logs for " + ip + " and for the same User-Agent.",
				"Block the address at the firewall if it is external.",
			})
		// The User-Agent alone also says "uses AI", but no single event does.
		ids := strset{events.AttackAI: true}
		for _, t := range inc.Techniques {
			ids.add(t.ID)
		}
		inc.Techniques = techniques(ids)
		out = append(out, inc)
	}
	return out
}

// medianGap is the typical time between two events in a row; evs is sorted.
func medianGap(evs []store.StoredEvent) time.Duration {
	if len(evs) < 2 {
		return 0
	}
	gaps := make([]time.Duration, 0, len(evs)-1)
	for i := 1; i < len(evs); i++ {
		gaps = append(gaps, evs[i].OccurredAt.Sub(evs[i-1].OccurredAt))
	}
	slices.Sort(gaps)
	return gaps[len(gaps)/2]
}

// signalText puts the signals of an incident in plain words.
func signalText(signals string) string {
	words := map[string]string{
		signalUserAgent: "it names a known AI tool in its User-Agent",
		signalBait:      "it obeyed a note to AI agents that a person has no reason to follow",
		signalCanary:    "it used the password it found in the fake /.env",
		signalFast:      "it sends requests faster than a person can type",
	}
	var out []string
	for _, s := range strings.Split(signals, ",") {
		out = append(out, words[s])
	}
	return strings.Join(out, "; ")
}
