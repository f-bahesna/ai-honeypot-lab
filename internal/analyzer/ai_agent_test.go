package analyzer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

// visit is n requests from one address, gap apart, with the given User-Agent.
func visit(n int, gap time.Duration, ua string) []store.StoredEvent {
	var evs []store.StoredEvent
	for i := range n {
		evs = append(evs, hp(events.TypeHoneypotConnection, events.SeverityLow, time.Duration(i)*gap, "192.0.2.5", "user_agent", ua))
	}
	return evs
}

func TestCorrelate_AIAgent(t *testing.T) {
	bait := hp(events.TypeHoneypotConnection, events.SeverityHigh, time.Minute, "192.0.2.5", "indicator", events.IndicatorAIBait)
	canary := hp(events.TypeHoneypotAuthAttempt, events.SeverityCritical, 2*time.Minute, "192.0.2.5", "indicator", events.IndicatorCanaryUsed)
	cases := []struct {
		name       string
		evs        []store.StoredEvent
		wantSev    events.Severity // empty: no incident
		signals    string
		confidence string
		tools      string
	}{
		{"fast scanner is not an AI agent", visit(20, 10*time.Millisecond, "Mozilla/5.0 zgrab/0.x"), "", "", "", ""},
		{"stolen password alone is not an AI agent", []store.StoredEvent{canary}, "", "", "", ""},
		{"one request with a known name", visit(1, 0, "HexStrike-HTTP-Framework/1.0"), events.SeverityHigh, "known_user_agent", "medium", "HexStrike"},
		{"known name, slow", visit(6, 5*time.Second, "Mozilla/5.0 (X11; Linux x86_64) artex-verify/1.0"), events.SeverityHigh, "known_user_agent", "medium", "ARTEX"},
		{"known name, fast", visit(6, 200*time.Millisecond, "Claude-User (claude-code/2.1.98; +https://support.anthropic.com/)"), events.SeverityHigh, "fast_requests,known_user_agent", "high", "Claude Code"},
		{"followed the bait", append(visit(1, 0, "python-requests/2.32"), bait), events.SeverityHigh, "bait_followed", "high", ""},
		{"bait and stolen password", []store.StoredEvent{bait, canary}, events.SeverityCritical, "bait_followed,canary_used", "high", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inc, found := byRule(Correlate(tc.evs))[RuleAIAgent]
			if found != (tc.wantSev != "") {
				t.Fatalf("found=%v %+v", found, inc)
			}
			if !found {
				return
			}
			f := inc.Facts
			if inc.Severity != tc.wantSev || f["signals"] != tc.signals || f["confidence"] != tc.confidence || f["tools"] != tc.tools {
				t.Errorf("incident %s %v", inc.Severity, f)
			}
			ex, err := Mock{}.Explain(context.Background(), inc)
			if err != nil || !strings.Contains(ex.Summary, "192.0.2.5") || strings.Contains(ex.Summary, "; ;") {
				t.Errorf("explanation %+v %v", ex, err)
			}
		})
	}
}

func TestAIUserAgents(t *testing.T) {
	for ua, want := range map[string]string{
		"antifox-enrich/1.0": "ARTEX", "CyberStrikeAI/1.7.11": "CyberStrikeAI", "Mozilla/5.0 (compatible; Decepticon/1.0)": "Decepticon",
		"RedAmon-CachePoison/1.0": "RedAmon", "xalgorix-origin-calibration/1": "Xalgorix", "QwenCode/1.2": "Qwen Code",
		"KimiCLI/0.9": "Kimi CLI", "opencode/1.0": "opencode",
		"curl/8.7.1": "", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/143.0 Safari/537.36": "", "vortexter/1.0": "",
	} {
		got := byRule(Correlate(visit(1, 0, ua)))[RuleAIAgent].Facts["tools"]
		if got != want {
			t.Errorf("%q: got %q want %q", ua, got, want)
		}
	}
}
