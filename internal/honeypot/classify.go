package honeypot

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

// Indicator is the result of matching a request against known attack patterns.
//
// These are deterministic signatures: cheap, explainable and repeatable, but
// they only catch what someone already wrote a rule for (false negatives) and
// can fire on harmless text (false positives). Module 5 layers AI on top.
type Indicator struct {
	Name     string // empty when nothing matched
	Type     events.Type
	Severity events.Severity
}

var rules = []struct {
	name string
	re   *regexp.Regexp
	typ  events.Type
	sev  events.Severity
}{
	// Log4Shell-style JNDI lookup (CVE-2021-44228), often sent in User-Agent.
	{"jndi_lookup", regexp.MustCompile(`\$\{jndi:`), events.TypeHoneypotCommand, events.SeverityHigh},
	// Shell metacharacter followed by a typical first-stage command.
	{"command_injection", regexp.MustCompile("(;|\\||&&|\\$\\(|`)\\s*(wget|curl|sh|bash|nc|chmod|id|uname|busybox|cat)\\b"), events.TypeHoneypotCommand, events.SeverityHigh},
	{"command_injection", regexp.MustCompile(`/bin/(ba)?sh\b`), events.TypeHoneypotCommand, events.SeverityHigh},
	// SQL injection: a quote that breaks out of a string, an always-true
	// comparison, UNION SELECT, DROP TABLE, or a time-delay probe.
	{"sql_injection", regexp.MustCompile(`'\s*(or|and)\s+['"(\d]|\b(or|and)\s+\d+\s*=\s*\d+|'\s*(;\s*)?--|\bunion(\s|/\*.*?\*/)+(all\s+)?select\b|;\s*drop\s+table\b|\b(pg_)?sleep\s*\(\s*\d|\bwaitfor\s+delay\b`), events.TypeHoneypotCommand, events.SeverityHigh},
	{"path_traversal", regexp.MustCompile(`\.\./|\.\.\\|/etc/passwd|/etc/shadow`), events.TypeHoneypotConnection, events.SeverityHigh},
	{"sensitive_path", regexp.MustCompile(`/\.env\b|/\.git/|/\.aws/|/wp-login\.php|/wp-admin|/phpmyadmin|/server-status|/actuator`), events.TypeHoneypotConnection, events.SeverityMedium},
}

// Classify checks already URL-decoded request text. First matching rule wins;
// rules are ordered from most to least severe.
func Classify(text string) Indicator {
	lower := strings.ToLower(text)
	for _, r := range rules {
		if r.re.MatchString(lower) {
			return Indicator{Name: r.name, Type: r.typ, Severity: r.sev}
		}
	}
	return Indicator{Type: events.TypeHoneypotConnection, Severity: events.SeverityLow}
}

// ClassifyHeaders looks for a JNDI lookup in any header value and returns the
// name of the first matching header (in alphabetical order).
//
// Only that rule runs here. Normal headers are full of ";" and quotes, so the
// others would raise false alarms: "Cookie: a=1; id=5" looks like "; id".
func ClassifyHeaders(h http.Header) (Indicator, string) {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		for _, v := range h[name] {
			if ind := Classify(v); ind.Name == "jndi_lookup" {
				return ind, name
			}
		}
	}
	return Indicator{}, ""
}
