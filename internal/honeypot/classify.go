package honeypot

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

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
	Attack   []string // MITRE ATT&CK technique IDs
}

// Limits on a rule file.
const (
	maxRulesFile = 1 << 20
	maxRules     = 500
	maxPattern   = 2000
)

var ruleNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{2,63}$`)

// Rule is one entry of a rule file. rules.yaml explains the fields.
type Rule struct {
	Name        string          `yaml:"name"`
	Description string          `yaml:"description"`
	Pattern     string          `yaml:"pattern"`
	Type        events.Type     `yaml:"type"`
	Severity    events.Severity `yaml:"severity"`
	Attack      []string        `yaml:"attack"`
	Headers     bool            `yaml:"headers"`

	re *regexp.Regexp
}

// Rules is an ordered list of signatures; the first match wins.
type Rules []Rule

//go:embed rules.yaml
var builtinRules []byte

// DefaultRules returns the built-in rules.
var DefaultRules = sync.OnceValue(func() Rules {
	r, err := parseRules(bytes.NewReader(builtinRules))
	if err != nil {
		panic("built-in rules.yaml: " + err.Error()) // a test loads this file, so a broken one cannot ship
	}
	return r
})

// LoadRules returns the rules in the file at path followed by the built-in
// ones. An empty path means only the built-in rules.
func LoadRules(path string) (Rules, error) {
	if path == "" {
		return DefaultRules(), nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	defer f.Close()
	own, err := parseRules(f)
	if err != nil {
		return nil, fmt.Errorf("rules %s: %w", path, err)
	}
	return append(own, DefaultRules()...), nil
}

// parseRules reads a rule file and reports every problem at once. Unknown
// fields are errors: a typo such as "header:" must not silently turn a rule off.
func parseRules(r io.Reader) (Rules, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxRulesFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxRulesFile {
		return nil, errors.New("file larger than 1 MiB")
	}
	var file struct {
		Rules Rules `yaml:"rules"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file is empty")
		}
		return nil, err
	}
	if n := len(file.Rules); n == 0 || n > maxRules {
		return nil, fmt.Errorf("want 1 to %d rules, got %d", maxRules, n)
	}
	var errs []error
	for i := range file.Rules {
		if err := file.Rules[i].compile(); err != nil {
			errs = append(errs, fmt.Errorf("rule %d (%s): %w", i+1, events.CleanText(file.Rules[i].Name, 64), err))
		}
	}
	return file.Rules, errors.Join(errs...)
}

func (r *Rule) compile() error {
	var errs []error
	if !ruleNamePattern.MatchString(r.Name) {
		errs = append(errs, errors.New("name: 3-64 lowercase letters, digits, underscore"))
	}
	if r.Name == events.IndicatorCanaryUsed || r.Name == events.IndicatorAIBait {
		errs = append(errs, errors.New("name: reserved by the honeypot"))
	}
	if r.Type != events.TypeHoneypotCommand && r.Type != events.TypeHoneypotConnection {
		errs = append(errs, fmt.Errorf("type: %s or %s", events.TypeHoneypotCommand, events.TypeHoneypotConnection))
	}
	if r.Severity.Rank() < 0 {
		errs = append(errs, errors.New("severity: one of info, low, medium, high, critical"))
	}
	for _, id := range r.Attack {
		if !events.ValidAttackID(id) {
			errs = append(errs, fmt.Errorf("attack: %q is not an ID like T1190 or T1595.003", events.CleanText(id, 64)))
		}
	}
	if r.Pattern == "" || len(r.Pattern) > maxPattern {
		errs = append(errs, fmt.Errorf("pattern: 1 to %d characters", maxPattern))
	} else if re, err := regexp.Compile("(?i)" + r.Pattern); err != nil {
		errs = append(errs, fmt.Errorf("pattern: %w", err))
	} else if re.MatchString("") {
		errs = append(errs, errors.New("pattern: matches everything, even empty text"))
	} else {
		r.re = re // RE2: match time grows linearly, so attacker text cannot stall it
	}
	return errors.Join(errs...)
}

func (r *Rule) indicator() Indicator {
	return Indicator{Name: r.Name, Type: r.Type, Severity: r.Severity, Attack: r.Attack}
}

// Classify checks already URL-decoded request text. First matching rule wins.
func (rs Rules) Classify(text string) Indicator {
	for i := range rs {
		if rs[i].re.MatchString(text) {
			return rs[i].indicator()
		}
	}
	return Indicator{Type: events.TypeHoneypotConnection, Severity: events.SeverityLow}
}

// ClassifyHeaders checks every header value with the rules that ask for it
// ("headers: true") and returns the matching header's name. Headers are
// checked in alphabetical order, so the answer is always the same.
func (rs Rules) ClassifyHeaders(h http.Header) (Indicator, string) {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	slices.Sort(names)
	for i := range rs {
		if !rs[i].Headers {
			continue
		}
		for _, name := range names {
			if slices.ContainsFunc(h[name], rs[i].re.MatchString) {
				return rs[i].indicator(), name
			}
		}
	}
	return Indicator{}, ""
}

// attackAttr joins technique IDs for the "attack" attribute of an event.
func attackAttr(ids ...string) string { return strings.Join(ids, ",") }
