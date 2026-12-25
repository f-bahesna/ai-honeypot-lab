// Package analyzer turns stored events into incidents and a report.
//
// WHAT: fixed rules group related events into incidents and set their
//
//	severity and recommended actions. An LLM then writes a short,
//	plain-language explanation of each incident.
//
// WHY:  rules are repeatable and auditable: the same events always give the
//
//	same incidents. LLMs are good at explaining, bad at being consistent,
//	and they can be steered by attacker text hidden in events.
//
// HOW:  "rules decide, the AI explains". The LLM never sees raw events,
//
//	only the facts a rule computed, wrapped as data. Its answer must
//	match a fixed JSON shape and can only fill two text fields; it
//	cannot change severity, actions or evidence, and it has no tools.
//	If the LLM fails, the report still has the rule's own explanation.
package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

// Rule names.
const (
	RuleHoneypotAttacker  = "honeypot_attacker"
	RuleFileTamper        = "file_tamper"
	RuleVulnerableService = "vulnerable_service"
	RuleAttackThenChange  = "attack_then_change"
	RuleCanaryUsed        = "canary_used"
	RuleAIAgent           = "ai_agent_attacker"
)

// Thresholds of the rules. Changing them changes what counts as an incident.
const (
	MinAttackerEvents = 3                // or any single high event from that address
	AttackChangeGap   = 30 * time.Minute // file change at most this long after the first hit
	maxEvidence       = 50
)

// rulePriority breaks ties between equally severe incidents: signs of a
// break-in come before signs of exposure.
var rulePriority = map[string]int{
	RuleAttackThenChange: 0, RuleCanaryUsed: 1, RuleAIAgent: 2, RuleFileTamper: 3, RuleHoneypotAttacker: 4, RuleVulnerableService: 5,
}

// Incident is a group of events a rule decided belong together.
type Incident struct {
	ID          string            `json:"id"`
	Rule        string            `json:"rule"`
	Title       string            `json:"title"`
	Severity    events.Severity   `json:"severity"`
	Status      string            `json:"status,omitempty"` // open or resolved; set by the API, not by a rule
	FirstSeen   time.Time         `json:"first_seen"`
	LastSeen    time.Time         `json:"last_seen"`
	EventCount  int               `json:"event_count"`
	Facts       map[string]string `json:"facts"`
	EvidenceIDs []string          `json:"evidence_event_ids"`
	Actions     []string          `json:"recommended_actions"`
	Techniques  []Technique       `json:"attack_techniques,omitempty"`
	AI          *Explanation      `json:"ai,omitempty"`

	times []time.Time // when each event happened, oldest first; used by rule 4
}

// Technique is a MITRE ATT&CK technique seen in an incident.
type Technique struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// techniquesOf collects the "attack" attribute of the events. Agents send it,
// so anything that is not a valid ID is dropped.
func techniquesOf(evs []store.StoredEvent) []Technique {
	ids := set()
	for _, e := range evs {
		for _, id := range strings.Split(e.Attributes["attack"], ",") {
			if events.ValidAttackID(id) {
				ids.add(id)
			}
		}
	}
	return techniques(ids)
}

func techniques(ids strset) []Technique {
	var out []Technique
	for _, id := range ids.sorted() {
		out = append(out, Technique{ID: id, Name: events.AttackName(id)})
	}
	return out
}

// Correlate applies every rule to evs (any order) and returns the incidents,
// most severe first. The result depends only on evs.
func Correlate(evs []store.StoredEvent) []Incident {
	sorted := slices.Clone(evs)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].OccurredAt.Before(sorted[j].OccurredAt) })

	attackers := honeypotAttackers(sorted)
	tamper := fileTamper(sorted)
	out := append(append(attackers, tamper...), vulnerableServices(sorted)...)
	out = append(out, attackThenChange(attackers, tamper)...)
	out = append(out, canaryUsed(sorted)...)
	out = append(out, aiAgents(sorted)...)
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := out[i].Severity.Rank(), out[j].Severity.Rank(); a != b {
			return a > b
		}
		if a, b := rulePriority[out[i].Rule], rulePriority[out[j].Rule]; a != b {
			return a < b
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

// groupByAttacker groups honeypot events by agent and remote address.
// order lists the keys by first event.
func groupByAttacker(evs []store.StoredEvent) (byIP map[string][]store.StoredEvent, order []string) {
	byIP = map[string][]store.StoredEvent{}
	for _, e := range evs {
		ip := e.Attributes["remote_ip"]
		if !strings.HasPrefix(string(e.Type), "honeypot.") || ip == "" {
			continue
		}
		key := e.AgentID + "|" + ip
		if byIP[key] == nil {
			order = append(order, key)
		}
		byIP[key] = append(byIP[key], e)
	}
	return byIP, order
}

// Rule 1: one remote address that touched the honeypot several times, or
// once with a high-severity indicator.
func honeypotAttackers(evs []store.StoredEvent) []Incident {
	byIP, order := groupByAttacker(evs)
	var out []Incident
	for _, key := range order {
		group := byIP[key]
		sev := maxSeverity(group)
		if len(group) < MinAttackerEvents && sev.Rank() < events.SeverityHigh.Rank() {
			continue
		}
		stages, indicators, services := set(), set(), set()
		users := set()
		for _, e := range group {
			stages.add(stageOf(e.Type))
			services.add(e.Attributes["service"])
			indicators.add(e.Attributes["indicator"])
			users.add(e.Attributes["username"])
		}
		stageList := orderedStages(stages)
		// Working through several stages looks like a deliberate attack.
		if stages.len() >= 2 && sev.Rank() < events.SeverityHigh.Rank() {
			sev = events.SeverityHigh
		}
		ip := group[0].Attributes["remote_ip"]
		inc := newIncident(RuleHoneypotAttacker, key, group, sev,
			fmt.Sprintf("Address %s hit the honeypot %d times (%s)", ip, len(group), strings.Join(stageList, ", ")),
			map[string]string{
				"agent_id": group[0].AgentID, "remote_ip": ip, "stages": strings.Join(stageList, ","),
				"services": services.join(","), "indicators": indicators.join(","),
				"distinct_usernames": strconv.Itoa(users.len()),
			},
			[]string{
				"Check whether " + ip + " also reached any real server (firewall and web server logs).",
				"Block the address at the firewall if it is external.",
				"Make sure no real service accepts the usernames that were tried.",
			})
		out = append(out, inc)
	}
	return out
}

// attackStages is the order an attack usually goes through.
var attackStages = []string{"recon", "credential", "exploit"}

func orderedStages(seen strset) []string {
	var out []string
	for _, s := range attackStages {
		if seen[s] {
			out = append(out, s)
		}
	}
	return out
}

// productLabel is the name people know a product by.
func productLabel(id string) string {
	if l, ok := map[string]string{"openssh": "OpenSSH", "apache_http_server": "Apache httpd", "nginx": "nginx"}[id]; ok {
		return l
	}
	return id
}

// stageOf maps an event type to the attack stage it shows.
func stageOf(t events.Type) string {
	switch t {
	case events.TypeHoneypotAuthAttempt:
		return "credential"
	case events.TypeHoneypotCommand:
		return "exploit"
	default:
		return "recon"
	}
}

// Rule 2: high-severity file changes on one agent.
func fileTamper(evs []store.StoredEvent) []Incident {
	byAgent := map[string][]store.StoredEvent{}
	var order []string
	for _, e := range evs {
		if !strings.HasPrefix(string(e.Type), "file.") || e.Severity.Rank() < events.SeverityHigh.Rank() {
			continue
		}
		if byAgent[e.AgentID] == nil {
			order = append(order, e.AgentID)
		}
		byAgent[e.AgentID] = append(byAgent[e.AgentID], e)
	}
	var out []Incident
	for _, agent := range order {
		group := byAgent[agent]
		paths, reasons := set(), set()
		for _, e := range group {
			paths.add(e.Attributes["path"])
			reasons.add(e.Attributes["reason"])
		}
		out = append(out, newIncident(RuleFileTamper, agent, group, maxSeverity(group),
			fmt.Sprintf("%d high-risk file change(s) on %s", len(group), agent),
			map[string]string{"agent_id": agent, "paths": paths.join(","), "reasons": reasons.join("; ")},
			[]string{
				"Compare each file with the baseline and with your deployment source.",
				"If you did not make the change, treat the machine as compromised: isolate it before cleaning.",
				"Run `make baseline` only after you have confirmed the current files are good.",
			}))
	}
	return out
}

// Rule 3: a probed service with a critical or known-exploited CVE.
func vulnerableServices(evs []store.StoredEvent) []Incident {
	byTarget := map[string][]store.StoredEvent{}
	var order []string
	for _, e := range evs {
		if e.Type != events.TypeProbeFinding || e.Attributes["cve"] == "" {
			continue
		}
		if e.Attributes["kev"] != "true" && e.Severity != events.SeverityCritical {
			continue
		}
		t := e.Attributes["target"]
		if byTarget[t] == nil {
			order = append(order, t)
		}
		byTarget[t] = append(byTarget[t], e)
	}
	var out []Incident
	for _, t := range order {
		group := byTarget[t]
		cves, kev := set(), set()
		for _, e := range group {
			cves.add(e.Attributes["cve"])
			if e.Attributes["kev"] == "true" {
				kev.add(e.Attributes["cve"])
			}
		}
		last := group[len(group)-1].Attributes
		product := productLabel(last["product"])
		out = append(out, newIncident(RuleVulnerableService, t, group, maxSeverity(group),
			fmt.Sprintf("%s runs %s %s with %d serious known weakness(es)", t, product, last["version"], cves.len()),
			map[string]string{
				"target": t, "product": product, "version": last["version"],
				"cves": cves.join(","), "kev_cves": kev.join(","), "confidence": last["confidence"],
			},
			[]string{
				"Upgrade " + product + " to a release that fixes " + cves.join(", ") + ".",
				"Until then, limit who can reach " + t + ".",
				"Confirm the version on the machine itself: a banner can be wrong or hide a backported fix.",
			}))
	}
	return out
}

// Rule 4: an attacker hit an agent, and a high-risk file changed on the same
// agent soon after. Each signal alone is common; together they tell a story.
// The gap is measured from the latest attack event before the change, so an
// address that also visited hours ago still matches today's attack.
func attackThenChange(attackers, tamper []Incident) []Incident {
	var out []Incident
	for _, a := range attackers {
		for _, f := range tamper {
			if a.Facts["agent_id"] != f.Facts["agent_id"] {
				continue
			}
			attackAt, changeAt, ok := firstChangeAfterAttack(a.times, f.times)
			if !ok {
				continue
			}
			gap := changeAt.Sub(attackAt)
			first, last := attackAt, maxTime(a.LastSeen, f.LastSeen)
			inc := Incident{
				Rule:     RuleAttackThenChange,
				Severity: events.SeverityCritical,
				Title: fmt.Sprintf("Attack from %s followed by file changes on %s within %s",
					a.Facts["remote_ip"], a.Facts["agent_id"], gap.Round(time.Second)),
				FirstSeen: first, LastSeen: last,
				EventCount:  a.EventCount + f.EventCount,
				EvidenceIDs: capIDs(append(slices.Clone(a.EvidenceIDs), f.EvidenceIDs...)),
				Facts: map[string]string{
					"agent_id": a.Facts["agent_id"], "remote_ip": a.Facts["remote_ip"],
					"paths": f.Facts["paths"], "gap_seconds": strconv.Itoa(int(gap.Seconds())),
					"attacker_incident": a.ID, "file_incident": f.ID,
				},
				Techniques: a.Techniques,
				Actions: []string{
					"Isolate " + a.Facts["agent_id"] + " from the network now.",
					"Keep a copy of the changed files and logs before cleaning anything.",
					"Find how the change was made: the honeypot itself has no login, so look for another way in.",
				},
			}
			inc.ID = incidentID(inc.Rule, a.ID+f.ID)
			out = append(out, inc)
		}
	}
	return out
}

// Rule 5: a password from the fake /.env was used. The canary ID links the
// address that downloaded the file to the address that used the password,
// even when they differ.
func canaryUsed(evs []store.StoredEvent) []Incident {
	byID := map[string][]store.StoredEvent{}
	used := set()
	for _, e := range evs {
		id := e.Attributes["canary_id"]
		if id == "" {
			continue
		}
		key := e.AgentID + "|" + id
		byID[key] = append(byID[key], e)
		if e.Attributes["indicator"] == events.IndicatorCanaryUsed {
			used.add(key)
		}
	}
	var out []Incident
	for _, key := range used.sorted() {
		group := byID[key]
		takenBy, usedBy, services := set(), set(), set()
		for _, e := range group {
			if e.Attributes["indicator"] == events.IndicatorCanaryUsed {
				usedBy.add(e.Attributes["remote_ip"])
				services.add(e.Attributes["service"])
			} else {
				takenBy.add(e.Attributes["remote_ip"])
			}
		}
		agent := group[0].AgentID
		out = append(out, newIncident(RuleCanaryUsed, key, group, events.SeverityCritical,
			fmt.Sprintf("Stolen canary password used on %s by %s", agent, usedBy.join(", ")),
			map[string]string{
				"agent_id": agent, "canary_id": group[0].Attributes["canary_id"],
				"taken_by": takenBy.join(","), "used_by": usedBy.join(","), "services": services.join(","),
			},
			[]string{
				"Treat " + usedBy.join(", ") + " as an active attacker: search every real server's logs for it.",
				"Block the address at the firewall if it is external.",
				"Check that no real /.env file is reachable from the web on your own servers.",
			}))
	}
	return out
}

// firstChangeAfterAttack finds the first change that comes at most
// AttackChangeGap after an attack event, and that attack event.
func firstChangeAfterAttack(attacks, changes []time.Time) (attackAt, changeAt time.Time, ok bool) {
	for _, c := range changes {
		i := sort.Search(len(attacks), func(i int) bool { return attacks[i].After(c) }) // first attack after c
		if i == 0 {
			continue // no attack before this change
		}
		if latest := attacks[i-1]; c.Sub(latest) <= AttackChangeGap {
			return latest, c, true
		}
	}
	return time.Time{}, time.Time{}, false
}

func newIncident(rule, key string, group []store.StoredEvent, sev events.Severity, title string, facts map[string]string, actions []string) Incident {
	ids := make([]string, 0, len(group))
	times := make([]time.Time, 0, len(group))
	for _, e := range group {
		ids = append(ids, e.ID)
		times = append(times, e.OccurredAt)
	}
	for k, v := range facts {
		if v == "" {
			delete(facts, k)
		}
	}
	return Incident{
		ID: incidentID(rule, key), Rule: rule, Title: title, Severity: sev,
		FirstSeen: group[0].OccurredAt, LastSeen: group[len(group)-1].OccurredAt, EventCount: len(group),
		Facts: facts, EvidenceIDs: capIDs(ids), Actions: actions, Techniques: techniquesOf(group), times: times,
	}
}

// incidentID is stable: the same rule and key always give the same ID.
func incidentID(rule, key string) string {
	h := sha256.Sum256([]byte(rule + "\x00" + key))
	return rule + "-" + hex.EncodeToString(h[:6])
}

func capIDs(ids []string) []string {
	if len(ids) > maxEvidence {
		return ids[:maxEvidence]
	}
	return ids
}

func maxSeverity(evs []store.StoredEvent) events.Severity {
	best := events.SeverityInfo
	for _, e := range evs {
		if e.Severity.Rank() > best.Rank() {
			best = e.Severity
		}
	}
	return best
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// strset is a sorted set of non-empty strings.
type strset map[string]bool

func set() strset { return strset{} }

func (s strset) add(v string) {
	if v != "" {
		s[v] = true
	}
}

func (s strset) len() int { return len(s) }

func (s strset) sorted() []string {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (s strset) join(sep string) string { return strings.Join(s.sorted(), sep) }
