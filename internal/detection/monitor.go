package detection

import (
	"context"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

// Monitor scans Dir every Interval and records each change as an event.
//
// The first scan is compared with the baseline, so changes made while the
// agent was stopped are still reported. After that each scan is compared
// with the previous one, so a changed file is reported once, not on every
// scan. Accepting a change as legitimate means re-creating the baseline.
type Monitor struct {
	Dir      string
	Baseline Snapshot
	Interval time.Duration
	Rec      *events.Recorder

	mu     sync.Mutex
	health string
}

// Health is "ok" after a good scan, or the last scan error. The agent puts
// it in its heartbeat, so a monitor that cannot read its folder shows up as
// "degraded" on the server instead of silently reporting nothing.
func (m *Monitor) Health() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.health == "" {
		return "starting"
	}
	return m.health
}

func (m *Monitor) setHealth(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.health = "ok"
	if err != nil {
		m.health = "scan failed: " + err.Error()
	}
}

// Run scans until ctx is cancelled. A failed scan is logged and retried on
// the next tick; the monitor does not stop because of one bad scan.
func (m *Monitor) Run(ctx context.Context) error {
	prev := m.Baseline
	t := time.NewTicker(m.Interval)
	defer t.Stop()
	for {
		cur, err := Scan(m.Dir)
		m.setHealth(err)
		if err != nil {
			m.Rec.Log.Error("fim scan failed", "dir", m.Dir, "err", err)
		} else {
			for _, c := range Diff(prev, cur) {
				m.record(c)
			}
			prev = cur
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func (m *Monitor) record(c Change) {
	attrs := map[string]string{"path": c.Path}
	if c.Before != nil {
		attrs["previous_sha256"] = c.Before.SHA256
		attrs["previous_mode"] = c.Before.Mode.String()
	}
	if c.After != nil {
		attrs["current_sha256"] = c.After.SHA256
		attrs["current_mode"] = c.After.Mode.String()
		attrs["size"] = fmt.Sprint(c.After.Size)
	}
	base, inBaseline := m.Baseline[c.Path]
	if inBaseline {
		attrs["baseline_sha256"] = base.SHA256
	}
	backToBaseline := c.After != nil && inBaseline && *c.After == base
	if backToBaseline {
		attrs["matches_baseline"] = "true"
	}
	sev, reason := Severity(c, backToBaseline)
	if reason != "" {
		attrs["reason"] = reason
	}
	m.Rec.Record(eventType[c.Kind], sev, "fim:"+c.Path, "file "+string(c.Kind)+": "+c.Path, attrs)
}

var eventType = map[Kind]events.Type{
	Created: events.TypeFileCreated, Modified: events.TypeFileModified, Deleted: events.TypeFileDeleted,
}

// High-risk names: files attackers commonly add or edit to keep access or
// run code. Kept short on purpose; extending it is a Module 2 exercise.
var (
	highRiskNames = map[string]bool{"authorized_keys": true, ".env": true, "crontab": true, "sudoers": true, ".bashrc": true, ".htaccess": true}
	highRiskExts  = map[string]bool{".sh": true, ".php": true, ".py": true, ".so": true, ".jsp": true}
)

// Severity is a deterministic first guess. It returns a short reason when it
// raises or lowers the default.
func Severity(c Change, backToBaseline bool) (events.Severity, string) {
	if backToBaseline {
		return events.SeverityInfo, "content and mode match the baseline again"
	}
	if c.After != nil && c.After.Mode&0o111 != 0 && (c.Before == nil || c.Before.Mode&0o111 == 0) {
		return events.SeverityHigh, "file became executable"
	}
	name := path.Base(c.Path)
	if highRiskNames[name] || highRiskExts[strings.ToLower(path.Ext(name))] {
		return events.SeverityHigh, "high-risk file name"
	}
	if c.Kind == Created {
		return events.SeverityLow, ""
	}
	return events.SeverityMedium, ""
}
