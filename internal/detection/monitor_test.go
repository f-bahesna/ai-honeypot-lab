package detection

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
)

// lockedBuf is a log buffer the monitor goroutine and the test can share.
type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type harness struct {
	t      *testing.T
	dir    string
	mem    *events.Memory
	logs   *lockedBuf
	cancel context.CancelFunc
	done   chan error
	m      *Monitor
}

// start takes a baseline of dir, applies beforeStart (changes made while the
// agent is "down"), then runs the monitor with a short interval.
func start(t *testing.T, setup, beforeStart func(dir string)) *harness {
	t.Helper()
	h := &harness{t: t, dir: t.TempDir(), mem: &events.Memory{}, logs: &lockedBuf{}, done: make(chan error, 1)}
	setup(h.dir)
	base, err := Scan(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	if beforeStart != nil {
		beforeStart(h.dir)
	}
	rec := &events.Recorder{AgentID: "fim-test", Sink: h.mem, Log: slog.New(slog.NewTextHandler(h.logs, nil))}
	m := &Monitor{Dir: h.dir, Baseline: base, Interval: 20 * time.Millisecond, Rec: rec}
	h.m = m
	var ctx context.Context
	ctx, h.cancel = context.WithCancel(context.Background())
	go func() { h.done <- m.Run(ctx) }()
	return h
}

func (h *harness) stop() {
	h.cancel()
	if err := <-h.done; err != nil {
		h.t.Fatal(err)
	}
}

// waitEvents waits until n events exist and returns them.
func (h *harness) waitEvents(n int) []events.Event {
	h.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		evs := h.mem.Events()
		if len(evs) >= n {
			return evs
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("want %d events, got %d: %+v", n, len(evs), evs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// settle lets a few scans pass so "no event" assertions mean something.
func settle() { time.Sleep(100 * time.Millisecond) }

func seed(dir string) {
	_ = os.WriteFile(filepath.Join(dir, "config.yml"), []byte("port: 80\n"), 0o644)
}

func TestMonitor_NoChangeNoEvents(t *testing.T) {
	h := start(t, seed, nil)
	settle()
	h.stop()
	if n := len(h.mem.Events()); n != 0 {
		t.Fatalf("want 0 events, got %d", n)
	}
}

// Changes made while the agent was stopped are caught on its first scan,
// because the first comparison is against the baseline.
func TestMonitor_ReportsDriftFromBaselineOnStartup(t *testing.T) {
	h := start(t, seed, func(dir string) {
		_ = os.WriteFile(filepath.Join(dir, "config.yml"), []byte("port: 4444\n"), 0o644)
	})
	e := h.waitEvents(1)[0]
	h.stop()
	if e.Type != events.TypeFileModified || e.Severity != events.SeverityMedium || e.Attributes["path"] != "config.yml" {
		t.Fatalf("got %+v", e)
	}
	if e.Attributes["baseline_sha256"] != e.Attributes["previous_sha256"] || e.Attributes["current_sha256"] == e.Attributes["baseline_sha256"] {
		t.Errorf("hash attrs wrong: %v", e.Attributes)
	}
}

// Each change is reported once, then the full life of a file is followed:
// created -> made executable -> deleted, and a revert to baseline is "info".
func TestMonitor_ReportsEachChangeOnce(t *testing.T) {
	h := start(t, seed, nil)
	cfg := filepath.Join(h.dir, "config.yml")

	_ = os.WriteFile(filepath.Join(h.dir, "notes.txt"), []byte("hi"), 0o644)
	h.waitEvents(1)
	_ = os.WriteFile(filepath.Join(h.dir, "backdoor.sh"), []byte("nc -l 4444"), 0o644)
	h.waitEvents(2)
	_ = os.Chmod(filepath.Join(h.dir, "notes.txt"), 0o755)
	h.waitEvents(3)
	_ = os.WriteFile(cfg, []byte("port: 4444\n"), 0o644)
	h.waitEvents(4)
	_ = os.WriteFile(cfg, []byte("port: 80\n"), 0o644) // back to baseline
	h.waitEvents(5)
	_ = os.Remove(cfg)
	evs := h.waitEvents(6)
	settle()
	h.stop()

	if n := len(h.mem.Events()); n != 6 {
		t.Fatalf("each change must be reported once; got %d events", n)
	}
	want := []struct {
		typ    events.Type
		sev    events.Severity
		path   string
		reason string
	}{
		{events.TypeFileCreated, events.SeverityLow, "notes.txt", ""},
		{events.TypeFileCreated, events.SeverityHigh, "backdoor.sh", "high-risk file name"},
		{events.TypeFileModified, events.SeverityHigh, "notes.txt", "file became executable"},
		{events.TypeFileModified, events.SeverityMedium, "config.yml", ""},
		{events.TypeFileModified, events.SeverityInfo, "config.yml", "content and mode match the baseline again"},
		{events.TypeFileDeleted, events.SeverityMedium, "config.yml", ""},
	}
	for i, w := range want {
		e := evs[i]
		if e.Type != w.typ || e.Severity != w.sev || e.Attributes["path"] != w.path || e.Attributes["reason"] != w.reason {
			t.Errorf("event %d: got %s/%s/%s/%q, want %+v", i, e.Type, e.Severity, e.Attributes["path"], e.Attributes["reason"], w)
		}
	}
	if evs[4].Attributes["matches_baseline"] != "true" {
		t.Error("revert must be marked matches_baseline")
	}
	if _, ok := evs[5].Attributes["current_sha256"]; ok {
		t.Error("deleted file must not have current_sha256")
	}
}

// Known false negative, kept as documentation: a change that is made and
// undone between two scans is invisible to a periodic scanner.
func TestMonitor_MissesChangeRevertedBetweenScans(t *testing.T) {
	h := start(t, seed, func(dir string) {
		p := filepath.Join(dir, "config.yml")
		_ = os.WriteFile(p, []byte("port: 4444\n"), 0o644)
		_ = os.WriteFile(p, []byte("port: 80\n"), 0o644)
	})
	settle()
	h.stop()
	if n := len(h.mem.Events()); n != 0 {
		t.Fatalf("a periodic scanner cannot see this; got %d events", n)
	}
}

// A failed scan is logged and the monitor keeps going.
func TestMonitor_SurvivesScanErrors(t *testing.T) {
	h := start(t, seed, nil)
	moved := h.dir + "-moved"
	_ = os.Rename(h.dir, moved)
	settle()
	if !strings.Contains(h.logs.String(), "fim scan failed") {
		t.Fatalf("want scan error log, got %q", h.logs.String())
	}
	if got := h.m.Health(); !strings.HasPrefix(got, "scan failed: ") {
		t.Fatalf("health while the folder is gone: %q", got)
	}
	_ = os.Rename(moved, h.dir)
	_ = os.WriteFile(filepath.Join(h.dir, "after.txt"), []byte("x"), 0o644)
	e := h.waitEvents(1)[0]
	if got := h.m.Health(); got != "ok" {
		t.Errorf("health after recovery: %q", got)
	}
	h.stop()
	if e.Attributes["path"] != "after.txt" {
		t.Fatalf("got %+v", e)
	}
}

func TestMonitor_HealthBeforeFirstScan(t *testing.T) {
	if got := (&Monitor{}).Health(); got != "starting" {
		t.Fatal(got)
	}
}

func TestSeverity_Table(t *testing.T) {
	plain := &FileState{Mode: 0o644}
	exec := &FileState{Mode: 0o755}
	cases := []struct {
		c    Change
		back bool
		want events.Severity
	}{
		{Change{Kind: Created, Path: "a/authorized_keys", After: plain}, false, events.SeverityHigh},
		{Change{Kind: Created, Path: "shell.PHP", After: plain}, false, events.SeverityHigh},
		{Change{Kind: Created, Path: "tool", After: exec}, false, events.SeverityHigh},
		{Change{Kind: Modified, Path: "tool", Before: exec, After: exec}, false, events.SeverityMedium}, // already executable
		{Change{Kind: Deleted, Path: ".env", Before: plain}, false, events.SeverityHigh},
		{Change{Kind: Created, Path: "readme.md", After: plain}, false, events.SeverityLow},
		{Change{Kind: Modified, Path: "readme.md", Before: plain, After: plain}, true, events.SeverityInfo},
	}
	for _, tc := range cases {
		if got, _ := Severity(tc.c, tc.back); got != tc.want {
			t.Errorf("%s %s: got %s want %s", tc.c.Kind, tc.c.Path, got, tc.want)
		}
	}
}
