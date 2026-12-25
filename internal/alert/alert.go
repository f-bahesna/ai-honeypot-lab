// Package alert keeps the incident list up to date and tells a person about
// critical incidents.
//
// WHAT: a loop that runs the fixed rules over recent events, stores the
//
//	incidents, and posts new critical ones to a webhook.
//
// WHY:  a report only helps when someone opens it. An alert reaches you.
// HOW:  every Interval: read 24 h of events, correlate, upsert. The database
//
//	remembers which incidents were announced, so a restart does not repeat
//	alerts and a failed delivery is tried again on the next round.
//
// No LLM is involved, so the loop costs nothing and cannot be steered by text
// in events.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/f-bahesna/ai-honeypot-lab/internal/analyzer"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

// Limits of one round.
const (
	Window      = 24 * time.Hour
	MaxEvents   = 5000
	MaxAlerts   = 20 // the rest goes out on the next round
	SendTimeout = 5 * time.Second
)

// Store is what the monitor needs from the database.
type Store interface {
	ListEvents(ctx context.Context, f store.EventFilter) ([]store.StoredEvent, error)
	UpsertIncidents(ctx context.Context, incs []store.Incident) error
	PendingAlerts(ctx context.Context, since time.Time, limit int) ([]store.Incident, error)
	MarkNotified(ctx context.Context, id string) error
}

// Monitor runs the loop.
type Monitor struct {
	Store      Store
	WebhookURL string // empty: incidents are stored, nobody is alerted
	Interval   time.Duration
	Now        func() time.Time
	Log        *slog.Logger
}

// Run works until ctx is cancelled. A failed round is logged and retried.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(m.Interval)
	defer t.Stop()
	for {
		if err := m.Round(ctx); err != nil && ctx.Err() == nil {
			m.Log.Warn("incident check failed; will retry", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Round updates the incident list once and sends the alerts that are due.
func (m *Monitor) Round(ctx context.Context) error {
	since := m.Now().Add(-Window)
	evs, err := m.Store.ListEvents(ctx, store.EventFilter{Since: since, Limit: MaxEvents})
	if err != nil {
		return fmt.Errorf("read events: %w", err)
	}
	found := analyzer.Correlate(evs)
	incs := make([]store.Incident, 0, len(found))
	for _, i := range found {
		incs = append(incs, store.Incident{ID: i.ID, Rule: i.Rule, Severity: i.Severity, Title: i.Title,
			FirstSeen: i.FirstSeen, LastSeen: i.LastSeen, EventCount: i.EventCount})
	}
	if err := m.Store.UpsertIncidents(ctx, incs); err != nil {
		return fmt.Errorf("store incidents: %w", err)
	}
	if m.WebhookURL == "" {
		return nil
	}
	due, err := m.Store.PendingAlerts(ctx, since, MaxAlerts)
	if err != nil {
		return fmt.Errorf("read pending alerts: %w", err)
	}
	for _, inc := range due {
		// Sent first, marked second: a crash in between repeats an alert,
		// which is better than losing it.
		if err := m.send(ctx, inc); err != nil {
			return fmt.Errorf("webhook: %w", err)
		}
		if err := m.Store.MarkNotified(ctx, inc.ID); err != nil {
			return fmt.Errorf("mark alert as sent: %w", err)
		}
		m.Log.Info("alert sent", "incident", inc.ID)
	}
	return nil
}

// client does not follow redirects: an alert goes to the configured address and nowhere else.
var client = &http.Client{
	Timeout:       SendTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// slackEscaper stops text in a title from becoming a mention or a link.
var slackEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// send posts one incident as JSON. Slack-compatible receivers show "text";
// others can read the fields.
func (m *Monitor) send(ctx context.Context, inc store.Incident) error {
	body, _ := json.Marshal(map[string]any{
		"text":     slackEscaper.Replace(fmt.Sprintf("[%s] %s", strings.ToUpper(string(inc.Severity)), inc.Title)),
		"incident": inc,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return errors.New("bad URL (value not shown)")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		// The error text contains the URL, and a webhook URL is a secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return nil
}
