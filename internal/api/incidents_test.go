package api

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

func TestIncidents(t *testing.T) {
	const id = "canary_used-0123456789ab"
	fs := newFake()
	h := newTestHandler(fs)
	tok := register(t, h, "hp-01")

	var list struct{ Incidents []store.Incident }
	if code := do(t, h, "GET", "/v1/incidents", adminTok, "", &list); code != 200 || list.Incidents == nil {
		t.Fatalf("no incidents must be an empty list: %d %+v", code, list)
	}
	fs.incs[id] = store.Incident{ID: id, Status: store.IncidentOpen}

	var inc store.Incident
	if code := do(t, h, "POST", "/v1/incidents/"+id+"/resolve", adminTok, `{"note":"my own test\u001b[31m `+strings.Repeat("x", 600)+`"}`, &inc); code != 200 {
		t.Fatalf("resolve %d", code)
	}
	if inc.Status != store.IncidentResolved || !strings.HasPrefix(inc.ResolutionNote, "my own test[31m x") || len(inc.ResolutionNote) > maxNoteLen {
		t.Errorf("resolved %+v", inc)
	}
	do(t, h, "GET", "/v1/incidents?status=open&limit=5", adminTok, "", &list)
	if len(list.Incidents) != 0 {
		t.Errorf("open list %+v", list)
	}
	if code := do(t, h, "POST", "/v1/incidents/"+id+"/reopen", adminTok, "", &inc); code != 200 || inc.Status != store.IncidentOpen {
		t.Errorf("reopen %d %+v", code, inc)
	}

	for _, tc := range []struct {
		method, path, token, body string
		want                      int
	}{
		{"GET", "/v1/incidents?status=closed", adminTok, "", 400},
		{"GET", "/v1/incidents?limit=0", adminTok, "", 400},
		{"POST", "/v1/incidents/nope/resolve", adminTok, "{}", 400},
		{"POST", "/v1/incidents/" + id + "/resolve", adminTok, "", 400},
		{"POST", "/v1/incidents/canary_used-ffffffffffff/resolve", adminTok, "{}", 404},
		{"GET", "/v1/incidents", tok, "", 401},
		{"POST", "/v1/incidents/" + id + "/resolve", tok, "{}", 401},
		{"POST", "/v1/incidents/" + id + "/reopen", enrollTok, "", 401},
	} {
		if code := do(t, h, tc.method, tc.path, tc.token, tc.body, nil); code != tc.want {
			t.Errorf("%s %s: %d, want %d", tc.method, tc.path, code, tc.want)
		}
	}
	fs.failInc = errors.New("db down: password=hunter2")
	for _, req := range [][2]string{{"GET", "/v1/incidents"}, {"POST", "/v1/incidents/" + id + "/reopen"}} {
		var out map[string]string
		if code := do(t, h, req[0], req[1], adminTok, "", &out); code != http.StatusInternalServerError || out["error"] != "internal error" {
			t.Errorf("%v: %d %v", req, code, out)
		}
	}
}
