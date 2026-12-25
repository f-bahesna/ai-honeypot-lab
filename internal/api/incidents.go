package api

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"

	"github.com/f-bahesna/ai-honeypot-lab/internal/events"
	"github.com/f-bahesna/ai-honeypot-lab/internal/store"
)

// maxNoteLen bounds the note a person leaves when resolving an incident.
const maxNoteLen = 500

var incidentIDPattern = regexp.MustCompile(`^[a-z_]{3,64}-[0-9a-f]{12}$`)

// listIncidents returns stored incidents. ?status=open|resolved, ?limit=50.
func (s *server) listIncidents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := store.IncidentStatus(q.Get("status"))
	if status != "" && status != store.IncidentOpen && status != store.IncidentResolved {
		writeError(w, http.StatusBadRequest, "status: open or resolved")
		return
	}
	limit := DefaultPageSize
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxPageSize {
			writeError(w, http.StatusBadRequest, "limit: 1 to "+strconv.Itoa(MaxPageSize))
			return
		}
		limit = n
	}
	list, err := s.Store.ListIncidents(r.Context(), status, limit)
	if err != nil {
		s.internalError(w, "list incidents", err)
		return
	}
	if list == nil {
		list = []store.Incident{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": list})
}

// resolveIncident and reopenIncident record a person's decision. They change
// only the status: no event is touched and nothing is done to any machine.
func (s *server) resolveIncident(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Note string `json:"note"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	s.setIncidentStatus(w, r, store.IncidentResolved, events.CleanText(req.Note, maxNoteLen))
}

func (s *server) reopenIncident(w http.ResponseWriter, r *http.Request) {
	s.setIncidentStatus(w, r, store.IncidentOpen, "")
}

func (s *server) setIncidentStatus(w http.ResponseWriter, r *http.Request, status store.IncidentStatus, note string) {
	id := r.PathValue("id")
	if !incidentIDPattern.MatchString(id) {
		writeError(w, http.StatusBadRequest, "id: not an incident id")
		return
	}
	inc, err := s.Store.SetIncidentStatus(r.Context(), id, status, note)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such incident")
		return
	}
	if err != nil {
		s.internalError(w, "set incident status", err)
		return
	}
	s.Log.Info("incident status set", "incident", id, "status", status)
	writeJSON(w, http.StatusOK, inc)
}
