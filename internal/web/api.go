package web

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/qo-roj/tidegate/internal/audit"
	"github.com/qo-roj/tidegate/internal/capture"
	"github.com/qo-roj/tidegate/internal/redact"
	"github.com/qo-roj/tidegate/internal/textflow"
)

// serveAPI dispatches the /api routes. Method mismatches fall through to
// 404 — a POST to a GET route is a wrong turn, not an error to explain.
func (d *Deps) serveAPI(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/overview" && r.Method == http.MethodGet:
		d.handleOverview(w, r)
	case r.URL.Path == "/api/requests" && r.Method == http.MethodGet:
		d.handleRequests(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/requests/") && r.Method == http.MethodGet:
		d.handleRequestByID(w, r)
	case r.URL.Path == "/api/audit" && r.Method == http.MethodGet:
		d.handleAudit(w, r)
	case r.URL.Path == "/api/redact" && r.Method == http.MethodPost:
		d.handleRedact(w, r)
	case r.URL.Path == "/api/hostlists" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		d.handleHostLists(w, r)
	case r.URL.Path == "/api/capture" && r.Method == http.MethodPost:
		d.handleCapture(w, r)
	default:
		http.NotFound(w, r)
	}
}

// overview is the landing screen's single call: counters, health,
// runtime facts, and the audit summaries (spec §4).
type overview struct {
	Health         string         `json:"health"`
	Version        string         `json:"version"`
	Port           int            `json:"port"`
	Preset         string         `json:"preset"`
	TabularMode    string         `json:"tabular_mode"`
	OllamaUp       bool           `json:"ollama_available"`
	OllamaModel    string         `json:"ollama_model,omitempty"`
	ConfigLoadedAt time.Time      `json:"config_loaded_at"`
	CaptureMode    string         `json:"capture_mode"`
	Persisted      bool           `json:"capture_persisted"`
	Capture        capture.Stats  `json:"capture_stats"`
	StoreDropped   int64          `json:"store_dropped,omitempty"`
	Stats          interface{}    `json:"stats"`
	Audit1h        *audit.Summary `json:"audit_1h"`
	Audit24h       *audit.Summary `json:"audit_24h"`
}

func (d *Deps) handleOverview(w http.ResponseWriter, r *http.Request) {
	// Live mode: the runtime toggle wins over the configured string —
	// the banner must reflect POST /api/capture immediately. "persist"
	// is the composed report (session ring + capture.db) and shows only
	// while the registry actually captures; once the operator toggles
	// capture off, off is what the banner says even with the store
	// still taking metadata (review round 2, dr-zoidberg).
	liveMode := d.CaptureMode
	if d.Registry != nil {
		if m := d.Registry.Mode(); m != capture.ModeSession || d.CaptureMode != "persist" {
			liveMode = string(m)
		}
	}

	resp := overview{
		Health:         "ok",
		Version:        d.Version,
		Port:           d.Port,
		ConfigLoadedAt: d.ConfigLoadedAt,
		CaptureMode:    liveMode,
		Persisted:      d.Store != nil,
		Capture:        d.Registry.Stats(),
		StoreDropped:   d.Store.DroppedCount(), // nil-safe: 0 when no store
	}
	if d.Config != nil {
		resp.Preset = d.Config.Gateway.Preset
		resp.TabularMode = d.Config.Tabular.Mode
		resp.OllamaModel = d.Config.Local.OllamaModel
	}
	if d.OllamaAvailable != nil {
		resp.OllamaUp = d.OllamaAvailable()
	}
	if d.Metrics != nil {
		resp.Stats = d.Metrics.Snapshot()
	}
	now := time.Now()
	if d.AuditLog != nil {
		if s, err := d.AuditLog.GetSummary(now.Add(-time.Hour)); err == nil {
			resp.Audit1h = s
		}
		if s, err := d.AuditLog.GetSummary(now.Add(-24 * time.Hour)); err == nil {
			resp.Audit24h = s
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// recOut is a registry record plus the inspector convenience flag and
// the human-readable digest derived from its captured stages.
type recOut struct {
	capture.RequestRecord
	Captured bool           `json:"captured"`
	Digest   []digestChange `json:"digest,omitempty"`
}

func (d *Deps) handleRequests(w http.ResponseWriter, r *http.Request) {
	if d.Registry == nil {
		writeJSON(w, http.StatusOK, []recOut{})
		return
	}
	q := r.URL.Query()
	since, _ := strconv.ParseInt(q.Get("since"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))

	recs := d.Registry.List(since, q.Get("agent"), q.Get("provider"), q.Get("state"), limit)
	out := make([]recOut, 0, len(recs))
	for _, rec := range recs {
		captured := rec.Stages != nil
		// The list view is metadata only: 100 staged requests at 64 KiB
		// a stage would be a 25 MiB response on a 2 s poll. The
		// inspector fetches /api/requests/{id} for the bodies (review
		// round 2, dr-zoidberg).
		rec.Stages = nil
		rec.Truncated = [4]bool{}
		out = append(out, recOut{RequestRecord: rec, Captured: captured})
	}
	writeJSON(w, http.StatusOK, out)
}

func (d *Deps) handleRequestByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/requests/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || d.Registry == nil {
		writeErr(w, http.StatusNotFound, "no such request")
		return
	}
	rec, ok := d.Registry.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "no such request (evicted or never recorded)")
		return
	}
	out := recOut{RequestRecord: rec, Captured: rec.Stages != nil}
	out.Digest = buildDigest(&rec, d.Vault)
	writeJSON(w, http.StatusOK, out)
}

func (d *Deps) handleAudit(w http.ResponseWriter, r *http.Request) {
	if d.AuditLog == nil {
		writeJSON(w, http.StatusOK, []audit.Entry{})
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	since := time.Now().Add(-time.Hour)
	if s := q.Get("since"); s != "" {
		dur, err := time.ParseDuration(s)
		if err != nil || dur <= 0 || dur > 30*24*time.Hour {
			writeErr(w, http.StatusBadRequest, "since must be a duration like 2h or 7d (max 720h)")
			return
		}
		since = time.Now().Add(-dur)
	}
	entries, err := d.AuditLog.Query(q.Get("agent"), since, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "audit query failed")
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

// redactRequest is the pad's input; the body is capped at 1 MiB and is
// never persisted, never audited, never sent anywhere.
type redactRequest struct {
	Text string `json:"text"`
}

// summaryItem is one pattern's count with a plain-language label.
type summaryItem struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Label string `json:"label"`
}

type redactResponse struct {
	Redacted string        `json:"redacted"`
	Summary  []summaryItem `json:"summary"`
}

// patternLabels maps well-known pattern names to human phrasing; the
// prettify fallback covers the rest.
var patternLabels = map[string]string{
	"email":               "email addresses",
	"ipv4":                "IPv4 addresses",
	"ipv6":                "IPv6 addresses",
	"mac_address":         "MAC addresses",
	"phone":               "phone numbers",
	"ssn":                 "social security numbers",
	"credit_card":         "credit card numbers",
	"api_key":             "API keys",
	"db_url":              "database connection strings",
	"iban":                "IBANs",
	"labeled_hostname":    "labeled hostnames",
	"credential_username": "labeled usernames",
	"credential_password": "labeled passwords",
	"host_denylist":       "taught hostnames",
	"custom_denylist":     "taught values",
	"jev_gate_flag":       "jev gate flag",
	"jev_gate_secret":     "jev gate secrets tokenized",
}

func handleRedactImpl(d *Deps, w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req redactRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if strings.Contains(err.Error(), "body too large") {
			writeErr(w, http.StatusRequestEntityTooLarge, "input capped at 1 MiB")
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid JSON body: {\"text\": \"...\"}")
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		writeErr(w, http.StatusBadRequest, "text is empty")
		return
	}
	if d.Config == nil {
		writeErr(w, http.StatusServiceUnavailable, "no configuration loaded")
		return
	}
	result, summary, err := textflow.RunTextRedaction(d.Config, req.Text, d.Gate)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "redaction configuration error: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, redactResponse{Redacted: result, Summary: labeledSummary(summary)})
}

func (d *Deps) handleRedact(w http.ResponseWriter, r *http.Request) {
	handleRedactImpl(d, w, r)
}

// hostListsResponse is the GET/POST body for /api/hostlists.
type hostListsResponse struct {
	Deny  []string `json:"deny"`
	Allow []string `json:"allow"`
	File  string   `json:"file,omitempty"`
	Error string   `json:"error,omitempty"`
}

// handleHostLists serves the user-taught host lists: GET returns the
// current canonical entries, POST validates and rewrites the file.
// Edits apply live — the proxy and the Pad pick them up on the next
// redaction via the loader's mtime check.
func (d *Deps) handleHostLists(w http.ResponseWriter, r *http.Request) {
	if d.HostLists == nil {
		writeErr(w, http.StatusServiceUnavailable, "host lists not configured")
		return
	}
	if r.Method == http.MethodGet {
		hl := d.HostLists.Get()
		writeJSON(w, http.StatusOK, hostListsResponse{
			Deny:  hl.Deny,
			Allow: hl.Allow,
			File:  d.HostLists.Path(),
		})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req hostListsResponse
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if strings.Contains(err.Error(), "body too large") {
			writeErr(w, http.StatusRequestEntityTooLarge, "input capped at 1 MiB")
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid JSON body: {\"deny\": [...], \"allow\": [...]}")
		return
	}
	hl, err := d.HostLists.Set(req.Deny, req.Allow)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, hostListsResponse{
		Deny:  hl.Deny,
		Allow: hl.Allow,
		File:  d.HostLists.Path(),
	})
}

// labeledSummary renders a redaction summary in plain language, sorted
// by name for stable display.
func labeledSummary(s redact.Summary) []summaryItem {
	if len(s) == 0 {
		return []summaryItem{}
	}
	names := make([]string, 0, len(s))
	for name := range s {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]summaryItem, 0, len(names))
	for _, name := range names {
		label, ok := patternLabels[name]
		if !ok {
			label = prettifyName(name)
		}
		out = append(out, summaryItem{Name: name, Count: s[name], Label: label})
	}
	return out
}

// prettifyName turns an unknown pattern key into readable phrasing:
// "high_entropy_secret" → "high entropy secrets".
func prettifyName(name string) string {
	name = strings.NewReplacer("_", " ", "-", " ").Replace(strings.TrimSpace(name))
	if name == "" {
		return "values"
	}
	return name + "s"
}

func (d *Deps) handleCapture(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		if strings.Contains(err.Error(), "body too large") {
			// 413 like the pad — a capped body is not a malformed one
			// (review round, deepseek).
			writeErr(w, http.StatusRequestEntityTooLarge, "input capped at 4 KiB")
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid JSON body: {\"mode\": \"session|off\"}")
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "session":
		d.Registry.SetMode(capture.ModeSession)
	case "off":
		d.Registry.SetMode(capture.ModeOff)
	case "persist":
		writeErr(w, http.StatusBadRequest, "persisted capture requires [dashboard] capture = persist (or --capture persist) and a restart")
		return
	default:
		writeErr(w, http.StatusBadRequest, "mode must be session or off")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":      string(d.Registry.Mode()),
		"persisted": d.Store != nil,
	})
}

// writeJSON emits a JSON response with no-store caching and, as always,
// zero CORS headers.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr emits a uniform error object.
func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
