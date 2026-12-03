// Package capture provides the dashboard's request-level truth: an
// always-on in-memory metadata ring of recent proxied requests, plus
// opt-in capture of the four payload stages (Received, Forwarded, Model
// reply, Returned) that the Request Inspector shows.
//
// Privacy model (dashboard spec §6): metadata records are the same
// privacy class as the existing audit log — kept in memory only, never
// persisted by the registry. Payload stages contain the very content
// Tidegate exists to protect, so they are opt-in: session mode keeps a
// bounded in-memory ring; the separate Store can persist them to
// capture.db behind an explicit config choice, with a TTL.
package capture

import (
	"time"

	"github.com/qo-roj/tidegate/internal/redact"
)

// Stage indexes into a record's Stages array, in pipeline order.
const (
	StageReceived   = iota // what the agent sent
	StageForwarded         // what Tidegate sent upstream
	StageModelReply        // what the provider returned
	StageReturned          // what the agent received after token restoration
)

// NumStages is the number of captured stages per request.
const NumStages = 4

// Request lifecycle states.
const (
	StateOK          = "ok"
	StateBlocked     = "blocked"
	StateUpstreamErr = "upstream-error"
	StateFailClosed  = "fail-closed"
	StateRejected    = "rejected"
)

// StageData is one captured body. Body is the stored (capped) view; Bytes
// is the true total size of the stage, kept even when the view is
// truncated so the UI can show the full count with a truncation marker.
type StageData struct {
	Body  string `json:"body"`
	Bytes int    `json:"bytes"`
}

// RequestRecord is one proxied request. Stages is nil unless payload
// capture was on for the request AND the caller supplied stage bodies;
// Truncated marks which stage views were cut at the cap.
//
// Returned records share their stage storage with the registry: a later
// eviction clears the registry's view, not copies already handed out.
type RequestRecord struct {
	ID          int64          `json:"id"`
	ReceivedAt  time.Time      `json:"received_at"`
	CompletedAt time.Time      `json:"completed_at"`
	Agent       string         `json:"agent"`
	Provider    string         `json:"provider"`
	Model       string         `json:"model"`
	State       string         `json:"state"`
	Tiers       map[string]int `json:"tiers"`
	Redactions  redact.Summary `json:"redactions"`
	LatencyMs   int64          `json:"latency_ms"`
	// UpstreamStatus is the HTTP status the upstream answered with,
	// when it answered at all. 0 = nothing to report (network
	// failure, rejected, fail-closed). The record state stays
	// proxy-faithful — an answered 5xx is still a completed call —
	// but the dashboard shows `ok · 500` instead of bare green
	// (Earl's option 3, 2026-12-02).
	UpstreamStatus int `json:"upstream_status,omitempty"`
	// Session is the vault session the request ran under. The dashboard
	// digest resolves captured tokens through it; empty on records from
	// before this field existed (the store column defaults to '').
	Session   string        `json:"session,omitempty"`
	Stages    *[4]StageData `json:"stages,omitempty"`
	Truncated [4]bool       `json:"truncated"`
}

// PayloadBytes returns the number of stored stage body bytes for the
// record (0 when stages were not captured).
func (r *RequestRecord) PayloadBytes() int {
	if r.Stages == nil {
		return 0
	}
	n := 0
	for i := range r.Stages {
		n += len(r.Stages[i].Body)
	}
	return n
}

// ClearStages drops captured payloads, keeping the metadata record.
func (r *RequestRecord) ClearStages() {
	r.Stages = nil
	r.Truncated = [4]bool{}
}
