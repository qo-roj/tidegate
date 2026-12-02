package capture

import (
	"strings"
	"sync"
)

// Mode is the runtime capture mode. Off keeps metadata only; Session
// additionally retains a bounded payload ring in memory. Persisted
// capture (capture.db) is a config-time composition: the gateway runs
// the registry in session mode and also writes records to a Store.
type Mode string

const (
	ModeOff     Mode = "off"
	ModeSession Mode = "session"
)

// Default ring sizing (dashboard spec §5.2/§6).
const (
	DefaultMaxRequests     = 1000     // metadata ring, always on
	DefaultPayloadRequests = 300      // staged requests kept
	DefaultMaxStageBytes   = 64 << 10 // 64 KiB per stage view
	DefaultBudgetBytes     = 64 << 20 // 64 MiB total payload budget
)

// Options sizes the registry's rings. Zero fields take the defaults.
type Options struct {
	MaxRequests     int
	PayloadRequests int
	MaxStageBytes   int
	BudgetBytes     int
}

// Registry keeps the last MaxRequests request records in memory (always
// on) and, in session mode, the payload stages of the most recent
// requests under a total byte budget. It is safe for concurrent use, and
// every method is nil-receiver safe so a Server can run without one.
type Registry struct {
	mu  sync.Mutex
	seq int64 // last assigned record ID

	mode Mode

	maxMeta    int
	maxPayload int
	maxStage   int
	budget     int

	meta     []RequestRecord // circular buffer over physical slots
	metaLen  int             // live records
	metaHead int             // physical index of the oldest live record
	byID     map[int64]int   // ID -> physical slot

	stagedQ      []int64 // IDs whose stages are retained, oldest first
	payloadBytes int
}

// New returns a registry with the given options (zero fields = defaults).
func New(o Options) *Registry {
	if o.MaxRequests <= 0 {
		o.MaxRequests = DefaultMaxRequests
	}
	if o.PayloadRequests <= 0 {
		o.PayloadRequests = DefaultPayloadRequests
	}
	if o.MaxStageBytes <= 0 {
		o.MaxStageBytes = DefaultMaxStageBytes
	}
	if o.BudgetBytes <= 0 {
		o.BudgetBytes = DefaultBudgetBytes
	}
	return &Registry{
		mode:       ModeOff,
		maxMeta:    o.MaxRequests,
		maxPayload: o.PayloadRequests,
		maxStage:   o.MaxStageBytes,
		budget:     o.BudgetBytes,
		meta:       make([]RequestRecord, o.MaxRequests),
		byID:       make(map[int64]int, o.MaxRequests),
	}
}

// Mode returns the current capture mode (ModeOff on a nil registry).
func (r *Registry) Mode() Mode {
	if r == nil {
		return ModeOff
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mode
}

// SetMode switches runtime capture. Turning capture off drops every
// retained payload immediately — session-captured content must not
// outlive the operator's choice to stop capturing. Only session and off
// exist at runtime; persisted capture is a config-time composition.
func (r *Registry) SetMode(m Mode) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if m != ModeSession {
		m = ModeOff
	}
	r.mode = m
	if m == ModeOff {
		for _, id := range r.stagedQ {
			if slot, ok := r.byID[id]; ok {
				r.meta[slot].ClearStages()
			}
		}
		r.stagedQ = nil
		r.payloadBytes = 0
	}
}

// Stats reports ring occupancy, for the Overview screen and for tests.
// Tags are lowercase: the frontend reads capture_stats.records/.staged
// — without tags Go emits capitalized keys and the UI shows undefined
// (review round 2, dr-zoidberg).
type Stats struct {
	Records      int  `json:"records"`
	Staged       int  `json:"staged"`
	PayloadBytes int  `json:"payload_bytes"`
	Mode         Mode `json:"mode"`
}

// Stats returns the registry's current occupancy and accounting.
func (r *Registry) Stats() Stats {
	if r == nil {
		return Stats{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return Stats{
		Records:      r.metaLen,
		Staged:       len(r.stagedQ),
		PayloadBytes: r.payloadBytes,
		Mode:         r.mode,
	}
}

// Record stores a completed request record and returns its assigned ID.
// IDs are assigned HERE, under the same lock as insertion, so arrival
// order is ID order: List is ascending and since-polling stays sound even
// when a request completes long after newer, shorter ones (long SSE
// streams). A caller-visible pre-completion ID would break that contract,
// so mid-flight correlation is the caller's own concern. On a nil registry
// this is a no-op returning 0.
func (r *Registry) Record(rec RequestRecord) int64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.seq++
	rec.ID = r.seq

	// Fill the true total from the full body first, then cap the view —
	// Bytes must survive the cut.
	if rec.Stages != nil {
		for i := range rec.Stages {
			if rec.Stages[i].Bytes == 0 {
				rec.Stages[i].Bytes = len(rec.Stages[i].Body)
			}
			if len(rec.Stages[i].Body) > r.maxStage {
				// strings.Clone, not a plain slice: strings share
				// backing arrays, so a sliced view would keep the
				// entire uncapped body alive — the ring's byte
				// budget must bound what the heap retains, not
				// just what we count (review round, deepseek).
				rec.Stages[i].Body = strings.Clone(rec.Stages[i].Body[:r.maxStage])
				rec.Truncated[i] = true
			}
		}
	}

	// Metadata always; payloads only when the mode says so, and only if
	// a single record can fit the budget at all.
	keepStages := r.mode == ModeSession && rec.Stages != nil
	if keepStages && rec.PayloadBytes() > r.budget {
		keepStages = false
	}
	if !keepStages {
		rec.ClearStages()
	}

	if keepStages {
		newBytes := rec.PayloadBytes()
		for r.payloadBytes+newBytes > r.budget && len(r.stagedQ) > 0 {
			r.dropStagesLocked(r.stagedQ[0])
		}
		for len(r.stagedQ) >= r.maxPayload {
			r.dropStagesLocked(r.stagedQ[0])
		}
	}

	// Evict the oldest metadata record if the ring is full.
	if r.metaLen == r.maxMeta {
		oldest := &r.meta[r.metaHead]
		r.dropStagesLocked(oldest.ID)
		delete(r.byID, oldest.ID)
		r.metaHead = (r.metaHead + 1) % r.maxMeta
		r.metaLen--
	}

	slot := (r.metaHead + r.metaLen) % r.maxMeta
	r.meta[slot] = rec
	r.metaLen++
	r.byID[rec.ID] = slot

	if rec.Stages != nil {
		r.stagedQ = append(r.stagedQ, rec.ID)
		r.payloadBytes += rec.PayloadBytes()
	}
	return rec.ID
}

// dropStagesLocked removes the stages of the given record from the
// payload accounting and queue. Missing or already-cleared IDs are no-ops
// (metadata eviction and payload eviction can race to the same record).
func (r *Registry) dropStagesLocked(id int64) {
	slot, ok := r.byID[id]
	if !ok {
		return
	}
	rec := &r.meta[slot]
	if rec.Stages == nil {
		return
	}
	r.payloadBytes -= rec.PayloadBytes()
	rec.ClearStages()
	for i, qid := range r.stagedQ {
		if qid == id {
			r.stagedQ = append(r.stagedQ[:i], r.stagedQ[i+1:]...)
			break
		}
	}
}

// Get returns the record with the given ID if it is still resident.
func (r *Registry) Get(id int64) (RequestRecord, bool) {
	if r == nil {
		return RequestRecord{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	slot, ok := r.byID[id]
	if !ok {
		return RequestRecord{}, false
	}
	return r.meta[slot], true
}

// List returns records with ID greater than since, in ascending ID
// order, filtered by agent, provider and state when non-empty. The
// window depends on the cursor: with one (since > 0) limit applies to
// the OLDEST matching records, so a polling UI walking forward from its
// last ID advances contiguously and never strands records between the
// cursor and the tail when more than limit arrive between polls;
// without one (since 0, the "recent activity" shape) limit keeps the
// newest tail. limit <= 0 means 100; it is capped at 10000. A nil
// registry returns nil.
func (r *Registry) List(since int64, agent, provider, state string, limit int) []RequestRecord {
	if r == nil {
		return nil
	}
	// Cap at 10000 as documented — an over-large request clamps, it
	// does not collapse to the default (review round, deepseek).
	if limit <= 0 {
		limit = 100
	}
	if limit > 10000 {
		limit = 10000
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	var out []RequestRecord
	for i := 0; i < r.metaLen; i++ {
		rec := r.meta[(r.metaHead+i)%r.maxMeta]
		if rec.ID <= since {
			continue
		}
		if agent != "" && rec.Agent != agent {
			continue
		}
		if provider != "" && rec.Provider != provider {
			continue
		}
		if state != "" && rec.State != state {
			continue
		}
		out = append(out, rec)
	}
	if len(out) > limit {
		if since > 0 {
			// Cursor poll: take the oldest window so the next
			// poll's cursor advances one contiguous batch at a
			// time — the newest tail would strand everything
			// between the old cursor and the tail (review round 2,
			// dr-zoidberg).
			out = out[:limit]
		} else {
			out = out[len(out)-limit:]
		}
	}
	return out
}
