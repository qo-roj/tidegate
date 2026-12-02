package capture

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// stages4 builds a four-stage capture with the same body in each stage.
func stages4(body string) *[4]StageData {
	s := [4]StageData{}
	for i := range s {
		s[i] = StageData{Body: body}
	}
	return &s
}

// metaRec builds a minimal completed request record.
func metaRec(agent, provider, state string) RequestRecord {
	return RequestRecord{
		ReceivedAt: time.Now(),
		Agent:      agent,
		Provider:   provider,
		State:      state,
	}
}

func TestRecordAssignsIDAndGet(t *testing.T) {
	r := New(Options{})

	id := r.Record(metaRec("claude", "anthropic", StateOK))
	if id != 1 {
		t.Fatalf("first Record ID = %d, want 1", id)
	}
	if got, ok := r.Get(id); !ok || got.Agent != "claude" {
		t.Fatalf("Get(%d) = %+v, ok=%v", id, got, ok)
	}

	if second := r.Record(metaRec("hermes", "openai", StateOK)); second != 2 {
		t.Fatalf("second Record ID = %d, want 2", second)
	}
	list := r.List(0, "", "", "", 100)
	if len(list) != 2 || list[0].ID != 1 || list[1].ID != 2 {
		t.Fatalf("List = %+v", list)
	}

	// A caller-set ID is overwritten: arrival order is ID order.
	rc := metaRec("codex", "openai", StateOK)
	rc.ID = 999
	if got := r.Record(rc); got != 3 {
		t.Fatalf("caller-set ID round-tripped as %d, want the assigned 3", got)
	}
}

func TestMetadataRingEviction(t *testing.T) {
	r := New(Options{MaxRequests: 5})
	ids := make([]int64, 0, 8)
	for i := 0; i < 8; i++ {
		ids = append(ids, r.Record(metaRec("a", "p", StateOK)))
	}
	for i := 0; i < 3; i++ {
		if _, ok := r.Get(ids[i]); ok {
			t.Errorf("record %d still resident", ids[i])
		}
	}
	for i := 3; i < 8; i++ {
		if _, ok := r.Get(ids[i]); !ok {
			t.Errorf("record %d missing", ids[i])
		}
	}
	if st := r.Stats(); st.Records != 5 {
		t.Errorf("Stats.Records = %d, want 5", st.Records)
	}
}

func TestPayloadRingEvictionByCount(t *testing.T) {
	r := New(Options{MaxRequests: 100, PayloadRequests: 3, MaxStageBytes: 1024, BudgetBytes: 1 << 20})
	r.SetMode(ModeSession)
	ids := make([]int64, 0, 5)
	for i := 0; i < 5; i++ {
		rec := metaRec("a", "p", StateOK)
		rec.Stages = stages4("payload")
		ids = append(ids, r.Record(rec))
	}

	// Metadata for all five survives; only the newest three keep stages.
	st := r.Stats()
	if st.Records != 5 {
		t.Errorf("Records = %d, want 5", st.Records)
	}
	if st.Staged != 3 {
		t.Errorf("Staged = %d, want 3", st.Staged)
	}
	for i := 0; i < 2; i++ {
		if got, ok := r.Get(ids[i]); !ok || got.Stages != nil {
			t.Errorf("record %d kept stages after eviction", ids[i])
		}
	}
	for i := 2; i < 5; i++ {
		if got, ok := r.Get(ids[i]); !ok || got.Stages == nil {
			t.Errorf("record %d lost stages", ids[i])
		}
	}
	if st.PayloadBytes != 3*4*len("payload") {
		t.Errorf("PayloadBytes = %d", st.PayloadBytes)
	}
}

func TestPayloadEvictionByBudget(t *testing.T) {
	body := strings.Repeat("x", 2048) // 4 stages × 2048 = 8 KiB per record
	r := New(Options{MaxRequests: 100, PayloadRequests: 100, MaxStageBytes: 4096, BudgetBytes: 2 * 4 * 2048})
	r.SetMode(ModeSession)
	ids := make([]int64, 0, 4)
	for i := 0; i < 4; i++ {
		rec := metaRec("a", "p", StateOK)
		rec.Stages = stages4(body)
		ids = append(ids, r.Record(rec))
	}

	st := r.Stats()
	if st.Staged != 2 {
		t.Errorf("Staged = %d, want 2 (budget fits exactly two records)", st.Staged)
	}
	if st.PayloadBytes != 2*4*2048 {
		t.Errorf("PayloadBytes = %d, want %d", st.PayloadBytes, 2*4*2048)
	}
	for i := 0; i < 2; i++ {
		if got, ok := r.Get(ids[i]); !ok || got.Stages != nil {
			t.Errorf("record %d kept stages over budget", ids[i])
		}
	}
	for i := 2; i < 4; i++ {
		if got, ok := r.Get(ids[i]); !ok || got.Stages == nil {
			t.Errorf("record %d lost stages", ids[i])
		}
	}
}

func TestStageTruncationAtCapAndCapPlusOne(t *testing.T) {
	r := New(Options{MaxStageBytes: 10})
	r.SetMode(ModeSession)

	// Exactly at cap: kept whole, not truncated.
	at := metaRec("a", "p", StateOK)
	at.Stages = stages4(strings.Repeat("y", 10))
	atID := r.Record(at)
	got, ok := r.Get(atID)
	if !ok {
		t.Fatal("record missing")
	}
	if len(got.Stages[StageReceived].Body) != 10 || got.Stages[StageReceived].Bytes != 10 {
		t.Errorf("at-cap stage: len=%d bytes=%d", len(got.Stages[StageReceived].Body), got.Stages[StageReceived].Bytes)
	}
	if got.Truncated[StageReceived] {
		t.Error("at-cap stage marked truncated")
	}

	// One over cap: view cut, true total kept.
	over := metaRec("a", "p", StateOK)
	over.Stages = stages4(strings.Repeat("z", 11))
	overID := r.Record(over)
	got, ok = r.Get(overID)
	if !ok {
		t.Fatal("record missing")
	}
	if len(got.Stages[StageReceived].Body) != 10 {
		t.Errorf("over-cap view len = %d, want 10", len(got.Stages[StageReceived].Body))
	}
	if got.Stages[StageReceived].Bytes != 11 {
		t.Errorf("over-cap true total = %d, want 11", got.Stages[StageReceived].Bytes)
	}
	if !got.Truncated[StageReceived] {
		t.Error("over-cap stage not marked truncated")
	}
}

func TestSetModeOffDropsPayloads(t *testing.T) {
	r := New(Options{})
	r.SetMode(ModeSession)

	rec := metaRec("a", "p", StateOK)
	rec.Stages = stages4("secret material")
	recID := r.Record(rec)

	r.SetMode(ModeOff)

	st := r.Stats()
	if st.Staged != 0 || st.PayloadBytes != 0 {
		t.Errorf("after off: Staged=%d PayloadBytes=%d, want 0/0", st.Staged, st.PayloadBytes)
	}
	if got, ok := r.Get(recID); !ok || got.Stages != nil {
		t.Error("stages survived SetMode(off)")
	}
	if st.Mode != ModeOff {
		t.Errorf("mode = %v", st.Mode)
	}

	// Off mode drops stages on newly recorded requests too.
	rec2 := metaRec("a", "p", StateOK)
	rec2.Stages = stages4("more secrets")
	rec2ID := r.Record(rec2)
	if got, ok := r.Get(rec2ID); !ok || got.Stages != nil {
		t.Error("off mode stored stages")
	}

	// Re-enable: capture resumes.
	r.SetMode(ModeSession)
	rec3 := metaRec("a", "p", StateOK)
	rec3.Stages = stages4("captured again")
	r.Record(rec3)
	if st := r.Stats(); st.Staged != 1 || st.Mode != ModeSession {
		t.Errorf("after re-enable: %+v", st)
	}
}

func TestListFiltersOrderAndSince(t *testing.T) {
	r := New(Options{MaxRequests: 100})
	mk := func(agent, provider, state string) {
		r.Record(metaRec(agent, provider, state))
	}
	mk("claude", "anthropic", StateOK)   // 1
	mk("codex", "openai", StateOK)       // 2
	mk("claude", "openai", StateBlocked) // 3
	mk("claude", "anthropic", StateOK)   // 4

	ids := func(recs []RequestRecord) []int64 {
		out := make([]int64, 0, len(recs))
		for _, rec := range recs {
			out = append(out, rec.ID)
		}
		return out
	}

	if got := ids(r.List(0, "", "", "", 100)); fmt.Sprint(got) != "[1 2 3 4]" {
		t.Errorf("List all = %v", got)
	}
	if got := ids(r.List(0, "claude", "", "", 100)); fmt.Sprint(got) != "[1 3 4]" {
		t.Errorf("List claude = %v", got)
	}
	if got := ids(r.List(0, "", "openai", "", 100)); fmt.Sprint(got) != "[2 3]" {
		t.Errorf("List openai = %v", got)
	}
	if got := ids(r.List(0, "", "", StateBlocked, 100)); fmt.Sprint(got) != "[3]" {
		t.Errorf("List blocked = %v", got)
	}
	if got := ids(r.List(2, "", "", "", 100)); fmt.Sprint(got) != "[3 4]" {
		t.Errorf("List since 2 = %v", got)
	}
	// limit applies to the newest tail.
	if got := ids(r.List(0, "", "", "", 2)); fmt.Sprint(got) != "[3 4]" {
		t.Errorf("List limit 2 = %v", got)
	}
	// Combined filters.
	if got := ids(r.List(0, "claude", "anthropic", StateOK, 100)); fmt.Sprint(got) != "[1 4]" {
		t.Errorf("List claude/anthropic/ok = %v", got)
	}
}

// TestListCursorPollNeverSkips: with a cursor, more-than-limit arrivals
// must page forward from the cursor, not jump the window to the tail —
// the tail window strands the skipped middle forever (review round 2,
// dr-zoidberg).
func TestListCursorPollNeverSkips(t *testing.T) {
	r := New(Options{MaxRequests: 500})
	for i := 0; i < 250; i++ {
		r.Record(metaRec("a", "p", StateOK))
	}

	// Initial view (no cursor): the newest 100.
	recs := r.List(0, "", "", "", 100)
	if len(recs) != 100 || recs[0].ID != 151 || recs[99].ID != 250 {
		t.Fatalf("initial window = %d recs [%d..%d], want newest tail 151..250",
			len(recs), recs[0].ID, recs[len(recs)-1].ID)
	}

	// 150 new records land between polls (IDs 251–400).
	for i := 0; i < 150; i++ {
		r.Record(metaRec("a", "p", StateOK))
	}

	// Poll from the cursor at 250: the first batch must be 251–350,
	// not the tail 301–400 — otherwise 251–300 are never fetched.
	recs = r.List(250, "", "", "", 100)
	if len(recs) != 100 || recs[0].ID != 251 || recs[99].ID != 350 {
		t.Fatalf("cursor batch = %d recs [%d..%d], want contiguous head 251..350",
			len(recs), recs[0].ID, recs[len(recs)-1].ID)
	}

	// The next poll picks up exactly where that batch ended.
	recs = r.List(350, "", "", "", 100)
	if len(recs) != 50 || recs[0].ID != 351 || recs[49].ID != 400 {
		t.Fatalf("second cursor batch = %d recs [%d..%d], want 351..400",
			len(recs), recs[0].ID, recs[len(recs)-1].ID)
	}
}

func TestConcurrentRecordListGet(t *testing.T) {
	r := New(Options{MaxRequests: 500, PayloadRequests: 100, MaxStageBytes: 256, BudgetBytes: 1 << 16})
	r.SetMode(ModeSession)

	var writers sync.WaitGroup
	var readers sync.WaitGroup
	stop := make(chan struct{})

	for g := 0; g < 8; g++ {
		writers.Add(1)
		go func(g int) {
			defer writers.Done()
			for i := 0; i < 200; i++ {
				rec := metaRec(fmt.Sprintf("agent-%d", g%3), "prov", StateOK)
				if i%2 == 0 {
					rec.Stages = stages4(strings.Repeat("s", 100))
				}
				r.Record(rec)
			}
		}(g)
	}
	for i := 0; i < 2; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
					r.List(0, "", "", "", 50)
					r.Get(1)
					r.Stats()
				}
			}
		}()
	}

	writers.Wait()
	close(stop)
	readers.Wait()

	st := r.Stats()
	if st.Staged > 100 {
		t.Errorf("Staged = %d, exceeds ring cap", st.Staged)
	}
	if st.PayloadBytes > 1<<16 {
		t.Errorf("PayloadBytes = %d, exceeds budget", st.PayloadBytes)
	}
	if st.Records > 500 {
		t.Errorf("Records = %d, exceeds metadata cap", st.Records)
	}

	list := r.List(0, "", "", "", 10000)
	prev := int64(0)
	seen := make(map[int64]bool, len(list))
	for _, rec := range list {
		if rec.ID <= prev {
			t.Fatalf("List not ascending: %d after %d", rec.ID, prev)
		}
		if seen[rec.ID] {
			t.Fatalf("duplicate ID %d", rec.ID)
		}
		seen[rec.ID] = true
		prev = rec.ID
	}
}

// TestMemoryCeilingProbe is the Task-2 gate: with default sizing, 300
// requests each carrying four full 64 KiB stages (76.8 MiB of raw
// payloads) must settle to exactly the 64 MiB budget — the 256 newest
// records keep stages, the older views are dropped, and every record's
// metadata stays in the ring. The budget accounting is the enforcement
// mechanism; payload memory is bounded by construction (capped views).
func TestMemoryCeilingProbe(t *testing.T) {
	r := New(Options{}) // defaults: 1000 / 300 / 64 KiB / 64 MiB
	r.SetMode(ModeSession)

	big := strings.Repeat("m", DefaultMaxStageBytes)
	for i := 0; i < 300; i++ {
		rec := metaRec("probe", "probe", StateOK)
		rec.Stages = stages4(big)
		r.Record(rec)
	}

	st := r.Stats()
	if st.Records != 300 {
		t.Errorf("Records = %d, want 300", st.Records)
	}
	wantStaged := DefaultBudgetBytes / (4 * DefaultMaxStageBytes) // 256
	if st.Staged != wantStaged {
		t.Errorf("Staged = %d, want %d", st.Staged, wantStaged)
	}
	if st.PayloadBytes != DefaultBudgetBytes {
		t.Errorf("PayloadBytes = %d, want exactly the %d budget", st.PayloadBytes, DefaultBudgetBytes)
	}

	// The boundary: records 1..44 unstaged, 45..300 staged.
	if got, ok := r.Get(44); !ok || got.Stages != nil {
		t.Error("record 44 kept stages past the budget")
	}
	if got, ok := r.Get(45); !ok || got.Stages == nil {
		t.Error("record 45 lost stages inside the budget window")
	}
	if got, ok := r.Get(300); !ok || got.Stages == nil {
		t.Error("newest record lost stages")
	}
	// Metadata unaffected: the first record is still queryable.
	if got, ok := r.Get(1); !ok || got.Agent != "probe" {
		t.Error("oldest metadata record missing")
	}
}

func TestNilRegistryIsSafe(t *testing.T) {
	var r *Registry
	if id := r.Record(metaRec("a", "p", StateOK)); id != 0 {
		t.Errorf("nil Record = %d", id)
	}
	r.SetMode(ModeSession) // must not panic
	if r.Mode() != ModeOff {
		t.Error("nil Mode should be off")
	}
	if _, ok := r.Get(1); ok {
		t.Error("nil Get should miss")
	}
	if list := r.List(0, "", "", "", 10); list != nil {
		t.Errorf("nil List = %v", list)
	}
	if st := r.Stats(); st != (Stats{}) {
		t.Errorf("nil Stats = %+v", st)
	}
}
