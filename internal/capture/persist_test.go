package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/qo-roj/tidegate/internal/redact"
)

// openStoreAt opens a store at an explicit path; the caller manages
// Close so tests can reopen and verify flushed state.
func openStoreAt(t *testing.T, path string, ttl time.Duration) *Store {
	t.Helper()
	s, err := OpenStore(path, ttl)
	if err != nil {
		t.Fatalf("OpenStore(%s): %v", path, err)
	}
	return s
}

func TestPersistRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "capture.db")
	now := time.Now()

	withStages := RequestRecord{
		ID:          1,
		ReceivedAt:  now,
		CompletedAt: now.Add(50 * time.Millisecond),
		Agent:       "claude",
		Provider:    "anthropic",
		Model:       "claude-opus",
		State:       StateOK,
		Tiers:       map[string]int{"redacted": 1},
		Redactions:  redact.Summary{"email": 2},
		LatencyMs:   50,
		Stages: &[4]StageData{
			{Body: "received body"},
			{Body: "forwarded body"},
			{Body: "model reply body"},
			{Body: "returned body"},
		},
		Truncated: [4]bool{false, true, false, false},
	}
	withoutStages := RequestRecord{
		ID:         2,
		ReceivedAt: now,
		Agent:      "codex",
		Provider:   "openai",
		State:      StateRejected,
	}

	s := openStoreAt(t, path, time.Hour)
	s.Record(withStages)
	s.Record(withoutStages)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2 := openStoreAt(t, path, time.Hour)
	defer s2.Close()
	recs, err := s2.Query("", time.Time{}, 100)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("Query returned %d records, want 2", len(recs))
	}

	// Newest first: record 2 then record 1.
	fresh := recs[0]
	if fresh.ID != 2 || fresh.Agent != "codex" || fresh.State != StateRejected {
		t.Fatalf("record 2 round-trip: %+v", fresh)
	}
	if fresh.Stages != nil {
		t.Error("stage-less record gained stages")
	}
	if fresh.Truncated != [4]bool{} {
		t.Error("stage-less record gained truncation flags")
	}
	if fresh.CompletedAt != (time.Time{}) {
		t.Errorf("zero CompletedAt round-tripped as %v", fresh.CompletedAt)
	}
	if fresh.Tiers != nil || fresh.Redactions != nil {
		t.Error("empty count maps round-tripped non-nil")
	}

	full := recs[1]
	if full.ID != 1 || full.Agent != "claude" || full.Provider != "anthropic" ||
		full.Model != "claude-opus" || full.State != StateOK || full.LatencyMs != 50 {
		t.Fatalf("record 1 round-trip: %+v", full)
	}
	if !full.ReceivedAt.Equal(withStages.ReceivedAt) {
		t.Errorf("ReceivedAt drift: %v -> %v", withStages.ReceivedAt, full.ReceivedAt)
	}
	if !full.CompletedAt.Equal(withStages.CompletedAt) {
		t.Errorf("CompletedAt drift: %v -> %v", withStages.CompletedAt, full.CompletedAt)
	}
	if !reflect.DeepEqual(full.Tiers, withStages.Tiers) {
		t.Errorf("Tiers drift: %v -> %v", withStages.Tiers, full.Tiers)
	}
	if !reflect.DeepEqual(map[string]int(full.Redactions), map[string]int(withStages.Redactions)) {
		t.Errorf("Redactions drift: %v -> %v", withStages.Redactions, full.Redactions)
	}
	if full.Stages == nil {
		t.Fatal("stages lost in round-trip")
	}
	for i, want := range []string{"received body", "forwarded body", "model reply body", "returned body"} {
		if full.Stages[i].Body != want || full.Stages[i].Bytes != len(want) {
			t.Errorf("stage %d: %+v, want %q/%d", i, full.Stages[i], want, len(want))
		}
	}
	if full.Truncated != withStages.Truncated {
		t.Errorf("Truncated drift: %v -> %v", withStages.Truncated, full.Truncated)
	}

	// File permissions: payloads are the sensitive content itself.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("capture.db mode = %v, want 0600", fi.Mode().Perm())
	}
	di, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("capture dir mode = %v, want 0700", di.Mode().Perm())
	}
}

func TestTTLPurgeOnOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.db")
	now := time.Now()

	s := openStoreAt(t, path, 24*time.Hour)
	for i := int64(1); i <= 3; i++ {
		s.Record(RequestRecord{ID: i, ReceivedAt: now, Agent: "a", Provider: "p", State: StateOK})
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen with a TTL that has already expired: everything purges.
	s2 := openStoreAt(t, path, time.Nanosecond)
	defer s2.Close()
	recs, err := s2.Query("", time.Time{}, 100)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(recs) != 0 {
		t.Errorf("%d records survived an expired TTL", len(recs))
	}
}

// TestRotateExportsAndDeletesExactlyRotated mirrors the audit rotate
// regression: Rotate must delete exactly the records it exported — same
// filter, bounded by now — and nothing else.
func TestRotateExportsAndDeletesExactlyRotated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.db")
	exportPath := filepath.Join(t.TempDir(), "capture-rotated.json")
	exportAfter := filepath.Join(t.TempDir(), "capture-remaining.json")
	now := time.Now()

	s := openStoreAt(t, path, 72*time.Hour) // TTL wide enough to keep the old rows
	for i := int64(1); i <= 2; i++ {
		s.Record(RequestRecord{ID: i, ReceivedAt: now.Add(-48 * time.Hour), Agent: "old", Provider: "p", State: StateOK})
	}
	for i := int64(3); i <= 4; i++ {
		s.Record(RequestRecord{ID: i, ReceivedAt: now.Add(-time.Hour), Agent: "fresh", Provider: "p", State: StateOK})
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2 := openStoreAt(t, path, 72*time.Hour)
	defer s2.Close()

	// Rotate the recent window: rows newer than 24 h go out.
	count, err := s2.Rotate(exportPath, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if count != 2 {
		t.Errorf("Rotate exported %d, want the 2 fresh records", count)
	}

	// The export holds exactly the fresh records.
	b, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("reading export: %v", err)
	}
	var exported []RequestRecord
	if err := json.Unmarshal(b, &exported); err != nil {
		t.Fatalf("decoding export: %v", err)
	}
	if len(exported) != 2 {
		t.Fatalf("export has %d records, want 2", len(exported))
	}
	for _, rec := range exported {
		if rec.Agent != "fresh" {
			t.Errorf("export contains non-fresh record %+v", rec)
		}
	}

	// The database retains exactly the old rows.
	remaining, err := s2.Export(exportAfter, time.Time{})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if remaining != 2 {
		t.Errorf("%d records remain, want the 2 old ones", remaining)
	}
	rb, _ := os.ReadFile(exportAfter)
	var remainingRecs []RequestRecord
	if err := json.Unmarshal(rb, &remainingRecs); err != nil {
		t.Fatalf("decoding remaining export: %v", err)
	}
	for _, rec := range remainingRecs {
		if rec.Agent != "old" {
			t.Errorf("old rows lost: %+v", rec)
		}
	}
}

func TestStoreCapsStageBodiesDefensively(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.db")
	big := make([]byte, 100*1024)
	for i := range big {
		big[i] = 'b'
	}

	s := openStoreAt(t, path, time.Hour)
	rec := RequestRecord{
		ID:         1,
		ReceivedAt: time.Now(),
		Agent:      "a",
		Provider:   "p",
		State:      StateOK,
		Stages:     &[4]StageData{{Body: string(big), Bytes: len(big)}},
	}
	s.Record(rec)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2 := openStoreAt(t, path, time.Hour)
	defer s2.Close()
	recs, err := s2.Query("", time.Time{}, 10)
	if err != nil || len(recs) != 1 {
		t.Fatalf("Query: %v, %d records", err, len(recs))
	}
	got := recs[0]
	if got.Stages == nil {
		t.Fatal("stages lost")
	}
	if len(got.Stages[StageReceived].Body) != DefaultMaxStageBytes {
		t.Errorf("stored view len = %d, want the %d cap", len(got.Stages[StageReceived].Body), DefaultMaxStageBytes)
	}
	if got.Stages[StageReceived].Bytes != 100*1024 {
		t.Errorf("true total = %d, want 102400", got.Stages[StageReceived].Bytes)
	}
	if !got.Truncated[StageReceived] {
		t.Error("defensively capped stage not marked truncated")
	}
}

func TestStoreDropsUnidentifiedRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.db")
	s := openStoreAt(t, path, time.Hour)
	s.Record(RequestRecord{ReceivedAt: time.Now(), Agent: "a", Provider: "p", State: StateOK}) // ID 0
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2 := openStoreAt(t, path, time.Hour)
	defer s2.Close()
	recs, err := s2.Query("", time.Time{}, 10)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(recs) != 0 {
		t.Errorf("%d unidentified records persisted", len(recs))
	}
	if dropped := s2.DroppedCount(); dropped != 0 {
		t.Errorf("DroppedCount = %d; unidentified records are never queued", dropped)
	}
}

func TestNilStoreIsSafe(t *testing.T) {
	var s *Store
	s.Record(RequestRecord{ID: 1, Agent: "a", Provider: "p", State: StateOK}) // must not panic
	if dropped := s.DroppedCount(); dropped != 0 {
		t.Errorf("nil DroppedCount = %d", dropped)
	}
	if err := s.Close(); err != nil {
		t.Errorf("nil Close = %v", err)
	}
	recs, err := s.Query("", time.Time{}, 10)
	if recs != nil || err != nil {
		t.Errorf("nil Query = %v, %v", recs, err)
	}
	if _, err := s.Export(filepath.Join(t.TempDir(), "x.json"), time.Time{}); err == nil {
		t.Error("nil Export should error")
	}
	if _, err := s.Rotate(filepath.Join(t.TempDir(), "x.json"), time.Time{}); err == nil {
		t.Error("nil Rotate should error")
	}
}

// TestStorePurgeWhileOpen: TTL-expired rows are purged from a store
// that never restarts — the purge loop's once-step (review round 2,
// dr-zoidberg: retention previously held only across restarts).
func TestStorePurgeWhileOpen(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir+"/capture.db", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	stale := RequestRecord{
		Agent: "stale", Provider: "openai", State: "ok",
		ReceivedAt: time.Now().Add(-2 * time.Minute),
	}
	stale.ID = 1
	fresh := RequestRecord{
		Agent: "fresh", Provider: "openai", State: "ok",
		ReceivedAt: time.Now(),
	}
	fresh.ID = 2
	s.Record(stale)
	s.Record(fresh)
	s.flush()

	s.purgeOnce()

	recs, err := s.Query("", time.Time{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Agent != "fresh" {
		t.Errorf("after purge want only fresh, got %+v", recs)
	}
}

// TestExportTightensExistingFile: re-exporting over a stale 0644 file
// must tighten it to 0600 (review round 2, dr-zoidberg).
func TestExportTightensExistingFile(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir+"/capture.db", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	rec := RequestRecord{Agent: "a", Provider: "openai", State: "ok", ReceivedAt: time.Now(), ID: 1}
	s.Record(rec)
	s.flush()

	path := dir + "/out.json"
	f, _ := os.Create(path)
	f.Close()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Export(path, time.Time{}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("export mode = %o, want 600", fi.Mode().Perm())
	}
}

// TestRotateBoundKeepsConcurrentRecord: the delete is bounded by the
// pre-export snapshot, so a record with received_at past the bound —
// like one committed while the export runs — survives the rotate
// (review round 2, dr-zoidberg).
func TestRotateBoundKeepsConcurrentRecord(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir+"/capture.db", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	old := RequestRecord{Agent: "old", Provider: "openai", State: "ok",
		ReceivedAt: time.Now().Add(-30 * time.Minute), ID: 1}
	future := RequestRecord{Agent: "future", Provider: "openai", State: "ok",
		ReceivedAt: time.Now().Add(time.Hour), ID: 2}
	s.Record(old)
	s.Record(future)
	s.flush()

	if n, err := s.Rotate(dir+"/rotated.json", time.Time{}); err != nil {
		t.Fatal(err)
	} else if n != 2 {
		t.Fatalf("exported %d, want 2 (the export reads everything)", n)
	}

	recs, err := s.Query("", time.Time{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Agent != "future" {
		t.Errorf("rotate must keep only the post-bound record, got %+v", recs)
	}
}

// TestStoreSurvivesRegistryRestart: the persist store must keep
// accepting records when a gateway restart resets the registry's ID
// sequence to zero — v0.9.0 keyed rows on that sequence and silently
// lost every colliding insert (review round 2, dr-zoidberg).
func TestStoreSurvivesRegistryRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "capture.db")

	s1, err := OpenStore(dbPath, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	before := RequestRecord{ID: 1, ReceivedAt: time.Now().Add(-time.Minute), Agent: "before-restart", Provider: "p", State: StateOK}
	s1.Record(before)
	s1.flush()
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart: a fresh registry mints the SAME id again.
	s2, err := OpenStore(dbPath, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s2.Close() })
	after := RequestRecord{ID: 1, ReceivedAt: time.Now(), Agent: "after-restart", Provider: "p", State: StateOK}
	s2.Record(after)
	s2.flush()
	if got := s2.DroppedCount(); got != 0 {
		t.Fatalf("queue drops = %d", got)
	}

	recs, err := s2.Query("", time.Time{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("persisted records after restart = %d (%+v), want old + new", len(recs), recs)
	}
	if recs[0].Agent != "after-restart" || recs[1].Agent != "before-restart" {
		t.Errorf("newest-first order broken: %+v", recs)
	}
}

// TestStoreUpstreamStatusRoundtrip: the answered-upstream status
// survives a store write and read (option 3, 2026-12-02).
func TestStoreUpstreamStatusRoundtrip(t *testing.T) {
	s, err := OpenStore(filepath.Join(t.TempDir(), "capture.db"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.Record(RequestRecord{ID: 1, ReceivedAt: time.Now(), Agent: "a", Provider: "p", State: StateOK, UpstreamStatus: 503})
	s.flush()
	recs, err := s.Query("", time.Time{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].UpstreamStatus != 503 {
		t.Fatalf("status roundtrip: %+v", recs)
	}
}
