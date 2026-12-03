package capture

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// Store persists request records — including captured stages — to a
// SQLite database, mirroring the audit log's write discipline: a single
// connection, WAL, an asynchronous writer with a bounded queue, and a
// drop counter when the queue overflows.
//
// The database only ever exists behind an explicit operator choice
// (dashboard spec §6): [dashboard] capture = persist or --capture
// persist. Rows older than the TTL are purged on open, so the store
// never grows unbounded while unattended. All methods are nil-receiver
// safe so the gateway can run without one.
type Store struct {
	db      *sql.DB
	queue   chan storeItem
	done    chan struct{}
	wg      sync.WaitGroup
	dropped int64 // atomic counter for dropped records
	ttl     time.Duration
}

// storeItem pairs a record with an optional flush barrier: when ack is
// non-nil the writer closes it instead of writing, and the enqueuer
// learns that everything before this point has been written (or
// dropped) — Rotate's export needs that settled-database guarantee.
type storeItem struct {
	rec RequestRecord
	ack chan struct{}
}

// OpenStore opens (or creates) the capture database at dbPath and starts
// the async writer. The parent directory is created 0700 and the database
// file tightened to 0600 — captured payloads are the sensitive content
// itself, stricter than the metadata-only audit.db. ttl <= 0 means 24 h.
// Rows older than the TTL are deleted before the store is handed back.
func OpenStore(dbPath string, ttl time.Duration) (*Store, error) {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}

	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("creating capture db directory: %w", err)
		}
		_ = os.Chmod(dir, 0o700) // tighten an existing wider directory
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening capture db: %w", err)
	}
	db.SetMaxOpenConns(1) // SQLite handles concurrent writes poorly
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("setting WAL mode: %w", err)
	}
	if _, err := db.Exec("PRAGMA synchronous=NORMAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("setting synchronous mode: %w", err)
	}

	schema := `
	CREATE TABLE IF NOT EXISTS captured_requests (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		capture_id    INTEGER NOT NULL DEFAULT 0,
		upstream_status INTEGER NOT NULL DEFAULT 0,
		session       TEXT NOT NULL DEFAULT '',
		received_at   DATETIME NOT NULL,
		completed_at  DATETIME,
		agent         TEXT NOT NULL,
		provider      TEXT NOT NULL,
		model         TEXT,
		state         TEXT NOT NULL,
		tiers         TEXT,
		redactions    TEXT,
		latency_ms    INTEGER NOT NULL DEFAULT 0,
		stage1_body   TEXT,
		stage1_bytes  INTEGER,
		stage2_body   TEXT,
		stage2_bytes  INTEGER,
		stage3_body   TEXT,
		stage3_bytes  INTEGER,
		stage4_body   TEXT,
		stage4_bytes  INTEGER,
		trunc1        INTEGER NOT NULL DEFAULT 0,
		trunc2        INTEGER NOT NULL DEFAULT 0,
		trunc3        INTEGER NOT NULL DEFAULT 0,
		trunc4        INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_captured_received ON captured_requests(received_at);
	`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("creating capture schema: %w", err)
	}

	// v0.9.0 keyed rows on the registry-minted id; a gateway restart
	// reissues ids from zero and every colliding insert silently
	// failed (review round 2, dr-zoidberg: records vanished from the
	// persist store across restarts). Rows now own a rowid; the
	// capture id is a plain column. Migrate an old store in place.
	var hasCaptureID int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('captured_requests') WHERE name = 'capture_id'`).Scan(&hasCaptureID); err != nil {
		db.Close()
		return nil, fmt.Errorf("inspecting capture schema: %w", err)
	}
	if hasCaptureID == 0 {
		if _, err := db.Exec(`ALTER TABLE captured_requests ADD COLUMN capture_id INTEGER NOT NULL DEFAULT 0`); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrating capture schema: %w", err)
		}
		// Old rows: the old primary key WAS the capture id.
		if _, err := db.Exec(`UPDATE captured_requests SET capture_id = id`); err != nil {
			db.Close()
			return nil, fmt.Errorf("backfilling capture ids: %w", err)
		}
	}

	// Same in-place migration for the upstream status column (old
	// rows carry 0 = nothing to report, which marshals away).
	var hasUpstreamStatus int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('captured_requests') WHERE name = 'upstream_status'`).Scan(&hasUpstreamStatus); err != nil {
		db.Close()
		return nil, fmt.Errorf("inspecting capture schema: %w", err)
	}
	if hasUpstreamStatus == 0 {
		if _, err := db.Exec(`ALTER TABLE captured_requests ADD COLUMN upstream_status INTEGER NOT NULL DEFAULT 0`); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrating capture schema: %w", err)
		}
	}

	// Same in-place migration for the session column (the dashboard
	// digest needs it to resolve captured tokens; old rows carry '' and
	// simply render without token pairs).
	var hasSession int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('captured_requests') WHERE name = 'session'`).Scan(&hasSession); err != nil {
		db.Close()
		return nil, fmt.Errorf("inspecting capture schema: %w", err)
	}
	if hasSession == 0 {
		if _, err := db.Exec(`ALTER TABLE captured_requests ADD COLUMN session TEXT NOT NULL DEFAULT ''`); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrating capture schema: %w", err)
		}
	}
	_ = os.Chmod(dbPath, 0o600) // umask may have made it group/world readable

	s := &Store{
		db:    db,
		queue: make(chan storeItem, 1024),
		done:  make(chan struct{}),
		ttl:   ttl,
	}

	// Purge on open: the TTL bounds the store even when nobody rotates.
	if _, err := db.Exec("DELETE FROM captured_requests WHERE received_at < ?", time.Now().Add(-ttl)); err != nil {
		db.Close()
		return nil, fmt.Errorf("purging expired captures: %w", err)
	}

	// ...and keep bounding it while the store stays open: a gateway
	// running for weeks under persist mode must not hold captures past
	// the TTL just because it never restarted (review round 2,
	// dr-zoidberg: TTL-expired rows were still being served).
	s.wg.Add(1)
	go s.purgeLoop()

	s.wg.Add(1)
	go s.writer()

	return s, nil
}

// Record queues a completed request record for asynchronous writing.
// Non-blocking; a full queue drops the record and counts it. Stage views
// are capped defensively (the registry already caps, but the store must
// hold that line on its own). A nil store is a no-op.
func (s *Store) Record(rec RequestRecord) {
	if s == nil {
		return
	}
	if rec.ID == 0 {
		return // unpersistable without an identity
	}
	if rec.Stages != nil {
		stages := *rec.Stages
		for i := range stages {
			if stages[i].Bytes == 0 {
				stages[i].Bytes = len(stages[i].Body)
			}
			if len(stages[i].Body) > DefaultMaxStageBytes {
				// Clone, not slice: a sliced string keeps the whole
				// original body alive on the heap (review round).
				stages[i].Body = strings.Clone(stages[i].Body[:DefaultMaxStageBytes])
				stages[i].Bytes = max(stages[i].Bytes, len(stages[i].Body))
				rec.Truncated[i] = true
			}
		}
		rec.Stages = &stages // defensive copy: the queue must not alias the ring
	}
	select {
	case s.queue <- storeItem{rec: rec}:
	default:
		atomic.AddInt64(&s.dropped, 1)
	}
}

// DroppedCount returns the number of records dropped because the write
// queue was full. Non-zero means the writer is too slow for the load.
func (s *Store) DroppedCount() int64 {
	if s == nil {
		return 0
	}
	return atomic.LoadInt64(&s.dropped)
}

// purgeLoop deletes TTL-expired rows every hour until the store closes.
func (s *Store) purgeLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.purgeOnce()
		case <-s.done:
			return
		}
	}
}

// purgeOnce deletes rows past the TTL; also the testable entry point
// for retention behavior (review round 2, dr-zoidberg).
func (s *Store) purgeOnce() {
	_, _ = s.db.Exec("DELETE FROM captured_requests WHERE received_at < ?", time.Now().Add(-s.ttl))
}

// writer is the background goroutine that flushes records to SQLite.
func (s *Store) writer() {
	defer s.wg.Done()

	stmt, err := s.db.Prepare(`INSERT INTO captured_requests
		(capture_id, received_at, completed_at, agent, provider, model, state,
		 tiers, redactions, latency_ms, upstream_status, session,
		 stage1_body, stage1_bytes, stage2_body, stage2_bytes,
		 stage3_body, stage3_bytes, stage4_body, stage4_bytes,
		 trunc1, trunc2, trunc3, trunc4)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		// Can't prepare — the store is broken; drop silently like audit.
		return
	}
	defer stmt.Close()

	for {
		select {
		case item := <-s.queue:
			if item.ack != nil {
				close(item.ack)
				continue
			}
			if _, err := stmt.Exec(insertArgs(item.rec)...); err != nil {
				continue // individual write failure — keep processing
			}
		case <-s.done:
			for {
				select {
				case item := <-s.queue:
					if item.ack != nil {
						close(item.ack)
						continue
					}
					stmt.Exec(insertArgs(item.rec)...)
				default:
					return
				}
			}
		}
	}
}

// flush blocks until every record enqueued before this call has been
// written or dropped, so Export/Rotate see a settled database —
// without it, records still in the async queue could be deleted by the
// rotate without ever appearing in the export (review round, deepseek).
// The bounded wait keeps a wedged writer from hanging the operator.
func (s *Store) flush() {
	ack := make(chan struct{})
	select {
	case s.queue <- storeItem{ack: ack}:
		// The ack wait is bounded as well: a writer wedged mid-exec
		// never closes the ack, and the old unbounded wait hung
		// Rotate forever despite the enqueue bound (review round 2,
		// dr-zoidberg). Records still queued at the timeout are safe
		// — Rotate's delete is bounded by the pre-export snapshot,
		// so they land after it and survive for the next rotation.
		select {
		case <-ack:
		case <-time.After(5 * time.Second):
		}
	case <-time.After(5 * time.Second):
		// writer wedged — the drop counter tells the story
	}
}

// insertArgs assembles the full INSERT argument list for a record.
func insertArgs(rec RequestRecord) []any {
	args := []any{
		rec.ID, rec.ReceivedAt, nullTime(rec.CompletedAt), rec.Agent, rec.Provider,
		rec.Model, rec.State,
		marshalCounts(rec.Tiers), marshalCounts(rec.Redactions), rec.LatencyMs,
		rec.UpstreamStatus, rec.Session,
	}
	return append(args, stageArgs(rec)...)
}

// nullTime maps a zero time to a SQL NULL argument.
func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// stageArgs flattens the four stages (and truncation flags) into the
// eight stage columns plus four flags, NULL bodies for absent stages.
func stageArgs(rec RequestRecord) []any {
	args := make([]any, 0, 12)
	trunc := [4]bool(rec.Truncated)
	for i := 0; i < NumStages; i++ {
		if rec.Stages == nil {
			args = append(args, nil, nil)
			continue
		}
		st := rec.Stages[i]
		var body any
		if st.Body != "" {
			body = st.Body
		}
		var bytes any
		if st.Bytes > 0 {
			bytes = st.Bytes
		}
		args = append(args, body, bytes)
	}
	args = append(args, b2i(trunc[0]), b2i(trunc[1]), b2i(trunc[2]), b2i(trunc[3]))
	return args
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func i2b(i int) bool { return i != 0 }

// marshalCounts encodes a count map as JSON, empty for nil/empty maps.
func marshalCounts(m map[string]int) string {
	if len(m) == 0 {
		return ""
	}
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return string(b)
}

// unmarshalCounts decodes a count map, nil for empty/NULL values.
func unmarshalCounts(s string) map[string]int {
	if s == "" {
		return nil
	}
	var m map[string]int
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// Close shuts down the writer and flushes remaining records.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	close(s.done)
	s.wg.Wait()
	return s.db.Close()
}

// Query returns records matching the filter, newest first (audit.Log's
// contract): agent empty means all, zero since means no time filter,
// limit <= 0 means 100 and is capped at 10000. A nil store returns nil.
func (s *Store) Query(agent string, since time.Time, limit int) ([]RequestRecord, error) {
	if s == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 10000 {
		limit = 10000
	}

	q := `SELECT capture_id AS id, received_at, completed_at, agent, provider, model, state,
		tiers, redactions, latency_ms, upstream_status, session,
		stage1_body, stage1_bytes, stage2_body, stage2_bytes,
		stage3_body, stage3_bytes, stage4_body, stage4_bytes,
		trunc1, trunc2, trunc3, trunc4
		FROM captured_requests`
	args := []any{}
	where := []string{}

	if agent != "" {
		where = append(where, "agent = ?")
		args = append(args, agent)
	}
	if !since.IsZero() {
		where = append(where, "received_at >= ?")
		args = append(args, since)
	}
	// TTL is a read-time contract too, not just a purge schedule: an
	// expired capture must not be served between purges (review round
	// 2, dr-zoidberg).
	where = append(where, "received_at >= ?")
	args = append(args, time.Now().Add(-s.ttl))
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY received_at DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("querying capture db: %w", err)
	}
	defer rows.Close()

	var recs []RequestRecord
	for rows.Next() {
		var rec RequestRecord
		var completed, model, tiers, redactions, session sql.NullString
		var stageBody [NumStages]sql.NullString
		var stageBytes [NumStages]sql.NullInt64
		var trunc [NumStages]int

		err := rows.Scan(
			&rec.ID, &rec.ReceivedAt, &completed, &rec.Agent, &rec.Provider, &model,
			&rec.State, &tiers, &redactions, &rec.LatencyMs, &rec.UpstreamStatus, &session,
			&stageBody[0], &stageBytes[0], &stageBody[1], &stageBytes[1],
			&stageBody[2], &stageBytes[2], &stageBody[3], &stageBytes[3],
			&trunc[0], &trunc[1], &trunc[2], &trunc[3],
		)
		if err != nil {
			continue
		}
		rec.CompletedAt = parseTime(completed.String)
		rec.Model = model.String
		rec.Session = session.String
		rec.Tiers = unmarshalCounts(tiers.String)
		rec.Redactions = unmarshalCounts(redactions.String)

		var haveStage bool
		stages := [4]StageData{}
		for i := 0; i < NumStages; i++ {
			stages[i].Body = stageBody[i].String
			stages[i].Bytes = int(stageBytes[i].Int64)
			if stageBody[i].Valid || stageBytes[i].Valid {
				haveStage = true
				rec.Truncated[i] = i2b(trunc[i])
			}
		}
		if haveStage {
			rec.Stages = &stages
		}

		recs = append(recs, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("scanning capture db: %w", err)
	}
	return recs, nil
}

// parseTime tolerates a zero/empty completed_at.
func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02T15:04:05.999999999"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// Export writes all matching records (optionally since a given time) to a
// JSON file, uncapped. Returns the number of records exported.
func (s *Store) Export(path string, since time.Time) (int, error) {
	if s == nil {
		return 0, fmt.Errorf("capture store is not open")
	}
	recs, err := s.queryAll("", since)
	if err != nil {
		return 0, fmt.Errorf("querying for export: %w", err)
	}

	// 0600 like the database itself: exports carry captured payloads.
	// The explicit Chmod also tightens a PRE-EXISTING file — OpenFile
	// only applies the mode at create (review round 2, dr-zoidberg).
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, fmt.Errorf("creating export file: %w", err)
	}
	_ = os.Chmod(path, 0o600)
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(recs); err != nil {
		return 0, fmt.Errorf("encoding export: %w", err)
	}
	return len(recs), nil
}

// Rotate exports matching records to the given path, then deletes
// exactly those records from the database — mirroring audit.Rotate's
// contract: same filter, bounded by now, so records written between the
// export and the delete survive. Returns the number rotated out.
func (s *Store) Rotate(exportPath string, since time.Time) (int, error) {
	if s == nil {
		return 0, fmt.Errorf("capture store is not open")
	}
	// Settle the async writer first: records still queued must not land
	// between Export and DELETE (review round, deepseek).
	s.flush()
	// Bound the delete by a snapshot taken BEFORE the export: a record
	// committed while the export runs is inside a `<= now` delete but
	// outside the export — it would vanish unexported (review round 2,
	// dr-zoidberg). `< bound` keeps exactly the exported set.
	bound := time.Now()
	count, err := s.Export(exportPath, since)
	if err != nil {
		return 0, err
	}

	if _, err := s.db.Exec("DELETE FROM captured_requests WHERE received_at >= ? AND received_at < ?", since, bound); err != nil {
		return count, fmt.Errorf("deleting rotated captures: %w", err)
	}
	return count, nil
}

// queryAll is Query without the display limit cap.
func (s *Store) queryAll(agent string, since time.Time) ([]RequestRecord, error) {
	if s == nil {
		return nil, nil
	}
	q := `SELECT capture_id AS id, received_at, completed_at, agent, provider, model, state,
		tiers, redactions, latency_ms, upstream_status, session,
		stage1_body, stage1_bytes, stage2_body, stage2_bytes,
		stage3_body, stage3_bytes, stage4_body, stage4_bytes,
		trunc1, trunc2, trunc3, trunc4
		FROM captured_requests`
	args := []any{}
	where := []string{}

	if agent != "" {
		where = append(where, "agent = ?")
		args = append(args, agent)
	}
	if !since.IsZero() {
		where = append(where, "received_at >= ?")
		args = append(args, since)
	}
	// Same TTL read bound as Query: exports never contain rows the
	// dashboard would refuse to show.
	where = append(where, "received_at >= ?")
	args = append(args, time.Now().Add(-s.ttl))
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY received_at DESC, id DESC"

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("querying capture db: %w", err)
	}
	defer rows.Close()

	var recs []RequestRecord
	for rows.Next() {
		var rec RequestRecord
		var completed, model, tiers, redactions, session sql.NullString
		var stageBody [NumStages]sql.NullString
		var stageBytes [NumStages]sql.NullInt64
		var trunc [NumStages]int

		err := rows.Scan(
			&rec.ID, &rec.ReceivedAt, &completed, &rec.Agent, &rec.Provider, &model,
			&rec.State, &tiers, &redactions, &rec.LatencyMs, &rec.UpstreamStatus, &session,
			&stageBody[0], &stageBytes[0], &stageBody[1], &stageBytes[1],
			&stageBody[2], &stageBytes[2], &stageBody[3], &stageBytes[3],
			&trunc[0], &trunc[1], &trunc[2], &trunc[3],
		)
		if err != nil {
			continue
		}
		rec.CompletedAt = parseTime(completed.String)
		rec.Model = model.String
		rec.Session = session.String
		rec.Tiers = unmarshalCounts(tiers.String)
		rec.Redactions = unmarshalCounts(redactions.String)

		var haveStage bool
		stages := [4]StageData{}
		for i := 0; i < NumStages; i++ {
			stages[i].Body = stageBody[i].String
			stages[i].Bytes = int(stageBytes[i].Int64)
			if stageBody[i].Valid || stageBytes[i].Valid {
				haveStage = true
				rec.Truncated[i] = i2b(trunc[i])
			}
		}
		if haveStage {
			rec.Stages = &stages
		}

		recs = append(recs, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("scanning capture db: %w", err)
	}
	return recs, nil
}
