package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/qo-roj/tidegate/internal/capture"
)

// TestAuditRotateCapture: the documented --rotate-capture knob
// (docs/dashboard.md) exports the --since window out of capture.db and
// deletes exactly that window — audit's own --rotate never touches
// capture.db (review round 2, dr-zoidberg: the flag was documented but
// never registered, leaving Rotate/Export without a production caller).
func TestAuditRotateCapture(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// Seed a real capture store: one row inside the rotate window, one
	// older row that must stay behind.
	now := time.Now()
	s, err := capture.OpenStore(filepath.Join(home, ".local", "share", "tidegate", "capture.db"), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.Record(capture.RequestRecord{ID: 1, ReceivedAt: now.Add(-2 * time.Hour), Agent: "older", Provider: "p", State: capture.StateOK})
	s.Record(capture.RequestRecord{ID: 2, ReceivedAt: now, Agent: "fresh", Provider: "p", State: capture.StateOK})
	// Close flushes the async writer before the CLI reopens the file.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	export := filepath.Join(t.TempDir(), "captures.json")
	cmdAudit([]string{"--rotate-capture", export, "--since", "1h"})

	b, err := os.ReadFile(export)
	if err != nil {
		t.Fatalf("export missing: %v", err)
	}
	var exported []capture.RequestRecord
	if err := json.Unmarshal(b, &exported); err != nil {
		t.Fatalf("decoding export: %v", err)
	}
	if len(exported) != 1 || exported[0].Agent != "fresh" {
		t.Fatalf("export = %+v, want exactly the fresh record", exported)
	}

	// The older row survives in capture.db.
	s2, err := capture.OpenStore(filepath.Join(home, ".local", "share", "tidegate", "capture.db"), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	recs, err := s2.Query("", time.Time{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Agent != "older" {
		t.Errorf("capture.db after rotate = %+v, want exactly the older record", recs)
	}
}
