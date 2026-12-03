package capture

import (
	"testing"
	"time"
)

func TestSessionPersistsAcrossReopen(t *testing.T) {
	path := t.TempDir() + "/capture.db"
	s, err := OpenStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.Record(RequestRecord{ID: 7, Agent: "a", Provider: "p", State: StateOK,
		ReceivedAt: time.Now(), Session: "sess-1"})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// The reopened store must migrate the old schema in place and read
	// the session column back.
	s2, err := OpenStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s2.Close() })
	recs, err := s2.Query("", time.Time{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Session != "sess-1" {
		t.Fatalf("session roundtrip: got %+v", recs)
	}
}
