package redact

import "testing"

func TestFindTokensDistinctInOrder(t *testing.T) {
	got := FindTokens("a [TG:IP:1:00000000] b [TG:HOST:2:abcdef01] c [TG:IP:1:00000000] d [TG:EMAIL:3:00000000]")
	want := []string{"[TG:IP:1:00000000]", "[TG:HOST:2:abcdef01]", "[TG:EMAIL:3:00000000]"}
	if len(got) != len(want) {
		t.Fatalf("want %d distinct tokens, got %d: %v", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("token %d: want %q, got %q", i, want[i], got[i])
		}
	}
}

func TestFindTokensNone(t *testing.T) {
	if got := FindTokens("no tokens here, not even [TG:malformed]"); got != nil {
		t.Fatalf("want nil, got %v", got)
	}
}

func TestBlockMessageSpelling(t *testing.T) {
	// route writes this marker into forwarded bodies; the dashboard digest
	// recognizes it by the same constant — a silent change would break the
	// pairing, so freeze the exact spelling here.
	if BlockMessage != "[Tidegate: access denied — content blocked]" {
		t.Fatalf("block marker changed: %q", BlockMessage)
	}
}
