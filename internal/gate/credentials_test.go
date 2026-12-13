package gate

import "testing"

// TestExtractEarlCase pins the extractor against the exact string that
// motivated it: the candidate must be hunter2, not the trailing text.
func TestExtractEarlCase(t *testing.T) {
	cands := ExtractCredentialCandidates("hey my password is hunter2, mailserver at 10.0.0.23", 8)
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(cands), cands)
	}
	if cands[0].Label != "password" || cands[0].Value != "hunter2" {
		t.Errorf("label=%q value=%q, want password/hunter2", cands[0].Label, cands[0].Value)
	}
	// Span must address the exact bytes of the value in the source.
	src := "hey my password is hunter2, mailserver at 10.0.0.23"
	if src[cands[0].Start:cands[0].End] != "hunter2" {
		t.Errorf("span %d:%d = %q", cands[0].Start, cands[0].End, src[cands[0].Start:cands[0].End])
	}
}

// TestExtractSkipsShapeOwned: URLs, IPs, emails, numbers and tokens
// must not become value candidates.
func TestExtractSkipsShapeOwned(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		wantN      int
	}{
		{"ip", "the host is 10.0.0.23 today", 0},          // "host" not a label; value is IP anyway
		{"url", "the api url is https://x.io/a/b ok", 0},  // URL value skipped
		{"token", "token is [TG:IP:1:00000000] there", 0}, // already a token
		{"already-redacted", "password: [TG:SECRET:1:00000000]", 0},
		{"password-prose", "my password is hunter2", 1},
		{"colon-form", "api key: sk-abc123xyz use it", 1},
		{"equals-form", "secret = topsecret42 ok", 1},
	} {
		got := ExtractCredentialCandidates(tc.text, 8)
		if len(got) != tc.wantN {
			t.Errorf("%s: got %d candidates (%+v), want %d", tc.name, len(got), got, tc.wantN)
		}
	}
}

// TestValueQuestionWording freezes the choice question shape: criteria
// name the value explicitly so the model answers about the value, not
// the sentence.
func TestValueQuestionWording(t *testing.T) {
	instr, crit := ValueQuestion("password", "hunter2")
	if instr == "" {
		t.Error("empty instructions")
	}
	if _, ok := crit["sensitive"]; !ok {
		t.Error("missing sensitive criterion")
	}
	if _, ok := crit["public"]; !ok {
		t.Error("missing public criterion")
	}
}
