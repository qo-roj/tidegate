package gate

import "testing"

// TestExtractEarlCase pins the extractor against the exact string that
// motivated it: hunter2, not the trailing prose.
func TestExtractEarlCase(t *testing.T) {
	src := "hey my password is hunter2, mailserver at 10.0.0.23"
	cands := ExtractCredentialCandidates(src, 8)
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(cands), cands)
	}
	c := cands[0]
	if c.Label != "password" || c.Value != "hunter2" || c.Category != "SECRET" {
		t.Errorf("label=%q value=%q category=%q, want password/hunter2/SECRET", c.Label, c.Value, c.Category)
	}
	if src[c.Start:c.End] != "hunter2" {
		t.Errorf("span %d:%d = %q", c.Start, c.End, src[c.Start:c.End])
	}
}

// TestExtractPIICase pins the multi-label PII string from testing:
// name (phrase), address (phrase), card (digits), dob (digits) — all
// on separate sentences of one line.
func TestExtractPIICase(t *testing.T) {
	src := "The name is Harry King. Address longroad 13. Credit card number 1234 1234 1234 1234 1234 12. Date of birth 11.11.1999."
	cands := ExtractCredentialCandidates(src, 8)
	got := map[string]string{}
	for _, c := range cands {
		got[c.Label] = c.Value
	}
	want := map[string]string{
		"name":               "Harry King",
		"address":            "longroad 13",
		"credit card number": "1234 1234 1234 1234 1234 12",
		"date of birth":      "11.11.1999",
	}
	for label, value := range want {
		if got[label] != value {
			t.Errorf("label %q: got value %q, want %q (all: %+v)", label, got[label], value, cands)
		}
	}
	if len(cands) != 4 {
		t.Errorf("want 4 candidates, got %d: %+v", len(cands), cands)
	}
}

// TestExtractSkipsShapeOwned: URLs, IPs, emails, numbers and tokens
// must not become value candidates; prose secrets must.
func TestExtractSkipsShapeOwned(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		wantN      int
	}{
		{"ip", "the host is 10.0.0.23 today", 0},          // "host" not a label; value is IP anyway
		{"token", "token is [TG:IP:1:00000000] there", 0}, // already a token
		{"already-redacted", "password: [TG:SECRET:1:00000000]", 0},
		{"password-prose", "my password is hunter2", 1},
		{"colon-form", "api key: sk-abc123xyz use it", 1},
		{"equals-form", "secret = topsecret42 ok", 1},
		// Permissive-by-design: junk label hits ("api url", "password
		// field", "login form") DO extract as candidates — the model
		// rejects them in the batched probe; extraction stays cheap.
		{"url", "the api url is https://x.io/a/b ok", 1},
	} {
		got := ExtractCredentialCandidates(tc.text, 8)
		if len(got) != tc.wantN {
			t.Errorf("%s: got %d candidates (%+v), want %d", tc.name, len(got), got, tc.wantN)
		}
	}
}

// TestExtractPermissiveJunk: code-prose sentences extract junk
// candidates ({password: field}, {login: form}) — pinned as CORRECT
// behavior: extraction is cheap and permissive, the model is the
// filter. The end-to-end control (model rejects them) is covered by
// the live probes and the pad behavior.
func TestExtractPermissiveJunk(t *testing.T) {
	cands := ExtractCredentialCandidates("the password field in the login form is named password_input in the HTML", 8)
	if len(cands) == 0 {
		t.Fatal("expected permissive junk candidates, got none")
	}
	vals := map[string]bool{}
	for _, c := range cands {
		vals[c.Value] = true
	}
	for _, junk := range []string{"field", "form", "input"} {
		if !vals[junk] {
			t.Errorf("expected junk candidate value %q", junk)
		}
	}
}

// TestExtractSkipsDedup: the same value must not extract twice.
func TestExtractSkipsDedup(t *testing.T) {
	cands := ExtractCredentialCandidates("my password is hunter2 and my secret is hunter2", 8)
	count := 0
	for _, c := range cands {
		if c.Value == "hunter2" {
			count++
		}
	}
	if count > 1 {
		t.Errorf("hunter2 extracted %d times", count)
	}
}

// TestValueQuestionWording freezes the question shape per category.
func TestValueQuestionWording(t *testing.T) {
	instr, crit := ValueQuestion(CredentialCandidate{Label: "password", Value: "hunter2", Category: "SECRET"})
	if instr == "" || crit["sensitive"] == nil || crit["public"] == nil {
		t.Error("secret question incomplete")
	}
	instr2, crit2 := ValueQuestion(CredentialCandidate{Label: "name", Value: "Harry King", Category: "PII"})
	if instr2 == "" || crit2["sensitive"] == nil || crit2["public"] == nil {
		t.Error("pii question incomplete")
	}
	if instr == instr2 {
		t.Error("secret and pii questions identical")
	}
}
