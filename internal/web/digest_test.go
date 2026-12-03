package web

import (
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/qo-roj/tidegate/internal/capture"
	"github.com/qo-roj/tidegate/internal/vault"
)

func TestBuildDigestResolvesTokensAndBlocks(t *testing.T) {
	v, err := vault.Open(t.TempDir()+"/vault.db", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	const session = "sess-digest"
	ipTok, err := v.Token(session, "IP", "192.0.2.44")
	if err != nil {
		t.Fatal(err)
	}

	rec := capture.RequestRecord{Session: session}
	stages := [4]capture.StageData{}
	stages[capture.StageReceived] = capture.StageData{Body: `{"messages":[{"role":"system","content":"You are Hermes"},{"role":"user","content":"ping 192.0.2.44"}]}`}
	// Key order deliberately differs from the received body: the engine
	// re-marshal reorders keys, and the pairing must survive it.
	stages[capture.StageForwarded] = capture.StageData{Body: `{"messages":[{"content":"[Tidegate: access denied — content blocked]","role":"system"},{"content":"ping ` + ipTok + `","role":"user"}]}`}
	stages[capture.StageModelReply] = capture.StageData{Body: `{"content":"the address ` + ipTok + ` looks internal"}`}
	stages[capture.StageReturned] = capture.StageData{Body: "{}"}
	rec.Stages = &stages

	d := buildDigest(&rec, v)
	var blocked, redacted, restored int
	for _, c := range d {
		switch c.Kind {
		case "blocked":
			blocked++
			if !strings.Contains(c.Before, "You are Hermes") || !strings.Contains(c.Before, "system") {
				t.Errorf("blocked preview should carry role + original start: %q", c.Before)
			}
		case "redacted":
			redacted++
			if c.Before != "192.0.2.44" || c.After != ipTok {
				t.Errorf("redacted pair: %+v", c)
			}
			if c.Category != "IP" {
				t.Errorf("category: %q", c.Category)
			}
		case "restored":
			restored++
			if c.Before != ipTok || c.After != "192.0.2.44" {
				t.Errorf("restored pair: %+v", c)
			}
		}
	}
	if blocked != 1 || redacted != 1 || restored != 1 {
		t.Fatalf("digest counts: blocked=%d redacted=%d restored=%d, digest=%+v", blocked, redacted, restored, d)
	}
}

func TestBuildDigestDegradedWithoutVault(t *testing.T) {
	// Old rows (no session, vault unavailable) still get the blocked
	// pairing — it needs only the two captured bodies.
	rec := capture.RequestRecord{}
	stages := [4]capture.StageData{}
	stages[capture.StageReceived] = capture.StageData{Body: `{"messages":[{"role":"system","content":"original persona"}]}`}
	stages[capture.StageForwarded] = capture.StageData{Body: `{"messages":[{"role":"system","content":"[Tidegate: access denied — content blocked]"}]}`}
	rec.Stages = &stages

	d := buildDigest(&rec, nil)
	if len(d) != 1 || d[0].Kind != "blocked" {
		t.Fatalf("want blocked-only digest, got %+v", d)
	}
}

func TestBuildDigestTruncatedReceivedStillPairsBlocks(t *testing.T) {
	// Real agent sessions exceed the 64 KiB stage cap: the Received view
	// is cut mid-JSON and unparseable. The blocked pairing must degrade
	// to the Forwarded side with an honest note instead of vanishing.
	rec := capture.RequestRecord{}
	stages := [4]capture.StageData{}
	stages[capture.StageReceived] = capture.StageData{Body: `{"messages":[{"role":"system","content":"You are Hermes… (cut mid-string at the`}
	stages[capture.StageForwarded] = capture.StageData{Body: `{"messages":[{"content":"[Tidegate: access denied — content blocked]","role":"system"}]}`}
	rec.Stages = &stages

	d := buildDigest(&rec, nil)
	if len(d) != 1 || d[0].Kind != "blocked" {
		t.Fatalf("want one degraded blocked entry, got %+v", d)
	}
	if !strings.Contains(d[0].Before, "system") || !strings.Contains(d[0].Before, "truncated") {
		t.Fatalf("degraded preview should name the role and the truncation: %q", d[0].Before)
	}
}

func TestBuildDigestTruncatedForwardedCountsMarkers(t *testing.T) {
	// The longest real sessions truncate the Forwarded view too. The
	// digest must still say WHAT happened, from a raw-text marker count.
	rec := capture.RequestRecord{}
	stages := [4]capture.StageData{}
	stages[capture.StageReceived] = capture.StageData{Body: `{"messages":[{"content":"huge session (cut mid-JSON at the 65536th byte and everything af`}
	stages[capture.StageForwarded] = capture.StageData{Body: `{"messages":[{"content":"[Tidegate: access denied — content blocked]","role":"system"},{"content":"more conversation, also cut mid-str`}
	rec.Stages = &stages

	d := buildDigest(&rec, nil)
	if len(d) != 1 || d[0].Kind != "blocked" {
		t.Fatalf("want one marker-count summary, got %+v", d)
	}
	if !strings.Contains(d[0].Before, "1 blocked") || !strings.Contains(d[0].Before, "truncated") {
		t.Fatalf("summary should count markers and name the truncation: %q", d[0].Before)
	}
}

func TestBuildDigestNilStages(t *testing.T) {
	if d := buildDigest(&capture.RequestRecord{}, nil); d != nil {
		t.Fatalf("want nil digest without stages, got %+v", d)
	}
}

func TestInspectorServesDigest(t *testing.T) {
	deps, reg := makeTestDeps(t)
	v, err := vault.Open(t.TempDir()+"/vault.db", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	deps.Vault = v

	const session = "sess-api"
	tok, err := v.Token(session, "HOST", "myhost.com")
	if err != nil {
		t.Fatal(err)
	}

	rec := capture.RequestRecord{Agent: "sid", Provider: "opencode-sid", State: capture.StateOK, Session: session, ReceivedAt: time.Now()}
	stages := [4]capture.StageData{}
	stages[capture.StageReceived] = capture.StageData{Body: `{"messages":[{"content":"log line from myhost.com"}]}`}
	stages[capture.StageForwarded] = capture.StageData{Body: `{"messages":[{"content":"log line from ` + tok + `"}]}`}
	rec.Stages = &stages
	id := reg.Record(rec)

	mux := makeMux(deps)
	httprec := httptest.NewRecorder()
	mux.ServeHTTP(httprec, localReq("GET", "/api/requests/"+strconv.FormatInt(id, 10), nil))
	if httprec.Code != 200 {
		t.Fatalf("status %d: %s", httprec.Code, httprec.Body.String())
	}
	body := httprec.Body.String()
	for _, want := range []string{`"digest"`, "myhost.com", tok, `"redacted"`} {
		if !strings.Contains(body, want) {
			t.Errorf("inspector response missing %q: %s", want, body)
		}
	}
}
