package route

// Local-LLM bounding regression tests (2026-12-14 incident): a 190-block
// request spent 71 minutes in serial per-block gate probes + summaries
// inside ProcessRequestSession. The bounds: one per-request budget,
// bounded concurrency, content-addressed caches. These tests pin all
// three against mock model servers.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qo-roj/tidegate/internal/gate"
	"github.com/qo-roj/tidegate/internal/ollama"
	"github.com/qo-roj/tidegate/internal/rules"
)

// blockBody builds an n-message request with per-message text.
func blockBody(n int, text func(i int) string) []byte {
	type msg struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	msgs := make([]msg, n)
	for i := range msgs {
		msgs[i] = msg{Role: "user", Content: text(i)}
	}
	body, _ := json.Marshal(map[string]any{"model": "gpt-4", "messages": msgs})
	return body
}

// slowGateServer answers /v1/systemone after delay with a fixed noul,
// counting probes.
func slowGateServer(delay time.Duration, noul float64, hits *int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			http.NotFound(w, r)
			return
		}
		time.Sleep(delay)
		atomic.AddInt32(hits, 1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"answers": map[string]any{"sensitive": map[string]any{"noul": noul}},
		})
	}))
}

// TestLocalBudgetBoundsProbeCost: 24 blocks × a 400 ms probe with a 1.2 s
// budget must return well under the serial 9.6 s, and every unprobed or
// timed-out block must fail OPEN (public), never blocked or rewritten.
func TestLocalBudgetBoundsProbeCost(t *testing.T) {
	var hits int32
	srv := slowGateServer(400*time.Millisecond, 0.01, &hits)
	defer srv.Close()

	r := newGateTestRouter(t)
	r = r.WithGate(gate.New(srv.URL, "tev1:4b", 0.35, 30*time.Second)).
		WithLocalBudget(1200 * time.Millisecond)

	start := time.Now()
	ctx, modified, _, err := r.ProcessRequestSession(
		blockBody(24, func(i int) string { return fmt.Sprintf("write poem %d about boats", i) }),
		"test", "openai", "")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 3*time.Second {
		t.Errorf("elapsed %v — budget not bounding (serial cost would be ~10 s)", elapsed)
	}
	if ctx.Tiers["public"] != 24 {
		t.Errorf("tiers = %v, want all 24 public (fail-open on budget exhaustion)", ctx.Tiers)
	}
	if !strings.Contains(string(modified), "write poem 0") {
		t.Error("public content was rewritten on a budget-starved probe")
	}
}

// TestProbesRunConcurrently: 12 blocks × 200 ms with pool width 4 must
// finish in about a quarter of the serial 2.4 s — and every block must
// actually be probed when the budget allows it.
func TestProbesRunConcurrently(t *testing.T) {
	var hits int32
	srv := slowGateServer(200*time.Millisecond, 0.01, &hits)
	defer srv.Close()

	r := newGateTestRouter(t)
	r = r.WithGate(gate.New(srv.URL, "tev1:4b", 0.35, 30*time.Second)).
		WithLocalBudget(30 * time.Second)

	start := time.Now()
	_, _, _, err := r.ProcessRequestSession(
		blockBody(12, func(i int) string { return fmt.Sprintf("boat poem %d", i) }),
		"test", "openai", "")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Errorf("elapsed %v — probes appear to be serial (12 × 200 ms = 2.4 s)", elapsed)
	}
	if int(hits) != 12 {
		t.Errorf("probed %d blocks, want 12 (budget allowed all)", hits)
	}
}

// TestProbeCacheServesRetry: the same request twice against the same
// long-lived router must probe only once — the incident's retry loop
// (client retried 5×) must never re-pay model latency.
func TestProbeCacheServesRetry(t *testing.T) {
	var hits int32
	srv := slowGateServer(100*time.Millisecond, 0.986, &hits) // would escalate
	defer srv.Close()

	r := newGateTestRouter(t)
	r = r.WithGate(gate.New(srv.URL, "tev1:4b", 0.35, 30*time.Second)).
		WithLocalBudget(30 * time.Second)

	body := blockBody(8, func(i int) string { return fmt.Sprintf("my password is hunter2 number %d", i) })
	ctx1, _, _, err := r.ProcessRequestSession(body, "test", "openai", "")
	if err != nil {
		t.Fatal(err)
	}
	afterFirst := atomic.LoadInt32(&hits)
	if afterFirst == 0 {
		t.Fatal("first run probed nothing")
	}
	if ctx1.Tiers["local-only"] != 8 {
		t.Errorf("run 1 tiers = %v, want 8 escalated local-only", ctx1.Tiers)
	}

	start := time.Now()
	ctx2, _, _, err := r.ProcessRequestSession(body, "test", "openai", "")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&hits); got != afterFirst {
		t.Errorf("retry re-probed: %d new model calls", got-afterFirst)
	}
	if elapsed > 300*time.Millisecond {
		t.Errorf("cached retry took %v — cache not serving", elapsed)
	}
	if ctx2.Tiers["local-only"] != 8 {
		t.Errorf("run 2 tiers = %v, want the same 8 escalations from cache", ctx2.Tiers)
	}
}

// TestOversizeBlockSkipsProbe: blocks past gateProbeMaxBytes never reach
// the model — CPU prefill would dominate, the probe would only time out —
// and skip is fail-open.
func TestOversizeBlockSkipsProbe(t *testing.T) {
	var hits int32
	srv := slowGateServer(0, 0.99, &hits) // would escalate if probed
	defer srv.Close()

	r := newGateTestRouter(t)
	r = r.WithGate(gate.New(srv.URL, "tev1:4b", 0.35, 30*time.Second)).
		WithLocalBudget(30 * time.Second)

	big := strings.Repeat("write me a poem about boats. ", 1200) // > 16 KiB
	ctx, modified, _, err := r.ProcessRequestSession(blockBody(1, func(int) string { return big }), "test", "openai", "")
	if err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Errorf("oversize block was probed %d times", hits)
	}
	if ctx.Tiers["public"] != 1 {
		t.Errorf("tiers = %v, want oversize block public (fail-open skip)", ctx.Tiers)
	}
	if !strings.Contains(string(modified), "write me a poem") {
		t.Error("oversize public block was rewritten")
	}
}

// mockOllamaServer serves /api/tags (availability) and a delayed
// /api/generate (summarization), counting generate calls.
func mockOllamaServer(delay time.Duration, hits *int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"models":[]}`)
		case "/api/generate":
			time.Sleep(delay)
			atomic.AddInt32(hits, 1)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"response":"scrubbed summary"}`)
		default:
			http.NotFound(w, r)
		}
	}))
}

// localOnlyRouter builds a router whose rules send /var/log paths to the
// local-only tier, with a mock Ollama.
func localOnlyRouter(t *testing.T, client *ollama.Client) *Router {
	t.Helper()
	cfg, err := rules.ParseConfigBytes([]byte("[local-only]\n/var/log/**\n"), "user")
	if err != nil {
		t.Fatal(err)
	}
	rs := rules.BuildRuleSet(cfg, "user")
	return New(rs, client, nil)
}

// TestSummarizeBudgetFailsClosed: 10 local-only blocks × 300 ms summarize
// with a 1 s budget must finish bounded; blocks the budget reached keep
// their summaries, the rest get the could-not-be-processed marker —
// never the raw content.
func TestSummarizeBudgetFailsClosed(t *testing.T) {
	var hits int32
	srv := mockOllamaServer(300*time.Millisecond, &hits)
	defer srv.Close()

	r := localOnlyRouter(t, ollama.New(srv.URL, "test-model")).WithLocalBudget(1 * time.Second)

	start := time.Now()
	_, modified, _, err := r.ProcessRequestSession(
		blockBody(10, func(i int) string { return fmt.Sprintf("Read /var/log/auth.log entry %d for the audit trail", i) }),
		"test", "openai", "")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 2500*time.Millisecond {
		t.Errorf("elapsed %v — summarize budget not bounding (serial cost 3 s)", elapsed)
	}
	out := string(modified)
	summaries := strings.Count(out, "[Ollama summary: scrubbed summary]")
	markers := strings.Count(out, "[Tidegate: local-only content could not be processed]")
	if summaries == 0 {
		t.Error("no summaries produced — budget starved phase B entirely")
	}
	if markers == 0 {
		t.Error("no fail-closed markers — budget exhaustion did not degrade to markers")
	}
	if summaries+markers != 10 {
		t.Errorf("got %d summaries + %d markers, want them to cover all 10 blocks", summaries, markers)
	}
	if strings.Contains(out, "/var/log/auth.log") {
		t.Error("local-only content leaked past the fail-closed path")
	}
}

// TestSummaryCacheServesRetry: identical local-only requests pay the
// model once; the retry is served from cache with identical output.
func TestSummaryCacheServesRetry(t *testing.T) {
	var hits int32
	srv := mockOllamaServer(50*time.Millisecond, &hits)
	defer srv.Close()

	r := localOnlyRouter(t, ollama.New(srv.URL, "test-model")).WithLocalBudget(30 * time.Second)
	body := blockBody(4, func(i int) string { return fmt.Sprintf("Read /var/log/auth.log entry %d", i) })

	_, m1, _, err := r.ProcessRequestSession(body, "test", "openai", "")
	if err != nil {
		t.Fatal(err)
	}
	afterFirst := atomic.LoadInt32(&hits)
	if afterFirst != 4 {
		t.Fatalf("run 1: %d generate calls, want 4", afterFirst)
	}

	start := time.Now()
	_, m2, _, err := r.ProcessRequestSession(body, "test", "openai", "")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&hits); got != afterFirst {
		t.Errorf("retry re-summarized: %d new generate calls", got-afterFirst)
	}
	if elapsed > 300*time.Millisecond {
		t.Errorf("cached retry took %v", elapsed)
	}
	if string(m1) != string(m2) {
		t.Error("cached run produced different output")
	}
}
