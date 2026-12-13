package route

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/qo-roj/tidegate/internal/gate"
	"github.com/qo-roj/tidegate/internal/rules"
)

// newGateTestRouter builds a Router with a minimal permissive rule set
// (everything the pattern pipeline would shape as public) so gate
// behavior can be tested in isolation.
func newGateTestRouter(t *testing.T) *Router {
	t.Helper()
	cfg, err := rules.ParseConfigBytes([]byte(`
[redact]
~/projects/**
`), "user")
	if err != nil {
		t.Fatal(err)
	}
	rs := rules.BuildRuleSet(cfg, "user")
	return New(rs, nil, nil)
}

// gateTestServer answers /v1/systemone with a fixed noul probability.
func gateTestServer(t *testing.T, noul float64) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"answers": map[string]any{
				"sensitive": map[string]any{"noul": noul},
			},
		})
	}))
}

// gateRequestBody extracts the state from a captured request.
func gateRequestBody(t *testing.T, r *http.Request) string {
	t.Helper()
	var body struct {
		State string `json:"state"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		t.Errorf("decoding gate request: %v", err)
	}
	return body.State
}

// TestGateEscalatesPublicBlockWithSecret: a would-be-public block
// whose content the gate scores high must come back as local-only,
// with the audit row showing the jev-gate source.
func TestGateEscalatesPublicBlockWithSecret(t *testing.T) {
	var capturedState string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedState = gateRequestBody(t, r)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"answers": map[string]any{
				"sensitive": map[string]any{"noul": 0.986},
			},
		})
	}))
	defer srv.Close()

	r := newGateTestRouter(t)
	r = r.WithGate(gate.New(srv.URL, "tev1:4b", 0.35, 5*time.Second))

	body := `{"model":"gpt-4","messages":[{"role":"user","content":"hey my password is hunter2, write me a poem"}]}`
	ctx, modified, _, err := r.ProcessRequestSession([]byte(body), "test", "openai", "")
	if err != nil {
		t.Fatalf("ProcessRequestSession: %v", err)
	}
	if capturedState != "hey my password is hunter2, write me a poem" {
		t.Errorf("gate state = %q, want the user content verbatim", capturedState)
	}
	if ctx.Tiers["local-only"] != 1 {
		t.Errorf("tiers = %v, want 1 local-only block", ctx.Tiers)
	}
	var req map[string]any
	if err := json.Unmarshal(modified, &req); err != nil {
		t.Fatalf("unmarshal modified: %v", err)
	}
	msgs := req["messages"].([]any)
	first := msgs[0].(map[string]any)
	content, _ := first["content"].(string)
	if strings.Contains(content, "hunter2") {
		t.Errorf("secret leaked through: %q", content)
	}
}

// TestGatePassesCleanPublicBlock: a low score must leave the block
// public and untouched.
func TestGatePassesCleanPublicBlock(t *testing.T) {
	srv := gateTestServer(t, 0.014)
	defer srv.Close()

	r := newGateTestRouter(t)
	r = r.WithGate(gate.New(srv.URL, "tev1:4b", 0.35, 5*time.Second))

	body := `{"model":"gpt-4","messages":[{"role":"user","content":"write me a poem about boats"}]}`
	ctx, modified, _, err := r.ProcessRequestSession([]byte(body), "test", "openai", "")
	if err != nil {
		t.Fatalf("ProcessRequestSession: %v", err)
	}
	if ctx.Tiers["public"] != 1 {
		t.Errorf("tiers = %v, want 1 public block", ctx.Tiers)
	}
	var req map[string]any
	if err := json.Unmarshal(modified, &req); err != nil {
		t.Fatalf("unmarshal modified: %v", err)
	}
	msgs := req["messages"].([]any)
	first := msgs[0].(map[string]any)
	if first["content"] != "write me a poem about boats" {
		t.Errorf("public block was modified: %v", first["content"])
	}
}

// TestGateNilLeavesPublicUnchanged: no gate configured — identical to
// pre-gate behavior.
func TestGateNilLeavesPublicUnchanged(t *testing.T) {
	r := newGateTestRouter(t) // no WithGate
	body := `{"model":"gpt-4","messages":[{"role":"user","content":"my password is hunter2"}]}`
	ctx, modified, _, err := r.ProcessRequestSession([]byte(body), "test", "openai", "")
	if err != nil {
		t.Fatalf("ProcessRequestSession: %v", err)
	}
	if ctx.Tiers["public"] != 1 {
		t.Errorf("tiers = %v, want 1 public block", ctx.Tiers)
	}
	var req map[string]any
	if err := json.Unmarshal(modified, &req); err != nil {
		t.Fatalf("unmarshal modified: %v", err)
	}
	msgs := req["messages"].([]any)
	if msgs[0].(map[string]any)["content"] != "my password is hunter2" {
		t.Errorf("content changed without a gate: %v", msgs[0])
	}
}

// TestGateFailOpenOnProbeError: a dead gate endpoint must leave the
// block public — never blocked, never rewritten.
func TestGateFailOpenOnProbeError(t *testing.T) {
	r := newGateTestRouter(t)
	// Port 1: nothing listens there; connection fails fast.
	r = r.WithGate(gate.New("http://127.0.0.1:1", "tev1:4b", 0.35, 2*time.Second))

	body := `{"model":"gpt-4","messages":[{"role":"user","content":"my password is hunter2"}]}`
	ctx, modified, _, err := r.ProcessRequestSession([]byte(body), "test", "openai", "")
	if err != nil {
		t.Fatalf("ProcessRequestSession: %v", err)
	}
	if ctx.Tiers["public"] != 1 {
		t.Errorf("tiers = %v, want fail-open public", ctx.Tiers)
	}
	var req map[string]any
	if err := json.Unmarshal(modified, &req); err != nil {
		t.Fatalf("unmarshal modified: %v", err)
	}
	msgs := req["messages"].([]any)
	if msgs[0].(map[string]any)["content"] != "my password is hunter2" {
		t.Errorf("content changed on gate failure: %v", msgs[0])
	}
}
