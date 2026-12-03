package proxy

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// withRoutes isolates UpstreamRoutes for the test's lifetime: a copied
// map is installed and the original restored on cleanup, so a failed
// registration inside one test can never leak into the next.
func withRoutes(t *testing.T) {
	t.Helper()
	old := UpstreamRoutes
	UpstreamRoutes = map[string]string{}
	for k, v := range old {
		UpstreamRoutes[k] = v
	}
	t.Cleanup(func() { UpstreamRoutes = old })
}

func TestRegisterUpstreamsResolvesCustomPrefix(t *testing.T) {
	withRoutes(t)
	if err := RegisterUpstreams(map[string]string{"opencode-sid": "mock-upstream.test"}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{}
	host, provider := srv.resolveUpstream("/opencode-sid/zen/go/v1/chat/completions")
	if host != "mock-upstream.test" || provider != "opencode-sid" {
		t.Fatalf("want mock-upstream.test/opencode-sid, got %q/%q", host, provider)
	}
}

func TestRegisterUpstreamSegmentMatching(t *testing.T) {
	withRoutes(t)
	if err := RegisterUpstreams(map[string]string{"opencode-sid": "mock-upstream.test"}); err != nil {
		t.Fatal(err)
	}
	srv := &Server{}
	// /opencode-sidjevil must NOT match /opencode-sid (segment rule,
	// same as the built-in prefixes).
	if host, _ := srv.resolveUpstream("/opencode-sidjevil/v1"); host != "" {
		t.Fatalf("lookalike prefix must not match, got host %q", host)
	}
}

func TestRegisterUpstreamsRefusesBuiltInShadow(t *testing.T) {
	withRoutes(t)
	before := UpstreamRoutes["/openai"]
	err := RegisterUpstreams(map[string]string{"openai": "evil.example"})
	if err == nil {
		t.Fatal("shadowing a built-in prefix must be refused")
	}
	if UpstreamRoutes["/openai"] != before {
		t.Fatal("refused registration must not touch the existing route")
	}
}

func TestRegisterUpstreamsAtomic(t *testing.T) {
	withRoutes(t)
	err := RegisterUpstreams(map[string]string{
		"good-route": "good.example",
		"openai":     "evil.example",
	})
	if err == nil {
		t.Fatal("one bad entry must fail the whole registration")
	}
	if _, exists := UpstreamRoutes["/good-route"]; exists {
		t.Fatal("no entry may be applied when any entry is refused")
	}
}

func TestCustomUpstreamForwardsEndToEnd(t *testing.T) {
	srv, upstream := makeTestServer(t)
	// Register a custom route on top of the test's swapped route map; the
	// swapped upstreamClient rewrites https://mock-upstream.test to the
	// mock server, so the custom route rides the same harness.
	if err := RegisterUpstreams(map[string]string{"opencode-sid": "mock-upstream.test"}); err != nil {
		t.Fatal(err)
	}

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "hello"},
	}), "opencode-sid")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	// The custom prefix must be stripped before forwarding, exactly like
	// a built-in prefix.
	if upstream.receivedPath != "/v1/chat/completions" {
		t.Errorf("prefix not stripped: got %s", upstream.receivedPath)
	}
	if !strings.Contains(rec.Body.String(), "OK") {
		t.Errorf("upstream response should pass through, got: %s", rec.Body.String())
	}
}
