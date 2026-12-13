package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/qo-roj/tidegate/internal/audit"
	"github.com/qo-roj/tidegate/internal/capture"
	"github.com/qo-roj/tidegate/internal/config"
	"github.com/qo-roj/tidegate/internal/metrics"
	"github.com/qo-roj/tidegate/internal/textflow"
)

// makeTestDeps assembles a full Deps against isolated state.
func makeTestDeps(t *testing.T) (*Deps, *capture.Registry) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	cfg, err := config.Load(0, "")
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	auditLog, err := audit.New(t.TempDir() + "/audit.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auditLog.Close() })

	reg := capture.New(capture.Options{})
	reg.SetMode(capture.ModeSession)

	return &Deps{
		Registry:        reg,
		AuditLog:        auditLog,
		Metrics:         metrics.New(),
		Config:          cfg,
		Version:         "test",
		ConfigLoadedAt:  time.Now(),
		Port:            8842,
		CaptureMode:     "session",
		OllamaAvailable: func() bool { return false },
	}, reg
}

func makeMux(deps *Deps) *http.ServeMux {
	mux := http.NewServeMux()
	Mount(mux, deps)
	return mux
}

// localReq builds a request that passes the guard when served directly.
func localReq(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = "127.0.0.1:55123"
	req.Host = "127.0.0.1:8842"
	return req
}

func TestGuardRejectsNonLoopbackRemote(t *testing.T) {
	deps, _ := makeTestDeps(t)
	mux := makeMux(deps)

	for _, target := range []string{"/api/overview", "/ui/"} {
		req := httptest.NewRequest("GET", target, nil)
		req.RemoteAddr = "192.168.5.20:4444" // LAN client
		req.Host = "127.0.0.1:8842"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s from LAN RemoteAddr: %d, want 403", target, rec.Code)
		}
	}
}

func TestGuardRejectsNonLocalHost(t *testing.T) {
	deps, _ := makeTestDeps(t)
	mux := makeMux(deps)

	for _, host := range []string{"evil.example", "evil.example:8842", "192.168.5.9:8842"} {
		req := localReq("GET", "/api/overview", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host %q: %d, want 403 (DNS-rebinding guard)", host, rec.Code)
		}
	}

	for _, host := range []string{"localhost:8842", "127.0.0.1:8842", "[::1]:8842"} {
		req := localReq("GET", "/api/overview", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Host %q: %d, want 200", host, rec.Code)
		}
	}
}

func TestGuardRejectsNonJSONPost(t *testing.T) {
	deps, _ := makeTestDeps(t)
	mux := makeMux(deps)

	req := localReq("POST", "/api/redact", strings.NewReader("plain text"))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain POST: %d, want 415", rec.Code)
	}

	req = localReq("POST", "/api/redact", strings.NewReader(`{"text":"hi"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("json POST: %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}

func TestOverviewShape(t *testing.T) {
	deps, _ := makeTestDeps(t)
	ts := httptest.NewServer(makeMux(deps))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/overview")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type %q", ct)
	}
	var got map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("json: %v", err)
	}
	for _, key := range []string{
		"health", "version", "port", "capture_mode", "capture_stats",
		"stats", "config_loaded_at", "audit_1h", "audit_24h",
	} {
		if _, ok := got[key]; !ok {
			t.Errorf("overview missing %q: %v", key, got)
		}
	}
	if got["capture_mode"] != "session" {
		t.Errorf("capture_mode = %v", got["capture_mode"])
	}
}

func TestRequestsListInspectorAndXSS(t *testing.T) {
	deps, reg := makeTestDeps(t)
	mux := makeMux(deps)

	rec1 := capture.RequestRecord{
		Agent: "claude", Provider: "anthropic", Model: "opus",
		State: capture.StateOK, Tiers: map[string]int{"redacted": 1},
		ReceivedAt: time.Now(),
	}
	stages := [4]capture.StageData{}
	stages[capture.StageReceived] = capture.StageData{Body: "<script>alert(1)</script> payload"}
	rec1.Stages = &stages
	id := reg.Record(rec1)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, localReq("GET", "/api/requests", nil))
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	raw := rec.Body.String()
	if !strings.Contains(raw, `"captured":true`) {
		t.Errorf("list missing captured flag: %s", raw)
	}
	// Review round 2 (dr-zoidberg): the list view is metadata only —
	// stage bodies belong to the by-id inspector endpoint.
	if strings.Contains(raw, `"stages"`) {
		t.Errorf("list serializes stage bodies: %s", raw)
	}
	// XSS probe: encoding/json escapes the payload — the raw angle
	// bracket must never appear in the response bytes.
	if strings.Contains(raw, "<script>") {
		t.Errorf("raw script tag leaked into JSON: %s", raw)
	}

	// Inspector by ID.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, localReq("GET", "/api/requests/"+strconv.FormatInt(id, 10), nil))
	if rec.Code != 200 {
		t.Fatalf("by-id status %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `\u003cscript`) {
		t.Errorf("inspector response missing escaped stage: %s", rec.Body.String())
	}

	// Unknown ID.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, localReq("GET", "/api/requests/999999", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown id: %d, want 404", rec.Code)
	}
}

func TestRedactParityAndCanary(t *testing.T) {
	deps, _ := makeTestDeps(t)
	mux := makeMux(deps)

	fixture := "Contact bob@example.com from 192.168.1.100 or 2001:db8::1 regarding db1.internal.lan.\n"
	req := localReq("POST", "/api/redact", strings.NewReader(`{"text":`+jsonString(fixture)+`}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	var got redactResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("json: %v (%s)", err, rec.Body.String())
	}

	// Parity: byte-identical to the CLI path on the same config (D5's
	// drift gate, server side).
	direct, _, err := textflow.RunTextRedaction(deps.Config, fixture, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Redacted != direct {
		t.Errorf("pad drift\n pad:  %q\n cli:  %q", got.Redacted, direct)
	}

	// Canary fully tokenized.
	if strings.Contains(got.Redacted, "bob@example.com") || strings.Contains(got.Redacted, "192.168.1.100") {
		t.Errorf("canary leaked:\n%s", got.Redacted)
	}

	// Plain-language labels present.
	if len(got.Summary) == 0 {
		t.Fatalf("summary empty: %s", rec.Body.String())
	}
	for _, item := range got.Summary {
		if item.Label == "" || item.Label == item.Name+"X" {
			t.Errorf("label missing for %q", item.Name)
		}
	}

	// Oversize input: capped at 1 MiB.
	big := strings.Repeat("a", 1<<20)
	req = localReq("POST", "/api/redact", strings.NewReader(`{"text":"`+big+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize: %d, want 413", rec.Code)
	}
}

func TestCaptureToggleAndPersistRefused(t *testing.T) {
	deps, reg := makeTestDeps(t)
	mux := makeMux(deps)

	post := func(body string) *httptest.ResponseRecorder {
		req := localReq("POST", "/api/capture", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	if rec := post(`{"mode":"session"}`); rec.Code != 200 {
		t.Fatalf("session: %d %s", rec.Code, rec.Body.String())
	}
	if reg.Mode() != capture.ModeSession {
		t.Errorf("mode after session = %v", reg.Mode())
	}

	if rec := post(`{"mode":"off"}`); rec.Code != 200 {
		t.Fatalf("off: %d %s", rec.Code, rec.Body.String())
	}
	if reg.Mode() != capture.ModeOff {
		t.Errorf("mode after off = %v", reg.Mode())
	}

	rec := post(`{"mode":"persist"}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("persist: %d, want 400 (config+restart required)", rec.Code)
	}

	if rec := post(`{"mode":"nonsense"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("nonsense mode: %d, want 400", rec.Code)
	}
}

func TestNoCORSHeadersAnywhere(t *testing.T) {
	deps, _ := makeTestDeps(t)
	ts := httptest.NewServer(makeMux(deps))
	defer ts.Close()

	for _, path := range []string{"/ui/", "/api/overview", "/api/requests"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for k := range resp.Header {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				t.Errorf("%s: CORS header %q emitted — never allowed", path, k)
			}
		}
	}
}

func TestUIPlaceholderServes(t *testing.T) {
	deps, _ := makeTestDeps(t)
	ts := httptest.NewServer(makeMux(deps))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/ui/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("/ui/ status %d", resp.StatusCode)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "Tidegate") {
		t.Error("/ui/ served unexpected content")
	}

	// /ui redirects to /ui/.
	resp2, _ := http.Get(ts.URL + "/ui")
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || resp2.Request.URL.Path != "/ui/" {
		t.Errorf("/ui redirect chain ended at %s (%d)", resp2.Request.URL.Path, resp2.StatusCode)
	}
}

func TestAuditPassthrough(t *testing.T) {
	deps, _ := makeTestDeps(t)
	deps.AuditLog.Record(audit.Entry{
		Agent: "webtest-agent", Provider: "test", Action: "read",
		Target: "/x", Tier: "public",
	})
	mux := makeMux(deps)

	// The async writer may lag — poll until the passthrough sees it.
	deadline := time.Now().Add(3 * time.Second)
	for {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, localReq("GET", "/api/audit", nil))
		if rec.Code == 200 && strings.Contains(rec.Body.String(), "webtest-agent") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("audit row never appeared via /api/audit: %d %s", rec.Code, rec.Body.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestOverviewReportsRuntimeOffUnderPersist: with persist configured,
// the banner must still say off once the operator toggles capture off —
// "persist" is the composed report only while the registry captures
// (review round 2, dr-zoidberg).
func TestOverviewReportsRuntimeOffUnderPersist(t *testing.T) {
	deps, reg := makeTestDeps(t)
	deps.CaptureMode = "persist"
	mux := makeMux(deps)

	mode := func() string {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, localReq("GET", "/api/overview", nil))
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("json: %v (%s)", err, rec.Body.String())
		}
		m, _ := got["capture_mode"].(string)
		return m
	}

	if m := mode(); m != "persist" {
		t.Fatalf("while capturing: capture_mode = %q, want persist", m)
	}
	reg.SetMode(capture.ModeOff)
	if m := mode(); m != "off" {
		t.Errorf("after runtime off: capture_mode = %q, want off", m)
	}
}

// jsonString encodes s as a JSON string literal.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestRequestsListCarriesUpstreamStatus: an answered-5xx record keeps
// its ok state but the list JSON carries upstream_status for the UI's
// `ok · upstream 500` chip (option 3, 2026-12-02).
func TestRequestsListCarriesUpstreamStatus(t *testing.T) {
	deps, reg := makeTestDeps(t)
	mux := makeMux(deps)
	reg.Record(capture.RequestRecord{
		Agent: "a", Provider: "p", State: capture.StateOK,
		ReceivedAt: time.Now(), UpstreamStatus: 500,
	})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, localReq("GET", "/api/requests", nil))
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	raw := rec.Body.String()
	if !strings.Contains(raw, `"upstream_status":500`) {
		t.Errorf("list missing upstream_status: %s", raw)
	}
	if strings.Contains(raw, `"upstream_status":0`) {
		t.Errorf("zero status should marshal away (omitempty): %s", raw)
	}
}
