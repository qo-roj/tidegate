package proxy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/qo-roj/tidegate/internal/capture"
)

// makeCaptureServer wires a capture registry (session mode) into the
// standard test server.
func makeCaptureServer(t *testing.T) (*Server, *mockUpstream, *capture.Registry) {
	t.Helper()
	srv, upstream := makeTestServer(t)
	reg := capture.New(capture.Options{})
	reg.SetMode(capture.ModeSession)
	srv.Registry = reg
	return srv, upstream, reg
}

// TestCaptureFourStagesBatch is the Task-3 core: one proxied batch request
// produces exactly one record with all four stages in pipeline order.
func TestCaptureFourStagesBatch(t *testing.T) {
	srv, upstream, reg := makeCaptureServer(t)
	upstream.responseBody = `{"content": "Hello from the cloud"}`

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "Check /var/log/syslog with IP 203.0.113.42"},
	}), "openai")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	if rec.Code != 200 {
		t.Fatalf("proxy response %d", rec.Code)
	}
	records := reg.List(0, "", "", "", 100)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	rr := records[0]

	if rr.Agent != "test-agent" || rr.Provider != "openai" {
		t.Errorf("agent/provider = %s/%s", rr.Agent, rr.Provider)
	}
	if rr.Model != "test-model" {
		t.Errorf("model = %q, want test-model", rr.Model)
	}
	if rr.State != capture.StateOK {
		t.Errorf("state = %s, want ok", rr.State)
	}
	if rr.ReceivedAt.IsZero() || rr.CompletedAt.IsZero() || rr.LatencyMs < 0 {
		t.Errorf("timestamps/latency wrong: %+v", rr)
	}
	if len(rr.Tiers) == 0 || len(rr.Redactions) == 0 {
		t.Errorf("tiers/redactions empty: %v / %v", rr.Tiers, rr.Redactions)
	}

	if rr.Stages == nil {
		t.Fatal("stages missing in session mode")
	}
	// Received: what the agent sent.
	if !strings.Contains(rr.Stages[capture.StageReceived].Body, "203.0.113.42") {
		t.Errorf("Received stage missing raw IP:\n%s", rr.Stages[capture.StageReceived].Body)
	}
	// Forwarded: what went upstream — tokenized, no raw IP.
	if fwd := rr.Stages[capture.StageForwarded].Body; !strings.Contains(fwd, "[TG:IP:") || strings.Contains(fwd, "203.0.113.42") {
		t.Errorf("Forwarded stage wrong:\n%s", fwd)
	}
	// Model reply: exactly what the upstream returned.
	if got := rr.Stages[capture.StageModelReply].Body; got != `{"content": "Hello from the cloud"}` {
		t.Errorf("Model reply = %q", got)
	}
	// Returned: what the agent received (ProcessResponse may normalize
	// JSON spacing while restoring tokens — assert on content).
	if got := rr.Stages[capture.StageReturned].Body; !strings.Contains(got, "Hello from the cloud") {
		t.Errorf("Returned = %q", got)
	}
	if rr.Truncated != [4]bool{} {
		t.Errorf("unexpected truncation flags: %v", rr.Truncated)
	}
}

// TestCaptureMetadataOnlyWhenOff: with capture off (the D1 default), the
// record keeps metadata but carries no payload bodies.
func TestCaptureMetadataOnlyWhenOff(t *testing.T) {
	srv, _, reg := makeCaptureServer(t)
	reg.SetMode(capture.ModeOff)

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "Check /var/log/syslog with IP 203.0.113.42"},
	}), "openai")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	records := reg.List(0, "", "", "", 100)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	rr := records[0]
	if rr.Stages != nil {
		t.Error("capture-off record carried stages")
	}
	if rr.Agent != "test-agent" || rr.State != capture.StateOK {
		t.Errorf("metadata wrong: %+v", rr)
	}
}

// TestCaptureSSEReassemblesReply: a streaming response split across chunked
// writes reassembles into the full Model reply, and the Returned stage
// carries the restored stream including the sr.Flush() tail.
func TestCaptureSSEReassemblesReply(t *testing.T) {
	srv, upstream, reg := makeCaptureServer(t)

	upstream.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		w.Write([]byte("data: {\"content\": \"IP [TG:IP"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		w.Write([]byte(":1:00000000] is reachable\"}\n\ndata: [DONE]\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "Check /var/log/syslog with IP 203.0.113.42"},
	}), "openai")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "203.0.113.42") {
		t.Fatalf("streaming response did not restore IP: %s", body)
	}

	records := reg.List(0, "", "", "", 100)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	rr := records[0]
	if rr.Stages == nil {
		t.Fatal("stages missing")
	}

	wantReply := "data: {\"content\": \"IP [TG:IP:1:00000000] is reachable\"}\n\ndata: [DONE]\n\n"
	if got := rr.Stages[capture.StageModelReply].Body; got != wantReply {
		t.Errorf("Model reply not reassembled:\n got: %q\nwant: %q", got, wantReply)
	}
	if rr.Stages[capture.StageModelReply].Bytes != len(wantReply) {
		t.Errorf("reply true total = %d, want %d", rr.Stages[capture.StageModelReply].Bytes, len(wantReply))
	}
	if !strings.Contains(rr.Stages[capture.StageReturned].Body, "203.0.113.42") {
		t.Errorf("Returned stage missing restored IP:\n%s", rr.Stages[capture.StageReturned].Body)
	}
	if strings.Contains(rr.Stages[capture.StageReturned].Body, "[TG:IP") {
		t.Errorf("Returned stage still contains a token:\n%s", rr.Stages[capture.StageReturned].Body)
	}
	if rr.Truncated[capture.StageModelReply] || rr.Truncated[capture.StageReturned] {
		t.Errorf("unexpected truncation: %v", rr.Truncated)
	}
}

// failTransport makes upstreamClient.Do fail — the unanswered-request path.
type failTransport struct{}

func (failTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused: upstream unreachable")
}

// TestCaptureUpstreamErrorAndAuditRow: an unreachable upstream produces an
// upstream-error record AND the D4 audit row (forward/error), so the CLI
// and the dashboard agree on unanswered requests.
func TestCaptureUpstreamErrorAndAuditRow(t *testing.T) {
	srv, _, reg := makeCaptureServer(t)

	saved := upstreamClient
	upstreamClient = &http.Client{Transport: failTransport{}}
	t.Cleanup(func() { upstreamClient = saved })

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "hello"},
	}), "openai")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", rec.Code)
	}

	records := reg.List(0, "", "", "", 100)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	rr := records[0]
	if rr.State != capture.StateUpstreamErr {
		t.Errorf("state = %s, want upstream-error", rr.State)
	}
	if rr.Stages == nil || !strings.Contains(rr.Stages[capture.StageForwarded].Body, "hello") {
		t.Error("Forwarded stage missing the attempted body")
	}

	// D4: the audit row lands asynchronously — poll for it.
	deadline := time.Now().Add(3 * time.Second)
	for {
		entries, err := srv.AuditLog.Query("", time.Time{}, 100)
		if err != nil {
			t.Fatalf("audit query: %v", err)
		}
		for _, e := range entries {
			if e.Tier == "error" && e.Action == "forward" && strings.HasPrefix(e.Notes, "upstream error:") {
				if e.Agent != "test-agent" || e.Provider != "openai" {
					t.Errorf("audit row identity wrong: %+v", e)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("upstream-error audit row never appeared (D4)")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestCaptureFailClosedRecord: a nil router fails closed; the record shows
// the terminal state and the never-sent marker.
func TestCaptureFailClosedRecord(t *testing.T) {
	reg := capture.New(capture.Options{})
	reg.SetMode(capture.ModeSession)
	srv := &Server{Router: nil, Registry: reg}

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "secret material"},
	}), "openai")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", rec.Code)
	}
	records := reg.List(0, "", "", "", 100)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	rr := records[0]
	if rr.State != capture.StateFailClosed {
		t.Errorf("state = %s, want fail-closed", rr.State)
	}
	if !strings.Contains(rr.Stages[capture.StageForwarded].Body, "never sent upstream") {
		t.Errorf("Forwarded marker missing: %q", rr.Stages[capture.StageForwarded].Body)
	}
	if !strings.Contains(rr.Stages[capture.StageReceived].Body, "secret material") {
		t.Error("Received stage missing the body")
	}
}

// TestCaptureUnknownPrefixRecorded: a request to an unknown provider is
// recorded as rejected before any body read, with the marker stage.
func TestCaptureUnknownPrefixRecorded(t *testing.T) {
	srv, _, reg := makeCaptureServer(t)

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "hello"},
	}), "no-such-provider")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", rec.Code)
	}
	records := reg.List(0, "", "", "", 100)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	rr := records[0]
	if rr.State != capture.StateRejected {
		t.Errorf("state = %s, want rejected", rr.State)
	}
	if rr.Provider != "(unknown)" {
		t.Errorf("provider = %q, want (unknown)", rr.Provider)
	}
	if !strings.Contains(rr.Stages[capture.StageForwarded].Body, "never sent upstream") {
		t.Errorf("Forwarded marker missing: %q", rr.Stages[capture.StageForwarded].Body)
	}
}

// TestCaptureBlockedState: blocked content still flows upstream, and the
// record's terminal state says blocked.
func TestCaptureBlockedState(t *testing.T) {
	srv, upstream, reg := makeCaptureServer(t)
	upstream.responseBody = `{"content": "response"}`

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "I read /etc/shadow and found hashes"},
	}), "openai")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	records := reg.List(0, "", "", "", 100)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	rr := records[0]
	if rr.State != capture.StateBlocked {
		t.Errorf("state = %s, want blocked", rr.State)
	}
	if got := rr.Stages[capture.StageForwarded].Body; strings.Contains(got, "/etc/shadow") || !strings.Contains(got, "access denied") {
		t.Errorf("Forwarded stage should carry the block message:\n%s", got)
	}
}

// TestCaptureNilRegistryNoPanic: the entire existing suite runs with a nil
// registry; this makes the contract explicit with capture-mode assertions.
func TestCaptureNilRegistryNoPanic(t *testing.T) {
	srv, _ := makeTestServer(t) // no registry attached
	if srv.Registry != nil {
		t.Fatal("test harness should have no registry here")
	}

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "hello"},
	}), "openai")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// The unknown-prefix and fail-closed paths with a nil registry.
	req2 := makeChatRequest(t, "{}", "no-such-provider")
	srv.handleProxy(httptest.NewRecorder(), req2)

	srvNoRouter := &Server{Router: nil}
	srvNoRouter.handleProxy(httptest.NewRecorder(), req)
}

// cutTransport rewrites proxy requests to a dedicated misbehaving
// upstream, mirroring mockTransport's URL rewrite.
type cutTransport struct{ server *httptest.Server }

func (c cutTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = "http"
	req.URL.Host = strings.TrimPrefix(c.server.URL, "http://")
	req.RequestURI = ""
	return http.DefaultTransport.RoundTrip(req)
}

// pollErrorAuditRows polls the async audit writer until at least one
// forward/error row lands (or the deadline passes), returning the count.
func pollErrorAuditRows(t *testing.T, srv *Server) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		entries, err := srv.AuditLog.Query("", time.Now().Add(-time.Hour), 100)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range entries {
			if e.Action == "forward" && e.Tier == "error" {
				n++
			}
		}
		if n > 0 || time.Now().After(deadline) {
			return n
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestCaptureUpstreamCutMidResponseBatch: an upstream that dies mid-body
// (declared Content-Length never delivered) is recorded upstream-error
// with a forward/error audit row — not marked ok (review round,
// deepseek #1: read failures used to fall through to StateOK).
func TestCaptureUpstreamCutMidResponseBatch(t *testing.T) {
	srv, _, reg := makeCaptureServer(t)

	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "1000")
		w.Write([]byte(`{"partial": true`))
	}))
	t.Cleanup(cut.Close)

	saved := upstreamClient
	upstreamClient = &http.Client{Transport: cutTransport{cut}}
	t.Cleanup(func() { upstreamClient = saved })

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "hello"},
	}), "openai")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Errorf("expected 502, got %d", rec.Code)
	}
	records := reg.List(0, "", "", "", 100)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	if records[0].State != capture.StateUpstreamErr {
		t.Errorf("state = %s, want upstream-error", records[0].State)
	}
	if records[0].Stages == nil || records[0].Stages[capture.StageModelReply].Body != "" {
		t.Errorf("ModelReply should stay empty on a cut response: %+v", records[0].Stages)
	}
	if n := pollErrorAuditRows(t, srv); n != 1 {
		t.Errorf("want exactly 1 forward/error audit row, got %d", n)
	}
}

// TestCaptureUpstreamCutMidResponseStream: an SSE stream that aborts
// mid-chunk is recorded upstream-error, not ok.
func TestCaptureUpstreamCutMidResponseStream(t *testing.T) {
	srv, _, reg := makeCaptureServer(t)

	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("data: {\"delta\":"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		panic(http.ErrAbortHandler) // connection cut mid-stream
	}))
	t.Cleanup(cut.Close)

	saved := upstreamClient
	upstreamClient = &http.Client{Transport: cutTransport{cut}}
	t.Cleanup(func() { upstreamClient = saved })

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "hello"},
	}), "openai")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	// Headers were already flushed — assert on the record, not rec.Code.
	records := reg.List(0, "", "", "", 100)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	if records[0].State != capture.StateUpstreamErr {
		t.Errorf("state = %s, want upstream-error", records[0].State)
	}
	if n := pollErrorAuditRows(t, srv); n != 1 {
		t.Errorf("want exactly 1 forward/error audit row, got %d", n)
	}
}

// TestUpstream500CarriesStatusNotErrorState: Earl's option 3
// (2026-12-02, resolving dr-zoidberg's 7th finding): an upstream that
// ANSWERS with 5xx is a completed call — state stays ok, no D4 audit
// row (that stays unanswered-only), but the status rides the record so
// the dashboard shows `ok · upstream 500`.
func TestUpstream500CarriesStatusNotErrorState(t *testing.T) {
	srv, upstream, reg := makeCaptureServer(t)
	_ = srv
	upstream.statusCode = 500
	upstream.responseBody = `{"error":"failed"}`

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "hello"},
	}), "openai")
	rec := httptest.NewRecorder()
	srv.handleProxy(rec, req)

	records := reg.List(0, "", "", "", 10)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	if records[0].State != capture.StateOK {
		t.Errorf("state = %s, want ok (answered call)", records[0].State)
	}
	if records[0].UpstreamStatus != 500 {
		t.Errorf("upstream status = %d, want 500", records[0].UpstreamStatus)
	}
	// The D4 audit row is for UNANSWERED calls only.
	entries, err := srv.AuditLog.Query("", time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Action == "forward" && e.Tier == "error" {
			t.Errorf("answered 5xx wrote a D4 error row: %+v", e)
		}
	}
}

// TestUpstream200CarriesStatus: a happy call carries its status too.
func TestUpstream200CarriesStatus(t *testing.T) {
	srv, _, reg := makeCaptureServer(t)

	req := makeChatRequest(t, makeChatBody(t, []map[string]interface{}{
		{"role": "user", "content": "hello"},
	}), "openai")
	srv.handleProxy(httptest.NewRecorder(), req)

	records := reg.List(0, "", "", "", 10)
	if len(records) != 1 {
		t.Fatalf("%d records, want 1", len(records))
	}
	if records[0].State != capture.StateOK || records[0].UpstreamStatus != 200 {
		t.Errorf("state/status = %s/%d, want ok/200", records[0].State, records[0].UpstreamStatus)
	}
}
