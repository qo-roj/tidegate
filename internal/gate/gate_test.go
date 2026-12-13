package gate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestProbeParsesNoul verifies the request shape and response parsing
// against a mock systemone endpoint.
func TestProbeParsesNoul(t *testing.T) {
	var gotBody systemoneRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			t.Errorf("path = %q, want /v1/systemone", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("bad request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"answers":{"sensitive":{"noul":0.812,"score":0.812}}}`))
	}))
	defer srv.Close()

	c := New(srv.URL, "tev1:4b", 0.35, 5*time.Second)
	p, err := c.Probe("state text")
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if p != 0.812 {
		t.Errorf("noul = %v, want 0.812", p)
	}
	if gotBody.Model != "tev1:4b" {
		t.Errorf("model = %q, want tev1:4b", gotBody.Model)
	}
	if gotBody.State != "state text" {
		t.Errorf("state = %q", gotBody.State)
	}
	q, ok := gotBody.Questions["sensitive"]
	if !ok {
		t.Fatal("no sensitive question sent")
	}
	if q.Type != "noul" {
		t.Errorf("question type = %q, want noul", q.Type)
	}
	if q.Criteria["true"] != NoulTrue || q.Criteria["false"] != NoulFalse {
		t.Error("criteria wording changed — threshold is invalid until re-matrixed")
	}
}

// TestShouldEscalateThreshold checks the threshold boundary on both
// sides.
func TestShouldEscalateThreshold(t *testing.T) {
	for _, tc := range []struct {
		noul      float64
		threshold float64
		want      bool
	}{
		{0.35, 0.35, true},   // at threshold escalates
		{0.34, 0.35, false},  // below passes
		{0.986, 0.35, true},  // matrix prose-secret value
		{0.014, 0.35, false}, // matrix innocuous value
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"answers":{"sensitive":{"noul":` +
				floatString(tc.noul) + `}}}`))
		}))
		c := New(srv.URL, "tev1:4b", tc.threshold, 5*time.Second)
		got, err := c.ShouldEscalate("x")
		if err != nil {
			t.Fatalf("ShouldEscalate: %v", err)
		}
		if got != tc.want {
			t.Errorf("noul=%v thr=%v: escalate=%v, want %v", tc.noul, tc.threshold, got, tc.want)
		}
		srv.Close()
	}
}

func floatString(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

// TestFailOpenOnTransportError: any transport failure must return
// (false, err) — the caller keeps the pattern-tier decision.
func TestFailOpenOnTransportError(t *testing.T) {
	c := New("http://127.0.0.1:1", "tev1:4b", 0.35, 500*time.Millisecond) // nothing listens
	esc, err := c.ShouldEscalate("x")
	if esc {
		t.Error("escalated on transport failure — must fail open")
	}
	if err == nil {
		t.Error("expected error on transport failure")
	}
}

// TestFailOpenOnHTTP500: an upstream 500 must not escalate.
func TestFailOpenOnHTTP500(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := New(srv.URL, "tev1:4b", 0.35, 5*time.Second)
	esc, err := c.ShouldEscalate("x")
	if esc {
		t.Error("escalated on 500 — must fail open")
	}
	if err == nil {
		t.Error("expected error on 500")
	}
}

// TestFailOpenOnMalformedResponse: garbage JSON must not escalate.
func TestFailOpenOnMalformedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"not":"the shape you expected"`))
	}))
	defer srv.Close()
	c := New(srv.URL, "tev1:4b", 0.35, 5*time.Second)
	esc, err := c.ShouldEscalate("x")
	if esc {
		t.Error("escalated on malformed response — must fail open")
	}
	if err == nil {
		t.Error("expected error on malformed response")
	}
}

// TestDefaultsFillIn: New() must apply defaults for zero values.
func TestDefaultsFillIn(t *testing.T) {
	c := New("", "", 0, 0)
	if c.URL != DefaultURL || c.Model != DefaultModel {
		t.Errorf("defaults not applied: url=%q model=%q", c.URL, c.Model)
	}
	if c.Threshold != DefaultThreshold {
		t.Errorf("threshold = %v, want %v", c.Threshold, DefaultThreshold)
	}
	if c.HTTP.Timeout != DefaultTimeout {
		t.Errorf("timeout = %v, want %v", c.HTTP.Timeout, DefaultTimeout)
	}
}

// TestTimeoutEnforced: a slow endpoint must hit the client timeout and
// fail open, not hang the request path.
func TestTimeoutEnforced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.Write([]byte(`{"answers":{"sensitive":{"noul":0.99}}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "tev1:4b", 0.35, 300*time.Millisecond)
	start := time.Now()
	esc, err := c.ShouldEscalate("x")
	if esc {
		t.Error("escalated despite timeout — must fail open")
	}
	if err == nil {
		t.Error("expected timeout error")
	}
	if time.Since(start) > time.Second {
		t.Errorf("timeout not enforced: took %v", time.Since(start))
	}
}
