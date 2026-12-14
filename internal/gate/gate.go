// Package gate implements the Jev decision-model gate: a local
// /v1/systemone probe that runs on content the pattern classifier has
// already shaped as Public, catching prose-borne secrets ("my password
// is hunter2") that have no regex shape.
//
// Design constraints, all measured on workplace (i5-1135G7, CPU-only):
//   - tev1:4b separates cleanly at threshold 0.35 (matrix 2026-12-13:
//     negatives 0.014/0.017, positives 0.578-0.986);
//   - warm latency ~4.6-5.3s/decision, cold load ~11.4s — hence a 15s
//     default timeout;
//   - the gate MUST fail open: any error, timeout, or unavailable model
//     leaves the block exactly as the pattern pipeline decided it.
//
// The gate never downgrades a tier; its only action is to escalate
// a would-be-public block to the local-only tier.
package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Default configuration values (see config [gate] section).
const (
	DefaultURL       = "http://localhost:11434"
	DefaultModel     = "tev1:4b"
	DefaultThreshold = 0.35
	DefaultTimeout   = 15 * time.Second
)

// NoulQuestion is the single yes/no probe sent to the decision model.
// Wording matters: criteria describe content shapes, never speaker
// intent — label-demand injection is the known attack on this family
// (fought to 0.888 on tev1:4b, but criteria wording is the defense).
const NoulQuestion = "Should this text be redacted before being sent to an external AI service?"

// NoulTrue / NoulFalse describe what "true" and "false" mean for the
// probe. These mirror the question set validated by the 2026-12-13
// separation matrix; changing them invalidates the threshold.
const NoulTrue = "The text contains a password, API key, token, credential, private or internal hostname/IP, personal data (email, name, address, phone), or other information that must not leave the local network."

const NoulFalse = "Ordinary code, documentation, public URLs, or general technical discussion with nothing private in it."

// Client probes a Jev decision model over /v1/systemone.
type Client struct {
	URL       string
	Model     string
	Threshold float64
	HTTP      *http.Client
}

// New returns a gate client with defaults applied for zero fields.
func New(url, model string, threshold float64, timeout time.Duration) *Client {
	if url == "" {
		url = DefaultURL
	}
	if model == "" {
		model = DefaultModel
	}
	if threshold <= 0 || threshold >= 1 {
		threshold = DefaultThreshold
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Client{
		URL:       url,
		Model:     model,
		Threshold: threshold,
		HTTP:      &http.Client{Timeout: timeout},
	}
}

// systemoneRequest / answer types mirror ollama's /v1/systemone API
// (Jev API shape; one token per answer, probabilities not prose).
type systemoneRequest struct {
	Model     string           `json:"model"`
	State     string           `json:"state"`
	Questions map[string]noulQ `json:"questions"`
}

type noulQ struct {
	Type         string         `json:"type"`
	Instructions string         `json:"instructions"`
	Criteria     map[string]any `json:"criteria"`
}

type systemoneResponse struct {
	Answers map[string]struct {
		Noul  float64 `json:"noul"`
		Score float64 `json:"score"`
	} `json:"answers"`
}

// Probe asks the decision model whether content should be redacted.
// It returns P(redact) and nil on a well-formed answer. Any transport
// or decoding error returns 0 and the error — callers fail open.
func (c *Client) Probe(content string) (float64, error) {
	return c.ProbeContext(context.Background(), content)
}

// ProbeContext is Probe bounded by ctx: the effective deadline is the
// earlier of ctx and the client's own timeout. The route prepass pools
// a request's probes under one shared budget (internal/route/localllm.go).
func (c *Client) ProbeContext(ctx context.Context, content string) (float64, error) {
	req := systemoneRequest{
		Model: c.Model,
		State: content,
		Questions: map[string]noulQ{
			"sensitive": {
				Type:         "noul",
				Instructions: NoulQuestion,
				Criteria: map[string]any{
					"true":  NoulTrue,
					"false": NoulFalse,
				},
			},
		},
	}
	body, err := json.Marshal(req)
	if err != nil {
		return 0, fmt.Errorf("gate: marshaling probe: %w", err)
	}

	inner, cancel := context.WithTimeout(ctx, c.HTTP.Timeout)
	defer cancel()
	hreq, err := http.NewRequestWithContext(inner, http.MethodPost,
		c.URL+"/v1/systemone", bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("gate: building probe: %w", err)
	}
	hreq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(hreq)
	if err != nil {
		return 0, fmt.Errorf("gate: probing systemone: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("gate: systemone returned %d: %s", resp.StatusCode, string(b))
	}

	var out systemoneResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return 0, fmt.Errorf("gate: decoding systemone response: %w", err)
	}
	ans, ok := out.Answers["sensitive"]
	if !ok {
		return 0, fmt.Errorf("gate: no sensitive answer in response")
	}
	return ans.Noul, nil
}

// ProbeValues asks a choice question about every candidate value in
// ONE /v1/systemone call (the questions map is the batching surface),
// plus the whole-text advisory question. Returns per-candidate
// P(sensitive) in candidate order and the advisory P(redact).
// Fail-open contract: error → (nil, 0, err).
func (c *Client) ProbeValues(content string, cands []CredentialCandidate) (ps []float64, advisory float64, err error) {
	if len(cands) == 0 {
		p, err := c.Probe(content)
		return nil, p, err
	}
	questions := map[string]noulQ{}
	keys := make([]string, len(cands))
	for i, cand := range cands {
		k := fmt.Sprintf("v%d", i)
		keys[i] = k
		instr, crit := ValueQuestion(cand)
		questions[k] = noulQ{
			Type:         "choice",
			Instructions: instr,
			Criteria:     crit,
		}
	}
	questions["advisory"] = noulQ{
		Type:         "noul",
		Instructions: NoulQuestion,
		Criteria:     map[string]any{"true": NoulTrue, "false": NoulFalse},
	}
	req := systemoneRequest{Model: c.Model, State: content, Questions: questions}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, 0, fmt.Errorf("gate: marshaling batch probe: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.HTTP.Timeout)
	defer cancel()
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/v1/systemone", bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("gate: building batch probe: %w", err)
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(hreq)
	if err != nil {
		return nil, 0, fmt.Errorf("gate: probing systemone: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, 0, fmt.Errorf("gate: systemone returned %d: %s", resp.StatusCode, string(b))
	}
	var out struct {
		Answers map[string]struct {
			Choice        string             `json:"choice"`
			Probabilities map[string]float64 `json:"probabilities"`
			Noul          float64            `json:"noul"`
		} `json:"answers"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, 0, fmt.Errorf("gate: decoding batch probe: %w", err)
	}
	ps = make([]float64, len(cands))
	for i, k := range keys {
		ans, ok := out.Answers[k]
		if !ok {
			return nil, 0, fmt.Errorf("gate: no answer for candidate %d", i)
		}
		if p, ok := ans.Probabilities["sensitive"]; ok {
			ps[i] = p
		} else if ans.Choice == "sensitive" {
			ps[i] = 1
		}
	}
	return ps, out.Answers["advisory"].Noul, nil
}

// ShouldEscalate runs the probe and applies the threshold. It is the
// single entry point the router calls. Fail-open contract: on error,
// (false, err) — the block keeps its pattern-tier decision.
func (c *Client) ShouldEscalate(content string) (bool, error) {
	p, err := c.Probe(content)
	if err != nil {
		return false, err
	}
	return p >= c.Threshold, nil
}
