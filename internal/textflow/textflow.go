// Package textflow is the single text-redaction path shared by the CLI
// (`tidegate text`) and the dashboard's Redaction Pad. One function behind
// both surfaces is the drift gate: the pad and the CLI must produce
// byte-identical output for the same input and config, and the frozen
// sequence in this package's tests is what that guarantee rests on.
package textflow

import (
	"github.com/qo-roj/tidegate/internal/config"
	"github.com/qo-roj/tidegate/internal/gate"
	"github.com/qo-roj/tidegate/internal/redact"
	"github.com/qo-roj/tidegate/internal/route"
)

// RunTextRedaction redacts free-form text under the loaded configuration.
// It mirrors the original cmd/tidegate/text.go sequence exactly:
// route.New(cfg.RuleSet, nil, nil) → NewRedactor → Clear deferred →
// cfg.TabularOptions() → route.ApplyShapeRedactionWith. No Ollama, no
// vault, no audit, no persistence — the text never leaves the machine.
// RunTextRedaction runs the shared redaction path (pad, CLI). When a
// gate client is configured, the shape-redacted result is probed and
// an advisory flag is returned in the (never-redacting) summary so the
// pad can warn that unshaped sensitive content likely survived. The
// output text itself is never modified by the gate on this path —
// the pad is a preview tool, not a router.
func RunTextRedaction(cfg *config.AppConfig, content string, g *gate.Client) (result string, s redact.Summary, err error) {
	router := route.New(cfg.RuleSet, nil, nil).WithHostLists(route.NewHostListLoader(config.HostListsPath()))
	redactor := router.NewRedactor()
	defer redactor.Clear()

	tabOpts, tabMode, err := cfg.TabularOptions()
	if err != nil {
		return "", nil, err
	}
	result, s = route.ApplyShapeRedactionWith(content, redactor, tabOpts, tabMode)

	// Value-level gate pass: extract label-adjacent candidates from the
	// shape-redacted result, then ONE batched /v1/systemone call asks a
	// choice question about every candidate value IN CONTEXT (plus the
	// whole-text advisory). Confirmed values are spliced right-to-left
	// so earlier byte offsets stay valid — one batch, one sweep, no
	// re-extraction rounds. If values were tokenized, a final advisory
	// probe runs on the tokenized result (honest "something else
	// survived" signal); otherwise the batch's advisory stands. All
	// paths fail open: any probe error leaves the result as-is.
	if g != nil {
		advisorySet := false
		cands := gate.ExtractCredentialCandidates(result, 8)
		if len(cands) > 0 {
			if ps, advisory, err := g.ProbeValues(result, cands); err == nil {
				type span struct{ start, end int }
				var applied []span
				secrets := 0
				for i := len(cands) - 1; i >= 0; i-- {
					c := cands[i]
					if ps[i] < g.Threshold {
						continue
					}
					overlap := false
					for _, a := range applied {
						if c.Start < a.end && a.start < c.End {
							overlap = true
							break
						}
					}
					if overlap {
						continue
					}
					tok := redactor.Allocate(c.Category, c.Value)
					result = result[:c.Start] + tok + result[c.End:]
					applied = append(applied, span{c.Start, c.End})
					secrets++
				}
				if secrets > 0 {
					if s == nil {
						s = redact.Summary{}
					}
					s["jev_gate_secret"] += secrets
					if p, err := g.Probe(result); err == nil && p >= g.Threshold {
						if s == nil {
							s = redact.Summary{}
						}
						s["jev_gate_flag"] = int(p * 1000)
					}
					advisorySet = true
				} else if advisory >= g.Threshold {
					if s == nil {
						s = redact.Summary{}
					}
					s["jev_gate_flag"] = int(advisory * 1000)
					advisorySet = true
				}
			}
		}
		if !advisorySet {
			if p, err := g.Probe(result); err == nil && p >= g.Threshold {
				if s == nil {
					s = redact.Summary{}
				}
				s["jev_gate_flag"] = int(p * 1000)
			}
		}
	}
	return result, s, nil
}
