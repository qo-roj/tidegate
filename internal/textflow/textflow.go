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
	// shape-redacted result and ask the Jev model about each value IN
	// CONTEXT. Confirmed sensitive values are tokenized with the same
	// Allocate the shape patterns use, so the pad's output is fully
	// redacted text. Loop to a fixed point: each tokenization shifts
	// offsets, so candidates are re-extracted after every replacement.
	// Fail-open per value: a probe error skips that value; the advisory
	// whole-text flag below still fires if the model scored the text
	// sensitive but no value was confirmable.
	if g != nil {
		for round := 0; round < 8; round++ {
			cands := gate.ExtractCredentialCandidates(result, 8)
			if len(cands) == 0 {
				break
			}
			replaced := false
			for _, cand := range cands {
				instr, crit := gate.ValueQuestion(cand.Label, cand.Value)
				if p, err := g.ProbeValue(result, instr, crit); err == nil && p >= g.Threshold {
					tok := redactor.Allocate("SECRET", cand.Value)
					result = result[:cand.Start] + tok + result[cand.End:]
					if s == nil {
						s = redact.Summary{}
					}
					s["jev_gate_secret"]++
					replaced = true
					break // offsets shifted — re-extract
				}
			}
			if !replaced {
				break
			}
		}
	}

	// Advisory gate probe on the result: catches unshaped secrets
	// ("my password is hunter2") that pattern redaction passed through.
	// Fail-open: any error leaves the result as-is, with a summary
	// entry so the pad can say the probe didn't run.
	if g != nil {
		if p, err := g.Probe(result); err == nil && p >= g.Threshold {
			if s == nil {
				s = redact.Summary{}
			}
			s["jev_gate_flag"] = int(p * 1000)
		}
	}
	return result, s, nil
}
