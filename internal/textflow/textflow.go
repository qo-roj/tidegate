// Package textflow is the single text-redaction path shared by the CLI
// (`tidegate text`) and the dashboard's Redaction Pad. One function behind
// both surfaces is the drift gate: the pad and the CLI must produce
// byte-identical output for the same input and config, and the frozen
// sequence in this package's tests is what that guarantee rests on.
package textflow

import (
	"github.com/qo-roj/tidegate/internal/config"
	"github.com/qo-roj/tidegate/internal/redact"
	"github.com/qo-roj/tidegate/internal/route"
)

// RunTextRedaction redacts free-form text under the loaded configuration.
// It mirrors the original cmd/tidegate/text.go sequence exactly:
// route.New(cfg.RuleSet, nil, nil) → NewRedactor → Clear deferred →
// cfg.TabularOptions() → route.ApplyShapeRedactionWith. No Ollama, no
// vault, no audit, no persistence — the text never leaves the machine.
func RunTextRedaction(cfg *config.AppConfig, content string) (result string, s redact.Summary, err error) {
	router := route.New(cfg.RuleSet, nil, nil).WithHostLists(route.NewHostListLoader(config.HostListsPath()))
	redactor := router.NewRedactor()
	defer redactor.Clear()

	tabOpts, tabMode, err := cfg.TabularOptions()
	if err != nil {
		return "", nil, err
	}
	result, s = route.ApplyShapeRedactionWith(content, redactor, tabOpts, tabMode)
	return result, s, nil
}
