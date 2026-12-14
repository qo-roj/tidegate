// Package route implements the routing logic for the Tidegate gateway.
// It decides where content goes: cloud API (scrubbed), local Ollama (full data),
// or blocked entirely. It coordinates the classifier, redactor, and Ollama client.
package route

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/qo-roj/tidegate/internal/audit"
	"github.com/qo-roj/tidegate/internal/classify"
	"github.com/qo-roj/tidegate/internal/content"
	"github.com/qo-roj/tidegate/internal/gate"
	"github.com/qo-roj/tidegate/internal/ollama"
	"github.com/qo-roj/tidegate/internal/redact"
	"github.com/qo-roj/tidegate/internal/rules"
	"github.com/qo-roj/tidegate/internal/tabular"
	"github.com/qo-roj/tidegate/internal/vault"
)

// RequestContext holds per-request state (primarily the redactor mapping)
// that must be shared between ProcessRequest and the corresponding
// ProcessResponse/ProcessStreamChunk. This prevents concurrent requests
// from cross-contaminating each other's token mappings.
type RequestContext struct {
	Redactor *redact.Redactor
	// Session is the conversation identity used for the token vault.
	Session string
	// Summary counts redactions by pattern (plus json_secret for
	// structure-aware redaction).
	Summary redact.Summary
	// Tiers counts classified blocks by tier.
	Tiers map[string]int
	// CacheHits counts blocks served from the content-addressed
	// redaction cache instead of being re-scanned.
	CacheHits int
}

// Router coordinates the classification, redaction, and routing of content.
type Router struct {
	Classifier *classify.Classifier
	Ollama     *ollama.Client
	AuditLog   *audit.Log
	RuleSet    *rules.RuleSet // kept for pattern-toggle consultation

	// Vault, when set, makes token mappings session-scoped and persistent
	// and enables delta-only processing.
	Vault *vault.Vault

	// Tabular, when set, enables table generalization (see the tabular
	// package). Nil means tables are forwarded untouched.
	Tabular *tabular.Options
	// TabularMode selects shadow (measure only) or apply (rewrite).
	TabularMode tabular.Mode

	// enabledPatterns is the resolved [redaction.patterns] set (nil → all
	// default patterns, matching pre-toggle behavior).
	enabledPatterns []string

	// rulesetFingerprint identifies the active pattern set (names and
	// regexes) in the redaction cache, so a config or regex change never
	// reuses stale output. cacheBase is the same value before tabular
	// options are folded in.
	rulesetFingerprint string
	cacheBase          string

	// HostLists, when set, feeds the user-taught host lists into every
	// redactor: the deny suffixes become a synthesized bare-domain
	// pattern, the allow suffixes become the Exempt hook that keeps
	// harmless domains readable. The loader stats the file per
	// redactor construction, so dashboard edits apply live.
	HostLists *HostListLoader

	// Gate, when set, is the Jev decision-model gate: blocks the
	// pattern classifier shaped as Public are probed locally and may
	// be escalated to the local-only tier (never downgraded). Nil or
	// an errored probe leaves the block exactly as shaped — fail-open.
	Gate *gate.Client

	// LocalLLMBudget bounds ALL local-model work (gate probes plus
	// local-only summarization) for one request: probes get half,
	// summaries the rest, in-flight calls die at the deadline. Zero →
	// DefaultLocalLLMBudget. See localllm.go for the 2026-12-14
	// incident that introduced it (71 min inside one request).
	LocalLLMBudget time.Duration

	// probeC / summaryC cache local-model verdicts by content hash so
	// client retries of the same request never re-pay model latency.
	probeC   *llmCache[float64]
	summaryC *llmCache[string]
}

// WithGate attaches the Jev decision-model gate. Nil or unset keeps
// the router gate-free (fully fail-open).
func (r *Router) WithGate(g *gate.Client) *Router {
	r.Gate = g
	return r
}

// New creates a Router with all dependencies wired.
func New(rs *rules.RuleSet, ollamaClient *ollama.Client, auditLog *audit.Log) *Router {
	r := &Router{
		Classifier: classify.New(rs),
		Ollama:     ollamaClient,
		AuditLog:   auditLog,
		RuleSet:    rs,
	}
	// Resolve pattern toggles once at startup. A pattern redacts when:
	//   - it is a default pattern and not explicitly disabled, or
	//   - it is an extended pattern explicitly enabled by any layer.
	// Extended patterns stay opt-in — an unmentioned toggle must not turn
	// on aggressive patterns (e.g. high_entropy_secret) by accident.
	if rs != nil {
		for _, name := range redact.PatternNames() {
			if !rs.IsRedactionEnabled(name) {
				continue // explicitly disabled in the highest layer
			}
			if _, explicit := rs.RedactionFlags[name]; explicit || redact.IsDefaultPattern(name) {
				r.enabledPatterns = append(r.enabledPatterns, name)
			}
		}
	}
	r.cacheBase = "redaction-v2-" + redact.Fingerprint(r.enabledPatterns)
	r.rulesetFingerprint = r.cacheBase
	r.probeC = newLLMCache[float64]()
	r.summaryC = newLLMCache[string]()
	return r
}

// WithVault attaches a session vault. Returns the router for chaining.
func (r *Router) WithVault(v *vault.Vault) *Router {
	r.Vault = v
	return r
}

// WithHostLists attaches the user-taught host list loader. Returns
// the router for chaining. nil is a no-op.
func (r *Router) WithHostLists(l *HostListLoader) *Router {
	r.HostLists = l
	return r
}

// WithTabular enables table generalization. ModeOff is a no-op. The policy
// fingerprint joins the redaction cache key, so changing the salt, the
// thresholds or the column lists never serves output produced under the old
// settings. Returns the router for chaining.
func (r *Router) WithTabular(opts tabular.Options, mode tabular.Mode) *Router {
	if mode == tabular.ModeOff {
		return r
	}
	o := opts
	r.Tabular = &o
	r.TabularMode = mode
	base := r.cacheBase
	if base == "" {
		base = r.rulesetFingerprint
	}
	r.rulesetFingerprint = base + "-tab-" + o.Fingerprint() + "-" + mode.String()
	return r
}

// newRedactor builds the per-request Redactor honoring pattern toggles
// and the user-taught lists. The taught deny entries are appended as
// synthesized patterns (structure-anchored hostname patterns have
// already claimed their spans by now); the taught allow entries
// become the Exempt hook that silences any pattern matching a value
// Earl marked harmless.
func (r *Router) newRedactor() *redact.Redactor {
	if r.enabledPatterns == nil {
		return redact.New()
	}
	red := redact.NewWithNames(r.enabledPatterns)
	if r.HostLists == nil {
		return red
	}
	hl := r.HostLists.Get()
	if len(hl.Allow) > 0 {
		red.Exempt = taughtAllowedFunc(hl.Allow)
	}
	if len(hl.Deny) > 0 {
		for _, dp := range denyRegexes(hl.Deny) {
			name := "host_denylist"
			if dp.category != "HOST" {
				name = "custom_denylist"
			}
			red.AddPattern(&redact.Pattern{
				Name:     name,
				Regex:    dp.regex,
				Category: dp.category,
				Enabled:  true,
			})
		}
	}
	return red
}

// redactionFingerprint is the ruleset fingerprint plus the host-lists
// fingerprint, so teaching a new domain invalidates cached redaction
// output instead of serving stale results for the cache TTL.
func (r *Router) redactionFingerprint() string {
	if r.HostLists == nil {
		return r.rulesetFingerprint
	}
	if hl := r.HostLists.Fingerprint(); hl != "" {
		return r.rulesetFingerprint + "-hl-" + hl
	}
	return r.rulesetFingerprint
}

// NewRedactor returns a fresh Redactor honoring the configured pattern
// toggles. Exposed for the dry-run CLI command and tests.
func (r *Router) NewRedactor() *redact.Redactor {
	return r.newRedactor()
}

// ProcessRequest takes an incoming LLM API request body, classifies each
// content block, and returns the modified request body ready to forward
// to the cloud API. For local-only blocks, the content is sent to Ollama
// and replaced with a de-identified summary.
//
// This is the stateless entry point. Callers that can identify a conversation
// should use ProcessRequestSession so tokens stay stable across turns.
func (r *Router) ProcessRequest(body []byte, agent string, provider string) (ctx *RequestContext, modifiedBody []byte, blocked bool, err error) {
	return r.ProcessRequestSession(body, agent, provider, "")
}

// ProcessRequestSession is ProcessRequest with an explicit conversation
// session. With a vault attached, only messages added since the last request
// in the same session are classified and redacted; earlier messages are
// forwarded byte-for-byte, which keeps provider prompt caches warm and avoids
// re-tokenising history.
func (r *Router) ProcessRequestSession(body []byte, agent string, provider, session string) (ctx *RequestContext, modifiedBody []byte, blocked bool, err error) {
	// Parse as generic JSON for modification
	var request map[string]interface{}
	if err := json.Unmarshal(body, &request); err != nil {
		return &RequestContext{Redactor: r.newRedactor(), Summary: redact.Summary{}}, body, false, nil // unparseable — pass through
	}

	rawMessages, ok := request["messages"].([]interface{})
	if !ok {
		return &RequestContext{Redactor: r.newRedactor(), Summary: redact.Summary{}}, body, false, nil
	}

	blocks := classify.ParseRequest(body)
	if len(blocks) == 0 {
		// Can't parse — let it through as-is (better than blocking)
		return &RequestContext{Redactor: r.newRedactor(), Summary: redact.Summary{}}, body, false, nil
	}

	// Align message objects with content blocks. Both walks skip non-object
	// messages, so the i-th pair is always the i-th message.
	pairs := make([]messagePair, 0, len(rawMessages))
	bi := 0
	for _, raw := range rawMessages {
		m, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		if bi >= len(blocks) {
			break
		}
		pairs = append(pairs, messagePair{msg: m, block: blocks[bi]})
		bi++
	}
	if len(pairs) == 0 {
		return &RequestContext{Redactor: r.newRedactor(), Summary: redact.Summary{}}, body, false, nil
	}

	// Session-scoped Redactor — keeps concurrency isolation and, when a
	// vault is configured, stable tokens across turns.
	reqRedactor := r.newRedactor()
	if r.Vault != nil && session != "" {
		reqRedactor.WithStore(r.Vault, session)
	}
	ctx = &RequestContext{
		Redactor: reqRedactor,
		Session:  session,
		Summary:  redact.Summary{},
		Tiers:    map[string]int{},
	}

	// Record tokens present anywhere in the incoming request (history
	// included) so the response can resolve them — and only them.
	for _, p := range pairs {
		reqRedactor.NoteTokens(p.block.Content)
	}

	anyBlocked := false

	// Classify every block up front, then run all local-model calls the
	// verdicts require CONCURRENTLY under one per-request budget
	// (localllm.go), then apply. The 2026-12-14 incident: a 190-block
	// request spent 71 minutes in serial per-block gate probes (30 s
	// timeout each on large blocks) plus per-block summarization before
	// the upstream dial — the client starved at 900 s and retried into
	// the same wall five times.
	classResults := make([]classify.ClassificationResult, len(pairs))
	msgContent := make([]string, len(pairs))
	for i := range pairs {
		classResults[i] = r.Classifier.ClassifyBlock(pairs[i].block, agent)
		msgContent[i] = getBlockContent(pairs[i].msg)
	}
	ollamaUp := r.Ollama != nil && r.Ollama.Available()
	probeOut, summaryOut := r.runLocalLLMPrepass(classResults, msgContent, pairs, ollamaUp)

	for i := range pairs {
		block := pairs[i].block
		m := pairs[i].msg
		result := classResults[i]
		ctx.Tiers[result.Tier.String()]++

		// Jev gate: a would-be-public block gets one local decision-model
		// probe (precomputed in the prepass). High P(redact) escalates the
		// block to the local-only tier (caught below by the existing
		// local-only handling). Fail-open by construction: nil gate, empty
		// or oversize content, an errored probe, or budget exhaustion all
		// leave the block exactly as the pattern pipeline shaped it.
		if result.Tier == rules.TierPublic && r.Gate != nil {
			if po, ok := probeOut[i]; ok && po.prob >= r.Gate.Threshold {
				result.Tier = rules.TierLocalOnly
				result.Source = "jev-gate"
				result.Reason = fmt.Sprintf("jev gate P(redact)=%.2f ≥ threshold", po.prob)
				ctx.Tiers[rules.TierPublic.String()]--
				ctx.Tiers[rules.TierLocalOnly.String()]++
			}
		}

		switch result.Tier {
		case rules.TierBlocked:
			anyBlocked = true
			if r.AuditLog != nil {
				r.AuditLog.Record(audit.Entry{
					Agent:    agent,
					Provider: provider,
					Action:   "read",
					Target:   block.FilePath,
					Tier:     "blocked",
					Notes:    "blocked by rule: " + result.Source,
				})
			}
			// Replace content with block message
			setMessageContent(m, redact.BlockMessage)

		case rules.TierLocalOnly:
			// Send to Ollama for summarization
			// Summarization was precomputed under the local-LLM budget
			// (localllm.go); consume the outcome. A missing entry means
			// the call never ran — same fail-closed marker as an error.
			if ollamaUp {
				if so, ok := summaryOut[i]; ok && so.err == nil {
					setMessageContent(m, "[Ollama summary: "+so.summary+"]")
					if r.AuditLog != nil {
						r.AuditLog.Record(audit.Entry{
							Agent:    agent,
							Provider: provider,
							Action:   "read",
							Target:   block.FilePath,
							Tier:     "local-only",
							Notes:    "summarized by Ollama",
						})
					}
				} else {
					// Ollama failed or never ran — block the content
					setMessageContent(m, "[Tidegate: local-only content could not be processed]")
					if r.AuditLog != nil {
						notes := "local-LLM budget exhausted before summarization"
						if so, ok := summaryOut[i]; ok && so.err != nil {
							notes = "ollama failed: " + so.err.Error()
						} else if block.Content == "" {
							// Phase B skips empty content before any
							// budget accounting — not a budget casualty.
							notes = "empty local-only content"
						}
						r.AuditLog.Record(audit.Entry{
							Agent:    agent,
							Provider: provider,
							Action:   "read",
							Target:   block.FilePath,
							Tier:     "local-only",
							Notes:    notes,
						})
					}
				}
			} else {
				// No Ollama — block
				setMessageContent(m, "[Tidegate: local-only content blocked — Ollama not available]")
				if r.AuditLog != nil {
					r.AuditLog.Record(audit.Entry{
						Agent:    agent,
						Provider: provider,
						Action:   "read",
						Target:   block.FilePath,
						Tier:     "blocked",
						Notes:    "ollama unavailable",
					})
				}
			}

		case rules.TierRedacted:
			// Content-shape-aware redaction: JSON sensitive keys first,
			// then patterns over timestamp-shielded text.
			content := getBlockContent(m)
			redacted, summary := r.redactContent(ctx, reqRedactor, content)
			setMessageContent(m, redacted)
			for k, v := range summary {
				ctx.Summary[k] += v
			}
			if r.AuditLog != nil {
				redactionsJSON, _ := json.Marshal(summary)
				r.AuditLog.Record(audit.Entry{
					Agent:      agent,
					Provider:   provider,
					Action:     "read",
					Target:     block.FilePath,
					Tier:       "redacted",
					Redactions: string(redactionsJSON),
				})
			}

		case rules.TierPublic:
			// Pass through as-is
			if r.AuditLog != nil {
				r.AuditLog.Record(audit.Entry{
					Agent:    agent,
					Provider: provider,
					Action:   "read",
					Target:   block.FilePath,
					Tier:     "public",
				})
			}
		}
	}

	// Serialize the modified request
	modified, err := json.Marshal(request)
	if err != nil {
		// Serialization failed — return error so the proxy can block
		return ctx, nil, anyBlocked, fmt.Errorf("marshaling modified request: %w", err)
	}

	return ctx, modified, anyBlocked, nil
}

// ApplyShapeRedaction applies Tidegate's shape-aware redaction to one block:
// JSON sensitive keys first, then patterns over timestamp-shielded text.
// Exported so one-off surfaces (tidegate text) share the proxy's behaviour.
// Table generalization is off on this path; use ApplyShapeRedactionWith to
// enable it.
func ApplyShapeRedaction(src string, reqRedactor *redact.Redactor) (string, redact.Summary) {
	return ApplyShapeRedactionWith(src, reqRedactor, nil, tabular.ModeOff)
}

// ApplyShapeRedactionWith is ApplyShapeRedaction plus table generalization.
//
// Order matters. JSON key redaction runs first so secrets are caught by key
// before anything reshapes the document. Generalization runs next, on the
// original spelling of the values, because pattern redaction would already
// have turned an email into [TG:EMAIL:1] and destroyed type inference.
// Pattern redaction runs last so text left in place by the text policy (and
// cells below the inference threshold) still get pattern coverage.
//
// In shadow mode the block is classified and generalized, the counters are
// merged into the summary, and the original bytes are forwarded.
func ApplyShapeRedactionWith(src string, reqRedactor *redact.Redactor, opts *tabular.Options, mode tabular.Mode) (string, redact.Summary) {
	summary := redact.Summary{}
	work := src
	kind := content.Detect(src)

	// JSON key redaction runs on the raw document so the vault stores the
	// real value, never a timestamp sentinel.
	if kind == content.KindJSON {
		// "\/" is a legal JSON spelling of "/"; patterns expect the plain
		// form (e.g. url_hostname needs "://"). Semantics are unchanged.
		work = strings.ReplaceAll(work, `\/`, "/")
		var n int
		work, n = content.RedactJSONKeys(work, func(key, value string) string {
			return reqRedactor.Allocate("SECRET", value)
		})
		if n > 0 {
			summary["json_secret"] = n
		}
	}

	if opts != nil && mode != tabular.ModeOff && kind != content.KindJSON {
		if res := tabular.Generalize(work, *opts); res.Applied {
			if mode == tabular.ModeApply {
				work = res.Source
				for k, v := range res.Stats {
					summary[k] += v
				}
				summary["tabular_blocks"]++
				// Generalized tables skip pattern redaction. Every cell is
				// now a label, a rounded number, a shifted date or a bool,
				// and running the PII patterns over them would only turn
				// u1a2b3@gmail.com back into [TG:EMAIL:1], destroying the
				// structure the transform exists to preserve. This holds
				// because text defaults to hash; with text=auto or keep a
				// raw free-text cell can remain, which is why apply
				// refuses to start with either of them (and with a
				// disabled generalizer) instead of warning.
				return work, summary
			}
			for k, v := range res.Stats {
				summary["shadow_"+k] += v
			}
			summary["shadow_tabular_blocks"]++
		}
	}

	shielded, restore := content.ShieldTimestamps(work)
	redacted, patternSummary := reqRedactor.Redact(shielded)
	for k, v := range patternSummary {
		summary[k] += v
	}
	return restore(redacted), summary
}

// redactContent applies shape-aware redaction with the content-addressed
// cache in front of it.
func (r *Router) redactContent(ctx *RequestContext, reqRedactor *redact.Redactor, src string) (string, redact.Summary) {
	var cacheKey string
	if r.Vault != nil && ctx.Session != "" {
		sum := sha256.Sum256([]byte(src))
		cacheKey = hex.EncodeToString(sum[:])
		if redacted, sumJSON, ok, err := r.Vault.CachedRedaction(ctx.Session, r.redactionFingerprint(), cacheKey); err == nil && ok {
			summary := redact.Summary{}
			if err := json.Unmarshal([]byte(sumJSON), &summary); err == nil {
				// The cached output still carries tokens from this
				// session; mark them seen so responses can resolve them.
				reqRedactor.NoteTokens(redacted)
				ctx.CacheHits++
				return redacted, summary
			}
		}
	}

	out, summary := ApplyShapeRedactionWith(src, reqRedactor, r.Tabular, r.TabularMode)

	if r.Vault != nil && ctx.Session != "" && cacheKey != "" {
		if sumJSON, err := json.Marshal(summary); err == nil {
			_ = r.Vault.StoreRedaction(ctx.Session, r.redactionFingerprint(), cacheKey, out, string(sumJSON))
		}
	}
	return out, summary
}

// messagePair keeps a request message aligned with its extracted content
// block.
type messagePair struct {
	msg   map[string]interface{}
	block classify.ContentBlock
}

// ProcessResponse reverse-maps redaction tokens in the cloud model's response.
// This lets the agent see real values in the response instead of [TG:IP:1] tokens.
// ctx carries the per-request redactor mapping from ProcessRequest.
func (r *Router) ProcessResponse(ctx *RequestContext, body []byte) []byte {
	if ctx == nil || ctx.Redactor == nil {
		return body
	}
	tm := redact.NewTokenMatcher(ctx.Redactor)
	if !tm.HasMappings() {
		return body
	}

	// Try to parse as JSON and reverse-map string values
	var response map[string]interface{}
	if err := json.Unmarshal(body, &response); err != nil {
		// Not JSON — try plain text
		return []byte(tm.Restore(string(body)))
	}

	restoreInPlace(response, tm)

	modified, err := json.Marshal(response)
	if err != nil {
		return body
	}
	return modified
}

// ProcessStreamChunk processes a single SSE streaming chunk from the cloud API.
// It reverse-maps any tokens that appear in the chunk, handling split tokens
// with a boundary buffer. The StreamRedactor is per-response — the caller
// should create one and reuse it across all chunks for a given response.
func (r *Router) ProcessStreamChunk(ctx *RequestContext, sr *redact.StreamRedactor, chunk []byte) []byte {
	if ctx == nil || ctx.Redactor == nil || sr == nil {
		return chunk
	}
	return sr.ProcessChunk(chunk)
}

// NewStreamRedactor creates a StreamRedactor for a streaming response,
// using the per-request redactor mapping. Call once per response and reuse
// across all chunks.
func (r *Router) NewStreamRedactor(ctx *RequestContext) *redact.StreamRedactor {
	if ctx == nil || ctx.Redactor == nil {
		return nil
	}
	tm := redact.NewTokenMatcher(ctx.Redactor)
	if !tm.HasMappings() {
		return nil
	}
	return redact.NewStreamRedactor(tm)
}

// setMessageContent sets the content of a message in a JSON message object.
func setMessageContent(m map[string]interface{}, content string) {
	m["content"] = content
}

// getBlockContent extracts the string content from a message.
func getBlockContent(m map[string]interface{}) string {
	if content, ok := m["content"].(string); ok {
		return content
	}
	// Array content (Anthropic)
	if content, ok := m["content"].([]interface{}); ok {
		var result string
		for _, part := range content {
			if p, ok := part.(map[string]interface{}); ok {
				if text, ok := p["text"].(string); ok {
					result += text + "\n"
				}
			}
		}
		return result
	}
	return ""
}

// restoreInPlace recursively walks a JSON structure and restores tokens in strings.
func restoreInPlace(v interface{}, tm *redact.TokenMatcher) {
	switch val := v.(type) {
	case map[string]interface{}:
		for k, v := range val {
			if s, ok := v.(string); ok {
				val[k] = tm.Restore(s)
			} else {
				restoreInPlace(v, tm)
			}
		}
	case []interface{}:
		for i, v := range val {
			if s, ok := v.(string); ok {
				val[i] = tm.Restore(s)
			} else {
				restoreInPlace(v, tm)
			}
		}
	}
}
