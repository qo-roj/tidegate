package route

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/qo-roj/tidegate/internal/audit"
	"github.com/qo-roj/tidegate/internal/classify"
	"github.com/qo-roj/tidegate/internal/rules"
)

// Local-LLM bounding — introduced after the 2026-12-14 incident.
//
// A 190-block agent request spent 71 MINUTES inside ProcessRequestSession
// before the upstream dial: every public block paid a serial gate probe
// (30 s prod timeout, large blocks mostly timing out — CPU prefill
// dominates on a 4B model), and every local-only block a serial 60 s
// summarization. The agent's client starved at its 900 s stale threshold,
// retried, and re-paid the same wall five times. Per-call costs were the
// accepted trade; the AGGREGATE was never bounded.
//
// Three bounds, none of which change per-call semantics (gate fail-open;
// summarize fail-closed to the marker):
//
//  1. one wall-clock budget per request for ALL local-LLM work — probes
//     get at most half, summaries run with the rest; in-flight calls die
//     at the deadline via context, queued calls never start;
//  2. bounded concurrency — probes/summaries for independent blocks run
//     together instead of N × per-call-timeout serially;
//  3. content-addressed caches — client retries of the same request hit
//     the cache and never re-pay model latency.
const (
	// DefaultLocalLLMBudget is the per-request wall-clock budget for all
	// local-LLM calls when [gate] local_budget_seconds is unset.
	DefaultLocalLLMBudget = 60 * time.Second

	// gateProbeWidth / summarizeWidth bound concurrent calls against the
	// local models (CPU inference on the 15.7 GB workplace host).
	gateProbeWidth = 4
	summarizeWidth = 2

	// localLLMCacheCap bounds each result cache; past the cap the oldest
	// half is evicted (insertion order).
	localLLMCacheCap = 1024

	// gateProbeMaxBytes skips the probe for blocks larger than this: the
	// decision model's prefill dominates at CPU speed, so the probe would
	// only ever time out. Skipping is fail-open — identical outcome.
	gateProbeMaxBytes = 16 << 10
)

// probeOutcome is a successful gate verdict for one block (fresh or from
// cache). The threshold decision is re-applied on every request — only
// the probability is cached.
type probeOutcome struct{ prob float64 }

// summaryOutcome is a local-only summarization result. An entry with
// err set means the call ran and failed; a missing entry means the call
// never ran (budget exhausted, unplanned, or empty content).
type summaryOutcome struct {
	summary string
	err     error
}

// llmCache is a small content-addressed result cache. Keys must fold the
// model identity (see probeKey/summaryKey) so a config change never
// serves stale verdicts. Only successes are cached — transport errors
// retry on the next request.
type llmCache[T any] struct {
	mu   sync.Mutex
	keys []string
	m    map[string]T
}

func newLLMCache[T any]() *llmCache[T] {
	return &llmCache[T]{m: make(map[string]T)}
}

func (c *llmCache[T]) get(key string) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	return v, ok
}

func (c *llmCache[T]) put(key string, v T) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.m[key]; !exists {
		c.keys = append(c.keys, key)
	}
	c.m[key] = v
	if len(c.keys) > localLLMCacheCap {
		drop := len(c.keys) - localLLMCacheCap/2
		for _, k := range c.keys[:drop] {
			delete(c.m, k)
		}
		c.keys = append(c.keys[:0], c.keys[drop:]...)
	}
}

// WithLocalBudget sets the per-request local-LLM wall-clock budget
// ([gate] local_budget_seconds). Non-positive falls back to the default.
// The budget applies whether or not the gate is enabled — the local-only
// summarization path needs bounding too.
func (r *Router) WithLocalBudget(d time.Duration) *Router {
	if d <= 0 {
		d = DefaultLocalLLMBudget
	}
	r.LocalLLMBudget = d
	return r
}

func (r *Router) localBudget() time.Duration {
	if r.LocalLLMBudget > 0 {
		return r.LocalLLMBudget
	}
	return DefaultLocalLLMBudget
}

// probeKey folds the gate model identity into the content hash: the cached
// value is a probability for THIS model. The threshold is deliberately
// not folded — the decision is recomputed fresh on every request.
func (r *Router) probeKey(text string) string {
	h := sha256.New()
	h.Write([]byte("probe\x00"))
	h.Write([]byte(r.Gate.URL))
	h.Write([]byte{0})
	h.Write([]byte(r.Gate.Model))
	h.Write([]byte{0})
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}

// summaryKey folds the ollama model AND the active pattern set into the
// hash: the summary is scrubbed with the enabled patterns (stage 2), so
// a config change must invalidate cached summaries. cacheBase is the
// pattern-set fingerprint maintained by New/WithTabular.
func (r *Router) summaryKey(text string) string {
	h := sha256.New()
	h.Write([]byte("summary\x00"))
	h.Write([]byte(r.Ollama.URL))
	h.Write([]byte{0})
	h.Write([]byte(r.Ollama.Model))
	h.Write([]byte{0})
	h.Write([]byte(r.cacheBase))
	h.Write([]byte{0})
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}

// runLocalLLMPrepass runs every local-model call the classifier's
// verdicts require — gate probes for would-be-public blocks, then
// summarization for local-only blocks (including gate escalations) —
// concurrently under one per-request budget, with content caching.
//
// It never changes per-call semantics: a probe that errors, times out,
// is skipped (oversize) or is starved by the budget simply produces no
// verdict and the apply loop leaves the block public (fail-open); a
// summarization that fails produces the could-not-be-processed marker,
// and one that never runs does too (fail-closed). Probes run first and
// get at most half the budget so gate escalations are known before
// summarization starts and summaries always keep at least half.
func (r *Router) runLocalLLMPrepass(classResults []classify.ClassificationResult, msgContent []string, pairs []messagePair, ollamaUp bool) (map[int]probeOutcome, map[int]summaryOutcome) {
	probes := make(map[int]probeOutcome)
	summaries := make(map[int]summaryOutcome)
	start := time.Now()
	probeDeadline := start.Add(r.localBudget() / 2)
	summaryDeadline := start.Add(r.localBudget())

	// ---- Phase A: Jev gate probes on would-be-public blocks ----
	if r.Gate != nil {
		// One audit row per request for each silent-skip class (review
		// 2026-12-14): budget starvation and oversize skips otherwise
		// leave no trace, unlike probe errors which audit per call.
		var probeBudgetOnce, probeOversizeOnce sync.Once
		auditSkip := func(once *sync.Once, notes string) {
			once.Do(func() {
				if r.AuditLog != nil {
					r.AuditLog.Record(audit.Entry{
						Action: "gate",
						Tier:   "public",
						Notes:  notes,
					})
				}
			})
		}
		type job struct {
			idx  int
			text string
		}
		var jobs []job
		for i := range pairs {
			if classResults[i].Tier != rules.TierPublic {
				continue
			}
			text := msgContent[i]
			if text == "" {
				continue // empty: skip, fail-open
			}
			if len(text) > gateProbeMaxBytes {
				auditSkip(&probeOversizeOnce, "jev gate probe skipped: block exceeds 16 KiB cap (fail-open)")
				continue // oversize: prefill would dominate, fail-open
			}
			if p, ok := r.probeC.get(r.probeKey(text)); ok {
				probes[i] = probeOutcome{prob: p}
				continue
			}
			jobs = append(jobs, job{idx: i, text: text})
		}
		var (
			wg  sync.WaitGroup
			mu  sync.Mutex
			sem = make(chan struct{}, gateProbeWidth)
		)
		for _, j := range jobs {
			wg.Add(1)
			go func(j job) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				remaining := time.Until(probeDeadline)
				if remaining <= 0 {
					auditSkip(&probeBudgetOnce, "jev gate probe skipped: local-LLM probe budget exhausted (fail-open)")
					return // budget spent — no verdict, fail-open
				}
				pctx, cancel := context.WithTimeout(context.Background(), remaining)
				defer cancel()
				prob, err := r.Gate.ProbeContext(pctx, j.text)
				if err != nil {
					if r.AuditLog != nil {
						r.AuditLog.Record(audit.Entry{
							Action: "gate",
							Tier:   "public",
							Notes:  "jev gate probe failed (fail-open): " + err.Error(),
						})
					}
					return
				}
				r.probeC.put(r.probeKey(j.text), prob)
				mu.Lock()
				probes[j.idx] = probeOutcome{prob: prob}
				mu.Unlock()
			}(j)
		}
		wg.Wait()
	}

	// ---- Phase B: local-only summarization (incl. gate escalations) ----
	if ollamaUp {
		type job struct {
			idx  int
			text string
		}
		var jobs []job
		for i := range pairs {
			need := classResults[i].Tier == rules.TierLocalOnly
			if !need && r.Gate != nil {
				if po, ok := probes[i]; ok && po.prob >= r.Gate.Threshold {
					need = true // gate escalation rides the summarize path
				}
			}
			if !need {
				continue
			}
			text := pairs[i].block.Content
			if text == "" {
				continue
			}
			if s, ok := r.summaryC.get(r.summaryKey(text)); ok {
				summaries[i] = summaryOutcome{summary: s}
				continue
			}
			jobs = append(jobs, job{idx: i, text: text})
		}
		var (
			wg  sync.WaitGroup
			mu  sync.Mutex
			sem = make(chan struct{}, summarizeWidth)
		)
		for _, j := range jobs {
			wg.Add(1)
			go func(j job) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				remaining := time.Until(summaryDeadline)
				if remaining <= 0 {
					return // budget spent — no entry, fail-closed marker
				}
				sctx, cancel := context.WithTimeout(context.Background(), remaining)
				defer cancel()
				summary, err := r.Ollama.SummarizeContext(sctx, j.text, r.enabledPatterns)
				if err != nil {
					mu.Lock()
					summaries[j.idx] = summaryOutcome{err: err}
					mu.Unlock()
					return
				}
				r.summaryC.put(r.summaryKey(j.text), summary)
				mu.Lock()
				summaries[j.idx] = summaryOutcome{summary: summary}
				mu.Unlock()
			}(j)
		}
		wg.Wait()
	}

	return probes, summaries
}
