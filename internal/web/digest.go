package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/qo-roj/tidegate/internal/capture"
	"github.com/qo-roj/tidegate/internal/redact"
	"github.com/qo-roj/tidegate/internal/vault"
)

// digestChange is one human-readable content change for the inspector:
// what was blocked, what was tokenized on the way out, what was restored
// on the way back. The raw stage panes stay below it; the digest is what
// an operator reads first ("just the redacted words", Earl 2026-12-03).
type digestChange struct {
	Kind     string `json:"kind"`               // blocked | redacted | restored
	Category string `json:"category,omitempty"` // token category: IP, EMAIL, …
	Before   string `json:"before"`
	After    string `json:"after"`
}

// maxDigestPairs caps each direction so a pathological request cannot
// turn the digest into a second payload dump.
const maxDigestPairs = 50

// maxBlockedPreviews caps the blocked-message entries — blocks are rare
// and each preview is one line.
const maxBlockedPreviews = 10

// vaultExpired labels a token the vault can no longer resolve. The vault
// TTL (24 h) matches capture persistence, so this only appears for rows
// at the edge of expiry.
const vaultExpired = "(vault expired)"

// msgBody is the best-effort message shape for pairing a blocked
// forwarded message with the original that arrived. Array order is
// stable across the JSON re-marshal (only keys reorder), so message
// indexes pair 1:1. Non-string content (Anthropic arrays) makes the
// whole body fail to unmarshal — the pairing degrades to nothing,
// never to wrong pairs.
type msgBody struct {
	Messages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
}

// buildDigest derives the readable change list from the captured stages.
// Nil stages → nil. Vault and session are optional: without them the
// blocked pairing still works (it only needs the two bodies), and token
// pairs are skipped rather than shown unresolved on both sides.
func buildDigest(rec *capture.RequestRecord, v *vault.Vault) []digestChange {
	if rec == nil || rec.Stages == nil {
		return nil
	}
	var out []digestChange
	out = append(out, blockedChanges(rec)...)

	if v == nil || rec.Session == "" {
		if len(out) == 0 {
			return nil
		}
		return out
	}

	// Sent upstream: each distinct token in Forwarded, resolved to the
	// value it replaced.
	for _, tok := range firstN(redact.FindTokens(rec.Stages[capture.StageForwarded].Body), maxDigestPairs) {
		before := vaultExpired
		if orig, ok, err := v.Lookup(rec.Session, tok); err == nil && ok {
			before = orig
		}
		out = append(out, digestChange{Kind: "redacted", Category: tokenCategory(tok), Before: before, After: tok})
	}

	// Restored in the reply: tokens the model echoed, resolved to the
	// originals the agent received back. Unresolved entries say nothing
	// readable, so they are skipped.
	for _, tok := range firstN(redact.FindTokens(rec.Stages[capture.StageModelReply].Body), maxDigestPairs) {
		orig, ok, err := v.Lookup(rec.Session, tok)
		if err != nil || !ok {
			continue
		}
		out = append(out, digestChange{Kind: "restored", Category: tokenCategory(tok), Before: tok, After: orig})
	}

	if len(out) == 0 {
		return nil
	}
	return out
}

// blockedChanges pairs blocked forwarded messages with a preview of the
// originals: role plus the first 80 runes of the content that never left
// the machine. Real agent sessions routinely exceed the 64 KiB stage-view
// cap, so the Received body may be truncated mid-JSON and unparseable —
// the pairing then degrades to the Forwarded side alone with an honest
// note, never to wrong pairs.
func blockedChanges(rec *capture.RequestRecord) []digestChange {
	var fwd msgBody
	fwdText := rec.Stages[capture.StageForwarded].Body
	if json.Unmarshal([]byte(fwdText), &fwd) != nil {
		// Third fallback: the Forwarded view itself is truncated past
		// the cap (long real sessions). A raw-text marker count still
		// tells the operator WHAT happened, if not which message.
		if n := strings.Count(fwdText, redact.BlockMessage); n > 0 {
			return []digestChange{{
				Kind:   "blocked",
				Before: fmt.Sprintf("%d blocked message(s) — Forwarded view truncated; open the panes to inspect", n),
				After:  redact.BlockMessage,
			}}
		}
		return nil
	}
	var in msgBody
	haveOriginal := json.Unmarshal([]byte(rec.Stages[capture.StageReceived].Body), &in) == nil

	var out []digestChange
	for i := range fwd.Messages {
		if len(out) >= maxBlockedPreviews {
			break
		}
		if !strings.Contains(fwd.Messages[i].Content, redact.BlockMessage) {
			continue
		}
		preview := "(original not pairable — Received view truncated)"
		if haveOriginal && i < len(in.Messages) {
			preview = in.Messages[i].Content
			if utf8.RuneCountInString(preview) > 80 {
				preview = string([]rune(preview)[:80]) + "…"
			}
			if role := in.Messages[i].Role; role != "" {
				preview = role + ": " + preview
			}
		} else if role := fwd.Messages[i].Role; role != "" {
			preview = role + ": (original not pairable — Received view truncated)"
		}
		out = append(out, digestChange{Kind: "blocked", Before: preview, After: redact.BlockMessage})
	}
	return out
}

// tokenCategory extracts the category from a "[TG:CAT:N:S]" token.
func tokenCategory(tok string) string {
	const prefix = "[TG:"
	if !strings.HasPrefix(tok, prefix) {
		return ""
	}
	rest := tok[len(prefix):]
	if i := strings.IndexByte(rest, ':'); i > 0 {
		return rest[:i]
	}
	return ""
}

// firstN returns at most the first n entries of s.
func firstN(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
