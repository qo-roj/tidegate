// Host lists — the user-taught domain lists.
//
// A hostname is ambiguous by shape alone: github.com is public, and
// myhost.com is nobody's business. The pattern engine deliberately
// does not tokenize bare domains in prose (a bare-domain regex would
// eat every mention of github.com); instead the operator teaches
// Tidegate which domains are theirs:
//
//	deny  <suffix>   always redact this domain and every subdomain
//	allow <suffix>   never redact, even inside URL hosts
//
// The lists live in hostlists.conf next to the main config, one entry
// per line, editable by hand or through the dashboard's Host lists
// screen. The loader stats the file on every redactor construction
// (cheap) and re-reads only when mtime or size changed, so edits go
// live for the Pad and the proxy without a restart.
package route

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// HostLists is the canonical, validated form of both lists.
type HostLists struct {
	Deny  []string
	Allow []string
}

// maxEntries caps the combined lists; the file is hand-maintained and
// anything past this is a script gone wrong, not a human.
const maxEntries = 1000

// Entry shape classes, resolved by the entry's edges (see
// denyRegexes): a value with word-char edges is matched as a whole
// word so teaching "sid" never eats "considered"; a dotted value is
// domain-matched with subdomains; anything else (paths, punctuation)
// is matched literally anywhere it appears.
var (
	hostnameEntryRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	wordEdge        = regexp.MustCompile(`^[a-z0-9][^\n]*[a-z0-9]$`)
)

// normalize validates and canonicalizes one entry: lowercase, trimmed,
// leading dot stripped, printable and bounded in length. Dotted
// entries must stay hostname-shaped (they are compiled into a domain
// suffix alternation); everything else is free-form. An empty result
// means invalid.
func normalize(entry string) string {
	s := strings.ToLower(strings.TrimSpace(entry))
	s = strings.TrimPrefix(s, ".")
	if s == "" || len(s) > 253 {
		return ""
	}
	if strings.ContainsAny(s, "\n\r	\x00") {
		return ""
	}
	if strings.Contains(s, ".") && !hostnameEntryRe.MatchString(s) {
		return "" // dotted entries compile into a domain suffix — must stay host-shaped
	}
	return s
}

// hostListFileHeader is written on every save so a hand-edited file
// stays self-describing.
const hostListFileHeader = `# Tidegate taught lists — teach it what the patterns cannot guess.
# deny  <value>  always redact (domain → also subdomains; plain word →
#                 whole word; anything else → literal match)
# allow <value>  never redact — silences ANY pattern matching exactly it
# Edited by hand or via the dashboard's Lists screen. Applied live.
`

// HostListLoader reads and writes the hostlists file with mtime-based
// caching. Safe for concurrent use.
type HostListLoader struct {
	path string

	mu      sync.Mutex
	cached  HostLists
	modTime time.Time
	size    int64
	missing bool
	finger  string
}

// NewHostListLoader returns a loader for the given file path. The file
// may not exist yet; that is the empty list, not an error.
func NewHostListLoader(path string) *HostListLoader {
	return &HostListLoader{path: path, missing: true}
}

// Get returns the current lists, re-reading the file only when its
// mtime or size changed since the last read.
func (l *HostListLoader) Get() HostLists {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, err := os.Stat(l.path)
	if err != nil {
		if !l.missing {
			l.cached = HostLists{}
			l.missing = true
			l.finger = ""
		}
		return HostLists{}
	}
	if !l.missing && st.ModTime().Equal(l.modTime) && st.Size() == l.size {
		return l.cached
	}
	hl := parseHostListFile(l.path)
	l.cached = hl
	l.modTime = st.ModTime()
	l.size = st.Size()
	l.missing = false
	l.finger = hostListFingerprint(hl)
	return hl
}

// Fingerprint returns a stable hash of the current lists, empty for
// the empty list. It joins the redaction cache key so teaching a new
// domain never serves stale cached output.
func (l *HostListLoader) Fingerprint() string {
	l.Get() // refresh cache if the file changed
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.finger
}

// Set validates both lists and writes them atomically (temp file +
// rename), updating the cache.
func (l *HostListLoader) Set(deny, allow []string) (HostLists, error) {
	hl, err := validateLists(deny, allow)
	if err != nil {
		return HostLists{}, err
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return HostLists{}, fmt.Errorf("hostlists dir: %w", err)
	}
	var b strings.Builder
	b.WriteString(hostListFileHeader)
	for _, d := range hl.Deny {
		fmt.Fprintf(&b, "deny %s\n", d)
	}
	for _, a := range hl.Allow {
		fmt.Fprintf(&b, "allow %s\n", a)
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return HostLists{}, fmt.Errorf("write hostlists: %w", err)
	}
	if err := os.Rename(tmp, l.path); err != nil {
		os.Remove(tmp)
		return HostLists{}, fmt.Errorf("rename hostlists: %w", err)
	}
	l.mu.Lock()
	l.cached = hl
	l.missing = false
	l.finger = hostListFingerprint(hl)
	l.mu.Unlock()
	return hl, nil
}

// Path returns the file path (read-only use).
func (l *HostListLoader) Path() string { return l.path }

// validateLists normalizes, dedupes, sorts and caps the entries.
func validateLists(deny, allow []string) (HostLists, error) {
	canon := func(in []string) []string {
		seen := make(map[string]bool, len(in))
		out := make([]string, 0, len(in))
		for _, e := range in {
			if n := normalize(e); n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
		sort.Strings(out)
		return out
	}
	hl := HostLists{Deny: canon(deny), Allow: canon(allow)}
	if len(hl.Deny)+len(hl.Allow) > maxEntries {
		return HostLists{}, fmt.Errorf("too many entries (max %d)", maxEntries)
	}
	// Allow wins over deny on overlap — drop the denied entry so the
	// file never carries a rule that cannot fire.
	allowSet := make(map[string]bool, len(hl.Allow))
	for _, a := range hl.Allow {
		allowSet[a] = true
	}
	denyKept := hl.Deny[:0]
	for _, d := range hl.Deny {
		if !allowSet[d] {
			denyKept = append(denyKept, d)
		}
	}
	hl.Deny = denyKept
	return hl, nil
}

// parseHostListFile reads the file, skipping blanks, comments and
// malformed lines (hand-edited files degrade, they never fail).
func parseHostListFile(path string) HostLists {
	data, err := os.ReadFile(path)
	if err != nil {
		return HostLists{}
	}
	var deny, allow []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		verb, rest, ok := strings.Cut(line, " ")
		if !ok {
			verb, rest, ok = strings.Cut(line, "\t")
		}
		if !ok {
			continue
		}
		if n := normalize(rest); n == "" {
			continue
		}
		switch strings.ToLower(verb) {
		case "deny":
			deny = append(deny, normalize(rest))
		case "allow":
			allow = append(allow, normalize(rest))
		}
	}
	// Cap to maxEntries — a hand-edited file over the limit keeps the
	// first entries rather than silently dropping everything (which
	// would disable all taught redaction with no signal).
	if len(deny)+len(allow) > maxEntries {
		if len(deny) > maxEntries {
			deny = deny[:maxEntries]
			allow = nil
		} else {
			allow = allow[:maxEntries-len(deny)]
		}
	}
	hl, _ := validateLists(deny, allow) // parse output is already canonical
	return hl
}

// hostListFingerprint hashes the canonical lists; "" for empty.
func hostListFingerprint(hl HostLists) string {
	if len(hl.Deny) == 0 && len(hl.Allow) == 0 {
		return ""
	}
	h := sha256.New()
	for _, d := range hl.Deny {
		fmt.Fprintf(h, "d:%s\n", d)
	}
	for _, a := range hl.Allow {
		fmt.Fprintf(h, "a:%s\n", a)
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// denyPattern describes one synthesized pattern from the taught list.
type denyPattern struct {
	regex    *regexp.Regexp
	category string // token category for matches of this shape
}

// denyRegexes compiles the taught deny entries into up to three
// patterns by shape (general list, not hostnames only):
//
//   - dotted entries (myhost.com) → domain suffix match
//     with dot-boundaries: claims www.mail.myhost.com but never
//     notmyhost.com. Category HOST.
//   - dotless entries with word-char edges (springtide, hunter2,
//     "my secret password") → \b-anchored whole-word match, so
//     teaching "sid" never eats "considered". Category CUSTOM.
//   - entries with non-word edges (/srv/kokoro) → literal substring
//     match anywhere. Category CUSTOM.
//
// All case-insensitive; QuoteMeta keeps every entry literal.
func denyRegexes(deny []string) []denyPattern {
	var hosts, words, literals []string
	for _, d := range deny {
		switch {
		case strings.Contains(d, "."):
			hosts = append(hosts, regexp.QuoteMeta(d))
		case wordEdge.MatchString(d):
			words = append(words, regexp.QuoteMeta(d))
		default:
			literals = append(literals, regexp.QuoteMeta(d))
		}
	}
	var out []denyPattern
	if len(hosts) > 0 {
		out = append(out, denyPattern{
			regex:    regexp.MustCompile(`(?i)\b(?:[a-z0-9\-]+\.)*(?:` + strings.Join(hosts, "|") + `)\b`),
			category: "HOST",
		})
	}
	if len(words) > 0 {
		// The dot-prefix construct lets a dotless entry claim a whole
		// host built on it (teaching "localdomain" redacts
		// mailserver1.localdomain whole, not just the suffix) while
		// still matching the bare word — and \b keeps "springtides"
		// and "considered" out when "springtide"/"sid" are taught.
		out = append(out, denyPattern{
			regex:    regexp.MustCompile(`(?i)\b(?:[a-z0-9\-]+\.)*(?:` + strings.Join(words, "|") + `)\b`),
			category: "CUSTOM",
		})
	}
	if len(literals) > 0 {
		out = append(out, denyPattern{
			regex:    regexp.MustCompile(`(?i)(?:` + strings.Join(literals, "|") + `)`),
			category: "CUSTOM",
		})
	}
	return out
}

// taughtAllowedFunc builds the Redactor exemption hook from the allow
// list — general, not hostnames only: ANY pattern match whose value
// an allow entry claims passes through untouched. A pattern that
// over-fires on a value Earl knows is harmless (a test card number, a
// taught-safe word) is silenced by teaching it. Dotted entries claim
// by domain suffix (allowing the DOMAIN github.com does not un-redact
// the EMAIL earl@github.com — the "@" is not a dot boundary); word
// and literal entries claim only exact-equal values.
func taughtAllowedFunc(allow []string) func(category, value string) bool {
	var hosts []string
	set := make(map[string]bool, len(allow))
	for _, a := range allow {
		if strings.Contains(a, ".") {
			hosts = append(hosts, a)
		}
		set[a] = true
	}
	hostSet := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		hostSet[h] = true
	}
	return func(category, value string) bool {
		if value == "" {
			return false
		}
		// Greedy patterns (credit_card) can swallow edge separators
		// into the matched span; entries never carry them (normalize
		// trims), so trim the value before the exact-match lookup.
		v := strings.ToLower(strings.Trim(value, " 	-"))
		v = strings.TrimSuffix(v, ".")
		if set[v] {
			return true
		}
		// Domain-suffix walk for dotted allow entries (HOST matches:
		// URL hosts, labeled hosts, taught denies).
		if category == "HOST" {
			for {
				i := strings.IndexByte(v, '.')
				if i < 0 {
					return false
				}
				v = v[i+1:]
				if hostSet[v] {
					return true
				}
			}
		}
		return false
	}
}
