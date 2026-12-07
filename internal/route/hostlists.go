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

var entryRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// normalize validates and canonicalizes one entry: lowercase, no
// leading dot, hostname-shaped. An empty result means invalid.
func normalize(entry string) string {
	s := strings.ToLower(strings.TrimSpace(entry))
	s = strings.TrimPrefix(s, ".")
	if s == "" || len(s) > 253 || !entryRe.MatchString(s) {
		return ""
	}
	return s
}

// hostListFileHeader is written on every save so a hand-edited file
// stays self-describing.
const hostListFileHeader = `# Tidegate host lists — teach it which domains are yours.
# deny  <suffix>  always redact this domain and every subdomain
# allow <suffix>  never redact, even inside URL hosts
# Edited by hand or via the dashboard's Host lists screen. Applied live.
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

// hostDenyRegex builds the suffix-match regex from the deny list.
// Dot-boundary matching on both ends: entry myhost.com claims
// myhost.com and www.mail.myhost.com but never notmyhost.com; a
// dotless entry like localdomain claims mailserver1.localdomain.
// The (?i) covers capitalized spellings; QuoteMeta keeps entries
// literal.
func hostDenyRegex(deny []string) *regexp.Regexp {
	parts := make([]string, len(deny))
	for i, d := range deny {
		parts[i] = regexp.QuoteMeta(d)
	}
	return regexp.MustCompile(`(?i)\b(?:[a-z0-9\-]+\.)*(?:` + strings.Join(parts, "|") + `)\b`)
}

// hostAllowedFunc builds the Redactor exemption hook from the allow
// list. It is scoped to the HOST category: an allowlisted domain
// never tokenizes as a hostname (URL hosts, labeled hosts, taught
// denies), while emails, IPs and every other category stay under
// their own rules — allowlisting a domain must not weaken anything
// else. The suffix walk handles any subdomain depth.
func hostAllowedFunc(allow []string) func(category, value string) bool {
	set := make(map[string]bool, len(allow))
	for _, a := range allow {
		set[a] = true
	}
	return func(category, value string) bool {
		if category != "HOST" || value == "" {
			return false
		}
		v := strings.ToLower(strings.TrimSuffix(value, "."))
		for {
			if set[v] {
				return true
			}
			i := strings.IndexByte(v, '.')
			if i < 0 {
				return false
			}
			v = v[i+1:]
		}
	}
}
