package route

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qo-roj/tidegate/internal/rules"
)

// makeHostListRouter builds a Router with url_hostname enabled plus a
// hostlists loader over a temp file — the same shape the gateway and
// the Pad use.
func makeHostListRouter(t *testing.T, fileContent string) (*Router, *HostListLoader) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "hostlists.conf")
	if fileContent != "" {
		if err := os.WriteFile(path, []byte(fileContent), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := rules.ParseConfigBytes([]byte(`
[redaction.patterns]
url_hostname = true
`), "user")
	if err != nil {
		t.Fatal(err)
	}
	rs := rules.BuildRuleSet(cfg, "test")
	loader := NewHostListLoader(path)
	return New(rs, nil, nil).WithHostLists(loader), loader
}

// Earl's case: myhost.com taught as deny — bare prose mentions and URL
// hosts both tokenize; untaught public domains in the same text stay
// readable.
func TestHostDenylistBareProse(t *testing.T) {
	r, _ := makeHostListRouter(t, "deny myhost.com\n")
	red := r.newRedactor()
	out, s := red.Redact("check www.myhost.com and bare myhost.com, docs at github.com\n")
	if !strings.Contains(out, "check [TG:HOST:1:00000000] and bare [TG:HOST:2:00000000]") {
		t.Errorf("taught domain not redacted in prose: %q", out)
	}
	if !strings.Contains(out, "github.com") {
		t.Errorf("untaught public domain was redacted: %q", out)
	}
	if s["host_denylist"] != 2 {
		t.Errorf("summary = %v, want host_denylist: 2", s)
	}
}

// Dot-boundary: notmyhost.com must not match the taught myhost.com,
// and a dotless entry covers single-label internal suffixes like
// mailserver1.localdomain.
func TestHostDenylistBoundaries(t *testing.T) {
	r, _ := makeHostListRouter(t, "deny myhost.com\ndeny localdomain\n")
	red := r.newRedactor()
	out, _ := red.Redact("notmyhost.com is fine but mailserver1.localdomain is ours\n")
	if !strings.Contains(out, "notmyhost.com") {
		t.Errorf("dot-boundary violated — notmyhost.com should survive: %q", out)
	}
	if strings.Contains(out, "mailserver1") {
		t.Errorf("the whole taught host including its label must tokenize: %q", out)
	}
	if !strings.Contains(out, "but [TG:CUSTOM:1:00000000] is ours") {
		t.Errorf("dotless suffix not redacted whole: %q", out)
	}
}

// The allow list suppresses HOST-category patterns: an allowlisted
// github.com stays readable inside a URL where url_hostname would
// otherwise tokenize it. Other categories are untouched by the hook.
func TestHostAllowlistSuppressesURLHost(t *testing.T) {
	r, _ := makeHostListRouter(t, "allow github.com\n")
	red := r.newRedactor()
	out, s := red.Redact("see https://github.com/qo-roj/tidegate and email me at x@y.com\n")
	if !strings.Contains(out, "https://github.com/qo-roj/tidegate") {
		t.Errorf("allowlisted URL host was redacted: %q", out)
	}
	if !strings.Contains(out, "[TG:EMAIL:") {
		t.Errorf("email should still redact with an allowlist active: %q", out)
	}
	if _, ok := s["url_hostname"]; ok {
		t.Errorf("url_hostname counted an exempted match: %v", s)
	}
}

// Without the allowlist the same URL host tokenizes — proves the
// suppression above is the hook, not a broken pattern.
func TestURLHostRedactsWithoutAllowlist(t *testing.T) {
	r, _ := makeHostListRouter(t, "")
	red := r.newRedactor()
	out, _ := red.Redact("see https://github.com/qo-roj/tidegate\n")
	if !strings.Contains(out, "[TG:HOST:") {
		t.Errorf("url_hostname inactive: %q", out)
	}
}

// Edits apply live: Set writes the file, the loader's mtime check
// picks it up on the next redactor construction, and the fingerprint
// changes so the redaction cache can never serve stale output.
func TestHostListsLiveEditAndFingerprint(t *testing.T) {
	r, loader := makeHostListRouter(t, "")
	f0 := r.redactionFingerprint()

	if _, err := loader.Set([]string{"myhost.com"}, nil); err != nil {
		t.Fatal(err)
	}
	if f1 := r.redactionFingerprint(); f1 == f0 {
		t.Errorf("fingerprint did not change after teaching a domain")
	}
	red := r.newRedactor()
	out, _ := red.Redact("bare myhost.com mention\n")
	if !strings.Contains(out, "[TG:HOST:") {
		t.Errorf("live edit not picked up: %q", out)
	}
}

// Allow wins over deny: Set drops a denied entry that is also allowed
// so the file never carries a rule that cannot fire.
func TestAllowWinsOverDeny(t *testing.T) {
	r, _ := makeHostListRouter(t, "")
	loader := r.HostLists
	hl, err := loader.Set([]string{"myhost.com", "github.com"}, []string{"github.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range hl.Deny {
		if d == "github.com" {
			t.Errorf("denied github.com survived an allow of the same domain: %v", hl.Deny)
		}
	}
	red := r.newRedactor()
	out, _ := red.Redact("https://github.com/x and bare myhost.com\n")
	if !strings.Contains(out, "https://github.com/x") {
		t.Errorf("allow should suppress the URL host: %q", out)
	}
	if !strings.Contains(out, "[TG:HOST:") {
		t.Errorf("deny of myhost.com lost: %q", out)
	}
}

// Hand-edited files degrade, they never fail: comments, blank lines
// and verbless lines are skipped; entries are normalized (case,
// leading dot). Multi-word values are valid general entries now —
// only control characters and over-long entries are rejected.
func TestHostListsFileParsing(t *testing.T) {
	r, loader := makeHostListRouter(t, `
# a comment

deny .MYHOST.com
allow Github.COM
garbage line without verb
deny my secret project name
`)
	hl := loader.Get()
	if len(hl.Deny) != 2 || hl.Deny[0] != "my secret project name" || hl.Deny[1] != "myhost.com" {
		t.Errorf("deny = %v, want sorted [my secret project name myhost.com]", hl.Deny)
	}
	if len(hl.Allow) != 1 || hl.Allow[0] != "github.com" {
		t.Errorf("allow = %v, want [github.com]", hl.Allow)
	}
	_ = r
}

// The file Set writes is the canonical form — round-trip stable.
func TestHostListsSetRoundTrip(t *testing.T) {
	_, loader := makeHostListRouter(t, "")
	if _, err := loader.Set([]string{"Myhost.COM", "localdomain"}, []string{"github.com"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(loader.Path())
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"deny myhost.com", "deny localdomain", "allow github.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("file missing %q:\n%s", want, text)
		}
	}
	hl := NewHostListLoader(loader.Path()).Get()
	if len(hl.Deny) != 2 || len(hl.Allow) != 1 {
		t.Errorf("round-trip = %v", hl)
	}
}

// The general list: a dotless entry matches as a whole word —
// teaching "springtide" redacts every occurrence but never eats
// "springtides", and teaching "sid" leaves "considered" alone.
func TestGeneralDenyWholeWord(t *testing.T) {
	r, _ := makeHostListRouter(t, "deny springtide\ndeny sid\n")
	red := r.newRedactor()
	out, s := red.Redact("Project springtide runs on host sid, but springtides and considered stay\n")
	if !strings.Contains(out, "Project [TG:CUSTOM:1:00000000] runs on host [TG:CUSTOM:2:00000000]") {
		t.Errorf("taught words not redacted: %q", out)
	}
	if !strings.Contains(out, "springtides and considered stay") {
		t.Errorf("word boundary violated: %q", out)
	}
	if s["custom_denylist"] != 2 {
		t.Errorf("summary = %v, want custom_denylist: 2", s)
	}
}

// Non-word-edge entries (paths) match literally anywhere — exactly
// the taught span is replaced, structure around it stays readable.
func TestGeneralDenyLiteralPath(t *testing.T) {
	r, _ := makeHostListRouter(t, "deny /srv/kokoro\n")
	red := r.newRedactor()
	out, _ := red.Redact("model lives at /srv/kokoro and data at /mnt/srv/kokoro/x\n")
	if strings.Contains(out, "kokoro") {
		t.Errorf("literal path entry not redacted everywhere: %q", out)
	}
	if !strings.Contains(out, "model lives at [TG:CUSTOM:1:00000000] and data at /mnt[TG:CUSTOM:1:00000000]/x") {
		t.Errorf("taught span not replaced exactly: %q", out)
	}
}

// A multi-word value with spaces is one taught value, matched whole.
func TestGeneralDenyMultiWord(t *testing.T) {
	r, _ := makeHostListRouter(t, "deny springtide relay alpha\n")
	red := r.newRedactor()
	out, _ := red.Redact("the codename is springtide relay alpha, handle with care\n")
	if !strings.Contains(out, "codename is [TG:CUSTOM:1:00000000], handle") {
		t.Errorf("multi-word value not matched whole: %q", out)
	}
}

// The general allow list silences ANY pattern matching exactly the
// taught value — a Luhn-valid test card number becomes readable.
func TestGeneralAllowSilencesCreditCard(t *testing.T) {
	r, _ := makeHostListRouter(t, "allow 4111 1111 1111 1111\n")
	red := r.newRedactor()
	out, s := red.Redact("test card 4111 1111 1111 1111 works\n")
	if !strings.Contains(out, "4111 1111 1111 1111") {
		t.Errorf("allowlisted test card was tokenized: %q", out)
	}
	if _, ok := s["credit_card"]; ok {
		t.Errorf("exempted CC counted in summary: %v", s)
	}
	// A different Luhn-valid PAN still tokenizes — the allow is
	// exact-value, not a shape exemption.
	out2, _ := r.newRedactor().Redact("real card 5500 0055 5555 5559 here\n")
	if !strings.Contains(out2, "[TG:CC:") {
		t.Errorf("other PAN should still tokenize: %q", out2)
	}
}

// A key-shaped string taught as deny — a vendor-unknown token (no
// pattern owns it) the user pastes into the Lists. Word-shaped
// entries (alphanumeric, hyphens, underscores) match whole via the
// dot-prefix construct; teaching the key redacts every occurrence
// without relying on a vendor prefix.
func TestGeneralDenyCustomKey(t *testing.T) {
	key := "sk-cus-9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c"
	r, _ := makeHostListRouter(t, "deny "+key+"\n")
	red := r.newRedactor()
	out, _ := red.Redact("set OPENAI_API_KEY=" + key + " and also " + key + " again\n")
	if strings.Contains(out, key) {
		t.Errorf("taught key still visible: %q", out)
	}
	if !strings.Contains(out, "[TG:CUSTOM:") {
		t.Errorf("taught key not tokenized as CUSTOM: %q", out)
	}
}

// A hand-edited file over the entry cap must keep the first
// maxEntries entries, not silently drop everything (the pre-fix
// behavior disabled all taught redaction with no signal).
func TestParseHostListFileOverflowCaps(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxEntries+50; i++ {
		fmt.Fprintf(&b, "deny host%04d.local\n", i)
	}
	r, _ := makeHostListRouter(t, b.String())
	hl := r.HostLists.Get()
	if len(hl.Deny) != maxEntries {
		t.Errorf("overflow file: got %d entries, want capped %d (drop-everything regression)", len(hl.Deny), maxEntries)
	}
	if hl.Deny[0] != "host0000.local" || hl.Deny[maxEntries-1] != "host0999.local" {
		t.Errorf("cap kept the wrong entries: first=%q last=%q", hl.Deny[0], hl.Deny[maxEntries-1])
	}
}

// Allowing the DOMAIN github.com must not un-redact the EMAIL
// earl@github.com — the suffix walk only applies to HOST matches.
func TestGeneralAllowDomainDoesNotLeakEmail(t *testing.T) {
	r, _ := makeHostListRouter(t, "allow github.com\n")
	red := r.newRedactor()
	out, _ := red.Redact("mail earl@github.com about it\n")
	if !strings.Contains(out, "[TG:EMAIL:") {
		t.Errorf("email on an allowlisted domain leaked: %q", out)
	}
}
