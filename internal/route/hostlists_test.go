package route

import (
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
	if !strings.Contains(out, "but [TG:HOST:1:00000000] is ours") {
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
// and malformed entries are skipped; entries are normalized (case,
// leading dot).
func TestHostListsFileParsing(t *testing.T) {
	r, loader := makeHostListRouter(t, `
# a comment

deny .MYHOST.com
allow Github.COM
garbage line without verb
deny bad entry with spaces!
`)
	hl := loader.Get()
	if len(hl.Deny) != 1 || hl.Deny[0] != "myhost.com" {
		t.Errorf("deny = %v, want [myhost.com]", hl.Deny)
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
