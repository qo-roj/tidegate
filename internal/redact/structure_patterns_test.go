package redact

import (
	"regexp"
	"strings"
	"testing"
)

// newTestRedactor builds a Redactor with only the named patterns enabled.
func newTestRedactor(names ...string) *Redactor {
	r := New().WithPatterns(AllPatterns())
	for _, p := range r.patterns {
		p.Enabled = false
	}
	for _, p := range r.patterns {
		for _, n := range names {
			if p.Name == n {
				p.Enabled = true
			}
		}
	}
	return r
}

func TestSyslogHostnameRedacts(t *testing.T) {
	r := newTestRedactor("syslog_hostname")
	in := "Sep  3 17:54:01 himbeerkuchen systemd[1]: Started Daily apt download.\n"
	out, s := r.Redact(in)
	if !strings.Contains(out, "[TG:HOST:1:00000000] systemd[1]") {
		t.Errorf("hostname not redacted: %q", out)
	}
	if !strings.Contains(out, "Sep  3 17:54:01") {
		t.Errorf("timestamp was altered: %q", out)
	}
	if s["syslog_hostname"] != 1 {
		t.Errorf("summary = %v, want syslog_hostname: 1", s)
	}
}

func TestSyslogHostnameISOTimestamp(t *testing.T) {
	r := newTestRedactor("syslog_hostname")
	out, _ := r.Redact("2026-09-03T17:54:03.123456+02:00 rotten-berry sshd[4242]: Failed password\n")
	if !strings.Contains(out, "[TG:HOST:1:00000000] sshd[4242]") {
		t.Errorf("ISO-format hostname not redacted: %q", out)
	}
}

func TestSyslogHostnameDedup(t *testing.T) {
	r := newTestRedactor("syslog_hostname")
	out, s := r.Redact("Sep  3 17:54:01 host-a kernel: x\nSep  3 17:54:02 host-a kernel: y\nSep  3 17:54:03 host-b kernel: z\n")
	if got := strings.Count(out, "[TG:HOST:1:00000000]"); got != 2 {
		t.Errorf("same hostname should reuse token, got %d HOST:1 in %q", got, out)
	}
	if !strings.Contains(out, "[TG:HOST:2:00000000]") || strings.Count(out, "[TG:HOST:2:00000000]") != 1 {
		t.Errorf("second hostname should get HOST:2, got %q", out)
	}
	if s["syslog_hostname"] != 3 {
		t.Errorf("summary = %v, want 3", s)
	}
}

// Access-log vhost pattern: Apache/nginx combined logs with a leading
// virtual host (`vhost[:port] client - - [dd/Mon/yyyy:…]`) must tokenize
// only the vhost. Found live by Earl: myhost.com survived redaction while
// the client IP was tokenized (2026-10-01).
func TestAccesslogHostnameRedacts(t *testing.T) {
	r := newTestRedactor("accesslog_hostname")
	in := `myhost.com:443 203.0.113.7 - - [01/Oct/2026:14:44:22 +0200] "GET /en/?id=147&view=category HTTP/1.1" 404 32445 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:148.0) Gecko/20100101 Firefox/148.0"` + "\n"
	out, s := r.Redact(in)
	if !strings.HasPrefix(out, "[TG:HOST:1:00000000]:443 203.0.113.7 - - [01/Oct/2026:14:44:22 +0200]") {
		t.Errorf("vhost not redacted with structure intact: %q", out)
	}
	if strings.Contains(out, "myhost.com") {
		t.Errorf("hostname survived redaction: %q", out)
	}
	if s["accesslog_hostname"] != 1 {
		t.Errorf("summary = %v, want accesslog_hostname: 1", s)
	}
}

// The exact form Earl pasted: client already tokenized by the IP pattern,
// vhost still plaintext. The pattern must survive [TG:IP:N] in the client
// field and not re-tokenize the IP token.
func TestAccesslogHostnameAfterIPRedaction(t *testing.T) {
	r := newTestRedactor("accesslog_hostname")
	in := `myhost.com:443 [TG:IP:1:00000000] - - [01/Oct/2026:14:44:22 +0200] "GET / HTTP/1.1" 404 32445 "-" "Mozilla/5.0"` + "\n"
	out, _ := r.Redact(in)
	if !strings.HasPrefix(out, "[TG:HOST:1:00000000]:443 [TG:IP:1:00000000] - - [01/Oct/2026:14:44:22 +0200]") {
		t.Errorf("unexpected output: %q", out)
	}
	restored := r.Restore(out)
	if restored != in {
		t.Errorf("restore round-trip failed:\n got %q\nwant %q", restored, in)
	}
}

func TestAccesslogHostnameVariants(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"no port", "api.example.org 192.168.1.5 - - [30/Sep/2026:23:59:59 +0000] \"POST /login HTTP/2.0\" 401 87 \"-\" \"-\"",
			"[TG:HOST:1:00000000] 192.168.1.5 - - [30/Sep/2026:23:59:59 +0000]"},
		{"rfc3339", "cdn.mycorp.internal:8443 [TG:IP:2:00000000] - - [2026-09-30T23:59:59Z] \"GET / HTTP/1.1\" 200 10 \"-\" \"-\"",
			"[TG:HOST:1:00000000]:8443 [TG:IP:2:00000000] - - [2026-09-30T23:59:59Z]"},
		{"dash client", "shop.example.net:443 - - - [01/Oct/2026:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"-\"",
			"[TG:HOST:1:00000000]:443 - - - [01/Oct/2026:00:00:00 +0000]"},
		{"ip vhost", "10.0.0.5:443 203.0.113.9 - - [01/Oct/2026:14:44:22 +0200] \"GET / HTTP/1.1\" 200 1 \"-\" \"-\"",
			"[TG:HOST:1:00000000]:443 203.0.113.9 - - [01/Oct/2026:14:44:22 +0200]"},
	}
	for _, tc := range cases {
		// Fresh redactor per case: counters accumulate across Redact calls
		// on a shared Redactor, so token numbers would drift.
		r := newTestRedactor("accesslog_hostname")
		out, _ := r.Redact(tc.in + "\n")
		if !strings.HasPrefix(out, tc.want) {
			t.Errorf("%s: got %q, want prefix %q", tc.name, out, tc.want)
		}
	}
}

// Prose must pass through untouched: the pattern is structure-anchored, so
// a hostname in prose, a normal combined log without vhost, dated prose and
// mid-line occurrences all stay readable.
func TestAccesslogHostnameProseSafety(t *testing.T) {
	r := newTestRedactor("accesslog_hostname")
	cases := []string{
		"You can run it on myhost.com:443 - see our docs for details.",
		"203.0.113.7 - - [01/Oct/2026:14:44:22 +0200] \"GET / HTTP/1.1\" 200 512 \"-\" \"curl\" (no vhost)",
		"Check https://myhost.com:443 - - [careful] mid-line",
		"myhost.com is where the dash dash - - shape appears in prose [01/Oct/2026:14:44:22 +0200] but not at line start with a client field.",
		"2026-09-30 somehost - - [2026-09-30T10:00:00Z] dated prose lookalike",
	}
	for _, in := range cases {
		out, s := r.Redact(in + "\n")
		if out != in+"\n" {
			t.Errorf("prose modified: %q -> %q", in, out)
		}
		if len(s) != 0 {
			t.Errorf("prose produced redactions %v for %q", s, in)
		}
	}
}

// Same vhost across lines dedupes to one token; a second vhost gets its own.
func TestAccesslogHostnameDedup(t *testing.T) {
	r := newTestRedactor("accesslog_hostname")
	out, s := r.Redact("a.example.com:443 1.2.3.4 - - [01/Oct/2026:10:00:00 +0200] \"GET / HTTP/1.1\" 200 1 \"-\" \"-\"\n" +
		"a.example.com:443 1.2.3.4 - - [01/Oct/2026:10:00:01 +0200] \"GET / HTTP/1.1\" 200 1 \"-\" \"-\"\n" +
		"b.example.com:443 1.2.3.4 - - [01/Oct/2026:10:00:02 +0200] \"GET / HTTP/1.1\" 200 1 \"-\" \"-\"\n")
	if got := strings.Count(out, "[TG:HOST:1:00000000]"); got != 2 {
		t.Errorf("same vhost should reuse token, got %d HOST:1 in %q", got, out)
	}
	if strings.Count(out, "[TG:HOST:2:00000000]") != 1 {
		t.Errorf("second vhost should get HOST:2, got %q", out)
	}
	if s["accesslog_hostname"] != 3 {
		t.Errorf("summary = %v, want 3", s)
	}
}

// Ordering: with ipv4 also enabled, an IP-literal vhost is attributed to the
// IP pattern (which runs earlier and consumes the span), not to this pattern.
func TestAccesslogHostnameIPVhostAttribution(t *testing.T) {
	r := newTestRedactor("ipv4", "accesslog_hostname")
	out, s := r.Redact("10.0.0.5:443 203.0.113.9 - - [01/Oct/2026:14:44:22 +0200] \"GET / HTTP/1.1\" 200 1 \"-\" \"-\"\n")
	if !strings.Contains(out, "[TG:IP:1:00000000]:443 [TG:IP:2:00000000] - - ") {
		t.Errorf("IP vhost not attributed to IP pattern: %q", out)
	}
	if strings.Contains(out, "[TG:HOST:") {
		t.Errorf("vhost pattern stole an IP-literal vhost: %q", out)
	}
	if s["accesslog_hostname"] != 0 {
		t.Errorf("summary = %v, want no accesslog_hostname", s)
	}
}

// docroot_hostname: hostname as a DocumentRoot path segment. Found live by
// Earl (2026-10-01): Apache error log `client denied by server
// configuration: /var/www/myhost.com/htdocs/e424591d45b4.php` leaked the
// vhost in path position.
func TestDocrootHostnameRedacts(t *testing.T) {
	r := newTestRedactor("docroot_hostname")
	in := "[Thu Oct 01 15:07:51.712345 2026] [access_compat:error] [pid 2283163:tid 2283163] [client 203.0.113.9:60650] AH01797: client denied by server configuration: /var/www/myhost.com/htdocs/e424591d45b4.php\n"
	out, s := r.Redact(in)
	if !strings.Contains(out, "/var/www/[TG:HOST:1:00000000]/htdocs/e424591d45b4.php") {
		t.Errorf("docroot hostname not redacted: %q", out)
	}
	if strings.Contains(out, "myhost.com") {
		t.Errorf("hostname survived: %q", out)
	}
	if !strings.Contains(out, "[Thu Oct 01 15:07:51.712345 2026]") {
		t.Errorf("timestamp context altered: %q", out)
	}
	if s["docroot_hostname"] != 1 {
		t.Errorf("summary = %v, want docroot_hostname: 1", s)
	}
	restored := r.Restore(out)
	if restored != in {
		t.Errorf("restore round-trip failed:\n got %q\nwant %q", restored, in)
	}
}

func TestDocrootHostnameVariants(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plesk vhosts", "failed to open /var/www/vhosts/myhost.com/httpdocs/index.php",
			"/var/www/vhosts/[TG:HOST:1:00000000]/httpdocs/index.php"},
		{"srv www", "cannot read /srv/www/shop.example.net/htdocs/logo.png",
			"/srv/www/[TG:HOST:1:00000000]/htdocs/logo.png"},
		{"subdomain", "open() /var/www/api.mycorp.de/htdocs/health failed",
			"/var/www/[TG:HOST:1:00000000]/htdocs/health failed"},
	}
	for _, tc := range cases {
		r := newTestRedactor("docroot_hostname")
		out, _ := r.Redact(tc.in + "\n")
		if !strings.Contains(out, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, out, tc.want)
		}
	}
}

// Files directly under the webroot must not match (the trailing slash is
// what keeps plain filenames out).
func TestDocrootHostnameProseSafety(t *testing.T) {
	r := newTestRedactor("docroot_hostname")
	for _, in := range []string{
		"cat /var/www/index.html",
		"see /var/www/ for the docroot layout",
		"the file is /var/www/e424591d45b4.php",
		"discussed var/www paths in the docs today",
	} {
		out, s := r.Redact(in + "\n")
		if out != in+"\n" || len(s) != 0 {
			t.Errorf("prose modified: %q -> %q (%v)", in, out, s)
		}
	}
}

// url_hostname: host part of any scheme:// URL — referer fields, curl
// commands, endpoint dumps. The next leak class after the path-position
// vhost: access-log referers routinely carry the site's own URL.
func TestURLHostnameRedacts(t *testing.T) {
	r := newTestRedactor("url_hostname")
	in := `203.0.113.7 - - [01/Oct/2026:14:44:22 +0200] "GET /en/ HTTP/1.1" 200 512 "https://myhost.com/en/?ref=x" "Mozilla/5.0"` + "\n"
	out, s := r.Redact(in)
	if !strings.Contains(out, "\"https://[TG:HOST:1:00000000]/en/?ref=x\"") {
		t.Errorf("URL host not redacted: %q", out)
	}
	if s["url_hostname"] != 1 {
		t.Errorf("summary = %v, want url_hostname: 1", s)
	}
	restored := r.Restore(out)
	if restored != in {
		t.Errorf("restore round-trip failed:\n got %q\nwant %q", restored, in)
	}
}

func TestURLHostnameVariants(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"port survives", "curl -s https://api.mycorp.internal:8443/health",
			"curl -s https://[TG:HOST:1:00000000]:8443/health"},
		{"http scheme", "fetch http://cdn.example.net/js/app.js now",
			"fetch http://[TG:HOST:1:00000000]/js/app.js now"},
		{"userinfo stays out of group", "clone https://user@bitbucket.example.org/repo.git",
			"clone https://user@[TG:HOST:1:00000000]/repo.git"},
		{"ftp scheme", "get ftp://files.example.com/pub/data.tar.gz",
			"get ftp://[TG:HOST:1:00000000]/pub/data.tar.gz"},
	}
	for _, tc := range cases {
		r := newTestRedactor("url_hostname")
		out, _ := r.Redact(tc.in + "\n")
		if !strings.Contains(out, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, out, tc.want)
		}
	}
}

// Bare domain names in prose (not preceded by a scheme://) must not match.
func TestURLHostnameProseSafety(t *testing.T) {
	r := newTestRedactor("url_hostname")
	for _, in := range []string{
		"visit myhost.com for details",
		"the server shop.example.net is down",
		"see example.org/docs",
		"email me at bob@corp.example.com", // email pattern's business
	} {
		out, s := r.Redact(in + "\n")
		if out != in+"\n" || len(s) != 0 {
			t.Errorf("prose modified: %q -> %q (%v)", in, out, s)
		}
	}
}

// Phone must not eat log timestamps: `15:07:51.712345 2026` parsed as NANP
// 712-345-2026 (Earl's 2026-10-01 error-log report). The leading-context
// anchoring (line start or a non-word/non-separator char) prevents digit
// runs glued to `.`/`:`/`-` from matching.
func TestPhoneDoesNotEatTimestamps(t *testing.T) {
	cases := []string{
		"[Thu Oct 01 15:07:51.712345 2026] [access_compat:error] AH01797",
		"[2026-10-01T15:07:51.712345+02:00] something happened",
		"duration: 1.234567 seconds",
		"[pid 2283163:tid 2283163] worker exited",
	}
	for _, in := range cases {
		r := newTestRedactor("phone") // fresh per case
		out, s := r.Redact(in + "\n")
		if strings.Contains(out, "[TG:PHONE:") {
			t.Errorf("timestamp eaten: %q -> %q", in, out)
		}
		if len(s) != 0 {
			t.Errorf("false positive phone: %q -> %q (%v)", in, out, s)
		}
	}
	// The original phone forms still redact (regression guard).
	for _, in := range []string{
		"call 555-123-4567 now",
		"call 5551234567 now",
		"call (555) 123-4567 now",
		"call +1 (555) 123-4567 now",
		"call +49 170 1234567 now",
	} {
		r := newTestRedactor("phone")
		out, s := r.Redact(in + "\n")
		if !strings.Contains(out, "[TG:PHONE:1:00000000]") || s["phone"] != 1 {
			t.Errorf("phone form lost: %q -> %q (%v)", in, out, s)
		}
	}
}

func TestSyslogHostnameIgnoresMidLineTimestamps(t *testing.T) {
	r := newTestRedactor("syslog_hostname")
	out, s := r.Redact("The meeting notes say 17:54:01 himbeerkuchen and nothing else.")
	if out != "The meeting notes say 17:54:01 himbeerkuchen and nothing else." {
		t.Errorf("mid-line timestamp falsely matched: %q", out)
	}
	if len(s) != 0 {
		t.Errorf("unexpected redactions: %v", s)
	}
}

// Regression 2026-09-07 review: dated prose at line start ("Jan 15 09:30:00
// all hands on deck") matched the old timestamp+word shape and redacted the
// first word as a hostname. The pattern now requires the syslog process tag
// (`word…[pid]:`) that every real log line carries.
func TestSyslogHostnameIgnoresDatedProse(t *testing.T) {
	r := newTestRedactor("syslog_hostname")
	cases := []string{
		"Jan 15 09:30:00 all hands on deck at headquarters",
		"Jun  1 08:00:00 we deploy then run tests",
		"Dec 31 23:59:59 happy new year everyone",
		"2026-09-07T12:30:45Z everyone remembers this day fondly",
		"Sep  3 17:54:01 no tag means no log line here",
	}
	for _, c := range cases {
		out, s := r.Redact(c)
		if out != c {
			t.Errorf("dated prose falsely matched: %q → %q", c, out)
		}
		if len(s) != 0 {
			t.Errorf("false-positive summary on %q: %v", c, s)
		}
	}
}

// Kernel-style lines (no pid) and RFC5424-ish lines must still redact the
// hostname after the process-tag requirement was added.
func TestSyslogHostnameKernelAndTaglessProcess(t *testing.T) {
	cases := []string{
		"Sep  3 17:54:01 himbeerkuchen kernel: nf_conntrack: table full",
		"Sep  3 17:54:01 himbeerkuchen systemd[1]: Started Daily apt.",
		"2026-09-03T17:54:03.123456+02:00 rotten-berry sshd[4242]: Failed password",
	}
	for _, c := range cases {
		r := newTestRedactor("syslog_hostname") // fresh: each case expects HOST:1
		out, s := r.Redact(c)
		if !strings.Contains(out, "[TG:HOST:1:00000000]") {
			t.Errorf("real syslog line not redacted: %q → %q", c, out)
		}
		if s["syslog_hostname"] != 1 {
			t.Errorf("summary = %v, want syslog_hostname: 1 for %q", s, c)
		}
	}
}

func TestPasswdUsernameRedacts(t *testing.T) {
	r := newTestRedactor("passwd_username")
	in := "root:x:0:0:root:/root:/bin/bash\nsid:x:1000:1000:Sid Crab:/home/sid:/usr/bin/fish\n"
	out, s := r.Redact(in)
	if !strings.HasPrefix(out, "[TG:USER:1:00000000]:x:0:0:") {
		t.Errorf("first username not redacted: %q", out)
	}
	if !strings.Contains(out, "[TG:USER:2:00000000]:x:1000:1000:Sid Crab:/home/sid") {
		t.Errorf("second username not redacted: %q", out)
	}
	if s["passwd_username"] != 2 {
		t.Errorf("summary = %v, want 2", s)
	}
}

func TestPasswdUsernameIgnoresColonPairs(t *testing.T) {
	r := newTestRedactor("passwd_username")
	cases := []string{
		"user:password is a common example phrase",
		"username: admin",
		"localhost: 127.0.0.1",
		`"json_key": {"nested": 1}`,
		"# comment: explaining something",
		"time: 12:30 and time: 09:15",
		// Regression 2026-09-07 review: four-field colon-numeric prose
		// matched the old {1,128} password field. The field now accepts
		// only real passwd/shadow values (x, !/!!/*, $hash, empty).
		"video:1920:1080:60",
		"settings:default:100:200",
		"time:12:30:45 and the meeting started",
		"crop:320:240:16",
	}
	for _, c := range cases {
		out, s := r.Redact(c)
		if out != c {
			t.Errorf("false positive on %q → %q", c, out)
		}
		if len(s) != 0 {
			t.Errorf("false-positive summary on %q: %v", c, s)
		}
	}
}

// Real passwd/shadow field shapes must all still redact: the x placeholder,
// locked (! / !!), disabled (*), $-hashes, and passwordless (empty) fields.
func TestPasswdUsernameShadowVariants(t *testing.T) {
	r := newTestRedactor("passwd_username")
	cases := []string{
		"root:x:0:0:root:/root:/bin/bash",
		"lockeduser:!:19000:0:99999:7:::",
		"lockeduser2:!!:19000:0:99999:7:::",
		"daemon:*:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"sid:$6$rounds=656000$abc123$hashhash:19998:0:99999:7:::",
		"nopass::1000:1000::/home/n:/bin/sh",
	}
	for _, c := range cases {
		out, s := r.Redact(c)
		if !strings.HasPrefix(out, "[TG:USER:") {
			t.Errorf("shadow-style line not redacted: %q → %q", c, out)
		}
		if s["passwd_username"] != 1 {
			t.Errorf("summary = %v, want passwd_username: 1 for %q", s, c)
		}
	}
}

// Group-span patterns must keep the anchoring context (timestamp) while the
// redacted value round-trips through Restore.
func TestGroupPatternRestoreRoundTrip(t *testing.T) {
	r := newTestRedactor("syslog_hostname")
	in := "Sep  3 17:54:01 himbeerkuchen systemd[1]: Started\n"
	red, _ := r.Redact(in)
	restored := r.Restore(red)
	if restored != in {
		t.Errorf("round-trip mismatch:\nred:  %q\nwant: %q", restored, in)
	}
}

// Group indices that don't exist in a match must leave content untouched.
func TestGroupSpanMissingGroup(t *testing.T) {
	r := New()
	r.WithPatterns([]*Pattern{{
		Name:     "bogus_group",
		Regex:    regexp.MustCompile(`^(\w+) world`),
		Category: "TEST",
		Group:    5, // no such group
	}})
	out, s := r.Redact("hello world")
	if out != "hello world" {
		t.Errorf("out-of-range group redacted anyway: %q", out)
	}
	if len(s) != 0 {
		t.Errorf("unexpected summary: %v", s)
	}
}

// Phone covers international form (+ prefix) and the bare NANP form — a
// plain "555-123-4567" previously passed through despite the "or 10+ digits"
// comment. Bare 10-digit strings are covered deliberately: for a redaction
// tool a missed number is worse than a flagged order-ID. \b keeps it from
// matching inside longer digit runs.
func TestPhoneCoversNANPForm(t *testing.T) {
	r := newTestRedactor("phone")
	cases := []string{
		"call 555-123-4567 now",
		"call 5551234567 now",
		"call (555) 123-4567 now",
		"call +1 (555) 123-4567 now",
		"call +49 170 1234567 now",
	}
	for _, c := range cases {
		r := newTestRedactor("phone") // fresh: each case expects PHONE:1
		out, s := r.Redact(c)
		if !strings.Contains(out, "[TG:PHONE:1:00000000]") {
			t.Errorf("phone not redacted: %q → %q", c, out)
		}
		if s["phone"] != 1 {
			t.Errorf("summary = %v, want phone: 1 for %q", s, c)
		}
	}
	// Not phones: longer digit runs, dates, IPs — must not match the 3-3-4
	// shape. A bare 10-digit string is indistinguishable from a NANP
	// number, so order IDs DO match — accepted over-redaction (fail-safe
	// direction; tokens restore in responses).
	for _, c := range []string{
		"order 12345678901 done",
		"on 2026-09-07 at 12:30",
		"ip 10.1.2.3 end",
	} {
		out, s := r.Redact(c)
		if out != c || len(s) != 0 {
			t.Errorf("false positive: %q → %q (%v)", c, out, s)
		}
	}
	if out, _ := r.Redact("order 1234567890 done"); !strings.Contains(out, "[TG:PHONE:1:00000000]") {
		t.Errorf("bare 10-digit should match NANP shape (documented trade-off): %q", out)
	}
}

// ipv4_private must run before ipv4 (evaluation order in patternNames) so the
// private-range toggle is meaningful: with both enabled, RFC1918 addresses
// are attributed to ipv4_private; public ones to ipv4.
func TestIPv4PrivateOrdering(t *testing.T) {
	r := newTestRedactor("ipv4_private", "ipv4")
	out, s := r.Redact("10.1.2.3 and 172.20.1.5 and 8.8.8.8")
	if !strings.Contains(out, "[TG:IP:") {
		t.Errorf("addresses not redacted: %q", out)
	}
	if s["ipv4_private"] != 2 {
		t.Errorf("ipv4_private = %d, want 2 (10.x and 172.16-31.x)", s["ipv4_private"])
	}
	if s["ipv4"] != 1 {
		t.Errorf("ipv4 = %d, want 1 (public 8.8.8.8)", s["ipv4"])
	}
}

// Earl's pad test (2026-12-07): a spaced IBAN fell through to
// credit_card, which sliced a Luhn-valid 16-digit window out of the
// middle. With the spaced-group regex and iban ordered before
// credit_card, the whole IBAN is claimed as one span.
func TestIbanSpacedWhole(t *testing.T) {
	r := newTestRedactor("iban")
	out, s := r.Redact("IBAN NL76 7568 7578 8658 8767 8578 9757\n")
	if !strings.Contains(out, "IBAN [TG:IBAN:1:00000000]") {
		t.Errorf("spaced IBAN not redacted whole: %q", out)
	}
	if strings.Contains(out, "7568") {
		t.Errorf("IBAN digits leaked: %q", out)
	}
	if s["iban"] != 1 {
		t.Errorf("summary = %v, want iban: 1", s)
	}
}

func TestIbanCompactStillMatches(t *testing.T) {
	r := newTestRedactor("iban")
	out, _ := r.Redact("DE89370400440532013000\n")
	if !strings.Contains(out, "[TG:IBAN:1:00000000]") {
		t.Errorf("compact IBAN regressed: %q", out)
	}
}

func TestIbanBeforeCreditCard(t *testing.T) {
	// The exact line from Earl's pad: with both patterns enabled the
	// IBAN claims the span first — no Luhn-valid CC slice, no residue.
	r := newTestRedactor("iban", "credit_card")
	out, s := r.Redact("IBAN NL76 7568 7578 8658 8767 8578 9757\n")
	if !strings.Contains(out, "[TG:IBAN:1:00000000]") {
		t.Errorf("IBAN not claimed before credit_card: %q", out)
	}
	if strings.Contains(out, "[TG:CC:") {
		t.Errorf("credit card sliced the IBAN: %q", out)
	}
	if _, ok := s["credit_card"]; ok {
		t.Errorf("credit_card fired on IBAN digits: %v", s)
	}
}

// A 20-digit separated run is not a PAN (real PANs are 13-19 digits);
// every boundary-respecting window fails Luhn, so the whole run
// passes through — Earl's fake test card behaves this way by design.
func TestCreditCardTwentyDigitRunPasses(t *testing.T) {
	r := newTestRedactor("credit_card")
	out, s := r.Redact("Credit card number 7384 6865 6785 7558 8744\n")
	if strings.Contains(out, "[TG:CC:") {
		t.Errorf("20-digit run tokenized as CC: %q", out)
	}
	if _, ok := s["credit_card"]; ok {
		t.Errorf("summary should be empty: %v", s)
	}
}

func TestLabeledHostname(t *testing.T) {
	r := newTestRedactor("labeled_hostname")
	out, s := r.Redact("Hostname www.myhost.com myhost.com Https://myhost.com\n")
	if !strings.Contains(out, "Hostname [TG:HOST:1:00000000] myhost.com Https://myhost.com") {
		t.Errorf("labeled hostname not redacted: %q", out)
	}
	if s["labeled_hostname"] != 1 {
		t.Errorf("summary = %v, want labeled_hostname: 1", s)
	}
	// Prose mid-line never matches: no line-start label.
	out, _ = r.Redact("the hostname of that box is fine\n")
	if strings.Contains(out, "[TG:") {
		t.Errorf("prose false positive: %q", out)
	}
}

func TestCredentialLabels(t *testing.T) {
	r := newTestRedactor("credential_username", "credential_password")
	out, s := r.Redact("User: John \nPass: my secret password \n")
	if !strings.Contains(out, "User: [TG:USER:1:00000000]") {
		t.Errorf("labeled username not redacted: %q", out)
	}
	if !strings.Contains(out, "Pass: [TG:SECRET:1:00000000]") {
		t.Errorf("labeled password not redacted: %q", out)
	}
	if strings.Contains(out, "John") || strings.Contains(out, "secret password") {
		t.Errorf("credential values leaked: %q", out)
	}
	if s["credential_username"] != 1 || s["credential_password"] != 1 {
		t.Errorf("summary = %v", s)
	}
	// Prose with the words but no line-start label never matches.
	out, _ = r.Redact("Every user logs in with the pass phrase they like\n")
	if strings.Contains(out, "[TG:") {
		t.Errorf("prose false positive: %q", out)
	}
}

// Earl's full pad text, server-preset pattern set — the end-to-end
// expectation after the 2026-12-07 fixes.
func TestEarlPadScenario(t *testing.T) {
	r := newTestRedactor("ipv4", "phone", "url_hostname", "labeled_hostname",
		"credit_card", "iban", "credential_username", "credential_password")
	in := "IP address 1.1.1.1\n" +
		"Number +44 38648392748\n" +
		"Hostname www.myhost.com myhost.com Https://myhost.com\n" +
		"Credit card number 7384 6865 6785 7558 8744\n" +
		"IBAN NL76 7568 7578 8658 8767 8578 9757\n" +
		"User: John \n" +
		"Pass: my secret password \n"
	out, s := r.Redact(in)
	want := []string{
		"IP address [TG:IP:1:00000000]",
		"Number [TG:PHONE:1:00000000]",
		"Hostname [TG:HOST:",
		"myhost.com Https://[TG:HOST:",
		"Credit card number 7384 6865 6785 7558 8744",
		"IBAN [TG:IBAN:1:00000000]",
		"User: [TG:USER:1:00000000]",
		"Pass: [TG:SECRET:1:00000000]",
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in output:\n%s", w, out)
		}
	}
	// The Hostname line carries exactly two HOST tokens: the labeled
	// value and the URL host. url_hostname runs before
	// labeled_hostname, so the URL host is HOST:1 and the labeled
	// value HOST:2.
	if got := strings.Count(out, "[TG:HOST:"); got != 2 {
		t.Errorf("want 2 HOST tokens on the hostname line, got %d:\n%s", got, out)
	}
	for _, leak := range []string{"1.1.1.1", "38648392748", "www.myhost.com Https", "NL76", "John", "secret password"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in output:\n%s", leak, out)
		}
	}
	if s["iban"] != 1 || s["credit_card"] != 0 {
		t.Errorf("summary = %v", s)
	}
}

// The Exempt hook (user-taught host allowlist) suppresses tokenization
// of allowlisted HOST values on BOTH replacement paths — group-span
// and whole-match — and keeps them out of the summary.
func TestExemptHookSuppresses(t *testing.T) {
	r := newTestRedactor("ipv4")
	r.Exempt = func(category, value string) bool {
		return category == "IP" && value == "8.8.8.8"
	}
	out, s := r.Redact("dns at 8.8.8.8 and lan at 10.1.2.3\n")
	if !strings.Contains(out, "8.8.8.8") {
		t.Errorf("exempted value was tokenized: %q", out)
	}
	if !strings.Contains(out, "[TG:IP:1:00000000]") {
		t.Errorf("non-exempted value not tokenized: %q", out)
	}
	if s["ipv4"] != 1 {
		t.Errorf("summary should count only the non-exempt match: %v", s)
	}

	// Group path: url_hostname redacts only group 1 (the host); an
	// exemption on the group value must leave the whole URL intact.
	r2 := newTestRedactor("url_hostname")
	r2.Exempt = func(category, value string) bool {
		return category == "HOST" && value == "github.com"
	}
	out2, _ := r2.Redact("see https://github.com/qo-roj/tidegate now\n")
	if out2 != "see https://github.com/qo-roj/tidegate now\n" {
		t.Errorf("group-path exemption failed: %q", out2)
	}
}
