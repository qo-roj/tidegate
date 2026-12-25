package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "tidegate.conf")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParseConfigBasic(t *testing.T) {
	content := `
# Basic config
[block]
~/.ssh/id_*
/etc/shadow

[local-only]
~/.config/himalaya/*
/var/log/**

[redact]
~/.zsh_history

[redaction.patterns]
ipv4 = true
email = false
`
	path := writeTestConfig(t, content)
	cfg, err := ParseConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	if len(cfg.Blocks) != 2 {
		t.Errorf("expected 2 block rules, got %d", len(cfg.Blocks))
	}
	if len(cfg.LocalOnly) != 2 {
		t.Errorf("expected 2 local-only rules, got %d", len(cfg.LocalOnly))
	}
	if len(cfg.Redact) != 1 {
		t.Errorf("expected 1 redact rule, got %d", len(cfg.Redact))
	}

	if cfg.Patterns["ipv4"] != true {
		t.Error("ipv4 should be enabled")
	}
	if cfg.Patterns["email"] != false {
		t.Error("email should be disabled")
	}
}

func TestParseConfigAgentRules(t *testing.T) {
	content := `
[block]
~/.ssh/**

[agent:claude]
[redact]
~/projects/**

[agent:codex]
[block]
~/projects/company-internal/**
`
	path := writeTestConfig(t, content)
	cfg, err := ParseConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	if len(cfg.AgentRules) != 2 {
		t.Fatalf("expected 2 agent rule sets, got %d", len(cfg.AgentRules))
	}

	claudeRules, ok := cfg.AgentRules["claude"]
	if !ok {
		t.Fatal("missing claude agent rules")
	}
	if len(claudeRules.Redact) != 1 {
		t.Errorf("claude should have 1 redact rule, got %d", len(claudeRules.Redact))
	}

	codexRules, ok := cfg.AgentRules["codex"]
	if !ok {
		t.Fatal("missing codex agent rules")
	}
	if len(codexRules.Blocks) != 1 {
		t.Errorf("codex should have 1 block rule, got %d", len(codexRules.Blocks))
	}
}

func TestParseConfigPreset(t *testing.T) {
	content := `
[preset]
desktop
`
	path := writeTestConfig(t, content)
	cfg, err := ParseConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Preset != "desktop" {
		t.Errorf("expected preset 'desktop', got '%s'", cfg.Preset)
	}
}

func TestPathExpansion(t *testing.T) {
	home, _ := os.UserHomeDir()

	tests := []struct {
		input    string
		expected string
	}{
		{"~/.ssh/id_rsa", filepath.Join(home, ".ssh", "id_rsa")},
		{"/etc/shadow", "/etc/shadow"},
		{"~root/.bashrc", "/home/root/.bashrc"},
		{"**/.env", "**/.env"},
		{"~/Documents/**", filepath.Join(home, "Documents", "**")},
	}

	for _, tc := range tests {
		got := expandPath(tc.input)
		if got != tc.expected {
			t.Errorf("expandPath(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}
}

func TestMergeConfig(t *testing.T) {
	parent := &Config{
		Blocks:   []string{"~/.ssh/id_*"},
		Redact:   []string{"~/.zsh_history"},
		Patterns: map[string]bool{"ipv4": true, "email": true},
	}

	child := &Config{
		Blocks:   []string{"/etc/shadow"},
		Patterns: map[string]bool{"email": false},
	}

	merged := MergeConfig(parent, child)

	if len(merged.Blocks) != 2 {
		t.Errorf("expected 2 block rules after merge, got %d", len(merged.Blocks))
	}
	// Child should override parent for patterns
	if merged.Patterns["email"] != false {
		t.Error("child should override email to false")
	}
	if merged.Patterns["ipv4"] != true {
		t.Error("parent ipv4 should be preserved")
	}
}

func TestClassifyPath(t *testing.T) {
	cfg := &Config{
		Blocks:    []string{"~/.ssh/id_*"},
		LocalOnly: []string{"**/.env"},
		Redact:    []string{"/var/log/**"},
	}
	rs := BuildRuleSet(cfg, "test")

	tests := []struct {
		path     string
		wantTier Tier
	}{
		{filepath.Join(os.Getenv("HOME"), ".ssh", "id_ed25519"), TierBlocked},
		{"/var/log/syslog", TierRedacted},
		{"/var/log/nginx/access.log", TierRedacted},
		{"/etc/nginx/nginx.conf", TierPublic},
		{"project/.env", TierLocalOnly},
		{"/home/user/code/main.go", TierPublic},
	}

	for _, tc := range tests {
		tier, _ := rs.ClassifyPath(tc.path)
		if tier != tc.wantTier {
			t.Errorf("ClassifyPath(%q) = %s, want %s", tc.path, tier, tc.wantTier)
		}
	}
}

// A "dir/**" rule names everything below the directory, not the directory
// itself. doublestar lets "**" span zero path segments, so without the
// narrowing a bare "/var/log" — one line of an agent's own notes — matched
// every "/var/log/**" rule and pushed the agent's whole system prompt into the
// local-only tier.
func TestRecursiveRuleNeedsPathBelowDirectory(t *testing.T) {
	cfg := &Config{
		LocalOnly: []string{"/var/log/**", "~/.ssh/**", "/home/*/Maildir/**"},
		Redact:    []string{"/var/spool/cron/**"},
	}
	rs := BuildRuleSet(cfg, "test")
	sshDir, err := os.UserHomeDir()
	if err != nil || sshDir == "" {
		t.Skip("no home directory: the ~ cases cannot be built")
	}

	tests := []struct {
		path     string
		wantTier Tier
	}{
		{"/var/log/syslog", TierLocalOnly},           // file below
		{"/var/log/nginx/access.log", TierLocalOnly}, // deeper file
		{"/var/log/journal", TierLocalOnly},          // directory below
		{"/var/log", TierPublic},                     // the bare directory
		{"/var/log/", TierPublic},                    // trailing slash
		{"/var/logs", TierPublic},                    // never matched
		{sshDir + "/.ssh", TierPublic},
		{sshDir + "/.ssh/", TierPublic},
		{sshDir + "/.ssh/id_rsa", TierLocalOnly},
		{"/home/alice/Maildir", TierPublic}, // wildcard inside the directory part
		{"/home/alice/Maildir/cur/1", TierLocalOnly},
		{"/var/spool/cron", TierPublic},
		{"/var/spool/cron/root", TierRedacted},
	}

	for _, tc := range tests {
		tier, _ := rs.ClassifyPath(tc.path)
		if tier != tc.wantTier {
			t.Errorf("ClassifyPath(%q) = %s, want %s", tc.path, tier, tc.wantTier)
		}
	}
}

// A directory that should be protected as itself is listed literally; the
// "dir/**" form keeps covering what lies below it.
func TestBareDirectoryCoveredByLiteralRule(t *testing.T) {
	cfg := &Config{
		Blocks:    []string{"/srv/vault"},
		LocalOnly: []string{"/srv/vault/**"},
	}
	rs := BuildRuleSet(cfg, "test")

	if tier, _ := rs.ClassifyPath("/srv/vault"); tier != TierBlocked {
		t.Errorf("literal rule: ClassifyPath(\"/srv/vault\") = %s, want %s", tier, TierBlocked)
	}
	if tier, _ := rs.ClassifyPath("/srv/vault/key"); tier != TierLocalOnly {
		t.Errorf("recursive rule: ClassifyPath(\"/srv/vault/key\") = %s, want %s", tier, TierLocalOnly)
	}
}

// The narrowing has to hold for every shape of a recursive rule: a directory
// part that itself contains "**", a trailing slash after the "**", a relative
// rule, the root, and each tier. A second-model review showed that asking
// "is this the bare directory?" with a glob match against the directory part
// dropped every path below a rule such as "**/config/**".
func TestRecursiveRuleShapesBelowAndBare(t *testing.T) {
	tests := []struct {
		name     string
		blocks   []string
		local    []string
		redact   []string
		path     string
		wantTier Tier
	}{
		{"inner **: file below", nil, []string{"**/config/**"}, nil, "/srv/config/nginx/config", TierLocalOnly},
		{"inner **: directory below", nil, []string{"**/config/**"}, nil, "/srv/config/nginx", TierLocalOnly},
		{"inner **: directory below, trailing slash", nil, []string{"**/config/**"}, nil, "/srv/config/nginx/", TierLocalOnly},
		{"inner **: the directory itself", nil, []string{"**/config/**"}, nil, "/srv/config", TierPublic},
		{"inner **: the directory itself, trailing slash", nil, []string{"**/config/**"}, nil, "/srv/config/", TierPublic},
		{"inner **: a deeper directory of the same name", nil, []string{"**/config/**"}, nil, "/srv/config/prod/config", TierLocalOnly},
		{"double **: file below", nil, []string{"/var/**/**"}, nil, "/var/log/syslog", TierLocalOnly},
		{"double **: directory below", nil, []string{"/var/**/**"}, nil, "/var/log", TierLocalOnly},
		{"double **: the directory itself", nil, []string{"/var/**/**"}, nil, "/var", TierPublic},
		{"two leading **: file below", nil, []string{"**/**"}, nil, "/etc/passwd", TierLocalOnly},
		{"root rule: file below", nil, []string{"/**"}, nil, "/etc/passwd", TierLocalOnly},
		{"root rule: directory below", nil, []string{"/**"}, nil, "/etc", TierLocalOnly},
		{"root rule: the root itself", nil, []string{"/**"}, nil, "/", TierPublic},
		{"trailing slash in the rule: the directory itself", nil, []string{"/var/log/**/"}, nil, "/var/log/", TierPublic},
		{"trailing slash in the rule: file below", nil, []string{"/var/log/**/"}, nil, "/var/log/syslog", TierLocalOnly},
		{"several trailing slashes in the rule: file below", nil, []string{"/var/log/**//"}, nil, "/var/log/syslog", TierLocalOnly},
		{"several trailing slashes in the rule: the directory itself", nil, []string{"/var/log/**//"}, nil, "/var/log/", TierPublic},
		{"relative rule: the directory itself", nil, []string{"secrets/**"}, nil, "secrets", TierPublic},
		{"relative rule: file below", nil, []string{"secrets/**"}, nil, "secrets/a", TierLocalOnly},
		{"duplicate slashes: the directory itself", nil, []string{"/var/log/**"}, nil, "/var/log//", TierPublic},
		{"duplicate slashes: file below", nil, []string{"/var/log/**"}, nil, "/var/log//syslog", TierLocalOnly},
		{"two recursive parts: file below", nil, []string{"/srv/**/vault/**"}, nil, "/srv/a/vault/key", TierLocalOnly},
		{"two recursive parts: the directory itself", nil, []string{"/srv/**/vault/**"}, nil, "/srv/a/vault", TierPublic},
		{"block tier: file below", []string{"/srv/vault/**"}, nil, nil, "/srv/vault/key", TierBlocked},
		{"block tier: the directory itself", []string{"/srv/vault/**"}, nil, nil, "/srv/vault", TierPublic},
		{"redact tier: file below", nil, nil, []string{"/data/**"}, "/data/x.csv", TierRedacted},
		{"redact tier: the directory itself", nil, nil, []string{"/data/**"}, "/data", TierPublic},
	}
	for _, tc := range tests {
		rs := BuildRuleSet(&Config{Blocks: tc.blocks, LocalOnly: tc.local, Redact: tc.redact}, "test")
		tier, _ := rs.ClassifyPath(tc.path)
		if tier != tc.wantTier {
			t.Errorf("%s: ClassifyPath(%q) = %s, want %s", tc.name, tc.path, tier, tc.wantTier)
		}
	}
}

// A trailing slash makes the same path, whatever the shape of the rule. For
// a literal directory rule this is the difference between protected and
// public: the path spelling with the slash used to reach no rule at all.
func TestTrailingSlashIgnoredOnBothSides(t *testing.T) {
	tests := []struct {
		name     string
		blocks   []string
		local    []string
		redact   []string
		path     string
		wantTier Tier
	}{
		{"literal directory rule: path with a trailing slash", []string{"/home/u/.ssh"}, nil, nil, "/home/u/.ssh/", TierBlocked},
		{"literal directory rule: path with several trailing slashes", []string{"/home/u/.ssh"}, nil, nil, "/home/u/.ssh//", TierBlocked},
		{"literal directory rule: path without", []string{"/home/u/.ssh"}, nil, nil, "/home/u/.ssh", TierBlocked},
		{"literal rule written with a trailing slash: path without", []string{"/home/u/.ssh/"}, nil, nil, "/home/u/.ssh", TierBlocked},
		{"literal rule written with a trailing slash: path with", []string{"/home/u/.ssh/"}, nil, nil, "/home/u/.ssh/", TierBlocked},
		{"literal rule written with a trailing slash: file below is not covered", []string{"/home/u/.ssh/"}, nil, nil, "/home/u/.ssh/id_rsa", TierPublic},
		{"literal file rule: path with a trailing slash", []string{"/home/u/.ssh/id_rsa"}, nil, nil, "/home/u/.ssh/id_rsa/", TierBlocked},
		{"wildcard file rule: path with a trailing slash", nil, nil, []string{"/home/*/.ssh/id_*"}, "/home/u/.ssh/id_rsa/", TierRedacted},
		{"literal and recursive rule for one directory: directory with trailing slash", []string{"/home/u/.ssh"}, []string{"/home/u/.ssh/**"}, nil, "/home/u/.ssh/", TierBlocked},
		{"literal and recursive rule for one directory: directory without", []string{"/home/u/.ssh"}, []string{"/home/u/.ssh/**"}, nil, "/home/u/.ssh", TierBlocked},
		{"literal and recursive rule for one directory: file below", []string{"/home/u/.ssh"}, []string{"/home/u/.ssh/**"}, nil, "/home/u/.ssh/id_rsa", TierLocalOnly},
		{"recursive rule: the directory with a trailing slash stays public", nil, []string{"/var/log/**"}, nil, "/var/log/", TierPublic},
		{"recursive rule: file below through a doubled slash", nil, []string{"/var/log/**"}, nil, "/var/log//syslog", TierLocalOnly},
		{"root rule: the root with trailing slashes", []string{"/"}, nil, nil, "//", TierBlocked},
		{"root rule: file below stays unmatched", []string{"/"}, nil, nil, "/etc/passwd", TierPublic},
		{"root rule written with doubled slashes: the root", []string{"//"}, nil, nil, "/", TierBlocked},
		{"root rule written with doubled slashes: file below stays unmatched", []string{"//"}, nil, nil, "/etc/passwd", TierPublic},
		{"root rule: the root itself", []string{"/"}, nil, nil, "/", TierBlocked},
		{"root rule written with doubled slashes: the root spelled with doubled slashes", []string{"//"}, nil, nil, "//", TierBlocked},
		{"empty path is not the root", []string{"/"}, nil, nil, "", TierPublic},
		{"empty path under a match-all rule", nil, []string{"**"}, nil, "", TierLocalOnly},
		{"empty path under a rule ending in a slash: matched as written", nil, []string{"*/"}, nil, "", TierPublic},
		{"root path under a rule ending in a slash: matched as written", nil, []string{"*/"}, nil, "/", TierLocalOnly},
		{"rule with a doubled backslash before the slash: a normal trailing slash", []string{`/a\\/`}, nil, nil, "/a\\", TierBlocked},
		{"recursive rule for the root: the root stays public", nil, []string{"/**"}, nil, "/", TierPublic},
		{"inner **: the directory itself, trailing slashes on both sides", nil, []string{"**/config/**"}, nil, "/a/config/", TierPublic},
		{"inner **: file below, trailing slashes on both sides", nil, []string{"**/config/**"}, nil, "/a/config/x/", TierLocalOnly},
		{"recursive rule written with a trailing slash: the directory itself", nil, []string{"/var/log/**/"}, nil, "/var/log", TierPublic},
		{"relative rule: the directory itself with a trailing slash", nil, []string{"config/**"}, nil, "config/", TierPublic},
		{"brace rule: the bare directory", nil, []string{"{a/**,b}"}, nil, "a", TierLocalOnly},
		{"brace rule: the bare directory with a trailing slash", nil, []string{"{a/**,b}"}, nil, "a/", TierLocalOnly},
		{"escaped trailing slash in the rule: matched as written", []string{`/srv/data\/`}, nil, nil, "/srv/data/", TierBlocked},
		{"escaped trailing slash in the rule: the path without the slash is another name", []string{`/srv/data\/`}, nil, nil, "/srv/data", TierPublic},
		{"escaped slash followed by real slashes in the rule: a trailing slash all the same", []string{`/srv/data\//`}, nil, nil, "/srv/data/", TierBlocked},
		{"empty rule matches nothing", []string{""}, nil, nil, "/", TierPublic},
		{"brace alternative ending in a slash: the spelling with the slash keeps its match", []string{`/home/u/{.ssh/,gnupg}`}, nil, nil, "/home/u/.ssh/", TierBlocked},
		{"brace alternative ending in a slash: the spelling without the slash", []string{`/home/u/{.ssh/,gnupg}`}, nil, nil, "/home/u/.ssh", TierPublic},
		{"weaker rule after a stronger one: path without", []string{"/etc/ssl/private/**"}, nil, []string{"/etc/ssl/private/key.pem"}, "/etc/ssl/private/key.pem", TierRedacted},
		{"weaker rule after a stronger one: path with a trailing slash gets the same tier", []string{"/etc/ssl/private/**"}, nil, []string{"/etc/ssl/private/key.pem"}, "/etc/ssl/private/key.pem/", TierRedacted},
		{"rule written with a trailing slash after a stronger one takes effect", []string{"/etc/ssl/private"}, []string{"/etc/ssl/private/"}, nil, "/etc/ssl/private", TierLocalOnly},
	}
	for _, tc := range tests {
		rs := BuildRuleSet(&Config{Blocks: tc.blocks, LocalOnly: tc.local, Redact: tc.redact}, "test")
		tier, _ := rs.ClassifyPath(tc.path)
		if tier != tc.wantTier {
			t.Errorf("%s: ClassifyPath(%q) = %s, want %s", tc.name, tc.path, tier, tc.wantTier)
		}
	}
}

// The narrowing must remove exactly one kind of match: the bare directory.
// For every recursive rule of the shipped rule files and for path variations
// built around it (extra segments, sibling names, extra or missing slashes),
// whatever plain doublestar matching accepts and pathRuleMatch
// rejects has to be the directory itself.
func TestPathRuleMatchDropsOnlyBareDirectory(t *testing.T) {
	var patterns []string
	files, err := os.ReadDir("../config/rules/presets")
	if err != nil {
		t.Skip("presets not readable from test dir")
	}
	names := []string{"../config/rules/defaults.conf"}
	for _, f := range files {
		names = append(names, "../config/rules/presets/"+f.Name())
	}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := ParseConfigBytes(data, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, list := range [][]string{cfg.Blocks, cfg.LocalOnly, cfg.Redact} {
			for _, p := range list {
				if p := expandPath(p); strings.HasSuffix(p, "/**") {
					patterns = append(patterns, p)
				}
			}
		}
	}
	// A relative rule, and rules whose directory part has a single-segment
	// wildcard.
	patterns = append(patterns, "secrets/**", "/srv/www/*/logs/**", "/home/*/.config/app/**")
	if len(patterns) < 20 {
		t.Fatalf("expected the recursive rules of the shipped files, got %d", len(patterns))
	}

	// "." and ".." are left out on purpose: paths are matched as written, so
	// those spellings are not resolved, and this test must not pin either way.
	segments := []string{"x", "syslog", "nginx", "access.log", ".hidden", "a b", "*", "é"}
	checked := 0
	for _, p := range patterns {
		if strings.Contains(strings.TrimSuffix(p, "/**"), "**") {
			t.Fatalf("this yardstick needs a directory part without **, got %q", p)
		}
		dir := strings.TrimSuffix(strings.TrimSuffix(p, "**"), "/")
		depth := segmentsOf(dir)
		last := dir[strings.LastIndex(dir, "/")+1:]
		roots := []string{dir, dir + "/", dir + "//", strings.TrimSuffix(dir, last), dir + last, dir + " ", "/" + dir}
		dropped, kept := 0, 0 // matches seen for this pattern
		for _, root := range roots {
			// The directory itself and paths of its own depth, without
			// anything appended.
			if x := strings.TrimRight(root, "/"); x != "" && !strings.Contains(x[1:], "//") {
				plain, err1 := matchPath(p, x)
				narrow, err2 := pathRuleMatch(p, x)
				if err1 != nil || err2 != nil {
					t.Errorf("match error for pattern %q, path %q: %v / %v", p, x, err1, err2)
					continue
				}
				checked++
				if narrow {
					t.Errorf("pattern %q matches a path of the directory's own depth: %q", p, x)
				}
				if plain {
					dropped++ // the directory itself: matched before, not now
				}
			}
			// One or two segments appended: paths below the directory.
			var below []string
			for a := 0; a < len(segments); a++ {
				below = append(below, root+"/"+segments[a])
				for b := 0; b < len(segments); b++ {
					below = append(below, root+"/"+segments[a]+"/"+segments[b])
				}
			}
			for _, y := range below {
				x := strings.TrimRight(y, "/")
				if strings.Contains(x[1:], "//") {
					continue // a repeated slash inside the path is not resolved either
				}
				plain, err1 := matchPath(p, x)
				narrow, err2 := pathRuleMatch(p, x)
				if err1 != nil || err2 != nil {
					t.Errorf("match error for pattern %q, path %q: %v / %v", p, x, err1, err2)
					continue
				}
				// The yardstick is independent of the matcher: a path is
				// below the directory when it has more segments than the
				// rule's directory part, and is the directory itself when
				// it has the same number.
				n := segmentsOf(x)
				if n > depth {
					checked++
					if plain && !narrow {
						t.Errorf("pattern %q drops a path below the directory: %q", p, x)
					}
					if !plain && narrow {
						t.Errorf("pattern %q gains a match: %q", p, x)
					}
					if narrow {
						kept++
					}
				} else if n == depth {
					checked++
					if plain != narrow {
						t.Errorf("pattern %q: path of the directory's own depth %q, plain match %t, narrowed match %t", p, x, plain, narrow)
					}
					if plain {
						dropped++
					}
				} else if plain || narrow {
					checked++
					t.Errorf("pattern %q matches a path above the directory: %q", p, x)
				}
			}
		}
		if dropped == 0 || kept == 0 {
			t.Errorf("pattern %q: exercised %d matches at directory depth and %d below", p, dropped, kept)
		}
	}
	if checked < len(patterns)*10 {
		t.Errorf("too few paths exercised: %d patterns, %d checks", len(patterns), checked)
	}
	t.Logf("%d patterns, %d checks", len(patterns), checked)
}

// segmentsOf counts the path segments; repeated slashes count once.
func segmentsOf(p string) int {
	return len(strings.FieldsFunc(p, func(r rune) bool { return r == '/' }))
}

// Command rules are not subject to the narrowing: they glob the command
// string, and naming the directory is what commands such as `ls /var/log` do.
func TestCommandRuleStillMatchesBareDirectory(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte("[cmd]\nls /var/log/**            = local-only\n"), "probe")
	if err != nil {
		t.Fatal(err)
	}
	rs := BuildRuleSet(cfg, "test")

	for _, cmd := range []string{"ls /var/log", "ls /var/log/", "ls /var/log/journal"} {
		tier, _ := rs.ClassifyCommand(cmd)
		if tier != TierLocalOnly {
			t.Errorf("ClassifyCommand(%q) = %s, want %s", cmd, tier, TierLocalOnly)
		}
	}
	if tier, _ := rs.ClassifyCommand("ls /var/logs"); tier != TierPublic {
		t.Errorf("ClassifyCommand(\"ls /var/logs\") = %s, want %s", tier, TierPublic)
	}
}

// A trailing slash on a command rule is not trimmed either: commands are
// text, and `ls /var/log` and `ls /var/log/` are different commands.
func TestCommandRuleTrailingSlashIsKept(t *testing.T) {
	cfg, err := ParseConfigBytes([]byte("[cmd]\nls /var/log/            = local-only\n"), "probe")
	if err != nil {
		t.Fatal(err)
	}
	rs := BuildRuleSet(cfg, "test")

	if tier, _ := rs.ClassifyCommand("ls /var/log"); tier != TierPublic {
		t.Errorf("ClassifyCommand(\"ls /var/log\") = %s, want %s", tier, TierPublic)
	}
	if tier, _ := rs.ClassifyCommand("ls /var/log/"); tier != TierLocalOnly {
		t.Errorf("ClassifyCommand(\"ls /var/log/\") = %s, want %s", tier, TierLocalOnly)
	}
}

func TestClassifyPathLastMatchWins(t *testing.T) {
	// When two rules match, the later (more specific) one wins
	cfg := &Config{
		Blocks: []string{
			"~/.ssh/**", // block everything in .ssh
		},
		Redact: []string{
			"~/.ssh/config", // but redact (allow) the config file
		},
	}
	rs := BuildRuleSet(cfg, "test")

	// Private key should be blocked
	sshDir, _ := os.UserHomeDir()
	keyPath := filepath.Join(sshDir, ".ssh", "id_rsa")
	tier, _ := rs.ClassifyPath(keyPath)
	if tier != TierBlocked {
		t.Errorf("private key should be blocked, got %s", tier)
	}

	// Config should be redacted (last match wins)
	cfgPath := filepath.Join(sshDir, ".ssh", "config")
	tier, _ = rs.ClassifyPath(cfgPath)
	if tier != TierRedacted {
		t.Errorf("ssh config should be redacted (override), got %s", tier)
	}
}

func TestClassifyPathForAgent(t *testing.T) {
	globalCfg := &Config{
		Redact: []string{"~/projects/**"},
	}
	agentCfg := &Config{
		Blocks: []string{"~/projects/company-internal/**"},
	}
	globalCfg.AgentRules = map[string]*Config{
		"codex": agentCfg,
	}

	rs := BuildRuleSet(globalCfg, "test")

	// For claude: uses global rules (redact)
	tier, _ := rs.ClassifyPathForAgent(filepath.Join(os.Getenv("HOME"), "projects", "myapp", "main.go"), "claude")
	if tier != TierRedacted {
		t.Errorf("claude should get redacted for projects, got %s", tier)
	}

	// For codex: uses agent override (block for internal)
	tier, _ = rs.ClassifyPathForAgent(filepath.Join(os.Getenv("HOME"), "projects", "company-internal", "secret.go"), "codex")
	if tier != TierBlocked {
		t.Errorf("codex should get blocked for internal projects, got %s", tier)
	}
}

func TestIsRedactionEnabled(t *testing.T) {
	cfg := &Config{
		Patterns: map[string]bool{
			"ipv4":  true,
			"email": false,
			"jwt":   true,
		},
	}
	rs := BuildRuleSet(cfg, "test")

	if !rs.IsRedactionEnabled("ipv4") {
		t.Error("ipv4 should be enabled")
	}
	if rs.IsRedactionEnabled("email") {
		t.Error("email should be disabled")
	}
	// Not in map → defaults to true (conservative)
	if !rs.IsRedactionEnabled("phone") {
		t.Error("phone should default to enabled")
	}
}

func TestGlobDoublestar(t *testing.T) {
	cfg := &Config{
		LocalOnly: []string{
			"/var/log/**",
			"**/.env",
			"**/credentials*",
		},
	}
	rs := BuildRuleSet(cfg, "test")

	tests := []struct {
		path     string
		wantTier Tier
	}{
		{"/var/log/nginx/access.log", TierLocalOnly},
		{"/var/log/syslog", TierLocalOnly},
		{"/var/log/sub/dir/deep.log", TierLocalOnly},
		{"project/.env", TierLocalOnly},
		{"~/projects/myapp/.env", TierLocalOnly},
		{"/home/user/credentials.json", TierLocalOnly},
		{"/home/user/app/credentials.yaml", TierLocalOnly},
		{"/etc/passwd", TierPublic},
	}

	for _, tc := range tests {
		tier, _ := rs.ClassifyPath(tc.path)
		if tier != tc.wantTier {
			t.Errorf("ClassifyPath(%q) = %s, want %s", tc.path, tier, tc.wantTier)
		}
	}
}
