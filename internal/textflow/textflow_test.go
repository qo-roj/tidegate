package textflow

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/qo-roj/tidegate/internal/config"
	"github.com/qo-roj/tidegate/internal/redact"
	"github.com/qo-roj/tidegate/internal/route"
	"github.com/qo-roj/tidegate/internal/tabular"
)

// frozenCLISequence is the pre-Task-1 production sequence from
// cmd/tidegate/text.go + cmd/tidegate/main.go, copied verbatim as the
// behavioral freeze. RunTextRedaction must stay byte-identical to it: if
// either path is edited without the other, TestParityWithCLIPath fails.
func frozenCLISequence(cfg *config.AppConfig, content string) (string, redact.Summary, error) {
	router := route.New(cfg.RuleSet, nil, nil)
	redactor := router.NewRedactor()
	defer redactor.Clear()

	// Inline of cmd/tidegate/main.go tabularOptions as of 787b2b0.
	mode := cfg.Tabular.ParsedMode()
	var tabOpts *tabular.Options
	if mode != tabular.ModeOff {
		if mode == tabular.ModeApply {
			if err := cfg.Tabular.ApplySafe(); err != nil {
				return "", nil, err
			}
		}
		opts := cfg.Tabular.Options()
		salt, err := tabular.LoadOrCreateSalt(cfg.Tabular.SaltFile)
		if err != nil {
			return "", nil, err
		}
		opts.Salt = salt
		tabOpts = &opts
	}
	frozen, frozenSum := route.ApplyShapeRedactionWith(content, redactor, tabOpts, mode)
	return frozen, frozenSum, nil
}

// TestParityWithCLIPath freezes RunTextRedaction against the original CLI
// sequence across the privacy meter's serving formats. Bytes and summary
// must match exactly for the same config + input.
func TestParityWithCLIPath(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg, err := config.Load(0, "")
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}

	fixtures := map[string]string{
		"prose":     "Contact bob@example.com from 192.168.1.100 or 2001:db8::1 regarding db1.internal.lan.\nServer pg-primary (10.0.4.31) at postgres://appuser:hunter2@db1.internal.lan:5432/prod.\n",
		"json":      `{"user":"alice","email":"alice@example.org","ip":"10.0.4.31","secret":"s3cr3t-placeholder","notes":"mail bob@example.com from 10.0.0.5"}`,
		"accesslog": "myhost.com:443 10.0.0.5 - alice [10/Dec/2026:13:55:36 +0100] \"GET /api HTTP/1.1\" 200 512\n",
		"syslog":    "Dec 10 13:55:36 web01 myhost.com sshd[1234]: Accepted publickey for alice from 10.0.0.5\n",
		"csv":       "guest,email,ip\nAnna,anna.weber@gmail.com,192.168.2.14\nBen,ben.okafor@proton.me,192.168.2.87\nClara,clara@example.org,10.0.4.31\n",
		"markdown":  "| guest | email |\n|---|---|\n| Anna | anna.weber@gmail.com |\n| Ben | ben.okafor@proton.me |\n| Clara | clara@example.org |\n",
		"env":       "USER=alice\nCONTACT=bob@example.com\nDB_HOST=10.0.4.31\nWS_URL=http://myhost.com:8080/api\n",
	}

	sawToken := false
	for name, in := range fixtures {
		got, gotSum, err := RunTextRedaction(cfg, in, nil)
		if err != nil {
			t.Fatalf("%s: RunTextRedaction: %v", name, err)
		}
		want, wantSum, ferr := frozenCLISequence(cfg, in)
		if ferr != nil {
			t.Fatalf("%s: frozenCLISequence: %v", name, ferr)
		}
		if got != want {
			t.Errorf("%s: output drift\n got: %q\nwant: %q", name, got, want)
		}
		if !reflect.DeepEqual(gotSum, wantSum) {
			t.Errorf("%s: summary drift\n got: %v\nwant: %v", name, gotSum, wantSum)
		}
		if strings.Contains(got, "[TG:") {
			sawToken = true
		}
	}
	if !sawToken {
		t.Error("no fixture produced a token — parity would be vacuous")
	}
}

// TestTabularPolicyHonored checks that RunTextRedaction honours the
// [tabular] policy exactly as the CLI always has, in all three modes, and
// stays byte-identical to the frozen sequence while doing it. Tabular mode
// governs only the table-generalization layer — the pattern layer redacts
// regardless, so off and shadow both forward pattern-redacted bytes.
func TestTabularPolicyHonored(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	saltPath := filepath.Join(home, "salt")
	if err := os.WriteFile(saltPath, []byte("unit-fixed-salt-0123456789abcdef"), 0o600); err != nil {
		t.Fatalf("seed salt: %v", err)
	}
	cfg, err := config.Load(0, "")
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Tabular.Text = "hash"
	cfg.Tabular.SaltFile = saltPath

	table := "| guest | email |\n|---|---|\n| Anna | anna.weber@gmail.com |\n| Ben | ben.okafor@proton.me |\n| Clara | clara@example.org |\n"

	// Reference: tabular fully off. Patterns still tokenize the emails.
	cfg.Tabular.Mode = "off"
	offOut, offSum, err := RunTextRedaction(cfg, table, nil)
	if err != nil {
		t.Fatalf("mode off: %v", err)
	}
	if !strings.Contains(offOut, "[TG:") {
		t.Fatalf("mode off: pattern layer did not run:\n%s", offOut)
	}
	for name := range offSum {
		if strings.HasPrefix(name, "tabular_") || strings.HasPrefix(name, "shadow_tabular_") {
			t.Errorf("mode off reported %s=%d", name, offSum[name])
		}
	}

	// Shadow reports the would-be generalization but forwards off-mode bytes.
	cfg.Tabular.Mode = "shadow"
	shadowOut, shadowSum, err := RunTextRedaction(cfg, table, nil)
	if err != nil {
		t.Fatalf("mode shadow: %v", err)
	}
	if shadowOut != offOut {
		t.Errorf("shadow rewrote the text (must forward original bytes)\n got: %q\nwant: %q", shadowOut, offOut)
	}
	if shadowSum["shadow_tabular_blocks"] != 1 {
		t.Errorf("shadow_tabular_blocks = %d, want 1", shadowSum["shadow_tabular_blocks"])
	}

	// Apply generalizes the block; raw cells and names must not survive.
	cfg.Tabular.Mode = "apply"
	applyOut, applySum, err := RunTextRedaction(cfg, table, nil)
	if err != nil {
		t.Fatalf("mode apply: %v", err)
	}
	if applyOut == offOut {
		t.Error("apply mode produced the off-mode output — nothing was generalized")
	}
	if strings.Contains(applyOut, "anna.weber") || strings.Contains(applyOut, "Anna") {
		t.Errorf("apply mode left raw data:\n%s", applyOut)
	}
	if !strings.Contains(applyOut, "@gmail.com") {
		t.Errorf("apply mode lost the domain:\n%s", applyOut)
	}
	if applySum["tabular_blocks"] != 1 {
		t.Errorf("tabular_blocks = %d, want 1", applySum["tabular_blocks"])
	}

	// Every mode: no drift vs the frozen CLI sequence.
	for _, mode := range []string{"off", "shadow", "apply"} {
		cfg.Tabular.Mode = mode
		got, gotSum, err := RunTextRedaction(cfg, table, nil)
		if err != nil {
			t.Fatalf("mode %s: RunTextRedaction: %v", mode, err)
		}
		want, wantSum, ferr := frozenCLISequence(cfg, table)
		if ferr != nil {
			t.Fatalf("mode %s: frozenCLISequence: %v", mode, ferr)
		}
		if got != want || !reflect.DeepEqual(gotSum, wantSum) {
			t.Errorf("mode %s: drift vs frozen sequence\n got: %q\nwant: %q", mode, got, want)
		}
	}
}

// TestNoNetworkSideEffects proves the pad path's promises: no HTTP call
// ever leaves the function (an httptest witness stands in for Ollama and
// fails the test on any hit). On disk, the default (shadow) mode touches
// exactly the documented per-install salt and nothing else — no vault, no
// audit DB, no capture store; with tabular off there are no file effects
// at all.
func TestNoNetworkSideEffects(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srv.Close()

	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg, err := config.Load(0, "")
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.Local.OllamaURL = srv.URL

	before := walkFiles(t, home)
	got, _, err := RunTextRedaction(cfg, "Contact bob@example.com from 192.168.1.100 about db1.internal.lan.\n", nil)
	if err != nil {
		t.Fatalf("RunTextRedaction: %v", err)
	}
	if !strings.Contains(got, "[TG:") {
		t.Error("input was not redacted — the probe would be vacuous")
	}
	if hits != 0 {
		t.Errorf("text path made %d HTTP call(s) to the Ollama witness", hits)
	}
	if after := walkFiles(t, home); !reflect.DeepEqual(after, append(before, ".config/tidegate/tabular.salt")) {
		t.Errorf("unexpected disk effects: before %v, after %v", before, after)
	}

	// Tabular off: zero file effects.
	cfg.Tabular.Mode = "off"
	before = walkFiles(t, home)
	if _, _, err := RunTextRedaction(cfg, "alice@example.com from 10.0.0.5\n", nil); err != nil {
		t.Fatalf("RunTextRedaction (off): %v", err)
	}
	if after := walkFiles(t, home); !reflect.DeepEqual(after, before) {
		t.Errorf("mode off caused disk effects: %v -> %v", before, after)
	}
	if hits != 0 {
		t.Errorf("text path made %d HTTP call(s) in total", hits)
	}
}

// walkFiles lists every regular file under root, relative to it.
func walkFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, rerr := filepath.Rel(root, p)
			if rerr != nil {
				return rerr
			}
			files = append(files, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return files
}
