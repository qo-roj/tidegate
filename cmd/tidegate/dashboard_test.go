package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/qo-roj/tidegate/internal/config"
)

// isolatedHome writes a tidegate.conf with the given port into a temp
// HOME and points the test at it.
func isolatedHome(t *testing.T, port int) string {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".config", "tidegate")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := fmt.Sprintf("[gateway]\nport = %d\n", port)
	if err := os.WriteFile(filepath.Join(dir, "tidegate.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	return home
}

// TestDashboardURLFromConfig: the URL comes from the configured
// [gateway] port, and the --port flag overrides it (mirror of cmdStart).
func TestDashboardURLFromConfig(t *testing.T) {
	isolatedHome(t, 18999)

	cfg, err := config.Load(0, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := dashboardURL(cfg), "http://127.0.0.1:18999/ui"; got != want {
		t.Errorf("URL from config: got %s, want %s", got, want)
	}

	cfg, err = config.Load(17777, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gateway.Port != 17777 {
		t.Errorf("port override: got %d, want 17777", cfg.Gateway.Port)
	}

	// TLS listener: the URL must speak https — but only when BOTH cert
	// and key are set, the listener's own predicate. Cert alone runs a
	// plain HTTP listener, and an https URL against it is a guaranteed
	// protocol error in the browser (review round 2, dr-zoidberg: the
	// old test enshrined the cert-only mismatch).
	cfg, err = config.Load(0, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Gateway.CertFile = "/tmp/some-cert.pem"
	if got, want := dashboardURL(cfg), "http://127.0.0.1:18999/ui"; got != want {
		t.Errorf("URL with cert only: got %s, want %s (listener is HTTP)", got, want)
	}
	cfg.Gateway.KeyFile = "/tmp/some-key.pem"
	if got, want := dashboardURL(cfg), "https://127.0.0.1:18999/ui"; got != want {
		t.Errorf("URL with cert+key: got %s, want %s", got, want)
	}
	cfg.Gateway.CertFile = ""
	if got, want := dashboardURL(cfg), "http://127.0.0.1:18999/ui"; got != want {
		t.Errorf("URL with key only: got %s, want %s (listener is HTTP)", got, want)
	}
}

// TestBrowserCommandPerGOOS: the per-platform launcher table — the
// selection function, not the exec.
func TestBrowserCommandPerGOOS(t *testing.T) {
	const url = "http://127.0.0.1:8842/ui"
	cases := []struct {
		goos string
		want []string
	}{
		{"linux", []string{"xdg-open", url}},
		{"darwin", []string{"open", url}},
		// The empty arg is the cmd start window-title slot.
		{"windows", []string{"cmd", "/c", "start", "", url}},
		// Unknown platforms fall back to the Linux convention.
		{"plan9", []string{"xdg-open", url}},
	}
	for _, c := range cases {
		if got := browserCommand(c.goos, url); !reflect.DeepEqual(got, c.want) {
			t.Errorf("browserCommand(%s) = %q, want %q", c.goos, got, c.want)
		}
	}
}

// TestResolveOpen: explicit --no-open wins, then --open, then the
// TTY-aware default.
func TestResolveOpen(t *testing.T) {
	cases := []struct {
		open, noOpen, tty, want bool
	}{
		{false, false, true, true},   // TTY default opens
		{false, false, false, false}, // piped default prints only
		{true, false, false, true},   // --open forces
		{true, true, false, false},   // --no-open wins over --open
		{false, true, true, false},
	}
	for _, c := range cases {
		if got := resolveOpen(c.open, c.noOpen, c.tty); got != c.want {
			t.Errorf("resolveOpen(%v, %v, %v) = %v, want %v", c.open, c.noOpen, c.tty, got, c.want)
		}
	}
}

// TestDashboardDoesNotOpenWhenGatewayDown: with nothing listening the
// command prints the URL and the not-running hint, and never launches a
// browser — even with --open.
func TestDashboardDoesNotOpenWhenGatewayDown(t *testing.T) {
	// Port 9 (discard) — nothing listens there.
	isolatedHome(t, 9)

	calls := 0
	saved := dashOpener
	dashOpener = func(argv []string) error { calls++; return nil }
	t.Cleanup(func() { dashOpener = saved })

	cmdDashboard([]string{"--no-open"})
	if calls != 0 {
		t.Errorf("opener called with --no-open: %d calls", calls)
	}

	cmdDashboard([]string{"--open"})
	if calls != 0 {
		t.Errorf("opener called while gateway down: %d calls", calls)
	}
}
