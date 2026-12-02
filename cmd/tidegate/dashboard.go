package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/qo-roj/tidegate/internal/config"
)

// dashOpener is the browser launcher; tests swap it so the suite never
// depends on a desktop environment.
var dashOpener = openInBrowser

// cmdDashboard prints the dashboard URL for the configured gateway and
// optionally opens it in the OS browser. It never starts a server — it
// points at the running one (cmdStart owns the listener).
func cmdDashboard(args []string) {
	fs := flag.NewFlagSet("dashboard", flag.ExitOnError)
	port := fs.Int("port", 0, "Gateway port (default: [gateway] port, else 8842)")
	open := fs.Bool("open", false, "Open the dashboard in your browser")
	noOpen := fs.Bool("no-open", false, "Never open a browser; print the URL only")
	fs.Parse(args)

	cfg, err := config.Load(*port, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		os.Exit(1)
	}

	url := dashboardURL(cfg)
	listening := gatewayListening(fmt.Sprintf("127.0.0.1:%d", cfg.Gateway.Port))

	fmt.Println("🦞 Tidegate dashboard")
	fmt.Println()
	fmt.Printf("  URL:      %s\n", url)
	if listening {
		fmt.Printf("  Gateway:  running on port %d\n", cfg.Gateway.Port)
	} else {
		fmt.Printf("  Gateway:  not running on port %d — start it with: tidegate start\n", cfg.Gateway.Port)
	}

	// Default: open only from a terminal; scripts and pipes get the URL.
	if !resolveOpen(*open, *noOpen, stdoutIsTTY()) {
		return
	}
	if !listening {
		fmt.Println()
		fmt.Println("  Not opening a browser: nothing is listening yet.")
		return
	}
	argv := browserCommand(runtime.GOOS, url)
	if err := dashOpener(argv); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to open browser (%s): %v\n", argv[0], err)
		os.Exit(1)
	}
	fmt.Printf("  Opening:  %s\n", argv[0])
}

// dashboardURL builds the dashboard's address from the loaded config:
// the configured [gateway] port, https when TLS is configured (a
// http:// URL against the HTTPS listener is a guaranteed protocol
// downgrade in the browser).
func dashboardURL(cfg *config.AppConfig) string {
	// Same predicate as the listener: TLS only when BOTH halves are
	// configured — cert alone yields an https URL against a plain HTTP
	// listener (review round 2, dr-zoidberg).
	scheme := "http"
	if cfg.Gateway.CertFile != "" && cfg.Gateway.KeyFile != "" {
		scheme = "https"
	}
	return fmt.Sprintf("%s://127.0.0.1:%d/ui", scheme, cfg.Gateway.Port)
}

// browserCommand returns the argv that opens url in the OS browser for
// the given GOOS. The empty argument on Windows is the cmd `start`
// window-title slot — without it the URL gets mangled as a title.
func browserCommand(goos, url string) []string {
	switch goos {
	case "windows":
		return []string{"cmd", "/c", "start", "", url}
	case "darwin":
		return []string{"open", url}
	default:
		return []string{"xdg-open", url}
	}
}

// openInBrowser launches argv detached. It reports launch failures only
// (missing helper, exec refused) — the browser's own lifetime is not our
// concern.
func openInBrowser(argv []string) error {
	if len(argv) == 0 {
		return errors.New("empty browser command")
	}
	return exec.Command(argv[0], argv[1:]...).Start()
}

// resolveOpen decides whether to launch a browser: explicit --open and
// --no-open win over everything; by default we open only when stdout
// is a terminal.
func resolveOpen(open, noOpen, tty bool) bool {
	switch {
	case noOpen:
		return false
	case open:
		return true
	default:
		return tty
	}
}

// stdoutIsTTY reports whether stdout is a character device.
func stdoutIsTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// gatewayListening dials the gateway once with a short timeout so the
// command can say "running" or "not running" without guessing.
func gatewayListening(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
