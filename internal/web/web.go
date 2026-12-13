// Package web serves the Tidegate dashboard: an embedded UI under /ui
// and a JSON API under /api, both loopback-guarded (dashboard spec §3,
// decision D2). Remote access is deferred by construction — there is no
// config toggle that opens these endpoints to the network; the guard is
// not a remote-access switch.
package web

import (
	"embed"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/qo-roj/tidegate/internal/audit"
	"github.com/qo-roj/tidegate/internal/capture"
	"github.com/qo-roj/tidegate/internal/config"
	"github.com/qo-roj/tidegate/internal/gate"
	"github.com/qo-roj/tidegate/internal/metrics"
	"github.com/qo-roj/tidegate/internal/route"
	"github.com/qo-roj/tidegate/internal/vault"
)

//go:embed static
var staticFS embed.FS

// Deps carries everything the API needs from the running gateway. The
// handlers treat every field as optional — nil deps degrade, they never
// panic.
type Deps struct {
	Registry        *capture.Registry
	Store           *capture.Store // nil unless capture mode is persist
	AuditLog        *audit.Log
	Metrics         *metrics.Registry
	Config          *config.AppConfig
	Vault           *vault.Vault // resolves captured tokens for the digest; nil-safe
	Version         string
	ConfigLoadedAt  time.Time
	Port            int
	CaptureMode     string // off | session | persist, as configured
	HostLists       *route.HostListLoader
	OllamaAvailable func() bool
	// Gate, when set, is the advisory jev gate for the redaction pad.
	Gate *gate.Client
}

// Mount registers /ui and /api/* on mux, every route behind the
// loopback guard. Register before the "/" catch-all; the provider
// prefixes (/anthropic, /openai, …) cannot collide with /ui or /api.
func Mount(mux *http.ServeMux, deps *Deps) {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return // the embed always has the dir; unreachable
	}
	// StripPrefix without the trailing slash: /ui/ becomes / (index.html)
	// and /ui/style.css becomes /style.css.
	files := http.StripPrefix("/ui", http.FileServer(http.FS(sub)))
	ui := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		files.ServeHTTP(w, r)
	})

	// The redirect is guarded too — /ui is not a loopback-exempt
	// endpoint, it just points at one (review round, deepseek).
	mux.HandleFunc("/ui", guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusFound)
	})).ServeHTTP)
	mux.Handle("/ui/", guard(ui))
	mux.Handle("/api/", guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deps.serveAPI(w, r)
	})))
}

// guard enforces the dashboard's local-only contract:
//
//   - the remote address must be loopback (403 otherwise);
//   - the Host header must be a loopback spelling (DNS-rebinding guard,
//     403 otherwise);
//   - POSTs must carry application/json (415 otherwise), so cross-site
//     browser form posts fail;
//   - no CORS header is ever emitted, on any response.
//
// There is deliberately no bypass flag: remote access is a future
// feature with real authentication, not a config toggle.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every guarded response — assets, JSON, errors, redirects —
		// carries no-store; the dashboard is live operational data.
		w.Header().Set("Cache-Control", "no-store")
		if !isLoopbackAddr(r.RemoteAddr) {
			http.Error(w, "dashboard is loopback-only", http.StatusForbidden)
			return
		}
		if !isLoopbackHost(r.Host) {
			http.Error(w, "dashboard refuses non-local Host headers", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			ct := strings.ToLower(r.Header.Get("Content-Type"))
			if !strings.HasPrefix(ct, "application/json") {
				http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// isLoopbackAddr reports whether a RemoteAddr (host:port) is loopback.
func isLoopbackAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// isLoopbackHost reports whether a Host header is a loopback spelling
// (any port allowed). This is the DNS-rebinding guard: a public name
// resolving to 127.0.0.1 still carries the attacker's host string.
func isLoopbackHost(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	switch strings.ToLower(h) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}
