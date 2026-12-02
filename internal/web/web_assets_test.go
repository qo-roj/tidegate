package web

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// assetNames is the full set of shipped files — grows with the UI.
var assetNames = []string{"index.html", "style.css", "app.js"}

// readAsset returns an asset's bytes from the embed.
func readAsset(t *testing.T, name string) string {
	t.Helper()
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}
	b, err := fs.ReadFile(sub, name)
	if err != nil {
		t.Fatalf("asset %s missing from embed: %v", name, err)
	}
	return string(b)
}

// TestAssetsEmbeddedServed checks every asset is embedded, served on /ui/
// with the right content type and no-store caching.
func TestAssetsEmbeddedServed(t *testing.T) {
	deps, _ := makeTestDeps(t)
	mux := makeMux(deps)

	types := map[string]string{
		"index.html": "text/html",
		"style.css":  "text/css",
		"app.js":     "text/javascript",
	}
	// The FileServer serves index.html at the directory root and
	// canonicalizes /ui/index.html → /ui/ — test the real paths.
	requests := map[string]string{
		"index.html": "/ui/",
		"style.css":  "/ui/style.css",
		"app.js":     "/ui/app.js",
	}
	for _, name := range assetNames {
		if readAsset(t, name) == "" {
			t.Errorf("asset %s is empty", name)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, localReq("GET", requests[name], nil))
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d", name, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, types[name]) {
			t.Errorf("%s: content type %q, want %s", name, ct, types[name])
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s: Cache-Control %q, want no-store", name, cc)
		}
	}
}

// TestNoExternalAssetURLs is the spec's grep gate: no external URLs may
// appear in any shipped asset — no CDNs, no fonts, no beacons, ever.
func TestNoExternalAssetURLs(t *testing.T) {
	for _, name := range assetNames {
		body := readAsset(t, name)
		for _, marker := range []string{"http://", "https://", "src=\"//", "href=\"//", "@import"} {
			if strings.Contains(body, marker) {
				t.Errorf("%s contains external-asset marker %q — forbidden", name, marker)
			}
		}
	}
}

// TestAppJSRenderingDiscipline enforces the spec's rendering rule in
// code: no innerHTML, no document.write, no eval — payload content only
// ever travels through textContent.
func TestAppJSRenderingDiscipline(t *testing.T) {
	js := readAsset(t, "app.js")
	for _, banned := range []string{"innerHTML", "outerHTML", "document.write", "eval(", "insertAdjacentHTML"} {
		if strings.Contains(js, banned) {
			t.Errorf("app.js uses %q — payload rendering must be textContent-only", banned)
		}
	}
}

// TestAssetBudgets keeps the no-build-step principle honest: the whole
// UI stays under 1 MiB and the JS under the plan's 1 500-line budget.
func TestAssetBudgets(t *testing.T) {
	total := 0
	for _, name := range assetNames {
		body := readAsset(t, name)
		total += len(body)
		if name == "app.js" {
			if lines := strings.Count(body, "\n") + 1; lines > 1500 {
				t.Errorf("app.js is %d lines, over the 1500-line budget", lines)
			}
		}
	}
	if total >= 1<<20 {
		t.Errorf("assets total %d bytes, over the 1 MiB budget", total)
	}
}
