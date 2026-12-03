package config

import "testing"

func applyUpstreamBytes(t *testing.T, cfg *AppConfig, data string) {
	t.Helper()
	applyGatewayBytes(cfg, []byte(data))
}

func TestUpstreamSectionParsesHost(t *testing.T) {
	cfg := &AppConfig{}
	applyUpstreamBytes(t, cfg, `
[upstream:opencode-sid]
host = "opencode.ai"
`)
	if len(cfg.Upstreams) != 1 || cfg.Upstreams["opencode-sid"] != "opencode.ai" {
		t.Fatalf("want opencode.ai, got %v", cfg.Upstreams)
	}
}

func TestUpstreamLaterLayerOverridesEarlier(t *testing.T) {
	cfg := &AppConfig{}
	applyUpstreamBytes(t, cfg, "[upstream:opencode-sid]\nhost = opencode.ai\n")
	applyUpstreamBytes(t, cfg, "[upstream:opencode-sid]\nhost = api.opencode.ai\n")
	if cfg.Upstreams["opencode-sid"] != "api.opencode.ai" {
		t.Fatalf("later layer must win, got %q", cfg.Upstreams["opencode-sid"])
	}
}

func TestUpstreamEmptyHostNeverOverrides(t *testing.T) {
	cfg := &AppConfig{}
	applyUpstreamBytes(t, cfg, "[upstream:opencode-sid]\nhost = opencode.ai\n")
	applyUpstreamBytes(t, cfg, "[upstream:opencode-sid]\nhost =\n")
	if cfg.Upstreams["opencode-sid"] != "opencode.ai" {
		t.Fatalf("empty value must not wipe an earlier host, got %q", cfg.Upstreams["opencode-sid"])
	}
}

func TestUpstreamNonHostKeyIgnored(t *testing.T) {
	cfg := &AppConfig{}
	applyUpstreamBytes(t, cfg, "[upstream:opencode-sid]\nhost = opencode.ai\nscheme = https\n")
	if len(cfg.Upstreams) != 1 || cfg.Upstreams["opencode-sid"] != "opencode.ai" {
		t.Fatalf("unknown keys must be ignored, got %v", cfg.Upstreams)
	}
}

func TestValidateUpstreamsAcceptsValidRoutes(t *testing.T) {
	cfg := &AppConfig{Upstreams: map[string]string{
		"opencode-sid":    "opencode.ai",
		"ollama-zoidberg": "api.ollama.com",
		"llm-box":         "192.168.2.86:8443",
	}}
	if err := cfg.validateUpstreams(); err != nil {
		t.Fatalf("valid routes must pass, got %v", err)
	}
}

func TestValidateUpstreamsRejectsBadNames(t *testing.T) {
	for name, why := range map[string]string{
		"OpenCode":     "uppercase",
		"opencode sid": "space",
		"-opencode":    "leading dash",
		"ui":           "reserved",
		"api":          "reserved",
		"health":       "reserved",
	} {
		cfg := &AppConfig{Upstreams: map[string]string{name: "example.com"}}
		if err := cfg.validateUpstreams(); err == nil {
			t.Errorf("name %q (%s) must be rejected", name, why)
		}
	}
}

func TestValidateUpstreamsRejectsBadHosts(t *testing.T) {
	for _, host := range []string{
		"https://opencode.ai",
		"http://opencode.ai",
		"opencode.ai/v1",
		"",
	} {
		cfg := &AppConfig{Upstreams: map[string]string{"opencode-sid": host}}
		if err := cfg.validateUpstreams(); err == nil {
			t.Errorf("host %q must be rejected", host)
		}
	}
}

func TestValidateUpstreamsNilMapPasses(t *testing.T) {
	cfg := &AppConfig{}
	if err := cfg.validateUpstreams(); err != nil {
		t.Fatalf("nil upstreams must pass, got %v", err)
	}
}
