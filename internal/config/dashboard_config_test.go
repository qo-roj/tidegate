package config

import (
	"strings"
	"testing"
)

func TestDashboardSectionParsing(t *testing.T) {
	cfg := &AppConfig{}
	applyGatewayBytes(cfg, []byte(`
[dashboard]
capture = session
max_requests = 50
payload_requests = 10
max_stage_bytes = 2048
persist_ttl_hours = 48
`))

	if cfg.Dashboard.Capture != "session" {
		t.Errorf("capture = %q, want session", cfg.Dashboard.Capture)
	}
	if cfg.Dashboard.MaxRequests != 50 || cfg.Dashboard.PayloadRequests != 10 {
		t.Errorf("ring sizing = %+v", cfg.Dashboard)
	}
	if cfg.Dashboard.MaxStageBytes != 2048 || cfg.Dashboard.PersistTTLHours != 48 {
		t.Errorf("stage/ttl = %+v", cfg.Dashboard)
	}
	if err := cfg.Dashboard.Validate(); err != nil {
		t.Errorf("Validate rejected a good section: %v", err)
	}

	// Quoted values and case tolerance follow the [gateway] precedent.
	cfg2 := &AppConfig{}
	applyGatewayBytes(cfg2, []byte("[dashboard]\ncapture = \"Persist\"\n"))
	if cfg2.Dashboard.Capture != "persist" {
		t.Errorf("quoted capture = %q, want persist", cfg2.Dashboard.Capture)
	}
}

func TestDashboardValidateRejectsBadConfig(t *testing.T) {
	bad := []Dashboard{
		{Capture: "sideways"},
		{Capture: "always"},
		{MaxRequests: -1},
		{PersistTTLHours: 9000},
	}
	for _, d := range bad {
		if err := d.Validate(); err == nil {
			t.Errorf("Validate accepted %+v", d)
		}
	}

	good := []Dashboard{
		{},
		{Capture: "off"},
		{Capture: "session"},
		{Capture: "persist"},
		{MaxRequests: 100, PayloadRequests: 300, MaxStageBytes: 65536, PersistTTLHours: 24},
	}
	for _, d := range good {
		if err := d.Validate(); err != nil {
			t.Errorf("Validate rejected %+v: %v", d, err)
		}
	}

	// The error must name the offending mode.
	err := Dashboard{Capture: "sideways"}.Validate()
	if err == nil || !strings.Contains(err.Error(), "sideways") {
		t.Errorf("error should name the mode: %v", err)
	}
}
