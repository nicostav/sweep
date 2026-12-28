package finding

import (
	"os"
	"path/filepath"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

func TestDefaultPolicyEmbedded(t *testing.T) {
	p, err := Load("")
	if err != nil {
		t.Fatalf("Load(\"\"): %v", err)
	}
	f := Finding{ID: "cbc-ciphers-supported", Severity: Medium}
	got, keep := p.Apply(f)
	if !keep || got.Severity != Medium {
		t.Fatalf("default policy: keep=%v sev=%v, want keep=true sev=medium", keep, got.Severity)
	}
}

func TestApplyDisableAndOverride(t *testing.T) {
	p := &Policy{Rules: []Rule{
		{ID: "cbc-ciphers-supported", Enabled: boolPtr(false)},
		{ID: "cipher-*", Severity: "low"},
	}}
	if _, keep := p.Apply(Finding{ID: "cbc-ciphers-supported"}); keep {
		t.Fatal("cbc-ciphers-supported should be dropped")
	}
	got, keep := p.Apply(Finding{ID: "cipher-tls12", Severity: High})
	if !keep || got.Severity != Low {
		t.Fatalf("glob rule: keep=%v sev=%v, want keep=true sev=low", keep, got.Severity)
	}
	got, keep = p.Apply(Finding{ID: "other", Severity: High})
	if !keep || got.Severity != High {
		t.Fatalf("unmatched: keep=%v sev=%v, want unchanged high", keep, got.Severity)
	}
}

func TestMinSeverity(t *testing.T) {
	p := &Policy{Defaults: Defaults{MinSeverity: "medium"}}
	if _, keep := p.Apply(Finding{ID: "x", Severity: Low}); keep {
		t.Fatal("low should be below min_severity medium")
	}
	if _, keep := p.Apply(Finding{ID: "x", Severity: Critical}); !keep {
		t.Fatal("critical should pass min_severity medium")
	}
}

func TestLoadMergesUserOverDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	user := `
version: 1
defaults:
  min_severity: low
rules:
  - id: cbc-ciphers-supported
    enabled: false
  - id: "udp-port-*"
    enabled: false
`
	if err := os.WriteFile(path, []byte(user), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%s): %v", path, err)
	}
	if _, keep := p.Apply(Finding{ID: "cbc-ciphers-supported"}); keep {
		t.Fatal("user rule should disable cbc-ciphers-supported")
	}
	if _, keep := p.Apply(Finding{ID: "udp-port-53"}); keep {
		t.Fatal("appended user rule should disable udp-port-*")
	}
	if _, keep := p.Apply(Finding{ID: "anything", Severity: Info}); keep {
		t.Fatal("min_severity low should drop info")
	}
}

func TestApplyCopiesBenchmark(t *testing.T) {
	p := &Policy{Rules: []Rule{
		{ID: "TLS1_1", Severity: "high", Benchmark: "ASVS 5.0 12.1.1"},
	}}
	got, keep := p.Apply(Finding{ID: "TLS1_1", Severity: Info})
	if !keep || got.Severity != High || got.Benchmark != "ASVS 5.0 12.1.1" {
		t.Fatalf("got keep=%v sev=%v bench=%q", keep, got.Severity, got.Benchmark)
	}
}

func TestLoadRejectsBadSeverity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(path, []byte("rules:\n  - id: x\n    severity: fatal\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for unknown severity")
	}
}
