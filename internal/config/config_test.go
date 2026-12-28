package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseDomains(t *testing.T) {
	got, err := ParseDomains("a.com, b.com,,a.com\tc.example.org.")
	if err != nil {
		t.Fatalf("ParseDomains: %v", err)
	}
	want := []string{"a.com", "b.com", "c.example.org."}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if _, err := ParseDomains("a.com, bad_domain!.com"); err == nil {
		t.Fatal("expected error for invalid domain")
	}
	if _, err := ParseDomains("-lead.com"); err == nil {
		t.Fatal("expected error for leading hyphen")
	}
}

func TestValidDomain(t *testing.T) {
	for _, ok := range []string{"a.com", "x-y.example.org", "localhost", "a.b.c.d.e", "a1-b2.co.uk."} {
		if !ValidDomain(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "-a.com", "a-.com", "a..b", "a_b.com", "a b.com", "a/../b"} {
		if ValidDomain(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestLoadMigratesLegacySingleTarget(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"customer":"acme","domain":"app.acme.com","ipv4":"10.0.0.5","port":443,"created_at":"2026-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.Targets) != 1 || c.Targets[0].Domain != "app.acme.com" || c.Targets[0].IPv4 != "10.0.0.5" {
		t.Fatalf("migrated targets = %+v", c.Targets)
	}
	if c.Domain != "" || c.IPv4 != "" {
		t.Fatal("deprecated fields must be cleared after migration")
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if d := c.Domains(); len(d) != 1 || d[0] != "app.acme.com" {
		t.Fatalf("Domains = %v", d)
	}
	if a := c.Addresses(); len(a) != 1 || a[0] != "10.0.0.5" {
		t.Fatalf("Addresses = %v", a)
	}
}

func TestValidateMultiTarget(t *testing.T) {
	c := &Config{Customer: "acme", Targets: []Target{
		{Domain: "a.com", IPv4: "10.0.0.1"},
		{Domain: "b.com", IPv4: "10.0.0.2", IPv6: "fd00::2"},
	}}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	// several DNS names on the same IP are allowed (certs differ per name)
	shared := &Config{Customer: "acme", Targets: []Target{
		{Domain: "a.com", IPv4: "10.0.0.1"},
		{Domain: "b.com", IPv4: "10.0.0.1"},
	}}
	if err := shared.Validate(); err != nil {
		t.Fatalf("shared-address targets must be valid: %v", err)
	}
	noAddr := &Config{Customer: "acme", Targets: []Target{{Domain: "a.com"}}}
	if err := noAddr.Validate(); err == nil {
		t.Fatal("expected no-address error")
	}
}
