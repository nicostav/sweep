package scan

import (
	"testing"

	"sweep/internal/config"
)

func TestFamiliesDedupeSharedAddress(t *testing.T) {
	cfg := &config.Config{Targets: []config.Target{
		{Domain: "b.com", IPv4: "10.0.0.1"},
		{Domain: "a.com", IPv4: "10.0.0.1"},
		{Domain: "c.com", IPv4: "10.0.0.2"},
		{IPv4: "10.0.0.3"},
		{Domain: "v6.com", IPv6: "fd00::1"},
	}}
	p := &Pipeline{cfg: cfg}
	fams := p.families()
	if len(fams) != 4 {
		t.Fatalf("families = %d, want 4 (shared IP scanned once): %+v", len(fams), fams)
	}
	byAddr := map[string]family{}
	for _, f := range fams {
		byAddr[f.target] = f
	}
	if got := byAddr["10.0.0.1"].hosts; len(got) != 2 || got[0] != "a.com" || got[1] != "b.com" {
		t.Fatalf("hosts for shared IP = %v, want [a.com b.com]", got)
	}
	if got := byAddr["10.0.0.3"].hosts; len(got) != 1 || got[0] != "10.0.0.3" {
		t.Fatalf("host fallback = %v, want [10.0.0.3]", got)
	}
	if !byAddr["fd00::1"].v6 {
		t.Fatal("v6 family must be marked")
	}
}
