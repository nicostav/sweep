// Package config holds the persistent engagement configuration. One
// engagement equals one directory containing engagement.json, its runs and
// all raw tool output. This replaces the state files under /etc and the
// exported environment variables of the old prepareConsoleZSH.zsh.
package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// FileName is the name of the config file inside an engagement directory.
const FileName = "engagement.json"

// Target is one scan target: a domain plus the addresses selected for it.
// Domain is used as SNI host / label; at least one of IPv4/IPv6 is required.
type Target struct {
	Domain string `json:"domain,omitempty"`
	IPv4   string `json:"ipv4,omitempty"`
	IPv6   string `json:"ipv6,omitempty"`
}

type Config struct {
	Customer  string    `json:"customer"`
	Targets   []Target  `json:"targets"`
	Port      int       `json:"port,omitempty"`
	Network   string    `json:"network,omitempty"`
	Interface string    `json:"interface,omitempty"`
	CreatedAt time.Time `json:"created_at"`

	// Deprecated single-target fields. They are still read from old
	// engagement.json files and migrated into Targets by Load; Save never
	// writes them again.
	Domain string `json:"domain,omitempty"`
	IPv4   string `json:"ipv4,omitempty"`
	IPv6   string `json:"ipv6,omitempty"`
}

// Path returns the config file path inside an engagement directory.
func Path(dir string) string {
	return filepath.Join(dir, FileName)
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	// Migrate legacy single-target configs into Targets.
	if len(c.Targets) == 0 && (c.Domain != "" || c.IPv4 != "" || c.IPv6 != "") {
		c.Targets = []Target{{Domain: c.Domain, IPv4: c.IPv4, IPv6: c.IPv6}}
	}
	c.Domain, c.IPv4, c.IPv6 = "", "", ""
	return c, nil
}

func (c *Config) Save(dir string) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(Path(dir), append(data, '\n'), 0o644)
}

// Domains returns the non-empty target domains (for reports/meta).
func (c *Config) Domains() []string {
	var out []string
	for _, t := range c.Targets {
		if t.Domain != "" {
			out = append(out, t.Domain)
		}
	}
	return out
}

// Addresses returns all selected target addresses (ipv4 and ipv6).
func (c *Config) Addresses() []string {
	var out []string
	for _, t := range c.Targets {
		if t.IPv4 != "" {
			out = append(out, t.IPv4)
		}
		if t.IPv6 != "" {
			out = append(out, t.IPv6)
		}
	}
	return out
}

// Validate checks the config using netip instead of the regex used by the
// old scripts, so address validation is exact. Every target needs at least
// one address. Multiple targets MAY share an address (several DNS names on
// one IP - e.g. different certificates per name); the pipeline dedupes the
// address for port scans and runs the TLS checks once per name.
func (c *Config) Validate() error {
	if c.Customer == "" {
		return errors.New("customer is required")
	}
	if len(c.Targets) == 0 {
		return errors.New("at least one target is required (domain and/or address)")
	}
	for i := range c.Targets {
		t := &c.Targets[i]
		if t.IPv4 == "" && t.IPv6 == "" {
			return fmt.Errorf("target %d (%s) has no address", i+1, t.Domain)
		}
		if t.Domain != "" && !ValidDomain(t.Domain) {
			return fmt.Errorf("invalid domain %q", t.Domain)
		}
		if t.IPv4 != "" {
			a, err := netip.ParseAddr(t.IPv4)
			if err != nil || !a.Is4() {
				return fmt.Errorf("invalid ipv4 address %q", t.IPv4)
			}
		}
		if t.IPv6 != "" {
			a, err := netip.ParseAddr(t.IPv6)
			if err != nil || !a.Is6() {
				return fmt.Errorf("invalid ipv6 address %q", t.IPv6)
			}
		}
	}
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("port %d out of range", c.Port)
	}
	return nil
}

// ValidDomain reports whether s is a syntactically valid DNS hostname
// (labels of 1-63 chars, letters/digits/hyphens, hyphen not at label edges).
func ValidDomain(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			ok := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
				ch == '-' && i > 0 && i < len(label)-1
			if !ok {
				return false
			}
		}
	}
	return true
}

// ParseDomains splits a comma/space-separated domain list, validates each
// entry and dedupes, preserving order.
func ParseDomains(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	}) {
		if !ValidDomain(p) {
			return nil, fmt.Errorf("invalid domain %q", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// Lookup resolves domain to addresses of the given family (4 or 6) using the
// system resolver. This replaces the "host | grep | uniq" pipeline.
func Lookup(domain string, family int) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip"+strconv.Itoa(family), domain)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out, nil
}
