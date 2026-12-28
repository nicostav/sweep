package finding

import (
	_ "embed"
	"fmt"
	"os"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed policy.default.yaml
var defaultPolicyYAML []byte

// DefaultYAML returns the embedded default policy, e.g. for
// `sweep policy --init` seeding an editable ./policy.yaml.
func DefaultYAML() []byte {
	out := make([]byte, len(defaultPolicyYAML))
	copy(out, defaultPolicyYAML)
	return out
}

// Rule controls one class of findings. ID matches a finding id exactly or
// as a glob pattern (e.g. "cipher-*"). Enabled=false drops the finding,
// Severity overrides the tool-reported severity. Benchmark and Verify are
// documentation: Benchmark is copied onto every matching finding (so reports
// carry the compliance mapping), Verify describes how the check is proven.
type Rule struct {
	ID        string `yaml:"id"`
	Enabled   *bool  `yaml:"enabled,omitempty"`
	Severity  string `yaml:"severity,omitempty"`
	Benchmark string `yaml:"benchmark,omitempty"`
	Verify    string `yaml:"verify,omitempty"`
}

// Defaults holds policy-wide settings.
type Defaults struct {
	MinSeverity string `yaml:"min_severity,omitempty"`
}

// Policy decides which tool results become findings and at what severity.
type Policy struct {
	Version  int      `yaml:"version"`
	Defaults Defaults `yaml:"defaults"`
	Rules    []Rule   `yaml:"rules"`
}

// Load returns the policy for a run. An empty path uses the embedded default
// policy compiled into the binary. Otherwise the file at path is parsed and
// merged over the embedded default — rules with the same id replace the
// default rule, new ids are appended, defaults.min_severity is overridden
// when set — so policy changes never require a new release.
func Load(path string) (*Policy, error) {
	p, err := parsePolicy(defaultPolicyYAML)
	if err != nil {
		return nil, fmt.Errorf("embedded default policy: %w", err)
	}
	if path == "" {
		return p, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	user, err := parsePolicy(data)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	return p.merge(user), nil
}

func parsePolicy(data []byte) (*Policy, error) {
	p := &Policy{}
	if err := yaml.Unmarshal(data, p); err != nil {
		return nil, err
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if strings.TrimSpace(r.ID) == "" {
			return nil, fmt.Errorf("rule #%d has no id", i+1)
		}
		if r.Severity != "" {
			if _, err := ParseSeverity(r.Severity); err != nil {
				return nil, fmt.Errorf("rule %q: %w", r.ID, err)
			}
		}
	}
	if p.Defaults.MinSeverity != "" {
		if _, err := ParseSeverity(p.Defaults.MinSeverity); err != nil {
			return nil, fmt.Errorf("defaults.min_severity: %w", err)
		}
	}
	return p, nil
}

// merge overlays user on top of p: same-id rules replace, new ids append.
func (p *Policy) merge(user *Policy) *Policy {
	out := &Policy{Version: p.Version, Defaults: p.Defaults}
	out.Rules = append([]Rule(nil), p.Rules...)
	if user.Defaults.MinSeverity != "" {
		out.Defaults.MinSeverity = user.Defaults.MinSeverity
	}
	for _, ur := range user.Rules {
		replaced := false
		for i := range out.Rules {
			if out.Rules[i].ID == ur.ID {
				out.Rules[i] = ur
				replaced = true
				break
			}
		}
		if !replaced {
			out.Rules = append(out.Rules, ur)
		}
	}
	return out
}

// Apply decides whether f is stored as a finding and with which severity.
// The first matching rule wins; a disabled rule drops the finding, a
// severity override replaces the tool-reported severity. Finally, findings
// below defaults.min_severity are dropped.
func (p *Policy) Apply(f Finding) (Finding, bool) {
	for _, r := range p.Rules {
		if !matchID(r.ID, f.ID) {
			continue
		}
		if r.Enabled != nil && !*r.Enabled {
			return f, false
		}
		if r.Severity != "" {
			sev, _ := ParseSeverity(r.Severity) // validated at load
			f.Severity = sev
		}
		if r.Benchmark != "" {
			f.Benchmark = r.Benchmark
		}
		break
	}
	if min := p.Defaults.MinSeverity; min != "" {
		ms, _ := ParseSeverity(min) // validated at load
		if SeverityRank(f.Severity) < SeverityRank(ms) {
			return f, false
		}
	}
	return f, true
}

// matchID matches a finding id against an exact id or a glob pattern.
func matchID(pattern, id string) bool {
	if strings.ContainsAny(pattern, "*?[") {
		ok, err := path.Match(pattern, id)
		return err == nil && ok
	}
	return pattern == id
}

// ParseSeverity normalizes a severity string (info|low|medium|high|critical).
func ParseSeverity(s string) (Severity, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch Severity(s) {
	case Info, Low, Medium, High, Critical:
		return Severity(s), nil
	}
	return "", fmt.Errorf("unknown severity %q (want info|low|medium|high|critical)", s)
}

// SeverityRank orders severities for min_severity comparisons.
func SeverityRank(s Severity) int {
	switch s {
	case Info:
		return 0
	case Low:
		return 1
	case Medium:
		return 2
	case High:
		return 3
	case Critical:
		return 4
	}
	return -1
}
