// Package nmap wraps nmap execution and parses its XML output. All data
// exchange between stages happens through these parsed structs, never by
// scraping human-oriented output like the old egrep-over-gnmap approach.
package nmap

import (
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"sweep/internal/execx"
	"sweep/internal/strutil"
)

// Run mirrors the subset of nmap XML output (-oX) the pipeline consumes.
type Run struct {
	XMLName xml.Name `xml:"nmaprun"`
	Args    string   `xml:"args,attr"`
	Hosts   []Host   `xml:"host"`
}

type Host struct {
	Addresses []Address `xml:"address"`
	Ports     []Port    `xml:"ports>port"`
}

type Address struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type Port struct {
	Protocol string  `xml:"protocol,attr"`
	PortID   int     `xml:"portid,attr"`
	State    State   `xml:"state"`
	Service  Service `xml:"service"`
}

type State struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type Service struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
	Tunnel  string `xml:"tunnel,attr"`
}

// Parse reads nmap XML output produced with -oX.
func Parse(path string) (*Run, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	run := &Run{}
	if err := xml.Unmarshal(data, run); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return run, nil
}

// OpenPorts returns all ports whose nmap state is exactly "open" for the
// given protocol. "open|filtered" ports are deliberately excluded.
func (r *Run) OpenPorts(protocol string) []Port {
	var out []Port
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			if p.Protocol == protocol && p.State.State == "open" {
				out = append(out, p)
			}
		}
	}
	return out
}

// IsSSLCandidate marks ports that should be tested with testssl/sslscan.
// This replaces the old regex over gnmap lines ("...tcp//...(ssl|https)").
func IsSSLCandidate(p Port) bool {
	if p.Service.Tunnel == "ssl" {
		return true
	}
	n := strings.ToLower(p.Service.Name)
	return strings.Contains(n, "ssl") || strings.Contains(n, "https")
}

// IsWebCandidate marks ports that speak HTTP(S) and should be probed by nikto.
func IsWebCandidate(p Port) bool {
	return strings.Contains(strings.ToLower(p.Service.Name), "http")
}

// ServiceString renders the detected service for finding titles.
func ServiceString(p Port) string {
	s := p.Service
	switch {
	case s.Name == "":
		return "unknown"
	case s.Product != "" && s.Version != "":
		return fmt.Sprintf("%s %s %s", s.Name, s.Product, s.Version)
	case s.Product != "":
		return fmt.Sprintf("%s %s", s.Name, s.Product)
	default:
		return s.Name
	}
}

// Scanner executes nmap invocations and stores -oA output plus a run log
// in the raw output directory of a run.
type Scanner struct {
	RawDir string
	Out    io.Writer
}

// Run executes nmap with the given arguments and target, appends -oA and
// returns the path of the XML output.
func (s *Scanner) Run(name string, args []string, target string) (string, error) {
	base := filepath.Join(s.RawDir, strutil.Sanitize(name))
	logPath := base + ".run.log"
	xmlPath := base + ".xml"

	full := make([]string, 0, len(args)+3)
	full = append(full, args...)
	full = append(full, "-oA", base, target)

	fmt.Fprintf(s.Out, "[*] nmap %s\n", strings.Join(full, " "))
	if err := execx.Run(logPath, "nmap", full...); err != nil {
		return "", err
	}
	if _, err := os.Stat(xmlPath); err != nil {
		return "", fmt.Errorf("nmap produced no xml output: %w", err)
	}
	return xmlPath, nil
}
