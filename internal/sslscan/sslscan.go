// Package sslscan runs sslscan and converts its XML output into findings.
//
// The sslscan XML schema differs between versions: 2.x writes an <ssltest>
// element with <protocol type= version= enabled=> children, older releases
// wrote <sslscan> with <sslversion type= enabled=>. Both are parsed. If
// unmarshalling fails the raw file is kept and the error is reported, but
// the run continues.
package sslscan

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sweep/internal/execx"
	"sweep/internal/finding"
	"sweep/internal/strutil"
)

// result is the part of the XML sweep evaluates; <ssltest> (2.x) and
// <sslscan> (older) share it apart from the protocol list.
type result struct {
	// Protocol is the 2.x form: <protocol type="tls" version="1.0" enabled="1"/>.
	Protocol []struct {
		Type    string `xml:"type,attr"`
		Version string `xml:"version,attr"`
		Enabled string `xml:"enabled,attr"`
	} `xml:"protocol"`
	// SSLVersion is the older form: <sslversion type="TLSv1.0" enabled="true"/>.
	SSLVersion []struct {
		Type    string `xml:"type,attr"`
		Enabled string `xml:"enabled,attr"`
	} `xml:"sslversion"`
	Cipher []struct {
		SSLVersion string `xml:"sslversion,attr"`
		Status     string `xml:"status,attr"`
		Cipher     string `xml:"cipher,attr"`
	} `xml:"cipher"`
	// Heartbleed is repeated per protocol version in 2.x.
	Heartbleed []struct {
		Vulnerable string `xml:"vulnerable,attr"`
	} `xml:"heartbleed"`
}

type document struct {
	XMLName xml.Name `xml:"document"`
	SSLTest result   `xml:"ssltest"`
	SSLScan result   `xml:"sslscan"`
}

// legacyVersions are protocol versions that should no longer be enabled.
var legacyVersions = map[string]bool{
	"SSLv2": true, "SSLv3": true,
	"TLSv1": true, "TLSv1.0": true, "TLSv1.1": true,
}

func truthy(s string) bool { return s == "true" || s == "yes" || s == "1" }

func Execute(bin, host string, port int, rawDir, runID, customer, target string) ([]finding.Finding, error) {
	base := filepath.Join(rawDir, fmt.Sprintf("sslscan-%s-p%d", strutil.Sanitize(host), port))
	out := base + ".xml"
	logPath := base + ".run.log"

	if err := execx.Run(logPath, bin, "--iana-names", "--show-certificate",
		"--xml="+out, fmt.Sprintf("%s:%d", host, port)); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(out)
	if err != nil {
		return nil, fmt.Errorf("sslscan produced no xml output: %w", err)
	}
	fs, err := parse(data, out, fmt.Sprintf("ssl-p%d", port), runID, customer, target)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w (sslscan xml schema varies by version; raw output kept)", out, err)
	}
	return fs, nil
}

// parse converts sslscan XML into findings. out is recorded as source file.
func parse(data []byte, out, scanName, runID, customer, target string) ([]finding.Finding, error) {
	doc := &document{}
	if err := xml.Unmarshal(data, doc); err != nil {
		return nil, err
	}

	var fs []finding.Finding
	add := func(f finding.Finding) {
		f.RunID, f.Customer, f.Target = runID, customer, target
		f.Tool, f.Scan, f.SourceFile = "sslscan", scanName, out
		fs = append(fs, f)
	}

	// Collect enabled protocol names from both schemas, in document order.
	var enabled []string
	for _, r := range []*result{&doc.SSLTest, &doc.SSLScan} {
		for _, p := range r.Protocol {
			if !truthy(p.Enabled) {
				continue
			}
			switch strings.ToLower(p.Type) {
			case "ssl":
				enabled = append(enabled, "SSLv"+p.Version)
			case "tls":
				enabled = append(enabled, "TLSv"+p.Version)
			}
		}
		for _, v := range r.SSLVersion {
			if truthy(v.Enabled) {
				enabled = append(enabled, v.Type)
			}
		}
	}
	for _, name := range enabled {
		if legacyVersions[name] {
			add(finding.Finding{
				Severity: finding.Medium,
				ID:       "legacy-protocol",
				Title:    fmt.Sprintf("%s enabled", name),
				Detail:   "legacy SSL/TLS protocol version is enabled",
			})
		}
	}

	heartbleed, accepted := false, 0
	for _, r := range []*result{&doc.SSLTest, &doc.SSLScan} {
		for _, hb := range r.Heartbleed {
			if truthy(hb.Vulnerable) {
				heartbleed = true
			}
		}
		for _, c := range r.Cipher {
			if c.Status == "accepted" {
				accepted++
			}
		}
	}
	if heartbleed {
		add(finding.Finding{
			Severity: finding.High,
			ID:       "heartbleed",
			Title:    "Heartbleed",
			Detail:   "host is vulnerable to CVE-2014-0160 (Heartbleed)",
		})
	}
	if accepted > 0 {
		add(finding.Finding{
			Severity: finding.Info,
			ID:       "accepted-ciphers",
			Title:    fmt.Sprintf("%d accepted ciphers", accepted),
		})
	}
	return fs, nil
}
