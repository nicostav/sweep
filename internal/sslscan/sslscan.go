// Package sslscan runs sslscan and converts its XML output into findings.
//
// Note: the sslscan XML schema has minor differences between sslscan
// versions. Parsing is defensive: if unmarshalling fails the raw file is
// kept and the error is reported, but the run continues.
package sslscan

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"

	"sweep/internal/execx"
	"sweep/internal/finding"
	"sweep/internal/strutil"
)

type document struct {
	XMLName xml.Name `xml:"document"`
	SSLScan struct {
		SSLVersion []struct {
			Type    string `xml:"type,attr"`
			Enabled string `xml:"enabled,attr"`
		} `xml:"sslversion"`
		Cipher []struct {
			SSLVersion string `xml:"sslversion,attr"`
			Status     string `xml:"status,attr"`
			Cipher     string `xml:"cipher,attr"`
		} `xml:"cipher"`
		Heartbleed struct {
			Vulnerable string `xml:"vulnerable,attr"`
		} `xml:"heartbleed"`
	} `xml:"sslscan"`
}

// legacyVersions are protocol versions that should no longer be enabled.
var legacyVersions = map[string]bool{
	"SSLv2": true, "SSLv3": true,
	"TLSv1": true, "TLSv1.0": true, "TLSv1.1": true,
}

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
	doc := &document{}
	if err := xml.Unmarshal(data, doc); err != nil {
		return nil, fmt.Errorf("parsing %s: %w (sslscan xml schema varies by version; raw output kept)", out, err)
	}

	var fs []finding.Finding
	scanName := fmt.Sprintf("ssl-p%d", port)
	truthy := func(s string) bool { return s == "true" || s == "yes" || s == "1" }

	for _, v := range doc.SSLScan.SSLVersion {
		if truthy(v.Enabled) && legacyVersions[v.Type] {
			fs = append(fs, finding.Finding{
				RunID: runID, Customer: customer, Target: target,
				Tool: "sslscan", Scan: scanName,
				Severity:   finding.Medium,
				ID:         "legacy-protocol",
				Title:      fmt.Sprintf("%s enabled", v.Type),
				Detail:     "legacy SSL/TLS protocol version is enabled",
				SourceFile: out,
			})
		}
	}

	if hb := doc.SSLScan.Heartbleed; truthy(hb.Vulnerable) {
		fs = append(fs, finding.Finding{
			RunID: runID, Customer: customer, Target: target,
			Tool: "sslscan", Scan: scanName,
			Severity:   finding.High,
			ID:         "heartbleed",
			Title:      "Heartbleed",
			Detail:     "host is vulnerable to CVE-2014-0160 (Heartbleed)",
			SourceFile: out,
		})
	}

	accepted := 0
	for _, c := range doc.SSLScan.Cipher {
		if c.Status == "accepted" {
			accepted++
		}
	}
	if accepted > 0 {
		fs = append(fs, finding.Finding{
			RunID: runID, Customer: customer, Target: target,
			Tool: "sslscan", Scan: scanName,
			Severity:   finding.Info,
			ID:         "accepted-ciphers",
			Title:      fmt.Sprintf("%d accepted ciphers", accepted),
			SourceFile: out,
		})
	}
	return fs, nil
}
