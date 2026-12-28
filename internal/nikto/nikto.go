// Package nikto runs nikto against a web port and converts its JSON report
// into findings.
//
// nikto reports no severities, so every item becomes a Low finding by
// default; use policy.yaml rules on "nikto-<id>" (glob "nikto-*") to
// re-rate or drop them. The JSON layout differs between nikto versions
// (a single object or an array of objects), so parsing accepts both.
package nikto

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sweep/internal/execx"
	"sweep/internal/finding"
	"sweep/internal/strutil"
)

type item struct {
	ID     string `json:"id"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Msg    string `json:"msg"`
}

type report struct {
	Host            string `json:"host"`
	Port            any    `json:"port"`
	Vulnerabilities []item `json:"vulnerabilities"`
}

// Execute runs nikto against host:port. ssl forces TLS (-ssl); otherwise
// nikto is told to use plain HTTP.
func Execute(bin, host string, port int, ssl bool, rawDir, runID, customer, target string) ([]finding.Finding, error) {
	base := filepath.Join(rawDir, fmt.Sprintf("nikto-%s-p%d", strutil.Sanitize(host), port))
	out := base + ".json"
	logPath := base + ".run.log"

	// nikto refuses to overwrite/append inconsistently; start clean.
	_ = os.Remove(out)

	args := []string{"-h", host, "-p", fmt.Sprint(port), "-nointeractive",
		"-Format", "json", "-output", out}
	if ssl {
		args = append(args, "-ssl")
	} else {
		args = append(args, "-nossl")
	}
	if err := execx.Run(logPath, bin, args...); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(out)
	if err != nil {
		return nil, fmt.Errorf("nikto produced no json output: %w", err)
	}
	return parse(data, out, port, runID, customer, target)
}

func parse(data []byte, src string, port int, runID, customer, target string) ([]finding.Finding, error) {
	var reports []report
	if err := json.Unmarshal(data, &reports); err != nil {
		var one report
		if err2 := json.Unmarshal(data, &one); err2 != nil {
			return nil, fmt.Errorf("parsing %s: %w (nikto json layout varies by version; raw output kept)", src, err)
		}
		reports = []report{one}
	}

	var fs []finding.Finding
	scanName := fmt.Sprintf("web-p%d", port)
	for _, r := range reports {
		for _, v := range r.Vulnerabilities {
			title := strings.TrimSpace(v.Msg)
			if i := strings.IndexByte(title, '\n'); i >= 0 {
				title = title[:i]
			}
			if len(title) > 120 {
				title = title[:117] + "..."
			}
			if title == "" {
				title = "nikto item " + v.ID
			}
			detail := strings.TrimSpace(v.Msg)
			if v.URL != "" {
				detail = strings.TrimSpace(v.Method+" "+v.URL) + ": " + detail
			}
			fs = append(fs, finding.Finding{
				RunID: runID, Customer: customer, Target: target,
				Tool: "nikto", Scan: scanName,
				Severity: finding.Low,
				ID:       "nikto-" + v.ID,
				Title:    title, Detail: detail, SourceFile: src,
			})
		}
	}
	return fs, nil
}
