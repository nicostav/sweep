// Package testssl runs testssl.sh and converts its JSON output into
// findings, including the CBC cipher aggregation that the old
// basicAssessment.sh implemented as an inline Python block.
package testssl

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"sweep/internal/execx"
	"sweep/internal/finding"
	"sweep/internal/strutil"
)

// entry mirrors the relevant fields of one testssl.sh JSON object.
type entry struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Finding  string `json:"finding"`
	Severity string `json:"severity"`
}

// Execute runs testssl.sh against host:port. Entries with a mapped severity
// become individual findings; supported CBC ciphers are aggregated into one
// finding per port (same result as the old extractCBC, without Python and
// without the append-mode duplication bug).
func Execute(bin, host string, port int, rawDir, runID, customer, target string) ([]finding.Finding, error) {
	base := filepath.Join(rawDir, fmt.Sprintf("testssl-%s-p%d", strutil.Sanitize(host), port))
	out := base + ".json"
	logPath := base + ".run.log"

	if err := execx.Run(logPath, bin, "--jsonfile", out, "--wide", "--quiet",
		fmt.Sprintf("%s:%d", host, port)); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(out)
	if err != nil {
		return nil, fmt.Errorf("testssl produced no json output: %w", err)
	}
	var entries []entry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", out, err)
	}

	var fs []finding.Finding
	scanName := fmt.Sprintf("ssl-p%d", port)
	cbc := map[string]struct{}{}

	for _, e := range entries {
		// CBC aggregation, replacing the old extractCBC python block.
		if strings.HasPrefix(e.ID, "cipher-") && strings.Contains(e.Finding, "CBC") {
			if fields := strings.Fields(e.Finding); len(fields) > 0 {
				cbc[fields[len(fields)-1]] = struct{}{}
			}
		}

		sev := normSeverity(e.Severity)
		if sev == finding.Info {
			continue
		}
		title := e.Name
		if title == "" {
			title = e.ID
		}
		fs = append(fs, finding.Finding{
			RunID: runID, Customer: customer, Target: target,
			Tool: "testssl.sh", Scan: scanName,
			Severity: sev, ID: e.ID, Title: title,
			Detail: e.Finding, SourceFile: out,
		})
	}

	names := sortedKeys(cbc)
	if len(names) > 0 {
		fs = append(fs, finding.Finding{
			RunID: runID, Customer: customer, Target: target,
			Tool: "testssl.sh", Scan: scanName,
			Severity:   finding.Medium,
			ID:         "cbc-ciphers-supported",
			Title:      fmt.Sprintf("%d CBC ciphers supported", len(names)),
			Detail:     strings.Join(names, ", "),
			SourceFile: out,
		})
	}
	return fs, nil
}

// normSeverity maps testssl severity strings to finding severities. Empty
// and unmapped values become Info, which the caller filters out.
func normSeverity(s string) finding.Severity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "LOW":
		return finding.Low
	case "MEDIUM":
		return finding.Medium
	case "HIGH":
		return finding.High
	case "CRITICAL", "FATAL":
		return finding.Critical
	default:
		return finding.Info
	}
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
