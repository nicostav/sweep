// Package report renders the same findings twice: as a console summary and
// as the aggregate JSON export. Because findings are stored in a
// structured form, both renderings are trivially consistent.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"sweep/internal/finding"
)

var severityRank = map[finding.Severity]int{
	finding.Critical: 0,
	finding.High:     1,
	finding.Medium:   2,
	finding.Low:      3,
	finding.Info:     4,
}

var severityColor = map[finding.Severity]string{
	finding.Critical: "\033[0;31m",
	finding.High:     "\033[0;31m",
	finding.Medium:   "\033[0;33m",
	finding.Low:      "\033[0;36m",
	finding.Info:     "\033[0;37m",
}

const colorReset = "\033[0m"

type file struct {
	Run      finding.RunMeta   `json:"run"`
	Counts   map[string]int    `json:"counts"`
	Findings []finding.Finding `json:"findings"`
}

// WriteJSON writes the aggregate report: run metadata, severity counts and
// all findings with their full details.
func WriteJSON(path string, meta finding.RunMeta, fs []finding.Finding) error {
	counts := map[string]int{}
	for _, f := range fs {
		counts[string(f.Severity)]++
	}
	data, err := json.MarshalIndent(file{Run: meta, Counts: counts, Findings: fs}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// PrintSummary writes a severity-grouped console summary. Medium and above
// are listed in detail (capped at 50 lines), Info and Low are counted only.
// The JSONL file always contains everything.
func PrintSummary(w io.Writer, meta finding.RunMeta, fs []finding.Finding) {
	sorted := make([]finding.Finding, len(fs))
	copy(sorted, fs)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := severityRank[sorted[i].Severity], severityRank[sorted[j].Severity]
		if ri != rj {
			return ri < rj
		}
		return sorted[i].Tool < sorted[j].Tool
	})

	counts := map[string]int{}
	for _, f := range sorted {
		counts[string(f.Severity)]++
	}

	fmt.Fprintf(w, "\n=== sweep run %s ===\n", meta.RunID)
	if meta.Customer != "" {
		fmt.Fprintf(w, "customer: %s\n", meta.Customer)
	}
	if len(meta.Domains) > 0 {
		fmt.Fprintf(w, "domains:  %s\n", strings.Join(meta.Domains, ", "))
	}
	if len(meta.Addresses) > 0 {
		fmt.Fprintf(w, "targets:  %s\n", strings.Join(meta.Addresses, ", "))
	}
	fmt.Fprintf(w, "findings: %d (critical %d, high %d, medium %d, low %d, info %d)\n",
		len(sorted), counts["critical"], counts["high"], counts["medium"],
		counts["low"], counts["info"])

	listed := 0
	for _, f := range sorted {
		if severityRank[f.Severity] > severityRank[finding.Medium] {
			continue
		}
		listed++
		if listed > 50 {
			fmt.Fprintln(w, "\n... list truncated, see findings.json for all findings")
			break
		}
		fmt.Fprintf(w, "\n%s[%-8s]%s %s | %s | %s\n",
			severityColor[f.Severity],
			strings.ToUpper(string(f.Severity)),
			colorReset, f.Tool, f.ID, f.Title)
		fmt.Fprintf(w, "    target: %s\n", f.Target)
		if f.Detail != "" {
			fmt.Fprintf(w, "    detail: %s\n", f.Detail)
		}
		if f.SourceFile != "" {
			fmt.Fprintf(w, "    source: %s\n", f.SourceFile)
		}
		if f.Benchmark != "" {
			fmt.Fprintf(w, "    benchmark: %s\n", f.Benchmark)
		}
	}

	fmt.Fprint(w, "\nFull results: findings.json (aggregate) and findings.jsonl (per line) in the run directory.\n")
}
