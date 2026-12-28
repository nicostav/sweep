package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"sweep/internal/finding"
	"sweep/internal/report"
)

// cmdReport re-renders stored findings. The scan command already writes
// both outputs at the end of a run; this command exists to re-print a
// summary later or to export an old run again.
func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	runDir := fs.String("run", "", "run directory containing findings.jsonl (default: current directory)")
	jsonOut := fs.String("json", "", "write the aggregate JSON to this path (default: <run>/findings.json)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	dir := *runDir
	if dir == "" {
		if _, err := os.Stat("findings.jsonl"); err == nil {
			dir = "."
		} else {
			return fmt.Errorf("no --run given and no findings.jsonl in the current directory")
		}
	}

	jsonl := filepath.Join(dir, "findings.jsonl")
	findings, err := finding.ReadAll(jsonl)
	if err != nil {
		return fmt.Errorf("reading %s: %w", jsonl, err)
	}

	meta := finding.RunMeta{}
	if data, err := os.ReadFile(filepath.Join(dir, "findings.json")); err == nil {
		var agg struct {
			Run finding.RunMeta `json:"run"`
		}
		if err := json.Unmarshal(data, &agg); err != nil {
			return fmt.Errorf("parsing findings.json in %s: %w", dir, err)
		}
		meta = agg.Run
	}
	if meta.RunID == "" {
		meta.RunID = filepath.Base(dir)
	}

	out := *jsonOut
	if out == "" {
		out = filepath.Join(dir, "findings.json")
	}
	if err := report.WriteJSON(out, meta, findings); err != nil {
		return err
	}
	report.PrintSummary(os.Stdout, meta, findings)
	fmt.Printf("\n[*] JSON report: %s\n", out)
	return nil
}
