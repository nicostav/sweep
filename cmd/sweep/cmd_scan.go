package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"sweep/internal/config"
	"sweep/internal/finding"
	"sweep/internal/report"
	"sweep/internal/scan"
)

// isRoot reports whether the process runs with root privileges. Raw socket
// scans (-sS, -sU) require root; sweep falls back to -sT where possible.
func isRoot() bool {
	return syscall.Geteuid() == 0
}

// stdinIsTTY guards the interactive flow: the huh forms need a terminal.
func stdinIsTTY() bool {
	stat, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) != 0
}

// cmdScan runs the pipeline non-interactively from a saved engagement file.
// The interactive flow produces the same file, so scripted or remote use
// never needs the TUI.
func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "path to engagement.json")
	minRate := fs.Int("min-rate", 0, "nmap --min-rate (0 = nmap default)")
	maxRate := fs.Int("max-rate", 0, "nmap --max-rate (0 = unlimited)")
	stagesFlag := fs.String("stages", "syn,deep,udp,ssl",
		"comma-separated stages: syn,deep,udp,ssl,web (ssl and web imply syn,deep; web is opt-in)")
	policyPath := fs.String("policy", "",
		"findings policy YAML (default: ./policy.yaml if present, else the embedded default)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	// Root check: non-interactive path cannot prompt, so just warn about
	// the degraded stages (syn falls back to -sT, udp is skipped).
	warnRootNonInteractive()

	stages, err := scan.ParseStages(*stagesFlag)
	if err != nil {
		return err
	}
	pol, err := loadPolicy(*policyPath)
	if err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}
	cfgDir, err := filepath.Abs(filepath.Dir(*cfgPath))
	if err != nil {
		return err
	}

	return executeStages(cfg, cfgDir, stages, *minRate, *maxRate, pol)
}

// resolvePolicyPath picks the policy file: an explicit flag value wins;
// otherwise ./policy.yaml is used when present; "" means the embedded
// default compiled into the binary.
func resolvePolicyPath(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if _, err := os.Stat("policy.yaml"); err == nil {
		return "policy.yaml"
	}
	return ""
}

// loadPolicy resolves and loads the effective findings policy.
func loadPolicy(flagVal string) (*finding.Policy, error) {
	path := resolvePolicyPath(flagVal)
	if path == "policy.yaml" {
		fmt.Println("[+] using findings policy: policy.yaml (current directory)")
	}
	pol, err := finding.Load(path)
	if err != nil {
		return nil, fmt.Errorf("loading policy: %w", err)
	}
	return pol, nil
}

// executeStages creates the run directory, executes the pipeline and writes
// both output formats. Shared by the interactive flow and cmdScan. The
// policy filters which tool results are stored as findings.
func executeStages(cfg *config.Config, cfgDir string, stages map[string]bool, minRate, maxRate int, pol *finding.Policy) error {
	runID := time.Now().Format("060102-150405")
	runDir := filepath.Join(cfgDir, "runs", runID)
	rawDir := filepath.Join(runDir, "raw")
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		return err
	}
	// Under sudo everything written below would be owned by root; hand the
	// whole engagement directory back to the invoking user when the run ends
	// (no-op when not running under sudo).
	defer chownToSudoUser(cfgDir)

	store, err := finding.NewStore(filepath.Join(runDir, "findings.jsonl"), pol)
	if err != nil {
		return err
	}
	defer store.Close()

	meta := finding.RunMeta{
		RunID:     runID,
		Customer:  cfg.Customer,
		Domains:   cfg.Domains(),
		Addresses: cfg.Addresses(),
		StartedAt: time.Now().UTC(),
	}
	// Write meta early so a crashed run is still identifiable.
	if err := report.WriteJSON(filepath.Join(runDir, "findings.json"), meta, store.All()); err != nil {
		return err
	}

	p, err := scan.New(cfg, store, scan.Options{
		RunID:   runID,
		RawDir:  rawDir,
		Stdout:  os.Stdout,
		Root:    isRoot(),
		MinRate: minRate,
		MaxRate: maxRate,
		Stages:  stages,
	})
	if err != nil {
		return err
	}

	runErr := p.Execute()
	meta.FinishedAt = time.Now().UTC()

	findings := store.All()
	if err := report.WriteJSON(filepath.Join(runDir, "findings.json"), meta, findings); err != nil {
		return err
	}
	report.PrintSummary(os.Stdout, meta, findings)

	fmt.Printf("\n[*] Run directory: %s\n", runDir)
	return runErr
}
