package main

import (
	"flag"
	"fmt"
	"os"

	"sweep/internal/finding"

	"gopkg.in/yaml.v3"
)

// cmdPolicy inspects the findings policy: it prints the effective policy,
// validates a file, or seeds ./policy.yaml from the embedded default.
//
//	sweep policy                  show effective policy (./policy.yaml if present, else embedded)
//	sweep policy --file x.yaml    show/validate that file merged over the embedded default
//	sweep policy --validate       exit non-zero on any policy error (scriptable)
//	sweep policy --init           write the embedded default to ./policy.yaml for editing
func cmdPolicy(args []string) error {
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	file := fs.String("file", "", "policy file to inspect (default: ./policy.yaml if present, else embedded default)")
	validate := fs.Bool("validate", false, "only validate; print a one-line ok and exit 0")
	init := fs.Bool("init", false, "write the embedded default policy to ./policy.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	if *init {
		if _, err := os.Stat("policy.yaml"); err == nil {
			return fmt.Errorf("policy.yaml already exists in the current directory")
		}
		if err := os.WriteFile("policy.yaml", finding.DefaultYAML(), 0o644); err != nil {
			return err
		}
		fmt.Println("[+] wrote embedded default policy to ./policy.yaml - edit it, no new release needed")
		return nil
	}

	path := resolvePolicyPath(*file)
	pol, err := finding.Load(path)
	if err != nil {
		return fmt.Errorf("loading policy: %w", err)
	}
	src := "embedded default (compiled into the binary)"
	if path != "" {
		src = path + " (merged over the embedded default)"
	}
	if *validate {
		fmt.Printf("[+] policy ok: %s (%d rules)\n", src, len(pol.Rules))
		return nil
	}
	out, err := yaml.Marshal(pol)
	if err != nil {
		return err
	}
	fmt.Printf("# source: %s\n", src)
	fmt.Print(string(out))
	return nil
}
