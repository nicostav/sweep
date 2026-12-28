// Command sweep is a security assessment pipeline that replaces the old
// prepareConsoleZSH.zsh + basicAssessment.sh script pair.
//
// v0.2 switches to a TUI flow (charmbracelet/huh): engagement creation,
// target resolution and stage selection happen in interactive forms, and
// the scan starts from the same flow - there is no separate init step.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// version is overridden at release time via -ldflags "-X main.version=...".
var version = "0.2.0"

func main() {
	cmd := ""
	var rest []string
	if len(os.Args) > 1 {
		cmd = os.Args[1]
		rest = os.Args[2:]
		switch {
		case cmd == "-h" || cmd == "--help":
			usage(os.Stdout)
			return
		case strings.HasPrefix(cmd, "-"):
			// Top-level flags belong to the interactive flow:
			// e.g. "sweep --customer acme" starts the flow with defaults.
			cmd = ""
			rest = os.Args[1:]
		}
	}

	var err error
	switch cmd {
	case "":
		err = cmdFlow(rest) // default: interactive flow
	case "scan":
		err = cmdScan(rest)
	case "doctor":
		err = cmdDoctor(rest)
	case "policy":
		err = cmdPolicy(rest)
	case "report":
		err = cmdReport(rest)
	case "version":
		fmt.Println("sweep " + version)
	case "help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "sweep: unknown command %q\n\n", cmd)
		usage(os.Stderr)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "sweep:", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `sweep - basic assessment pipeline

Usage:
  sweep              Interactive flow: engagement, preflight, scan (default)
  sweep scan         Non-interactive scan from a saved engagement file
  sweep doctor       Check tools and network preflight
  sweep policy       Show/validate findings policy (--init seeds ./policy.yaml)
  sweep report       Re-render stored findings (console + JSON)
  sweep version      Print the version

The interactive flow needs a terminal. For automation, use:
  sweep scan --config <engagement.json> [--policy findings.yaml]

Both the interactive flow and scan accept --policy <yaml>: a findings
policy merged over the embedded default (see internal/finding/policy.default.yaml),
so policy changes never require a new release.

Run directory layout (per scan):
  runs/<id>/raw/            raw tool output (nmap -oA, testssl JSON, logs)
  runs/<id>/findings.jsonl  one JSON object per finding
  runs/<id>/findings.json   aggregate report written at the end of the run

Use "sweep <command> -h" for command flags.
`)
}
