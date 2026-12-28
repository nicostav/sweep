// Package execx runs external tools with their combined output captured to
// a log file, so every raw artifact is accompanied by the exact command that
// produced it (the old scripts lost this once output was piped through grep).
package execx

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Run executes name with args and appends the echoed command line plus the
// combined stdout/stderr to logPath.
func Run(logPath, name string, args ...string) error {
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	cmdLine := strings.Join(append([]string{name}, args...), " ")
	if _, err := fmt.Fprintf(f, "\n$ %s\n# started %s\n", cmdLine, time.Now().Format(time.RFC3339)); err != nil {
		return err
	}

	cmd := exec.Command(name, args...)
	cmd.Stdout = f
	cmd.Stderr = f
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s failed: %w (log: %s)", name, err, logPath)
	}
	return nil
}
