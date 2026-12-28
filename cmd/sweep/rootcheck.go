package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/charmbracelet/huh"
)

// sudoUser returns the uid/gid of the user who invoked sudo (via the
// SUDO_USER env var sudo sets). ok is false when not running as root or
// when there is no invoking user (plain root shell, su, containers).
func sudoUser() (uid, gid int, ok bool) {
	name := os.Getenv("SUDO_USER")
	if name == "" || name == "root" || syscall.Geteuid() != 0 {
		return 0, 0, false
	}
	usr, err := user.Lookup(name)
	if err != nil {
		return 0, 0, false
	}
	u, err1 := strconv.Atoi(usr.Uid)
	g, err2 := strconv.Atoi(usr.Gid)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return u, g, true
}

// chownToSudoUser recursively hands path over to the invoking user when
// running under sudo. Without this, everything the scan writes (runs/, raw
// output, findings, engagement.json) would be owned by root and unusable
// for the user afterwards. No-op when not running under sudo.
func chownToSudoUser(path string) {
	uid, gid, ok := sudoUser()
	if !ok {
		return
	}
	filepath.Walk(path, func(p string, _ os.FileInfo, err error) error {
		if err == nil {
			os.Chown(p, uid, gid)
		}
		return nil // best effort: keep walking on errors
	})
}

// rootDegradation explains what is lost when sweep runs without root:
// the syn stage falls back from -sS to a connect scan (-sT) and the udp
// stage (-sU raw sockets) is skipped entirely.
const rootDegradation = "syn falls back from -sS to a connect scan (-sT) and the udp stage is skipped"

// ensureRootInteractive runs the root check at the start of the interactive
// flow. Without root it shows a warning and lets the user either accept the
// degraded mode or relaunch the tool with sudo for full coverage.
func ensureRootInteractive() error {
	if isRoot() {
		return nil
	}
	choice := ""
	form := huh.NewForm(huh.NewGroup(
		huh.NewSelect[string]().
			Title("Not running as root").
			Description("Without sudo not all tests will be performed: "+rootDegradation+".").
			Options(
				huh.NewOption("Relaunch with sudo (full coverage)", "sudo"),
				huh.NewOption("Continue without root (some tests skipped)", "continue"),
			).
			Value(&choice),
	))
	if err := form.Run(); err != nil {
		return huhAbort(err)
	}
	if choice == "sudo" {
		return relaunchWithSudo()
	}
	fmt.Println("[*] continuing without root: " + rootDegradation)
	return nil
}

// warnRootNonInteractive prints the degraded-mode warning on the
// non-interactive path (sweep scan), where no prompt is possible.
func warnRootNonInteractive() {
	if isRoot() {
		return
	}
	fmt.Fprintln(os.Stderr, "[!] not running as root: "+rootDegradation+"; rerun with sudo for full coverage")
}

// relaunchWithSudo replaces the current process with sudo + the original
// arguments, so the whole flow restarts with root privileges.
func relaunchWithSudo() error {
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		return fmt.Errorf("cannot relaunch automatically: sudo not found in PATH (start manually with: sudo %s)",
			strings.Join(os.Args, " "))
	}
	argv := append([]string{sudo}, os.Args...)
	return syscall.Exec(sudo, argv, os.Environ())
}
