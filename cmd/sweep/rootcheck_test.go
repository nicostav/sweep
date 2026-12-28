package main

import (
	"os/user"
	"path/filepath"
	"testing"
)

func TestDefaultEngagementRootUsesSudoUser(t *testing.T) {
	usr, err := user.Current()
	if err != nil {
		t.Skip("no current user")
	}
	t.Setenv("SUDO_USER", usr.Username)
	got := defaultEngagementRoot()
	want := filepath.Join(usr.HomeDir, "Desktop", "audit")
	if got != want {
		t.Fatalf("defaultEngagementRoot = %q, want %q", got, want)
	}
}

func TestDefaultEngagementRootIgnoresRootSudoUser(t *testing.T) {
	t.Setenv("SUDO_USER", "root")
	// must fall back to the process home, not /root via SUDO_USER
	home, err := user.Current()
	if err != nil {
		t.Skip("no current user")
	}
	got := defaultEngagementRoot()
	want := filepath.Join(home.HomeDir, "Desktop", "audit")
	if got != want {
		t.Fatalf("defaultEngagementRoot = %q, want %q", got, want)
	}
}

func TestSudoUserNotRoot(t *testing.T) {
	// tests run as non-root, so sudoUser must report ok=false even with
	// SUDO_USER set (chown would be wrong as non-root)
	t.Setenv("SUDO_USER", "someone")
	if _, _, ok := sudoUser(); ok {
		t.Fatal("sudoUser must be ok=false when euid != 0")
	}
}
