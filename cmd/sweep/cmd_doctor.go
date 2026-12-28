package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"sweep/internal/config"
)

// cmdDoctor centralizes the checks that were scattered across the old
// scripts: tool availability (the "preparation" pain), interface state and
// routing. It exits non-zero when a required check fails, so it composes
// with other tooling.
func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "engagement config for the network preflight (skipped if missing)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	failed := 0

	fmt.Println("[+] tool checks")
	tools := []struct {
		name     string
		alt      []string
		optional bool
		note     string
	}{
		{name: "nmap"},
		{name: "testssl.sh", alt: []string{"testssl"}},
		{name: "sslscan"},
		{name: "hping3", optional: true, note: "used by the packet-level stages"},
		{name: "nikto", optional: true, note: "needed by the opt-in web stage"},
	}
	for _, t := range tools {
		names := append([]string{t.name}, t.alt...)
		if p := lookPathAny(names...); p != "" {
			fmt.Printf("  [ok]      %s (%s)\n", t.name, p)
			continue
		}
		if t.optional {
			fmt.Printf("  [absent]  %s - optional, %s\n", t.name, t.note)
			continue
		}
		fmt.Printf("  [MISSING] %s\n", t.name)
		failed++
	}

	fmt.Println("[+] network preflight")
	if _, err := os.Stat(*cfgPath); err != nil {
		fmt.Printf("  [skipped]  no config at %s (run sweep init first)\n", *cfgPath)
	} else {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		if err := cfg.Validate(); err != nil {
			fmt.Printf("  [MISSING]  invalid config: %v\n", err)
			failed++
		} else {
			preflight(cfg, &failed)
		}
	}

	if failed > 0 {
		return fmt.Errorf("%d check(s) failed", failed)
	}
	fmt.Println("[+] doctor: all checks passed")
	return nil
}

func preflight(cfg *config.Config, failed *int) {
	if cfg.Interface != "" {
		iface, err := net.InterfaceByName(cfg.Interface)
		if err != nil {
			fmt.Printf("  [MISSING]  interface %s does not exist\n", cfg.Interface)
			*failed++
		} else {
			addrs, _ := iface.Addrs()
			fmt.Printf("  [ok]      interface %s (%d addresses)\n", cfg.Interface, len(addrs))
		}
	}
	for _, t := range cfg.Targets {
		if t.IPv4 == "" {
			continue
		}
		out, err := exec.Command("ip", "route", "get", t.IPv4).Output()
		if err != nil {
			fmt.Printf("  [MISSING]  no route to %s (ip route get failed)\n", t.IPv4)
			*failed++
		} else {
			fmt.Printf("  [ok]      route: %s\n", strings.TrimSpace(string(out)))
		}
		if cfg.Port > 0 {
			addr := net.JoinHostPort(t.IPv4, strconv.Itoa(cfg.Port))
			conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				fmt.Printf("  [warn]    tcp %s unreachable (%v)\n", addr, err)
			} else {
				conn.Close()
				fmt.Printf("  [ok]      tcp %s reachable\n", addr)
			}
		}
	}
}

func lookPathAny(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}
