package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"sweep/internal/config"
	"sweep/internal/scan"
	"sweep/internal/strutil"

	"github.com/charmbracelet/huh"
)

// defaultEngagementRoot keeps the old script's convention of storing
// engagements under ~/Desktop/audit. When running under sudo, os.UserHomeDir
// would return root's home, so the home of SUDO_USER (the invoking user) is
// used instead - the engagement lands in the real user's audit folder.
func defaultEngagementRoot() string {
	home := ""
	if u := os.Getenv("SUDO_USER"); u != "" && u != "root" {
		if usr, err := user.Lookup(u); err == nil {
			home = usr.HomeDir
		}
	}
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	if home == "" {
		return "audit"
	}
	return filepath.Join(home, "Desktop", "audit")
}

// cmdFlow is the default command: one interactive flow from engagement
// creation to scan. It replaces the old prepareConsole.zsh + separate
// basicAssessment.sh invocation; there is no separate init step anymore.
//
// Flags double as form defaults, so a partially pre-filled flow can be
// scripted from history, e.g.:
//
//	sweep --customer acme --domain app.acme.com --stages syn,deep
func cmdFlow(args []string) error {
	fs := flag.NewFlagSet("sweep", flag.ContinueOnError)
	root := fs.String("root", defaultEngagementRoot(), "parent directory for engagements")
	customer := fs.String("customer", "", "customer name (form default)")
	domain := fs.String("domain", "", "target domain(s), comma-separated (form default)")
	ipv4 := fs.String("ipv4", "", "target IPv4 (skips DNS resolution)")
	ipv6 := fs.String("ipv6", "", "target IPv6 (form default)")
	port := fs.Int("port", 0, "primary target port (form default)")
	network := fs.String("network", "", "network label (form default)")
	iface := fs.String("interface", "", "network interface (form default)")
	stagesFlag := fs.String("stages", "syn,deep,udp,ssl", "stages to run (form default)")
	minRate := fs.Int("min-rate", 0, "nmap --min-rate")
	maxRate := fs.Int("max-rate", 0, "nmap --max-rate")
	policyPath := fs.String("policy", "",
		"findings policy YAML (default: ./policy.yaml if present, else the embedded default)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unknown command %q (try: sweep help)", fs.Arg(0))
	}
	if !stdinIsTTY() {
		return errors.New("interactive flow requires a terminal; for automation use: sweep scan --config <engagement.json>")
	}

	// ---- root check: warn early and offer a sudo relaunch ----
	if err := ensureRootInteractive(); err != nil {
		return err
	}

	// ---- findings policy: ./policy.yaml if present, else embedded default ----
	pol, err := loadPolicy(*policyPath)
	if err != nil {
		return err
	}

	// ---- form 1: engagement ----
	ifaceOpts, selIface, err := interfaceOptions(*iface)
	if err != nil {
		return err
	}
	defStages, err := scan.ParseStages(*stagesFlag)
	if err != nil {
		return err
	}
	stagesSel := stageList(defStages)

	portStr := ""
	if *port > 0 {
		portStr = strconv.Itoa(*port)
	}
	minRateStr := ""
	if *minRate > 0 {
		minRateStr = strconv.Itoa(*minRate)
	}
	maxRateStr := ""
	if *maxRate > 0 {
		maxRateStr = strconv.Itoa(*maxRate)
	}

	// The form is split into pages (one huh group per page, navigated with
	// next/back): general engagement questions first, scan settings second.
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Customer").
				Description("Name used for the engagement folder and reports.").
				Value(customer).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return errors.New("customer is required")
					}
					return nil
				}),
			huh.NewInput().
				Title("Domain(s)").
				Description("FQDN of the test system; comma-separated for multiple targets. Resolved after this form.").
				Value(domain).
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return nil // address may come from --ipv4 instead
					}
					_, err := config.ParseDomains(s)
					return err
				}),
			huh.NewInput().
				Title("Primary target port").
				Description("Optional; e.g. 443. Used for the reachability check.").
				Value(&portStr).
				Validate(optionalPort),
			huh.NewInput().
				Title("Network label").
				Description("Free text, e.g. office, lab or VPN.").
				Value(network),
		),
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Network interface").
				Description("Interface used for testing; shown with its addresses.").
				Options(ifaceOpts...).
				Value(&selIface),
			huh.NewMultiSelect[string]().
				Title("Stages").
				Description("ssl and web imply syn and deep. web is opt-in.").
				Options(
					huh.NewOption("syn  - full TCP port scan", "syn"),
					huh.NewOption("deep - service/version fingerprint", "deep"),
					huh.NewOption("udp  - top 1000 UDP scan (requires root)", "udp"),
					huh.NewOption("ssl  - testssl/sslscan on TLS ports", "ssl"),
					huh.NewOption("web  - nikto on HTTP(S) ports (opt-in)", "web"),
				).
				Value(&stagesSel),
			huh.NewInput().
				Title("nmap --min-rate").
				Description("Minimum packets per second; 0 = nmap default.").
				Value(&minRateStr).
				Validate(optionalRate),
			huh.NewInput().
				Title("nmap --max-rate").
				Description("Maximum packets per second; 0 = unlimited.").
				Value(&maxRateStr).
				Validate(optionalRate),
		),
	)
	if err := form.Run(); err != nil {
		return huhAbort(err)
	}

	// ---- resolve (one entry per domain; --ipv4 pins a single domain) ----
	var domains []string
	if strings.TrimSpace(*domain) != "" {
		var err error
		domains, err = config.ParseDomains(*domain)
		if err != nil {
			return err
		}
	}
	if *ipv4 != "" && len(domains) > 1 {
		return errors.New("--ipv4 only works with a single domain")
	}

	type domRes struct {
		domain string
		v4     []string
		v6     []string
	}
	var res []domRes
	for _, d := range domains {
		r := domRes{domain: d}
		if *ipv4 != "" && len(domains) == 1 {
			r.v4 = []string{*ipv4}
		} else if ips, err := config.Lookup(d, 4); err == nil {
			r.v4 = ips
		} else {
			fmt.Printf("[*] %s: no A records (%v)\n", d, err)
		}
		if ips, err := config.Lookup(d, 6); err == nil {
			r.v6 = ips
		}
		res = append(res, r)
	}

	// ---- form 2: target addresses (only fields needing a decision) ----
	type domSel struct {
		r         domRes
		ip4       string
		ip6       string
		sel6      string
		confirmV6 bool
	}
	var sels []*domSel
	var fields []huh.Field
	for i := range res {
		r := &res[i]
		s := &domSel{r: *r}
		sels = append(sels, s)
		switch {
		case len(r.v4) == 1:
			s.ip4 = r.v4[0]
			fmt.Printf("[+] resolved %s to %s\n", r.domain, s.ip4)
		case len(r.v4) > 1:
			s.ip4 = r.v4[0]
			fields = append(fields, huh.NewSelect[string]().
				Title("IPv4 for "+r.domain).
				Description("Multiple A records for "+r.domain+".").
				Options(optsFrom(r.v4)...).
				Value(&s.ip4))
		default:
			fields = append(fields, huh.NewInput().
				Title("IPv4 for "+r.domain).
				Description(r.domain+" did not resolve; enter the address manually.").
				Value(&s.ip4).
				Validate(optionalIPv4))
		}
		if *ipv6 != "" && len(domains) == 1 {
			s.ip6 = *ipv6 // --ipv6 pins the address for a single domain
			continue
		}
		switch {
		case len(r.v6) > 1:
			s.sel6 = r.v6[0]
			fields = append(fields,
				huh.NewConfirm().
					Title("Scan IPv6 for "+r.domain+"?").
					Description("Resolved AAAA: "+strings.Join(r.v6, ", ")).
					Value(&s.confirmV6),
				huh.NewSelect[string]().
					Title("IPv6 for "+r.domain).
					Options(optsFrom(r.v6)...).
					Value(&s.sel6),
			)
		case len(r.v6) == 1:
			fields = append(fields, huh.NewConfirm().
				Title("Scan IPv6 for "+r.domain+"?").
				Description("Resolved AAAA: "+r.v6[0]).
				Value(&s.confirmV6))
		default:
			fields = append(fields, huh.NewInput().
				Title("IPv6 for "+r.domain+" (optional)").
				Value(&s.ip6).
				Validate(optionalIPv6))
		}
	}
	if len(fields) > 0 {
		if err := huh.NewForm(huh.NewGroup(fields...)).Run(); err != nil {
			return huhAbort(err)
		}
	}

	var targets []config.Target
	for _, s := range sels {
		t := config.Target{Domain: s.r.domain, IPv4: s.ip4}
		switch {
		case s.confirmV6 && len(s.r.v6) > 1:
			t.IPv6 = s.sel6
		case s.confirmV6 && len(s.r.v6) == 1:
			t.IPv6 = s.r.v6[0]
		case s.ip6 != "":
			t.IPv6 = s.ip6
		}
		targets = append(targets, t)
	}
	if len(targets) == 0 && *ipv4 != "" {
		targets = []config.Target{{IPv4: *ipv4}}
	}

	// ---- build and validate the config ----
	portVal := 0
	if portStr != "" {
		v, _ := strconv.Atoi(strings.TrimSpace(portStr)) // validated above
		portVal = v
	}
	minRateVal, _ := strconv.Atoi(strings.TrimSpace(minRateStr)) // validated above
	maxRateVal, _ := strconv.Atoi(strings.TrimSpace(maxRateStr)) // validated above
	cfg := &config.Config{
		Customer:  strings.TrimSpace(*customer),
		Targets:   targets,
		Port:      portVal,
		Network:   strings.TrimSpace(*network),
		Interface: selIface,
		CreatedAt: time.Now(),
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid input: %w", err)
	}
	stagesMap := map[string]bool{}
	for _, s := range stagesSel {
		stagesMap[s] = true
	}
	if len(stagesMap) == 0 {
		return errors.New("no stages selected")
	}

	// ---- create the engagement ----
	stamp := time.Now().Format("060102")
	name := strutil.Sanitize(cfg.Customer) + "-" + stamp
	cfgDir := filepath.Join(*root, name)
	for i := 2; ; i++ {
		if _, err := os.Stat(cfgDir); os.IsNotExist(err) {
			break
		}
		cfgDir = filepath.Join(*root, fmt.Sprintf("%s-%d", name, i))
	}
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		return err
	}
	if err := cfg.Save(cfgDir); err != nil {
		return err
	}

	fmt.Printf("[+] engagement: %s\n", cfgDir)
	fmt.Printf("    config:   %s\n", config.Path(cfgDir))
	fmt.Printf("    customer: %s\n", cfg.Customer)
	for _, t := range cfg.Targets {
		label := t.Domain
		if label == "" {
			label = "(no domain)"
		}
		fmt.Printf("    target:   %s", label)
		if t.IPv4 != "" {
			fmt.Printf(" -> %s", t.IPv4)
		}
		if t.IPv6 != "" {
			fmt.Printf(", %s (v6)", t.IPv6)
		}
		fmt.Println()
	}
	if cfg.Port > 0 {
		fmt.Printf("    port:     %d\n", cfg.Port)
	}
	if u := os.Getenv("SUDO_USER"); u != "" && isRoot() {
		fmt.Printf("[*] running under sudo as %s: engagement stays in your audit folder, files chowned to you\n", u)
	}

	// ---- preflight ----
	failed := 0
	fmt.Println("\n[+] preflight")
	preflight(cfg, &failed)
	if failed > 0 {
		proceed := false
		if err := huh.NewForm(huh.NewGroup(
			huh.NewConfirm().
				Title("Preflight checks failed. Run the scan anyway?").
				Value(&proceed),
		)).Run(); err != nil {
			return huhAbort(err)
		}
		if !proceed {
			fmt.Printf("[*] engagement kept, start later with:\n    sweep scan --config %s\n", config.Path(cfgDir))
			return nil
		}
	}
	if stagesMap["udp"] && !isRoot() {
		fmt.Println("[*] note: udp stage requires root and will be skipped (rerun with sudo for full results)")
	}

	// ---- run ----
	return executeStages(cfg, cfgDir, stagesMap, minRateVal, maxRateVal, pol)
}

// huhAbort maps Ctrl+C / Escape during a form to a clean abort message.
func huhAbort(err error) error {
	if errors.Is(err, huh.ErrUserAborted) {
		return errors.New("aborted")
	}
	return err
}

// stageList converts a stage set into the canonical order used by the form.
func stageList(st map[string]bool) []string {
	out := make([]string, 0, len(st))
	for _, s := range []string{"syn", "deep", "udp", "ssl", "web"} {
		if st[s] {
			out = append(out, s)
		}
	}
	return out
}

// interfaceOptions lists the host interfaces labeled with their addresses
// (up to 2) and returns the option list plus the preselected name: the
// --interface flag if it exists, otherwise the first interface with
// addresses.
func interfaceOptions(defaultName string) ([]huh.Option[string], string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, "", err
	}
	var opts []huh.Option[string]
	selected := ""
	fallback := ""
	for _, ifi := range ifaces {
		addrs, _ := ifi.Addrs()
		label := ifi.Name
		if len(addrs) > 0 {
			var parts []string
			for i, a := range addrs {
				if i == 2 {
					break
				}
				parts = append(parts, strings.Split(a.String(), "/")[0])
			}
			label = fmt.Sprintf("%s (%s)", ifi.Name, strings.Join(parts, ", "))
			if fallback == "" {
				fallback = ifi.Name
			}
		}
		if ifi.Name == defaultName {
			selected = ifi.Name
		}
		opts = append(opts, huh.NewOption(label, ifi.Name))
	}
	if len(opts) == 0 {
		return nil, "", errors.New("no network interfaces found")
	}
	if selected == "" {
		selected = fallback
	}
	if selected == "" {
		selected = ifaces[0].Name
	}
	return opts, selected, nil
}

func optsFrom(values []string) []huh.Option[string] {
	opts := make([]huh.Option[string], 0, len(values))
	for _, v := range values {
		opts = append(opts, huh.NewOption(v, v))
	}
	return opts
}

func optionalRate(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return errors.New("rate must be a non-negative number (0 = tool default)")
	}
	return nil
}

func optionalPort(s string) error {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v < 1 || v > 65535 {
		return errors.New("port must be a number between 1 and 65535")
	}
	return nil
}

func optionalIPv4(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return errors.New("invalid IPv4 address")
	}
	return nil
}

func optionalIPv6(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if _, err := netip.ParseAddr(s); err != nil {
		return errors.New("invalid IPv6 address")
	}
	return nil
}
