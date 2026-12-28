// Package scan orchestrates the assessment stages. Stages exchange data
// through parsed structs (see internal/nmap), never by scraping tool
// output files.
//
// Stage model (replaces the linear function list of basicAssessment.sh):
//
//	syn   full TCP port scan (-p-), all families
//	deep  service/version fingerprint (-sV -A) on the open ports found by syn
//	udp   UDP top-1000 scan (requires root)
//	ssl   testssl.sh + sslscan on every SSL/HTTPS candidate port found by deep
//	web   nikto on every HTTP(S) port found by deep (opt-in, not a default)
//
// Selection rules: deep requires syn (it consumes its result), ssl and web
// require deep. Selecting ssl or web therefore implies syn,deep.
package scan

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"

	"sweep/internal/config"
	"sweep/internal/finding"
	"sweep/internal/nikto"
	"sweep/internal/nmap"
	"sweep/internal/sslscan"
	"sweep/internal/testssl"
)

// Options configures one pipeline execution.
type Options struct {
	RunID   string
	RawDir  string
	Stdout  io.Writer
	Root    bool
	MinRate int
	MaxRate int
	Stages  map[string]bool
}

type family struct {
	target string
	hosts  []string // all DNS names resolving to this address (SNI hosts); falls back to [target]
	v6     bool
}

type sslJob struct {
	host   string // host to connect to; domain preferred for SNI/cert checks
	port   int
	target string // address the open port was found on
}

type webJob struct {
	host   string
	port   int
	ssl    bool
	target string
}

type Pipeline struct {
	cfg   *config.Config
	store *finding.Store
	opt   Options
	nm    *nmap.Scanner

	// Stage-to-stage state; only touched by the sequential stages.
	openTCP map[string][]nmap.Port // family target -> open TCP ports
	sslJobs []sslJob
	webJobs []webJob

	// errs is written by the concurrent ssl workers.
	mu   sync.Mutex
	errs []string
}

var knownStages = []string{"syn", "deep", "udp", "ssl", "web"}

// ParseStages parses a comma-separated stage list and rejects unknown names.
func ParseStages(s string) (map[string]bool, error) {
	st := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		if part == "" {
			continue
		}
		known := false
		for _, k := range knownStages {
			if part == k {
				known = true
				break
			}
		}
		if !known {
			return nil, fmt.Errorf("unknown stage %q (known: %s)", part, strings.Join(knownStages, ", "))
		}
		st[part] = true
	}
	if len(st) == 0 {
		return nil, errors.New("no stages selected")
	}
	return st, nil
}

func New(cfg *config.Config, store *finding.Store, opt Options) (*Pipeline, error) {
	if opt.Stdout == nil {
		opt.Stdout = io.Discard
	}
	if len(cfg.Targets) == 0 {
		return nil, errors.New("config has no targets; run sweep init again")
	}
	return &Pipeline{
		cfg:     cfg,
		store:   store,
		opt:     opt,
		nm:      &nmap.Scanner{RawDir: opt.RawDir, Out: opt.Stdout},
		openTCP: map[string][]nmap.Port{},
	}, nil
}

// families returns one scan family per unique address. Multiple targets
// (DNS names) resolving to the same address are merged: the address is
// scanned once, and all its names are kept as hosts so the ssl stage can
// check certificates/SNI per name.
func (p *Pipeline) families() []family {
	var fams []family
	idx := map[string]int{}
	doms := map[string]map[string]bool{}
	add := func(addr string, v6 bool, domain string) {
		if _, ok := idx[addr]; ok {
			if domain != "" {
				doms[addr][domain] = true
			}
			return
		}
		idx[addr] = len(fams)
		fams = append(fams, family{target: addr, v6: v6})
		doms[addr] = map[string]bool{}
		if domain != "" {
			doms[addr][domain] = true
		}
	}
	for _, t := range p.cfg.Targets {
		if t.IPv4 != "" {
			add(t.IPv4, false, t.Domain)
		}
		if t.IPv6 != "" {
			add(t.IPv6, true, t.Domain)
		}
	}
	for i := range fams {
		addr := fams[i].target
		for d := range doms[addr] {
			fams[i].hosts = append(fams[i].hosts, d)
		}
		if len(fams[i].hosts) == 0 {
			fams[i].hosts = []string{addr}
		}
		sort.Strings(fams[i].hosts)
	}
	return fams
}

func (p *Pipeline) addErr(msg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.errs = append(p.errs, msg)
}

// Execute runs the selected stages. Stage failures are collected, not fatal:
// independent stages still run, and Execute returns a combined error at the
// end while all collected findings are preserved.
func (p *Pipeline) Execute() error {
	st := p.opt.Stages
	runSyn := st["syn"] || st["deep"] || st["ssl"] || st["web"]
	runDeep := st["deep"] || st["ssl"] || st["web"]
	runUDP := st["udp"]

	if runSyn {
		if err := p.runSyn(); err != nil {
			p.addErr(err.Error())
		}
	}
	if runDeep {
		if err := p.runDeep(); err != nil {
			p.addErr(err.Error())
		}
	}
	if runUDP {
		if err := p.runUDP(); err != nil {
			p.addErr(err.Error())
		}
	}
	if st["ssl"] {
		if err := p.runSSL(); err != nil {
			p.addErr(err.Error())
		}
	}

	if st["web"] {
		if err := p.runWeb(); err != nil {
			p.addErr(err.Error())
		}
	}

	p.mu.Lock()
	errs := append([]string(nil), p.errs...)
	p.mu.Unlock()

	if len(errs) > 0 {
		return errors.New("stage errors: " + strings.Join(errs, "; "))
	}
	return nil
}

func (p *Pipeline) rateArgs() []string {
	var args []string
	if p.opt.MinRate > 0 {
		args = append(args, "--min-rate", strconv.Itoa(p.opt.MinRate))
	}
	if p.opt.MaxRate > 0 {
		args = append(args, "--max-rate", strconv.Itoa(p.opt.MaxRate))
	}
	return args
}

// runSyn performs the full TCP port scan per family. Old script behavior:
// one nmap run per family, but now the port list flows through parsed XML
// instead of egrep over .nmap log files. Non-root falls back to -sT.
func (p *Pipeline) runSyn() error {
	var errs []string
	for _, fam := range p.families() {
		scanType := "-sS"
		if !p.opt.Root {
			scanType = "-sT"
			fmt.Fprintln(p.opt.Stdout, "[*] syn: not root, falling back to -sT (connect scan)")
		}
		args := []string{scanType, "-Pn", "-n", "--open", "-T4", "-p-"}
		args = append(args, p.rateArgs()...)
		if fam.v6 {
			args = append(args, "-6")
		}

		fmt.Fprintf(p.opt.Stdout, "[+] syn: full TCP port scan on %s\n", fam.target)
		xmlPath, err := p.nm.Run(fam.target+"-syn", args, fam.target)
		if err != nil {
			errs = append(errs, fmt.Sprintf("syn %s: %v", fam.target, err))
			continue
		}
		run, err := nmap.Parse(xmlPath)
		if err != nil {
			errs = append(errs, fmt.Sprintf("syn %s: %v", fam.target, err))
			continue
		}
		ports := run.OpenPorts("tcp")
		p.openTCP[fam.target] = ports
		if err := p.store.AddAll(portFindings(p.opt.RunID, p.cfg.Customer, fam.target, "syn", ports)); err != nil {
			return err
		}
		fmt.Fprintf(p.opt.Stdout, "[+] syn: %d open TCP ports on %s\n", len(ports), fam.target)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// runDeep fingerprints the open ports found by syn. It also collects the
// SSL/HTTPS candidate ports for the ssl stage (replacing the old egrep over
// the .gnmap file).
func (p *Pipeline) runDeep() error {
	var errs []string
	ran := false
	for _, fam := range p.families() {
		ports := p.openTCP[fam.target]
		if len(ports) == 0 {
			fmt.Fprintf(p.opt.Stdout, "[*] deep: no open TCP ports on %s, skipping\n", fam.target)
			continue
		}
		ids := make([]string, len(ports))
		for i, pr := range ports {
			ids[i] = strconv.Itoa(pr.PortID)
		}
		args := []string{"-sV", "-A", "-Pn", "-n", "-T4", "-p", strings.Join(ids, ",")}
		args = append(args, p.rateArgs()...)
		if fam.v6 {
			args = append(args, "-6")
		}

		fmt.Fprintf(p.opt.Stdout, "[+] deep: service fingerprint on %s\n", fam.target)
		xmlPath, err := p.nm.Run(fam.target+"-deep", args, fam.target)
		if err != nil {
			errs = append(errs, fmt.Sprintf("deep %s: %v", fam.target, err))
			continue
		}
		run, err := nmap.Parse(xmlPath)
		if err != nil {
			errs = append(errs, fmt.Sprintf("deep %s: %v", fam.target, err))
			continue
		}
		deepPorts := run.OpenPorts("tcp")
		if err := p.store.AddAll(portFindings(p.opt.RunID, p.cfg.Customer, fam.target, "deep", deepPorts)); err != nil {
			return err
		}

		candidates := 0
		for _, dp := range deepPorts {
			if nmap.IsSSLCandidate(dp) {
				// one ssl job per DNS name on this address: certificates
				// and SNI differ per name even though the IP is shared
				for _, h := range fam.hosts {
					p.sslJobs = append(p.sslJobs, sslJob{host: h, port: dp.PortID, target: fam.target})
					candidates++
				}
			}
		}
		for _, dp := range deepPorts {
			if nmap.IsWebCandidate(dp) {
				ssl := nmap.IsSSLCandidate(dp)
				for _, h := range fam.hosts {
					p.webJobs = append(p.webJobs, webJob{host: h, port: dp.PortID, ssl: ssl, target: fam.target})
				}
			}
		}
		ran = true
		fmt.Fprintf(p.opt.Stdout, "[+] deep: %d ports fingerprinted on %s (%d ssl candidates)\n",
			len(deepPorts), fam.target, candidates)
	}
	if !ran && len(errs) == 0 {
		// No family had open ports; not an error, the ssl stage will skip.
		return nil
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// runUDP does the UDP top-1000 scan per family. -sU needs raw sockets, so
// it is skipped (with a note, not an error) when not root.
func (p *Pipeline) runUDP() error {
	if !p.opt.Root {
		fmt.Fprintln(p.opt.Stdout, "[*] udp: skipped, -sU requires root (rerun with sudo)")
		return nil
	}
	var errs []string
	for _, fam := range p.families() {
		args := []string{"-sU", "--top-ports", "1000", "--open", "-Pn", "-n", "-T4"}
		args = append(args, p.rateArgs()...)
		if fam.v6 {
			args = append(args, "-6")
		}

		fmt.Fprintf(p.opt.Stdout, "[+] udp: top-1000 scan on %s\n", fam.target)
		xmlPath, err := p.nm.Run(fam.target+"-udp-top1000", args, fam.target)
		if err != nil {
			errs = append(errs, fmt.Sprintf("udp %s: %v", fam.target, err))
			continue
		}
		run, err := nmap.Parse(xmlPath)
		if err != nil {
			errs = append(errs, fmt.Sprintf("udp %s: %v", fam.target, err))
			continue
		}
		ports := run.OpenPorts("udp")
		if err := p.store.AddAll(portFindings(p.opt.RunID, p.cfg.Customer, fam.target, "udp", ports)); err != nil {
			return err
		}
		fmt.Fprintf(p.opt.Stdout, "[+] udp: %d open UDP ports on %s\n", len(ports), fam.target)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// runSSL runs testssl.sh and sslscan against the candidate ports collected
// by the deep stage, up to 4 ports concurrently. Missing tools degrade the
// stage instead of failing it.
func (p *Pipeline) runSSL() error {
	if len(p.sslJobs) == 0 {
		fmt.Fprintln(p.opt.Stdout, "[*] ssl: no SSL/HTTPS candidate ports found, skipping")
		return nil
	}

	testsslBin := lookPathAny("testssl.sh", "testssl")
	sslscanBin := lookPathAny("sslscan")
	if testsslBin == "" && sslscanBin == "" {
		return errors.New("ssl: neither testssl.sh nor sslscan found, run sweep doctor")
	}
	if testsslBin == "" {
		fmt.Fprintln(p.opt.Stdout, "[*] ssl: testssl.sh not found, running sslscan only")
	}
	if sslscanBin == "" {
		fmt.Fprintln(p.opt.Stdout, "[*] ssl: sslscan not found, running testssl.sh only")
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 4) // bounded parallelism across ssl jobs
	for _, j := range p.sslJobs {
		wg.Add(1)
		go func(j sslJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			fmt.Fprintf(p.opt.Stdout, "[+] ssl: %s:%d\n", j.host, j.port)
			if testsslBin != "" {
				fs, err := testssl.Execute(testsslBin, j.host, j.port, p.opt.RawDir,
					p.opt.RunID, p.cfg.Customer, j.target)
				if err != nil {
					p.addErr(fmt.Sprintf("ssl %s:%d: %v", j.host, j.port, err))
				} else if err := p.store.AddAll(fs); err != nil {
					p.addErr(fmt.Sprintf("ssl %s:%d: %v", j.host, j.port, err))
				}
			}
			if sslscanBin != "" {
				fs, err := sslscan.Execute(sslscanBin, j.host, j.port, p.opt.RawDir,
					p.opt.RunID, p.cfg.Customer, j.target)
				if err != nil {
					p.addErr(fmt.Sprintf("ssl %s:%d: %v", j.host, j.port, err))
				} else if err := p.store.AddAll(fs); err != nil {
					p.addErr(fmt.Sprintf("ssl %s:%d: %v", j.host, j.port, err))
				}
			}
		}(j)
	}
	wg.Wait()
	return nil
}

// runWeb runs nikto against the HTTP(S) ports collected by the deep stage,
// up to 2 jobs concurrently (nikto is chatty). A missing nikto fails the
// stage with a hint, since web was explicitly selected.
func (p *Pipeline) runWeb() error {
	if len(p.webJobs) == 0 {
		fmt.Fprintln(p.opt.Stdout, "[*] web: no HTTP(S) ports found, skipping")
		return nil
	}
	bin := lookPathAny("nikto", "nikto.pl")
	if bin == "" {
		return errors.New("web: nikto not found, run sweep doctor")
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 2)
	for _, j := range p.webJobs {
		wg.Add(1)
		go func(j webJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			fmt.Fprintf(p.opt.Stdout, "[+] web: nikto %s:%d\n", j.host, j.port)
			fs, err := nikto.Execute(bin, j.host, j.port, j.ssl, p.opt.RawDir,
				p.opt.RunID, p.cfg.Customer, j.target)
			if err != nil {
				p.addErr(fmt.Sprintf("web %s:%d: %v", j.host, j.port, err))
			} else if err := p.store.AddAll(fs); err != nil {
				p.addErr(fmt.Sprintf("web %s:%d: %v", j.host, j.port, err))
			}
		}(j)
	}
	wg.Wait()
	return nil
}

// portFindings converts parsed ports into one info finding per open port.
func portFindings(runID, customer, target, scan string, ports []nmap.Port) []finding.Finding {
	fs := make([]finding.Finding, 0, len(ports))
	for _, pr := range ports {
		fs = append(fs, finding.Finding{
			RunID: runID, Customer: customer, Target: target,
			Tool: "nmap", Scan: scan,
			Severity: finding.Info,
			ID:       fmt.Sprintf("%s-port-%d", pr.Protocol, pr.PortID),
			Title:    fmt.Sprintf("%s/%d open (%s)", pr.Protocol, pr.PortID, nmap.ServiceString(pr)),
		})
	}
	return fs
}

func lookPathAny(names ...string) string {
	for _, n := range names {
		if path, err := exec.LookPath(n); err == nil {
			return path
		}
	}
	return ""
}
