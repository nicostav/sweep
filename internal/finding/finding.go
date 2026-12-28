// Package finding defines the normalized result model. Every tool adapter
// converts its own output format (nmap XML, testssl JSON, sslscan XML, ...)
// into the same Finding struct, which is what makes console output and JSON
// export two renderings of the same data.
package finding

import "time"

type Severity string

const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

type Finding struct {
	RunID      string    `json:"run_id"`
	Time       time.Time `json:"time"`
	Customer   string    `json:"customer,omitempty"`
	Target     string    `json:"target"`
	Tool       string    `json:"tool"`
	Scan       string    `json:"scan,omitempty"`
	Severity   Severity  `json:"severity"`
	ID         string    `json:"id"`
	Title      string    `json:"title"`
	Detail     string    `json:"detail,omitempty"`
	SourceFile string    `json:"source_file,omitempty"`
	// Benchmark is copied from the matching policy rule (e.g. "ASVS 5.0
	// 12.1.1; BSI TR-02102-2 §3.2.1") so every stored finding carries its
	// compliance mapping into findings.json and the console report.
	Benchmark string `json:"benchmark,omitempty"`
}

// RunMeta describes one pipeline execution. It is written to the aggregate
// report so a run is identifiable even with failing stages.
type RunMeta struct {
	RunID      string    `json:"run_id"`
	Customer   string    `json:"customer,omitempty"`
	Domains    []string  `json:"domains,omitempty"`
	Addresses  []string  `json:"addresses,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
}
