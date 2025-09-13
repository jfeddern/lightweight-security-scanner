// ABOUTME: Defines core data structures for security scanner findings and results.
// ABOUTME: Contains Finding struct, Severity enum, and ScanResult aggregation types.

package models

import "time"

type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
	SeverityInfo     Severity = "info"
)

type Finding struct {
	ID        string            `json:"id"`
	Title     string            `json:"title"`
	Severity  Severity          `json:"severity"`
	Endpoint  string            `json:"endpoint"`
	Evidence  string            `json:"evidence,omitempty"`
	Payload   string            `json:"payload,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
}

type ScanResult struct {
	Target     string    `json:"target"`
	StartTime  time.Time `json:"start_time"`
	EndTime    time.Time `json:"end_time"`
	Duration   string    `json:"duration"`
	Findings   []Finding `json:"findings"`
	Summary    Summary   `json:"summary"`
	ScanConfig Config    `json:"scan_config"`
}

type Summary struct {
	TotalFindings    int `json:"total_findings"`
	CriticalFindings int `json:"critical_findings"`
	HighFindings     int `json:"high_findings"`
	MediumFindings   int `json:"medium_findings"`
	LowFindings      int `json:"low_findings"`
	InfoFindings     int `json:"info_findings"`
}

type Config struct {
	Mode     string `json:"mode"`
	Wordlist string `json:"wordlist,omitempty"`
	Timeout  int    `json:"timeout"`
	Threads  int    `json:"threads"`
}

type Endpoint struct {
	URL    string            `json:"url"`
	Method string            `json:"method"`
	Params map[string]string `json:"params,omitempty"`
	Forms  []Form            `json:"forms,omitempty"`
}

type Form struct {
	Action string            `json:"action"`
	Method string            `json:"method"`
	Fields map[string]string `json:"fields"`
}