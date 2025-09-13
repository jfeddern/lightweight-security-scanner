// ABOUTME: Unit tests for the reporter module's output formatting functions.
// ABOUTME: Tests JSON and console report generation with various finding scenarios.

package reporter

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"lightweight-security-scanner/pkg/models"
)

func TestGenerateJSONReport(t *testing.T) {
	reporter := NewReporter(false)
	
	result := &models.ScanResult{
		Target:    "https://example.com",
		StartTime: time.Now(),
		EndTime:   time.Now(),
		Duration:  "1s",
		Findings: []models.Finding{
			{
				ID:        "TEST001",
				Title:     "Test Finding",
				Severity:  models.SeverityHigh,
				Endpoint:  "https://example.com",
				Evidence:  "Test evidence",
				Timestamp: time.Now(),
			},
		},
		Summary: models.Summary{
			TotalFindings: 1,
			HighFindings:  1,
		},
	}

	output, err := reporter.GenerateJSONReport(result)
	if err != nil {
		t.Fatalf("Failed to generate JSON report: %v", err)
	}

	// Verify it's valid JSON
	var parsed map[string]interface{}
	err = json.Unmarshal([]byte(output), &parsed)
	if err != nil {
		t.Fatalf("Generated output is not valid JSON: %v", err)
	}

	// Verify key fields are present
	if parsed["target"] != result.Target {
		t.Errorf("Expected target %s, got %v", result.Target, parsed["target"])
	}
}

func TestGenerateConsoleReport(t *testing.T) {
	reporter := NewReporter(false)
	
	result := &models.ScanResult{
		Target:    "https://example.com",
		StartTime: time.Now(),
		EndTime:   time.Now(),
		Duration:  "1s",
		Findings: []models.Finding{
			{
				ID:        "TEST001",
				Title:     "Test High Finding",
				Severity:  models.SeverityHigh,
				Endpoint:  "https://example.com",
				Evidence:  "Test evidence",
				Timestamp: time.Now(),
			},
			{
				ID:        "TEST002",
				Title:     "Test Medium Finding",
				Severity:  models.SeverityMedium,
				Endpoint:  "https://example.com/other",
				Timestamp: time.Now(),
			},
		},
		Summary: models.Summary{
			TotalFindings:  2,
			HighFindings:   1,
			MediumFindings: 1,
		},
	}

	output := reporter.GenerateConsoleReport(result)

	// Verify essential elements are present
	if !strings.Contains(output, "Security Scan Results") {
		t.Error("Report should contain header")
	}
	
	if !strings.Contains(output, result.Target) {
		t.Error("Report should contain target URL")
	}
	
	if !strings.Contains(output, "TEST001") {
		t.Error("Report should contain finding ID")
	}
	
	if !strings.Contains(output, "Test High Finding") {
		t.Error("Report should contain finding title")
	}
	
	if !strings.Contains(output, "🟠 HIGH") {
		t.Error("Report should contain severity indicators")
	}
}

func TestGenerateConsoleReportNoFindings(t *testing.T) {
	reporter := NewReporter(false)
	
	result := &models.ScanResult{
		Target:    "https://example.com",
		StartTime: time.Now(),
		EndTime:   time.Now(),
		Duration:  "1s",
		Findings:  []models.Finding{},
		Summary: models.Summary{
			TotalFindings: 0,
		},
	}

	output := reporter.GenerateConsoleReport(result)

	if !strings.Contains(output, "No vulnerabilities detected") {
		t.Error("Report should indicate no vulnerabilities found")
	}
}

func TestSortFindingsBySeverity(t *testing.T) {
	reporter := NewReporter(false)
	
	findings := []models.Finding{
		{ID: "LOW", Severity: models.SeverityLow, Timestamp: time.Now()},
		{ID: "CRITICAL", Severity: models.SeverityCritical, Timestamp: time.Now()},
		{ID: "MEDIUM", Severity: models.SeverityMedium, Timestamp: time.Now()},
		{ID: "HIGH", Severity: models.SeverityHigh, Timestamp: time.Now()},
		{ID: "INFO", Severity: models.SeverityInfo, Timestamp: time.Now()},
	}

	sorted := reporter.sortFindingsBySeverity(findings)

	// Verify order: Critical, High, Medium, Low, Info
	expectedOrder := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
	
	for i, expected := range expectedOrder {
		if sorted[i].ID != expected {
			t.Errorf("Expected finding %s at position %d, got %s", 
				expected, i, sorted[i].ID)
		}
	}
}

func TestGetSeverityIcon(t *testing.T) {
	reporter := NewReporter(false)
	
	tests := []struct {
		severity models.Severity
		expected string
	}{
		{models.SeverityCritical, "🔴 CRITICAL"},
		{models.SeverityHigh, "🟠 HIGH"},
		{models.SeverityMedium, "🟡 MEDIUM"},
		{models.SeverityLow, "🟢 LOW"},
		{models.SeverityInfo, "🔵 INFO"},
	}

	for _, test := range tests {
		result := reporter.getSeverityIcon(test.severity)
		if result != test.expected {
			t.Errorf("Expected icon %s for severity %s, got %s", 
				test.expected, test.severity, result)
		}
	}
}

func TestGenerateCompactSummary(t *testing.T) {
	reporter := NewReporter(false)
	
	// Test with no findings
	result := &models.ScanResult{
		Target: "https://example.com",
		Summary: models.Summary{TotalFindings: 0},
	}
	
	summary := reporter.GenerateCompactSummary(result)
	if !strings.Contains(summary, "No vulnerabilities found") {
		t.Error("Compact summary should indicate no vulnerabilities")
	}
	
	// Test with findings
	result.Summary = models.Summary{
		TotalFindings:    3,
		CriticalFindings: 1,
		HighFindings:     1,
		MediumFindings:   1,
	}
	
	summary = reporter.GenerateCompactSummary(result)
	if !strings.Contains(summary, "3 issues found") {
		t.Error("Compact summary should show issue count")
	}
}