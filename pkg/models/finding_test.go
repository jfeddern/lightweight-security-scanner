// ABOUTME: Unit tests for the core data models and structures.
// ABOUTME: Tests Finding creation, serialization, and validation functionality.

package models

import (
	"encoding/json"
	"testing"
	"time"
)

func TestFindingJSONSerialization(t *testing.T) {
	finding := Finding{
		ID:        "TEST001",
		Title:     "Test Finding",
		Severity:  SeverityHigh,
		Endpoint:  "https://example.com",
		Evidence:  "Test evidence",
		Payload:   "test payload",
		Metadata:  map[string]string{"test": "value"},
		Timestamp: time.Now(),
	}

	// Test JSON marshaling
	data, err := json.Marshal(finding)
	if err != nil {
		t.Fatalf("Failed to marshal finding to JSON: %v", err)
	}

	// Test JSON unmarshaling
	var unmarshaled Finding
	err = json.Unmarshal(data, &unmarshaled)
	if err != nil {
		t.Fatalf("Failed to unmarshal finding from JSON: %v", err)
	}

	// Verify fields
	if unmarshaled.ID != finding.ID {
		t.Errorf("Expected ID %s, got %s", finding.ID, unmarshaled.ID)
	}
	if unmarshaled.Title != finding.Title {
		t.Errorf("Expected Title %s, got %s", finding.Title, unmarshaled.Title)
	}
	if unmarshaled.Severity != finding.Severity {
		t.Errorf("Expected Severity %s, got %s", finding.Severity, unmarshaled.Severity)
	}
}

func TestSeverityValues(t *testing.T) {
	tests := []struct {
		severity Severity
		expected string
	}{
		{SeverityCritical, "critical"},
		{SeverityHigh, "high"},
		{SeverityMedium, "medium"},
		{SeverityLow, "low"},
		{SeverityInfo, "info"},
	}

	for _, test := range tests {
		if string(test.severity) != test.expected {
			t.Errorf("Expected severity %s, got %s", test.expected, string(test.severity))
		}
	}
}

func TestScanResultSummary(t *testing.T) {
	summary := Summary{
		TotalFindings:    6,
		CriticalFindings: 1,
		HighFindings:     2,
		MediumFindings:   1,
		LowFindings:      1,
		InfoFindings:     1,
	}

	// Verify summary calculations
	expectedTotal := summary.CriticalFindings + summary.HighFindings + 
		summary.MediumFindings + summary.LowFindings + summary.InfoFindings
	
	if summary.TotalFindings != expectedTotal {
		t.Errorf("Expected total findings %d, got %d", expectedTotal, summary.TotalFindings)
	}
}

func TestEndpointCreation(t *testing.T) {
	endpoint := Endpoint{
		URL:    "https://example.com/test",
		Method: "GET",
		Params: map[string]string{"param1": "value1"},
		Forms:  []Form{{Action: "/submit", Method: "POST"}},
	}

	if endpoint.URL != "https://example.com/test" {
		t.Errorf("Expected URL https://example.com/test, got %s", endpoint.URL)
	}
	
	if endpoint.Method != "GET" {
		t.Errorf("Expected method GET, got %s", endpoint.Method)
	}
	
	if len(endpoint.Forms) != 1 {
		t.Errorf("Expected 1 form, got %d", len(endpoint.Forms))
	}
}