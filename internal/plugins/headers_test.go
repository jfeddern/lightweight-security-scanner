// ABOUTME: Unit tests for the security headers plugin functionality.
// ABOUTME: Tests header detection, validation, and finding generation for security headers.

package plugins

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"lightweight-security-scanner/pkg/models"
)

func TestHeadersPlugin(t *testing.T) {
	plugin := NewHeadersPlugin(30, false)

	if plugin.Name() != "headers" {
		t.Errorf("Expected plugin name 'headers', got %s", plugin.Name())
	}

	if !plugin.IsEnabled("passive") {
		t.Error("Headers plugin should be enabled in passive mode")
	}

	if !plugin.IsEnabled("active") {
		t.Error("Headers plugin should be enabled in active mode")
	}
}

func TestHeadersPluginMissingHSTS(t *testing.T) {
	// Create a test server without HSTS header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Test response"))
	}))
	defer server.Close()

	plugin := NewHeadersPlugin(30, false)
	client := &http.Client{}

	endpoints := []models.Endpoint{
		{URL: server.URL, Method: "GET"},
	}

	findings, err := plugin.Run(endpoints, client)
	if err != nil {
		t.Fatalf("Plugin run failed: %v", err)
	}

	// Should find missing HSTS header
	found := false
	for _, finding := range findings {
		if finding.ID == "HDR001" && finding.Title == "Missing HSTS Header" {
			found = true
			break
		}
	}

	if !found {
		t.Error("Should detect missing HSTS header")
	}
}

func TestHeadersPluginWithSecureHeaders(t *testing.T) {
	// Create a test server with secure headers
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Test response"))
	}))
	defer server.Close()

	plugin := NewHeadersPlugin(30, false)
	client := &http.Client{}

	endpoints := []models.Endpoint{
		{URL: server.URL, Method: "GET"},
	}

	findings, err := plugin.Run(endpoints, client)
	if err != nil {
		t.Fatalf("Plugin run failed: %v", err)
	}

	// Should find minimal issues with secure headers
	criticalOrHigh := 0
	for _, finding := range findings {
		if finding.Severity == models.SeverityCritical || finding.Severity == models.SeverityHigh {
			criticalOrHigh++
		}
	}

	if criticalOrHigh > 1 {
		t.Errorf("Expected minimal critical/high findings with secure headers, got %d", criticalOrHigh)
	}
}

func TestHeadersPluginWeakCSP(t *testing.T) {
	// Create a test server with weak CSP
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src * 'unsafe-inline' 'unsafe-eval'")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Test response"))
	}))
	defer server.Close()

	plugin := NewHeadersPlugin(30, false)
	client := &http.Client{}

	endpoints := []models.Endpoint{
		{URL: server.URL, Method: "GET"},
	}

	findings, err := plugin.Run(endpoints, client)
	if err != nil {
		t.Fatalf("Plugin run failed: %v", err)
	}

	// Should detect unsafe CSP
	foundUnsafeInline := false
	foundUnsafeEval := false
	foundWildcard := false

	for _, finding := range findings {
		switch finding.ID {
		case "HDR006":
			foundUnsafeInline = true
		case "HDR007":
			foundUnsafeEval = true
		case "HDR008":
			foundWildcard = true
		}
	}

	if !foundUnsafeInline {
		t.Error("Should detect unsafe-inline in CSP")
	}
	if !foundUnsafeEval {
		t.Error("Should detect unsafe-eval in CSP")
	}
	if !foundWildcard {
		t.Error("Should detect wildcard in CSP")
	}
}

func TestHeadersPluginServerDisclosure(t *testing.T) {
	// Create a test server that reveals server information
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41 (Ubuntu)")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Test response"))
	}))
	defer server.Close()

	plugin := NewHeadersPlugin(30, false)
	client := &http.Client{}

	endpoints := []models.Endpoint{
		{URL: server.URL, Method: "GET"},
	}

	findings, err := plugin.Run(endpoints, client)
	if err != nil {
		t.Fatalf("Plugin run failed: %v", err)
	}

	// Should detect server header disclosure
	found := false
	for _, finding := range findings {
		if finding.ID == "HDR017" {
			found = true
			break
		}
	}

	if !found {
		t.Error("Should detect server header information disclosure")
	}
}