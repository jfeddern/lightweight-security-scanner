// ABOUTME: Open redirect detection plugin for finding URL redirection vulnerabilities.
// ABOUTME: Tests various redirect parameters and techniques to identify unvalidated redirects to external domains.

package plugins

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type OpenRedirectPlugin struct {
	BasePlugin
	redirectPayloads []RedirectPayload
	redirectParams   []string
}

type RedirectPayload struct {
	Payload     string
	Type        string
	Description string
}

func NewOpenRedirectPlugin(timeout int, verbose bool) *OpenRedirectPlugin {
	redirectPayloads := []RedirectPayload{
		// External domain redirects
		{Payload: "https://evil.com", Type: "external", Description: "Direct external URL"},
		{Payload: "http://evil.com", Type: "external", Description: "Direct external HTTP URL"},
		{Payload: "//evil.com", Type: "external", Description: "Protocol-relative URL"},
		{Payload: "https://google.com", Type: "external", Description: "Legitimate external domain"},
		{Payload: "//google.com", Type: "external", Description: "Protocol-relative to Google"},
		
		// URL encoding bypasses
		{Payload: "https%3A%2F%2Fevil.com", Type: "encoded", Description: "URL encoded external URL"},
		{Payload: "http%3A%2F%2Fevil.com", Type: "encoded", Description: "URL encoded HTTP URL"},
		{Payload: "%2F%2Fevil.com", Type: "encoded", Description: "Encoded protocol-relative URL"},
		
		// Double encoding bypasses
		{Payload: "https%253A%252F%252Fevil.com", Type: "double_encoded", Description: "Double URL encoded"},
		{Payload: "%252F%252Fevil.com", Type: "double_encoded", Description: "Double encoded protocol-relative"},
		
		// Unicode bypasses
		{Payload: "https://evil.com", Type: "unicode", Description: "Unicode domain"},
		{Payload: "https://еvil.com", Type: "unicode", Description: "Cyrillic lookalike domain"},
		
		// Subdomain bypasses
		{Payload: "https://evil.com.attacker.com", Type: "subdomain", Description: "Subdomain confusion"},
		{Payload: "https://legitimate-domain.evil.com", Type: "subdomain", Description: "Evil subdomain"},
		
		// IP address bypasses
		{Payload: "https://127.0.0.1", Type: "ip", Description: "Localhost IP redirect"},
		{Payload: "http://192.168.1.1", Type: "ip", Description: "Private IP redirect"},
		{Payload: "https://8.8.8.8", Type: "ip", Description: "Public IP redirect"},
		{Payload: "//127.0.0.1", Type: "ip", Description: "Protocol-relative IP"},
		
		// Octal/Hex IP bypasses
		{Payload: "http://0177.0.0.1", Type: "ip_bypass", Description: "Octal IP representation"},
		{Payload: "http://0x7f000001", Type: "ip_bypass", Description: "Hex IP representation"},
		{Payload: "http://2130706433", Type: "ip_bypass", Description: "Decimal IP representation"},
		
		// JavaScript URL bypasses
		{Payload: "javascript:alert('XSS')", Type: "javascript", Description: "JavaScript URL"},
		{Payload: "javascript:window.location='https://evil.com'", Type: "javascript", Description: "JavaScript redirect"},
		{Payload: "javascript%3Aalert('XSS')", Type: "javascript", Description: "Encoded JavaScript URL"},
		
		// Data URL bypasses
		{Payload: "data:text/html,<script>alert('XSS')</script>", Type: "data", Description: "Data URL with XSS"},
		{Payload: "data:text/html,<meta http-equiv=\"refresh\" content=\"0;url=https://evil.com\">", Type: "data", Description: "Data URL redirect"},
		
		// Path traversal attempts
		{Payload: "../../../https://evil.com", Type: "traversal", Description: "Path traversal redirect"},
		{Payload: "..\\..\\..\\https://evil.com", Type: "traversal", Description: "Windows path traversal redirect"},
		{Payload: "....//evil.com", Type: "traversal", Description: "Dot-slash bypass"},
		
		// CRLF injection attempts
		{Payload: "https://legitimate.com%0d%0aLocation:https://evil.com", Type: "crlf", Description: "CRLF injection redirect"},
		{Payload: "https://legitimate.com%0aLocation:https://evil.com", Type: "crlf", Description: "LF injection redirect"},
		{Payload: "https://legitimate.com%0d%0d%0aLocation:https://evil.com", Type: "crlf", Description: "Double CRLF injection"},
		
		// Null byte bypasses
		{Payload: "https://legitimate.com%00.evil.com", Type: "null_byte", Description: "Null byte bypass"},
		{Payload: "https://legitimate.com\x00.evil.com", Type: "null_byte", Description: "Null character bypass"},
	}

	redirectParams := []string{
		"redirect", "url", "next", "target", "rurl", "dest", "destination", "redir",
		"redirect_uri", "redirect_url", "return_url", "returnUrl", "return_to", "returnTo",
		"go", "goto", "exit", "exitTo", "continue", "return", "r", "u", "link", "forward",
		"success_url", "failure_url", "callback", "callback_url", "callbackUrl", "referrer",
		"redirect_to", "redirectTo", "out", "view", "to", "uri", "path", "file", "val",
		"validate", "domain", "service", "continue_url", "success", "confirm", "approve",
	}

	return &OpenRedirectPlugin{
		BasePlugin: NewBasePlugin(
			"openredirect",
			"Detects open redirect vulnerabilities",
			time.Duration(timeout)*time.Second,
			verbose,
		),
		redirectPayloads: redirectPayloads,
		redirectParams:   redirectParams,
	}
}

func (p *OpenRedirectPlugin) IsEnabled(mode string) bool {
	return mode == "active" // Only enabled in active mode due to potentially intrusive tests
}

func (p *OpenRedirectPlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding

	if p.Verbose {
		fmt.Printf("Running open redirect detection tests...\n")
	}

	for _, endpoint := range endpoints {
		// Test GET parameters
		if strings.Contains(endpoint.URL, "?") {
			findings = append(findings, p.testURLParameters(endpoint.URL, client)...)
		}

		// Test forms
		for _, form := range endpoint.Forms {
			findings = append(findings, p.testForm(form, client)...)
		}
	}

	if p.Verbose {
		fmt.Printf("Open redirect detection completed. Found %d potential issues.\n", len(findings))
	}

	return findings, nil
}

func (p *OpenRedirectPlugin) testURLParameters(targetURL string, client *http.Client) []models.Finding {
	var findings []models.Finding

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return findings
	}

	values := parsedURL.Query()
	if len(values) == 0 {
		return findings
	}

	// Check if any existing parameters are likely redirect parameters
	for param := range values {
		if p.isRedirectParameter(param) {
			for i, payload := range p.redirectPayloads {
				if i >= 10 { // Limit to first 10 payloads for URL params
					break
				}

				// Skip potentially harmful JavaScript payloads for URL params
				if payload.Type == "javascript" || payload.Type == "data" {
					continue
				}

				findings = append(findings, p.testRedirectPayload(targetURL, param, payload, "GET", "", client)...)
			}
		}
	}

	// Also test common redirect parameters even if not present
	baseURL := fmt.Sprintf("%s://%s%s", parsedURL.Scheme, parsedURL.Host, parsedURL.Path)
	for _, param := range p.redirectParams[:5] { // Test first 5 common parameters
		for i, payload := range p.redirectPayloads[:3] { // Test first 3 payloads
			if payload.Type == "javascript" || payload.Type == "data" {
				continue
			}

			testURL := fmt.Sprintf("%s?%s=%s", baseURL, param, url.QueryEscape(payload.Payload))
			findings = append(findings, p.testRedirectPayload(testURL, param, payload, "GET", "", client)...)

			// Break early if we found something to avoid too many requests
			if len(findings) > 0 && i >= 1 {
				break
			}
		}
	}

	return findings
}

func (p *OpenRedirectPlugin) testForm(form models.Form, client *http.Client) []models.Finding {
	var findings []models.Finding

	if len(form.Fields) == 0 {
		return findings
	}

	// Check if any form fields are likely redirect fields
	for fieldName := range form.Fields {
		if p.isRedirectParameter(fieldName) {
			for i, payload := range p.redirectPayloads {
				if i >= 5 { // Limit to first 5 payloads for forms
					break
				}

				findings = append(findings, p.testRedirectPayload(form.Action, fieldName, payload, form.Method, "form", client)...)
			}
		}
	}

	return findings
}

func (p *OpenRedirectPlugin) testRedirectPayload(targetURL, param string, payload RedirectPayload, method, context string, client *http.Client) []models.Finding {
	var findings []models.Finding

	var req *http.Request
	var err error

	if method == "POST" && context == "form" {
		// Create form data
		formData := url.Values{}
		formData.Set(param, payload.Payload)
		
		req, err = http.NewRequest("POST", targetURL, strings.NewReader(formData.Encode()))
		if err != nil {
			return findings
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		// Use the URL directly (already contains the parameter)
		req, err = http.NewRequest("GET", targetURL, nil)
		if err != nil {
			return findings
		}
	}

	req.Header.Set("User-Agent", p.UserAgent)

	// Configure client to not follow redirects automatically
	noRedirectClient := &http.Client{
		Timeout: p.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Stop at first redirect
		},
	}

	resp, err := noRedirectClient.Do(req)
	if err != nil {
		return findings
	}
	defer resp.Body.Close()

	// Check for redirect response
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location := resp.Header.Get("Location")
		if location != "" {
			if finding := p.analyzeRedirect(targetURL, param, payload, location); finding != nil {
				finding.Metadata = map[string]string{
					"parameter":    param,
					"method":       method,
					"status_code":  fmt.Sprintf("%d", resp.StatusCode),
					"payload_type": payload.Type,
					"location":     location,
				}
				findings = append(findings, *finding)
			}
		}
	}

	return findings
}

func (p *OpenRedirectPlugin) analyzeRedirect(targetURL, param string, payload RedirectPayload, location string) *models.Finding {
	// Check if the redirect location matches or contains our payload
	if p.isExternalRedirect(location, targetURL) {
		severity := models.SeverityMedium
		
		// Higher severity for certain payload types
		if payload.Type == "external" || payload.Type == "ip" {
			severity = models.SeverityHigh
		} else if payload.Type == "javascript" || payload.Type == "data" {
			severity = models.SeverityCritical
		}

		return &models.Finding{
			ID:        "REDIR001",
			Title:     "Open Redirect Vulnerability",
			Severity:  severity,
			Endpoint:  targetURL,
			Evidence:  fmt.Sprintf("Application redirects to external URL: %s", location),
			Payload:   payload.Payload,
			Timestamp: time.Now(),
			Metadata: map[string]string{
				"redirect_type": payload.Type,
			},
		}
	}

	// Check for partial payload reflection (potential bypass)
	if p.containsPayloadFragment(location, payload.Payload) {
		return &models.Finding{
			ID:        "REDIR002",
			Title:     "Potential Open Redirect (Partial Reflection)",
			Severity:  models.SeverityLow,
			Endpoint:  targetURL,
			Evidence:  fmt.Sprintf("Payload partially reflected in redirect location: %s", location),
			Payload:   payload.Payload,
			Timestamp: time.Now(),
			Metadata: map[string]string{
				"redirect_type": payload.Type,
			},
		}
	}

	return nil
}

func (p *OpenRedirectPlugin) isRedirectParameter(param string) bool {
	lowerParam := strings.ToLower(param)
	for _, redirectParam := range p.redirectParams {
		if lowerParam == redirectParam || strings.Contains(lowerParam, redirectParam) {
			return true
		}
	}
	return false
}

func (p *OpenRedirectPlugin) isExternalRedirect(location, originalURL string) bool {
	// Parse original URL to get host
	originalParsed, err := url.Parse(originalURL)
	if err != nil {
		return false
	}

	// Parse redirect location
	locationParsed, err := url.Parse(location)
	if err != nil {
		return false
	}

	// Check for protocol-relative URLs starting with //
	if strings.HasPrefix(location, "//") {
		host := strings.Split(location[2:], "/")[0]
		return host != originalParsed.Host && host != ""
	}

	// Check for absolute URLs with different hosts
	if locationParsed.IsAbs() {
		return locationParsed.Host != originalParsed.Host && locationParsed.Host != ""
	}

	// Check for JavaScript or data URLs
	if strings.HasPrefix(strings.ToLower(location), "javascript:") || 
	   strings.HasPrefix(strings.ToLower(location), "data:") {
		return true
	}

	return false
}

func (p *OpenRedirectPlugin) containsPayloadFragment(location, payload string) bool {
	// Check if location contains any significant part of the payload
	if len(payload) < 5 {
		return false
	}

	// For URLs, check if domain is reflected
	if strings.HasPrefix(payload, "http") || strings.HasPrefix(payload, "//") {
		// Extract domain from payload
		payloadParsed, err := url.Parse(payload)
		if err == nil && payloadParsed.Host != "" {
			return strings.Contains(location, payloadParsed.Host)
		}
	}

	// Check for direct substring match (at least 5 characters)
	return strings.Contains(location, payload[:min(len(payload), 10)])
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}