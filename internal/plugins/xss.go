// ABOUTME: XSS (Cross-Site Scripting) detection plugin that tests for various XSS vulnerabilities.
// ABOUTME: Tests reflected, stored, and DOM-based XSS using multiple payloads and response analysis.

package plugins

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type XSSPlugin struct {
	BasePlugin
	payloads []string
}

func NewXSSPlugin(timeout int, verbose bool) *XSSPlugin {
	payloads := []string{
		// Script-based XSS
		"<script>alert('XSS')</script>",
		"<script>alert(1)</script>",
		"<script>confirm('XSS')</script>",
		"<script>prompt('XSS')</script>",
		
		// Event handler XSS
		"<img src=x onerror=alert('XSS')>",
		"<svg onload=alert('XSS')>",
		"<body onload=alert('XSS')>",
		"<input onfocus=alert('XSS') autofocus>",
		"<select onfocus=alert('XSS') autofocus><option>test</option></select>",
		"<textarea onfocus=alert('XSS') autofocus></textarea>",
		"<keygen onfocus=alert('XSS') autofocus>",
		"<video><source onerror=alert('XSS')>",
		"<audio src=x onerror=alert('XSS')>",
		
		// JavaScript URLs
		"javascript:alert('XSS')",
		"javascript:alert(1)",
		"javascript:confirm('XSS')",
		
		// Breaking out of HTML attributes
		"'><script>alert('XSS')</script>",
		"\"><script>alert('XSS')</script>",
		"' onmouseover='alert(\"XSS\")'",
		"\" onmouseover=\"alert('XSS')\"",
		"' onfocus='alert(\"XSS\")' autofocus='",
		"\" onfocus=\"alert('XSS')\" autofocus=\"",
		"' onclick='alert(\"XSS\")'",
		"\" onclick=\"alert('XSS')\"",
		
		// HTML5 event handlers
		"' onpointerover='alert(\"XSS\")'",
		"\" onpointerover=\"alert('XSS')\"",
		"' onanimationstart='alert(\"XSS\")'",
		"\" onanimationstart=\"alert('XSS')\"",
		"' ontransitionend='alert(\"XSS\")'",
		"\" ontransitionend=\"alert('XSS')\"",
		
		// Breaking out of different contexts
		"</title><script>alert('XSS')</script>",
		"</textarea><script>alert('XSS')</script>",
		"</style><script>alert('XSS')</script>",
		"</noscript><script>alert('XSS')</script>",
		
		// CSS-based XSS
		"<style>@import'javascript:alert(\"XSS\")';</style>",
		"<link rel=stylesheet href=javascript:alert('XSS')>",
		
		// Data URLs
		"<iframe src=\"data:text/html,<script>alert('XSS')</script>\"></iframe>",
		"<object data=\"data:text/html,<script>alert('XSS')</script>\"></object>",
		
		// Filter bypass attempts
		"<scr<script>ipt>alert('XSS')</scr</script>ipt>",
		"<img/src=x onerror=alert('XSS')>",
		"<img src=x onerror=\"alert('XSS')\">",
		"<svg/onload=alert('XSS')>",
		"javas\tcript:alert('XSS')",
		"javas\rcript:alert('XSS')",
		"javas\ncript:alert('XSS')",
		
		// Mixed case bypass
		"<ScRiPt>alert('XSS')</ScRiPt>",
		"<IMG SRC=x ONERROR=alert('XSS')>",
		"<SvG OnLoAd=alert('XSS')>",
		
		// Unicode/encoding bypass attempts
		"<script>alert\\u0028'XSS'\\u0029</script>",
		"<script>alert\\x28'XSS'\\x29</script>",
	}

	return &XSSPlugin{
		BasePlugin: NewBasePlugin(
			"xss",
			"Tests for Cross-Site Scripting (XSS) vulnerabilities",
			time.Duration(timeout)*time.Second,
			verbose,
		),
		payloads: payloads,
	}
}

func (p *XSSPlugin) IsEnabled(mode string) bool {
	return mode == "active" // Only enabled in active mode
}

func (p *XSSPlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding

	if p.Verbose {
		fmt.Printf("Running XSS detection tests...\n")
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
		fmt.Printf("XSS detection completed. Found %d potential issues.\n", len(findings))
	}

	return findings, nil
}

func (p *XSSPlugin) testURLParameters(targetURL string, client *http.Client) []models.Finding {
	var findings []models.Finding

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return findings
	}

	values := parsedURL.Query()
	if len(values) == 0 {
		return findings
	}

	// Test each parameter with each payload
	for param := range values {
		for i, payload := range p.payloads {
			if i >= 3 { // Limit to first 3 payloads for URL params to reduce noise
				break
			}

			// Create new URL with XSS payload
			testValues := make(url.Values)
			for k, v := range values {
				if k == param {
					testValues[k] = []string{payload}
				} else {
					testValues[k] = v
				}
			}

			testURL := fmt.Sprintf("%s://%s%s?%s", parsedURL.Scheme, parsedURL.Host, parsedURL.Path, testValues.Encode())

			if finding := p.makeRequestAndCheck(testURL, "GET", "", payload, client); finding != nil {
				finding.Metadata = map[string]string{"parameter": param, "method": "GET"}
				findings = append(findings, *finding)
			}
		}
	}

	return findings
}

func (p *XSSPlugin) testForm(form models.Form, client *http.Client) []models.Finding {
	var findings []models.Finding

	if len(form.Fields) == 0 {
		return findings
	}

	// Test each form field with XSS payloads
	for fieldName := range form.Fields {
		for i, payload := range p.payloads {
			if i >= 5 { // Limit to first 5 payloads for forms
				break
			}

			// Create form data with XSS payload
			formData := url.Values{}
			for field, fieldType := range form.Fields {
				if field == fieldName {
					formData.Set(field, payload)
				} else {
					// Set default values for other fields
					switch fieldType {
					case "email":
						formData.Set(field, "test@example.com")
					case "password":
						formData.Set(field, "password123")
					case "number":
						formData.Set(field, "123")
					default:
						formData.Set(field, "test")
					}
				}
			}

			var requestBody string
			if strings.ToUpper(form.Method) == "POST" {
				requestBody = formData.Encode()
			} else {
				// For GET forms, append to URL
				separator := "?"
				if strings.Contains(form.Action, "?") {
					separator = "&"
				}
				form.Action = form.Action + separator + formData.Encode()
			}

			if finding := p.makeRequestAndCheck(form.Action, form.Method, requestBody, payload, client); finding != nil {
				finding.Metadata = map[string]string{
					"parameter": fieldName,
					"method":    form.Method,
					"form":      "true",
				}
				findings = append(findings, *finding)
			}
		}
	}

	return findings
}

func (p *XSSPlugin) makeRequestAndCheck(targetURL, method, body, payload string, client *http.Client) *models.Finding {
	var req *http.Request
	var err error

	if body != "" {
		req, err = http.NewRequest(method, targetURL, strings.NewReader(body))
		if err != nil {
			return nil
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req, err = http.NewRequest(method, targetURL, nil)
		if err != nil {
			return nil
		}
	}

	req.Header.Set("User-Agent", p.UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil
	}

	responseStr := string(responseBody)

	// Check if payload is reflected in response
	if p.isPayloadReflected(payload, responseStr) {
		severity := p.determineSeverity(payload, responseStr, resp.Header.Get("Content-Type"))
		
		finding := CreateFinding(
			"XSS001",
			"Potential XSS Vulnerability Detected",
			severity,
			targetURL,
			p.generateEvidence(payload, responseStr),
			payload,
		)
		
		return &finding
	}

	return nil
}

func (p *XSSPlugin) isPayloadReflected(payload, response string) bool {
	// Simple reflection check - look for the payload or parts of it
	lowercaseResponse := strings.ToLower(response)
	lowercasePayload := strings.ToLower(payload)

	// Direct match
	if strings.Contains(lowercaseResponse, lowercasePayload) {
		return true
	}

	// Check for key parts of the payload
	dangerousPatterns := []string{
		"<script",
		"onerror=",
		"onload=",
		"javascript:",
		"<iframe",
		"<svg",
		"<img",
		"alert(",
	}

	for _, pattern := range dangerousPatterns {
		if strings.Contains(lowercasePayload, pattern) && strings.Contains(lowercaseResponse, pattern) {
			return true
		}
	}

	return false
}

func (p *XSSPlugin) determineSeverity(payload, response, contentType string) models.Severity {
	lowercaseResponse := strings.ToLower(response)
	lowercasePayload := strings.ToLower(payload)

	// High severity if payload is reflected unfiltered
	if strings.Contains(lowercaseResponse, lowercasePayload) {
		return models.SeverityHigh
	}

	// Medium severity if dangerous patterns are found
	if strings.Contains(lowercaseResponse, "<script") ||
	   strings.Contains(lowercaseResponse, "javascript:") ||
	   strings.Contains(lowercaseResponse, "onerror=") {
		return models.SeverityMedium
	}

	// Check if it's in HTML context (more dangerous)
	if strings.Contains(contentType, "text/html") {
		return models.SeverityHigh
	}

	return models.SeverityMedium
}

func (p *XSSPlugin) generateEvidence(payload, response string) string {
	// Find where the payload appears in the response
	index := strings.Index(strings.ToLower(response), strings.ToLower(payload))
	if index != -1 {
		start := index - 50
		if start < 0 {
			start = 0
		}
		end := index + len(payload) + 50
		if end > len(response) {
			end = len(response)
		}
		
		context := response[start:end]
		return fmt.Sprintf("Payload reflected in response: ...%s...", context)
	}

	// If exact payload not found, look for dangerous patterns
	dangerousPatterns := []string{
		"<script",
		"onerror=",
		"onload=",
		"javascript:",
	}

	for _, pattern := range dangerousPatterns {
		if strings.Contains(strings.ToLower(payload), pattern) {
			if index := strings.Index(strings.ToLower(response), pattern); index != -1 {
				start := index - 30
				if start < 0 {
					start = 0
				}
				end := index + 30
				if end > len(response) {
					end = len(response)
				}
				
				context := response[start:end]
				return fmt.Sprintf("Dangerous pattern '%s' found in response: ...%s...", pattern, context)
			}
		}
	}

	return "Potential XSS payload reflection detected"
}