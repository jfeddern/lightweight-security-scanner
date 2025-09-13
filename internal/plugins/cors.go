// ABOUTME: CORS misconfiguration detection plugin for identifying insecure cross-origin resource sharing settings.
// ABOUTME: Tests for overly permissive CORS policies, credential exposure, and wildcard misconfigurations.

package plugins

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type CORSPlugin struct {
	BasePlugin
}

func NewCORSPlugin(timeout int, verbose bool) *CORSPlugin {
	return &CORSPlugin{
		BasePlugin: NewBasePlugin(
			"cors",
			"Detects CORS misconfigurations and security issues",
			time.Duration(timeout)*time.Second,
			verbose,
		),
	}
}

func (p *CORSPlugin) IsEnabled(mode string) bool {
	return mode == "active" // Only enabled in active mode due to potentially intrusive tests
}

func (p *CORSPlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding
	tested := make(map[string]bool)

	if p.Verbose {
		fmt.Printf("Running CORS misconfiguration checks...\n")
	}

	for _, endpoint := range endpoints {
		// Only test unique URLs to avoid duplicates
		if tested[endpoint.URL] {
			continue
		}
		tested[endpoint.URL] = true

		findings = append(findings, p.testCORSConfiguration(endpoint.URL, client)...)
	}

	if p.Verbose {
		fmt.Printf("CORS check completed. Found %d issues.\n", len(findings))
	}

	return findings, nil
}

func (p *CORSPlugin) testCORSConfiguration(targetURL string, client *http.Client) []models.Finding {
	var findings []models.Finding

	// Test different Origin headers
	testOrigins := []string{
		"https://evil.com",
		"http://evil.com",
		"null",
		"https://localhost",
		"https://127.0.0.1",
		"file://",
		"https://sub.domain.com",
	}

	for _, origin := range testOrigins {
		// Test with OPTIONS preflight request
		findings = append(findings, p.testPreflightRequest(targetURL, origin, client)...)
		
		// Test with GET request
		findings = append(findings, p.testSimpleRequest(targetURL, origin, client)...)
	}

	// Test for wildcard misconfiguration with credentials
	findings = append(findings, p.testWildcardWithCredentials(targetURL, client)...)

	return findings
}

func (p *CORSPlugin) testPreflightRequest(targetURL, origin string, client *http.Client) []models.Finding {
	var findings []models.Finding

	req, err := http.NewRequest("OPTIONS", targetURL, nil)
	if err != nil {
		return findings
	}

	req.Header.Set("User-Agent", p.UserAgent)
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "Content-Type, Authorization")

	resp, err := client.Do(req)
	if err != nil {
		return findings
	}
	defer resp.Body.Close()

	findings = append(findings, p.analyzeCORSHeaders(targetURL, origin, resp, "OPTIONS")...)

	return findings
}

func (p *CORSPlugin) testSimpleRequest(targetURL, origin string, client *http.Client) []models.Finding {
	var findings []models.Finding

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return findings
	}

	req.Header.Set("User-Agent", p.UserAgent)
	req.Header.Set("Origin", origin)

	resp, err := client.Do(req)
	if err != nil {
		return findings
	}
	defer resp.Body.Close()

	findings = append(findings, p.analyzeCORSHeaders(targetURL, origin, resp, "GET")...)

	return findings
}

func (p *CORSPlugin) testWildcardWithCredentials(targetURL string, client *http.Client) []models.Finding {
	var findings []models.Finding

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return findings
	}

	req.Header.Set("User-Agent", p.UserAgent)
	req.Header.Set("Origin", "https://evil.com")

	resp, err := client.Do(req)
	if err != nil {
		return findings
	}
	defer resp.Body.Close()

	allowOrigin := resp.Header.Get("Access-Control-Allow-Origin")
	allowCredentials := resp.Header.Get("Access-Control-Allow-Credentials")

	if allowOrigin == "*" && strings.ToLower(allowCredentials) == "true" {
		findings = append(findings, CreateFinding(
			"CORS001",
			"CORS Wildcard with Credentials",
			models.SeverityCritical,
			targetURL,
			"CORS configured with wildcard (*) origin and credentials allowed",
			"Access-Control-Allow-Origin: *, Access-Control-Allow-Credentials: true",
		))
	}

	return findings
}

func (p *CORSPlugin) analyzeCORSHeaders(targetURL, origin string, resp *http.Response, method string) []models.Finding {
	var findings []models.Finding

	allowOrigin := resp.Header.Get("Access-Control-Allow-Origin")
	allowCredentials := resp.Header.Get("Access-Control-Allow-Credentials")
	allowMethods := resp.Header.Get("Access-Control-Allow-Methods")
	allowHeaders := resp.Header.Get("Access-Control-Allow-Headers")
	exposeHeaders := resp.Header.Get("Access-Control-Expose-Headers")
	maxAge := resp.Header.Get("Access-Control-Max-Age")

	// Check if CORS headers are present
	if allowOrigin == "" {
		return findings // No CORS configuration
	}

	// Check for overly permissive wildcard origin
	if allowOrigin == "*" {
		severity := models.SeverityMedium
		if strings.ToLower(allowCredentials) == "true" {
			severity = models.SeverityCritical
		}

		findings = append(findings, CreateFinding(
			"CORS002",
			"CORS Wildcard Origin",
			severity,
			targetURL,
			"CORS configured with wildcard (*) origin",
			fmt.Sprintf("Access-Control-Allow-Origin: %s", allowOrigin),
		))
	}

	// Check if the origin is reflected without validation
	if allowOrigin == origin && !p.isAllowedOrigin(origin) {
		findings = append(findings, CreateFinding(
			"CORS003",
			"CORS Origin Reflection",
			models.SeverityHigh,
			targetURL,
			fmt.Sprintf("CORS reflects arbitrary origin without validation: %s", origin),
			fmt.Sprintf("Origin: %s, Access-Control-Allow-Origin: %s", origin, allowOrigin),
		))
	}

	// Check for null origin acceptance
	if allowOrigin == "null" {
		findings = append(findings, CreateFinding(
			"CORS004",
			"CORS Accepts Null Origin",
			models.SeverityMedium,
			targetURL,
			"CORS accepts 'null' origin which can be exploited",
			"Access-Control-Allow-Origin: null",
		))
	}

	// Check for overly permissive methods
	if allowMethods != "" {
		dangerousMethods := []string{"PUT", "DELETE", "PATCH", "TRACE"}
		for _, method := range dangerousMethods {
			if strings.Contains(strings.ToUpper(allowMethods), method) {
				findings = append(findings, CreateFinding(
					"CORS005",
					"CORS Allows Dangerous HTTP Methods",
					models.SeverityMedium,
					targetURL,
					fmt.Sprintf("CORS allows potentially dangerous method: %s", method),
					fmt.Sprintf("Access-Control-Allow-Methods: %s", allowMethods),
				))
				break
			}
		}
	}

	// Check for overly permissive headers
	if allowHeaders != "" {
		dangerousHeaders := []string{"*", "Authorization", "X-Requested-With", "Cookie"}
		for _, header := range dangerousHeaders {
			if strings.Contains(strings.ToLower(allowHeaders), strings.ToLower(header)) {
				severity := models.SeverityLow
				if header == "*" {
					severity = models.SeverityMedium
				}

				findings = append(findings, CreateFinding(
					"CORS006",
					"CORS Allows Sensitive Headers",
					severity,
					targetURL,
					fmt.Sprintf("CORS allows potentially sensitive header: %s", header),
					fmt.Sprintf("Access-Control-Allow-Headers: %s", allowHeaders),
				))
			}
		}
	}

	// Check for information disclosure through exposed headers
	if exposeHeaders != "" {
		sensitiveHeaders := []string{"Server", "X-Powered-By", "Set-Cookie", "Authorization"}
		for _, header := range sensitiveHeaders {
			if strings.Contains(strings.ToLower(exposeHeaders), strings.ToLower(header)) {
				findings = append(findings, CreateFinding(
					"CORS007",
					"CORS Exposes Sensitive Headers",
					models.SeverityLow,
					targetURL,
					fmt.Sprintf("CORS exposes potentially sensitive header: %s", header),
					fmt.Sprintf("Access-Control-Expose-Headers: %s", exposeHeaders),
				))
			}
		}
	}

	// Check for overly long cache time
	if maxAge != "" {
		// Convert to integer and check if > 24 hours (86400 seconds)
		if strings.Contains(maxAge, "86400") || len(maxAge) > 5 {
			findings = append(findings, CreateFinding(
				"CORS008",
				"CORS Long Preflight Cache Time",
				models.SeverityInfo,
				targetURL,
				"CORS preflight cache time is very long, which may cause security issues",
				fmt.Sprintf("Access-Control-Max-Age: %s", maxAge),
			))
		}
	}

	// Check for subdomain wildcard issues
	if strings.HasPrefix(allowOrigin, "*.") {
		findings = append(findings, CreateFinding(
			"CORS009",
			"CORS Subdomain Wildcard",
			models.SeverityMedium,
			targetURL,
			"CORS uses subdomain wildcard which may be exploitable",
			fmt.Sprintf("Access-Control-Allow-Origin: %s", allowOrigin),
		))
	}

	// Check for file:// protocol acceptance
	if allowOrigin == "file://" {
		findings = append(findings, CreateFinding(
			"CORS010",
			"CORS Accepts File Protocol",
			models.SeverityMedium,
			targetURL,
			"CORS accepts file:// protocol which can be exploited locally",
			"Access-Control-Allow-Origin: file://",
		))
	}

	// Check for localhost/127.0.0.1 in production (potential development oversight)
	if strings.Contains(allowOrigin, "localhost") || strings.Contains(allowOrigin, "127.0.0.1") {
		findings = append(findings, CreateFinding(
			"CORS011",
			"CORS Allows Localhost Origin",
			models.SeverityLow,
			targetURL,
			"CORS allows localhost origin which may be a development oversight",
			fmt.Sprintf("Access-Control-Allow-Origin: %s", allowOrigin),
		))
	}

	return findings
}

func (p *CORSPlugin) isAllowedOrigin(origin string) bool {
	// Define obviously malicious or test origins
	maliciousOrigins := []string{
		"https://evil.com",
		"http://evil.com",
		"https://attacker.com",
		"http://attacker.com",
		"https://malicious.com",
		"http://malicious.com",
		"null",
		"file://",
	}

	for _, malicious := range maliciousOrigins {
		if origin == malicious {
			return false
		}
	}

	return true
}