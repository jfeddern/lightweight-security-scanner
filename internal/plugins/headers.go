// ABOUTME: Security headers plugin that checks for missing or misconfigured security headers.
// ABOUTME: Validates HSTS, CSP, X-Frame-Options, X-Content-Type-Options, and other security headers.

package plugins

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type HeadersPlugin struct {
	BasePlugin
}

func NewHeadersPlugin(timeout int, verbose bool) *HeadersPlugin {
	return &HeadersPlugin{
		BasePlugin: NewBasePlugin(
			"headers", 
			"Checks for missing or misconfigured security headers",
			time.Duration(timeout)*time.Second,
			verbose,
		),
	}
}

func (p *HeadersPlugin) IsEnabled(mode string) bool {
	return true // Always enabled for both passive and active modes
}

func (p *HeadersPlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding
	tested := make(map[string]bool)

	if p.Verbose {
		fmt.Printf("Running security headers checks...\n")
	}

	for _, endpoint := range endpoints {
		// Only test unique URLs (avoid duplicates)
		if tested[endpoint.URL] {
			continue
		}
		tested[endpoint.URL] = true

		resp, err := MakeRequest(client, "GET", endpoint.URL, p.UserAgent, "")
		if err != nil {
			if p.Verbose {
				fmt.Printf("Failed to check headers for %s: %v\n", endpoint.URL, err)
			}
			continue
		}
		resp.Body.Close()

		// Check each security header
		findings = append(findings, p.checkHSTS(endpoint.URL, resp.Header)...)
		findings = append(findings, p.checkCSP(endpoint.URL, resp.Header)...)
		findings = append(findings, p.checkXFrameOptions(endpoint.URL, resp.Header)...)
		findings = append(findings, p.checkXContentTypeOptions(endpoint.URL, resp.Header)...)
		findings = append(findings, p.checkXXSSProtection(endpoint.URL, resp.Header)...)
		findings = append(findings, p.checkReferrerPolicy(endpoint.URL, resp.Header)...)
		findings = append(findings, p.checkServerHeader(endpoint.URL, resp.Header)...)
	}

	if p.Verbose {
		fmt.Printf("Headers check completed. Found %d issues.\n", len(findings))
	}

	return findings, nil
}

func (p *HeadersPlugin) checkHSTS(url string, headers http.Header) []models.Finding {
	var findings []models.Finding

	hsts := headers.Get("Strict-Transport-Security")
	if hsts == "" {
		findings = append(findings, CreateFinding(
			"HDR001",
			"Missing HSTS Header",
			models.SeverityMedium,
			url,
			"The Strict-Transport-Security header is not set",
			"",
		))
	} else {
		// Check for weak HSTS configuration
		if !strings.Contains(hsts, "max-age=") {
			findings = append(findings, CreateFinding(
				"HDR002",
				"HSTS Missing max-age",
				models.SeverityMedium,
				url,
				fmt.Sprintf("HSTS header missing max-age directive: %s", hsts),
				"",
			))
		} else if strings.Contains(hsts, "max-age=0") {
			findings = append(findings, CreateFinding(
				"HDR003",
				"HSTS Disabled",
				models.SeverityHigh,
				url,
				fmt.Sprintf("HSTS is disabled with max-age=0: %s", hsts),
				"",
			))
		}

		if !strings.Contains(hsts, "includeSubDomains") {
			findings = append(findings, CreateFinding(
				"HDR004",
				"HSTS Missing includeSubDomains",
				models.SeverityLow,
				url,
				fmt.Sprintf("HSTS header should include includeSubDomains: %s", hsts),
				"",
			))
		}
	}

	return findings
}

func (p *HeadersPlugin) checkCSP(url string, headers http.Header) []models.Finding {
	var findings []models.Finding

	csp := headers.Get("Content-Security-Policy")
	if csp == "" {
		findings = append(findings, CreateFinding(
			"HDR005",
			"Missing Content Security Policy",
			models.SeverityMedium,
			url,
			"The Content-Security-Policy header is not set",
			"",
		))
	} else {
		// Check for unsafe CSP directives
		if strings.Contains(csp, "'unsafe-inline'") {
			findings = append(findings, CreateFinding(
				"HDR006",
				"CSP Allows Unsafe Inline",
				models.SeverityHigh,
				url,
				fmt.Sprintf("CSP allows unsafe-inline: %s", csp),
				"",
			))
		}

		if strings.Contains(csp, "'unsafe-eval'") {
			findings = append(findings, CreateFinding(
				"HDR007",
				"CSP Allows Unsafe Eval",
				models.SeverityHigh,
				url,
				fmt.Sprintf("CSP allows unsafe-eval: %s", csp),
				"",
			))
		}

		if strings.Contains(csp, "*") {
			findings = append(findings, CreateFinding(
				"HDR008",
				"CSP Uses Wildcard",
				models.SeverityMedium,
				url,
				fmt.Sprintf("CSP uses wildcard (*): %s", csp),
				"",
			))
		}
	}

	return findings
}

func (p *HeadersPlugin) checkXFrameOptions(url string, headers http.Header) []models.Finding {
	var findings []models.Finding

	xframe := headers.Get("X-Frame-Options")
	if xframe == "" {
		findings = append(findings, CreateFinding(
			"HDR009",
			"Missing X-Frame-Options Header",
			models.SeverityMedium,
			url,
			"The X-Frame-Options header is not set, page may be vulnerable to clickjacking",
			"",
		))
	} else if strings.ToLower(xframe) == "allowall" {
		findings = append(findings, CreateFinding(
			"HDR010",
			"X-Frame-Options Allows All",
			models.SeverityHigh,
			url,
			fmt.Sprintf("X-Frame-Options allows all frames: %s", xframe),
			"",
		))
	}

	return findings
}

func (p *HeadersPlugin) checkXContentTypeOptions(url string, headers http.Header) []models.Finding {
	var findings []models.Finding

	xcontent := headers.Get("X-Content-Type-Options")
	if xcontent == "" {
		findings = append(findings, CreateFinding(
			"HDR011",
			"Missing X-Content-Type-Options Header",
			models.SeverityLow,
			url,
			"The X-Content-Type-Options header is not set",
			"",
		))
	} else if strings.ToLower(xcontent) != "nosniff" {
		findings = append(findings, CreateFinding(
			"HDR012",
			"X-Content-Type-Options Misconfigured",
			models.SeverityLow,
			url,
			fmt.Sprintf("X-Content-Type-Options should be 'nosniff': %s", xcontent),
			"",
		))
	}

	return findings
}

func (p *HeadersPlugin) checkXXSSProtection(url string, headers http.Header) []models.Finding {
	var findings []models.Finding

	xxss := headers.Get("X-XSS-Protection")
	if xxss == "" {
		findings = append(findings, CreateFinding(
			"HDR013",
			"Missing X-XSS-Protection Header",
			models.SeverityLow,
			url,
			"The X-XSS-Protection header is not set",
			"",
		))
	} else if strings.Contains(xxss, "0") {
		findings = append(findings, CreateFinding(
			"HDR014",
			"X-XSS-Protection Disabled",
			models.SeverityMedium,
			url,
			fmt.Sprintf("XSS protection is disabled: %s", xxss),
			"",
		))
	}

	return findings
}

func (p *HeadersPlugin) checkReferrerPolicy(url string, headers http.Header) []models.Finding {
	var findings []models.Finding

	referrer := headers.Get("Referrer-Policy")
	if referrer == "" {
		findings = append(findings, CreateFinding(
			"HDR015",
			"Missing Referrer-Policy Header",
			models.SeverityInfo,
			url,
			"The Referrer-Policy header is not set",
			"",
		))
	} else {
		unsafe := []string{"unsafe-url", "origin-when-cross-origin"}
		for _, policy := range unsafe {
			if strings.Contains(strings.ToLower(referrer), policy) {
				findings = append(findings, CreateFinding(
					"HDR016",
					"Referrer-Policy May Leak Information",
					models.SeverityLow,
					url,
					fmt.Sprintf("Referrer policy may leak sensitive information: %s", referrer),
					"",
				))
				break
			}
		}
	}

	return findings
}

func (p *HeadersPlugin) checkServerHeader(url string, headers http.Header) []models.Finding {
	var findings []models.Finding

	server := headers.Get("Server")
	if server != "" {
		// Check if server header reveals version information
		if strings.Contains(strings.ToLower(server), "apache") ||
		   strings.Contains(strings.ToLower(server), "nginx") ||
		   strings.Contains(strings.ToLower(server), "iis") ||
		   strings.Contains(strings.ToLower(server), "tomcat") ||
		   strings.Contains(strings.ToLower(server), "jetty") {
			
			findings = append(findings, CreateFinding(
				"HDR017",
				"Server Header Information Disclosure",
				models.SeverityInfo,
				url,
				fmt.Sprintf("Server header reveals information: %s", server),
				"",
			))
		}
	}

	return findings
}