// ABOUTME: Command injection detection plugin that tests for OS command injection vulnerabilities.
// ABOUTME: Uses time-based, error-based, and output-based detection techniques across multiple operating systems.

package plugins

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type CmdInjectionPlugin struct {
	BasePlugin
	payloads      []CmdPayload
	errorPatterns []string
}

type CmdPayload struct {
	Payload     string
	Type        string
	Description string
	OS          string
}

func NewCmdInjectionPlugin(timeout int, verbose bool) *CmdInjectionPlugin {
	payloads := []CmdPayload{
		// Time-based payloads
		{Payload: "; sleep 5", Type: "time", Description: "Unix sleep command", OS: "unix"},
		{Payload: "| sleep 5", Type: "time", Description: "Unix sleep pipe", OS: "unix"},
		{Payload: "&& sleep 5", Type: "time", Description: "Unix sleep AND", OS: "unix"},
		{Payload: "; timeout 5", Type: "time", Description: "Windows timeout command", OS: "windows"},
		{Payload: "&& timeout 5", Type: "time", Description: "Windows timeout AND", OS: "windows"},
		{Payload: "; ping -c 5 127.0.0.1", Type: "time", Description: "Unix ping delay", OS: "unix"},
		{Payload: "&& ping -n 5 127.0.0.1", Type: "time", Description: "Windows ping delay", OS: "windows"},

		// Error-based payloads (command execution detection)
		{Payload: "; id", Type: "error", Description: "Unix id command", OS: "unix"},
		{Payload: "| id", Type: "error", Description: "Unix id pipe", OS: "unix"},
		{Payload: "&& id", Type: "error", Description: "Unix id AND", OS: "unix"},
		{Payload: "; whoami", Type: "error", Description: "whoami command", OS: "both"},
		{Payload: "&& whoami", Type: "error", Description: "whoami AND", OS: "both"},
		{Payload: "; pwd", Type: "error", Description: "Unix pwd command", OS: "unix"},
		{Payload: "&& pwd", Type: "error", Description: "Unix pwd AND", OS: "unix"},
		{Payload: "; dir", Type: "error", Description: "Windows dir command", OS: "windows"},
		{Payload: "&& dir", Type: "error", Description: "Windows dir AND", OS: "windows"},
		{Payload: "; ls", Type: "error", Description: "Unix ls command", OS: "unix"},
		{Payload: "&& ls", Type: "error", Description: "Unix ls AND", OS: "unix"},
		{Payload: "; cat /etc/passwd", Type: "error", Description: "Unix passwd file", OS: "unix"},
		{Payload: "&& cat /etc/passwd", Type: "error", Description: "Unix passwd file AND", OS: "unix"},
		{Payload: "; type C:\\Windows\\System32\\drivers\\etc\\hosts", Type: "error", Description: "Windows hosts file", OS: "windows"},

		// Blind/boolean-based payloads
		{Payload: "; true", Type: "boolean", Description: "Unix true command", OS: "unix"},
		{Payload: "&& true", Type: "boolean", Description: "Unix true AND", OS: "unix"},
		{Payload: "; false", Type: "boolean", Description: "Unix false command", OS: "unix"},
		{Payload: "&& false", Type: "boolean", Description: "Unix false AND", OS: "unix"},

		// Special characters and bypass attempts
		{Payload: "$(id)", Type: "error", Description: "Command substitution", OS: "unix"},
		{Payload: "`id`", Type: "error", Description: "Backtick substitution", OS: "unix"},
		{Payload: "$(whoami)", Type: "error", Description: "whoami substitution", OS: "both"},
		{Payload: "`whoami`", Type: "error", Description: "whoami backtick", OS: "both"},
		{Payload: "${IFS}id", Type: "error", Description: "IFS bypass", OS: "unix"},
		{Payload: "%0Aid", Type: "error", Description: "URL encoded newline", OS: "unix"},
		{Payload: "%0Awhoami", Type: "error", Description: "URL encoded newline whoami", OS: "both"},

		// Web application specific
		{Payload: "\"; id; echo \"", Type: "error", Description: "Break out of string", OS: "unix"},
		{Payload: "'; id; echo '", Type: "error", Description: "Break out of single quote", OS: "unix"},
		{Payload: "\"; whoami; echo \"", Type: "error", Description: "Break out whoami", OS: "both"},
		{Payload: "'; whoami; echo '", Type: "error", Description: "Break out whoami single", OS: "both"},
	}

	errorPatterns := []string{
		// Unix command outputs
		"uid=\\d+\\(\\w+\\)",                    // id command output
		"gid=\\d+\\(\\w+\\)",                    // id command output  
		"/bin/bash",                             // shell path
		"/bin/sh",                               // shell path
		"/usr/bin",                              // common binary path
		"/etc/passwd",                           // passwd file
		"root:x:0:0:",                           // passwd entry
		"nobody:",                               // common user
		"daemon:",                               // daemon user
		
		// Windows command outputs
		"C:\\\\Windows",                         // Windows directory
		"C:\\\\Program Files",                   // Program Files
		"C:\\\\Users",                           // Users directory
		"Volume in drive",                       // dir command
		"Directory of",                          // dir command
		"PING \\d+\\.\\d+\\.\\d+\\.\\d+",       // ping output
		
		// Generic command indicators
		"command not found",                     // bash error
		"'\\w+' is not recognized",            // Windows command error
		"Permission denied",                     // access error
		"No such file or directory",           // file not found
		"The system cannot find",              // Windows file not found
		"ECHO is",                              // Windows echo
		
		// Shell prompt indicators
		"\\$\\s*$",                             // Unix shell prompt
		"#\\s*$",                               // Root shell prompt
		"C:\\\\>",                              // Windows prompt
		
		// Process information
		"PID\\s+TTY",                           // ps command header
		"\\d+\\s+pts/",                        // process list
	}

	return &CmdInjectionPlugin{
		BasePlugin: NewBasePlugin(
			"cmdi",
			"Detects OS command injection vulnerabilities",
			time.Duration(timeout)*time.Second,
			verbose,
		),
		payloads:      payloads,
		errorPatterns: errorPatterns,
	}
}

func (p *CmdInjectionPlugin) IsEnabled(mode string) bool {
	return mode == "active" // Only enabled in active mode due to potentially intrusive tests
}

func (p *CmdInjectionPlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding

	if p.Verbose {
		fmt.Printf("Running command injection detection tests...\n")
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
		fmt.Printf("Command injection detection completed. Found %d potential issues.\n", len(findings))
	}

	return findings, nil
}

func (p *CmdInjectionPlugin) testURLParameters(targetURL string, client *http.Client) []models.Finding {
	var findings []models.Finding

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return findings
	}

	values := parsedURL.Query()
	if len(values) == 0 {
		return findings
	}

	// Get baseline response for comparison
	baselineResp := p.getBaselineResponse(targetURL, client)

	// Test each parameter with command injection payloads
	for param := range values {
		for i, payload := range p.payloads {
			if i >= 10 { // Limit to first 10 payloads for URL params to reduce noise
				break
			}

			// Create new URL with command injection payload
			testValues := make(url.Values)
			for k, v := range values {
				if k == param {
					testValues[k] = []string{payload.Payload}
				} else {
					testValues[k] = v
				}
			}

			testURL := fmt.Sprintf("%s://%s%s?%s", parsedURL.Scheme, parsedURL.Host, parsedURL.Path, testValues.Encode())

			if finding := p.makeRequestAndAnalyze(testURL, "GET", "", payload, baselineResp, client); finding != nil {
				finding.Metadata = map[string]string{
					"parameter": param,
					"method":    "GET",
					"type":      payload.Type,
					"os":        payload.OS,
				}
				findings = append(findings, *finding)
			}
		}
	}

	return findings
}

func (p *CmdInjectionPlugin) testForm(form models.Form, client *http.Client) []models.Finding {
	var findings []models.Finding

	if len(form.Fields) == 0 {
		return findings
	}

	// Get baseline response for form
	baselineResp := p.getFormBaselineResponse(form, client)

	// Test each form field with command injection payloads
	for fieldName := range form.Fields {
		for i, payload := range p.payloads {
			if i >= 8 { // Limit to first 8 payloads for forms
				break
			}

			// Create form data with command injection payload
			formData := url.Values{}
			for field, fieldType := range form.Fields {
				if field == fieldName {
					formData.Set(field, payload.Payload)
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
			testURL := form.Action
			if strings.ToUpper(form.Method) == "POST" {
				requestBody = formData.Encode()
			} else {
				separator := "?"
				if strings.Contains(form.Action, "?") {
					separator = "&"
				}
				testURL = form.Action + separator + formData.Encode()
			}

			if finding := p.makeRequestAndAnalyze(testURL, form.Method, requestBody, payload, baselineResp, client); finding != nil {
				finding.Metadata = map[string]string{
					"parameter": fieldName,
					"method":    form.Method,
					"form":      "true",
					"type":      payload.Type,
					"os":        payload.OS,
				}
				findings = append(findings, *finding)
			}
		}
	}

	return findings
}

func (p *CmdInjectionPlugin) getBaselineResponse(targetURL string, client *http.Client) *http.Response {
	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", p.UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}

	return resp
}

func (p *CmdInjectionPlugin) getFormBaselineResponse(form models.Form, client *http.Client) *http.Response {
	// Create baseline form data
	formData := url.Values{}
	for field, fieldType := range form.Fields {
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

	var req *http.Request
	var err error

	if strings.ToUpper(form.Method) == "POST" {
		req, err = http.NewRequest("POST", form.Action, strings.NewReader(formData.Encode()))
		if err != nil {
			return nil
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		separator := "?"
		if strings.Contains(form.Action, "?") {
			separator = "&"
		}
		testURL := form.Action + separator + formData.Encode()
		req, err = http.NewRequest("GET", testURL, nil)
		if err != nil {
			return nil
		}
	}

	req.Header.Set("User-Agent", p.UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}

	return resp
}

func (p *CmdInjectionPlugin) makeRequestAndAnalyze(targetURL, method, body string, payload CmdPayload, baseline *http.Response, client *http.Client) *models.Finding {
	var req *http.Request
	var err error

	startTime := time.Now()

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

	responseTime := time.Since(startTime)

	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil
	}

	responseStr := string(responseBody)

	// Analyze response based on payload type
	switch payload.Type {
	case "time":
		// Time-based detection: check if response took significantly longer
		expectedDelay := time.Duration(4) * time.Second // Allow for some network variance
		if responseTime > expectedDelay {
			return &models.Finding{
				ID:        "CMDI001",
				Title:     "Command Injection - Time Based",
				Severity:  models.SeverityHigh,
				Endpoint:  targetURL,
				Evidence:  fmt.Sprintf("Response time: %v (indicates command execution delay)", responseTime),
				Payload:   payload.Payload,
				Timestamp: time.Now(),
				Metadata: map[string]string{
					"type":          "time-based",
					"response_time": responseTime.String(),
					"os":            payload.OS,
				},
			}
		}

	case "error":
		// Error-based detection: look for command output patterns
		if evidence := p.detectCommandOutput(responseStr); evidence != "" {
			return &models.Finding{
				ID:        "CMDI002",
				Title:     "Command Injection - Error Based",
				Severity:  models.SeverityHigh,
				Endpoint:  targetURL,
				Evidence:  evidence,
				Payload:   payload.Payload,
				Timestamp: time.Now(),
				Metadata: map[string]string{
					"type": "error-based",
					"os":   payload.OS,
				},
			}
		}

	case "boolean":
		// Boolean-based detection: look for differences from baseline
		if baseline != nil {
			defer baseline.Body.Close()
			baselineBody, _ := io.ReadAll(baseline.Body)

			if p.detectBooleanCommandInjection(string(baselineBody), responseStr, resp.StatusCode, baseline.StatusCode) {
				return &models.Finding{
					ID:        "CMDI003",
					Title:     "Command Injection - Boolean Based",
					Severity:  models.SeverityMedium,
					Endpoint:  targetURL,
					Evidence:  "Significant response difference detected, indicating possible command injection",
					Payload:   payload.Payload,
					Timestamp: time.Now(),
					Metadata: map[string]string{
						"type": "boolean-based",
						"os":   payload.OS,
					},
				}
			}
		}
	}

	return nil
}

func (p *CmdInjectionPlugin) detectCommandOutput(response string) string {
	for _, pattern := range p.errorPatterns {
		re := regexp.MustCompile("(?i)" + pattern)
		if match := re.FindString(response); match != "" {
			return fmt.Sprintf("Command execution evidence: %s", match)
		}
	}
	return ""
}

func (p *CmdInjectionPlugin) detectBooleanCommandInjection(baseline, test string, testStatus, baselineStatus int) bool {
	// Simple heuristic: significant difference in response size or status code
	sizeDiff := len(test) - len(baseline)

	// Check for status code changes
	if testStatus != baselineStatus {
		return true
	}

	// Check for significant size differences (>30% change)
	if len(baseline) > 0 {
		percentDiff := float64(sizeDiff) / float64(len(baseline)) * 100
		if percentDiff > 30 || percentDiff < -30 {
			return true
		}
	}

	return false
}