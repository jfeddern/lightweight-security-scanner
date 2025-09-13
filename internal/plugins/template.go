// ABOUTME: Template injection detection plugin for server-side template injection (SSTI) vulnerabilities.
// ABOUTME: Tests multiple template engines including Jinja2, Twig, Smarty, ERB, and others with math expressions.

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

type TemplateInjectionPlugin struct {
	BasePlugin
	payloads []TemplatePayload
}

type TemplatePayload struct {
	Payload     string
	ExpectedResult string
	Engine      string
	Type        string
	Description string
}

func NewTemplateInjectionPlugin(timeout int, verbose bool) *TemplateInjectionPlugin {
	payloads := []TemplatePayload{
		// Mathematical expressions - most common SSTI detection
		{Payload: "{{7*7}}", ExpectedResult: "49", Engine: "jinja2", Type: "math", Description: "Jinja2 mathematical expression"},
		{Payload: "${7*7}", ExpectedResult: "49", Engine: "freemarker", Type: "math", Description: "FreeMarker mathematical expression"},
		{Payload: "#{7*7}", ExpectedResult: "49", Engine: "spring", Type: "math", Description: "Spring EL mathematical expression"},
		{Payload: "%{7*7}", ExpectedResult: "49", Engine: "struts", Type: "math", Description: "Struts OGNL mathematical expression"},
		{Payload: "<%= 7*7 %>", ExpectedResult: "49", Engine: "erb", Type: "math", Description: "ERB mathematical expression"},
		{Payload: "{7*7}", ExpectedResult: "49", Engine: "smarty", Type: "math", Description: "Smarty mathematical expression"},
		{Payload: "{{= 7*7 }}", ExpectedResult: "49", Engine: "dot", Type: "math", Description: "doT.js mathematical expression"},
		{Payload: "{php}echo 7*7;{/php}", ExpectedResult: "49", Engine: "smarty_php", Type: "math", Description: "Smarty PHP mathematical expression"},

		// String concatenation tests
		{Payload: "{{'a'+'b'}}", ExpectedResult: "ab", Engine: "jinja2", Type: "concat", Description: "Jinja2 string concatenation"},
		{Payload: "${'a'+'b'}", ExpectedResult: "ab", Engine: "freemarker", Type: "concat", Description: "FreeMarker string concatenation"},
		{Payload: "#{\"a\"+\"b\"}", ExpectedResult: "ab", Engine: "spring", Type: "concat", Description: "Spring EL string concatenation"},
		{Payload: "<%= 'a'+'b' %>", ExpectedResult: "ab", Engine: "erb", Type: "concat", Description: "ERB string concatenation"},

		// Template engine specific expressions
		{Payload: "{{7*'7'}}", ExpectedResult: "7777777", Engine: "jinja2", Type: "repeat", Description: "Jinja2 string repetition"},
		{Payload: "${7*\"7\"}", ExpectedResult: "7777777", Engine: "freemarker", Type: "repeat", Description: "FreeMarker string repetition"},
		
		// Advanced mathematical expressions
		{Payload: "{{8**2}}", ExpectedResult: "64", Engine: "jinja2", Type: "power", Description: "Jinja2 power operation"},
		{Payload: "{{100-91}}", ExpectedResult: "9", Engine: "jinja2", Type: "math", Description: "Jinja2 subtraction"},
		{Payload: "${100-91}", ExpectedResult: "9", Engine: "freemarker", Type: "math", Description: "FreeMarker subtraction"},
		{Payload: "#{100-91}", ExpectedResult: "9", Engine: "spring", Type: "math", Description: "Spring EL subtraction"},

		// Function calls (potentially dangerous)
		{Payload: "{{config}}", ExpectedResult: "", Engine: "jinja2", Type: "info", Description: "Jinja2 config object access"},
		{Payload: "{{self}}", ExpectedResult: "", Engine: "jinja2", Type: "info", Description: "Jinja2 self object access"},
		{Payload: "{{request}}", ExpectedResult: "", Engine: "jinja2", Type: "info", Description: "Jinja2 request object access"},

		// Polyglot payloads (work with multiple engines)
		{Payload: "${7*7}{{7*7}}", ExpectedResult: "49", Engine: "polyglot", Type: "math", Description: "Polyglot mathematical expression"},
		{Payload: "#{7*7}{{7*7}}", ExpectedResult: "49", Engine: "polyglot", Type: "math", Description: "Polyglot mathematical expression"},

		// Time-based payloads for blind SSTI
		{Payload: "{% for i in range(1000000) %}{% endfor %}", ExpectedResult: "", Engine: "jinja2", Type: "time", Description: "Jinja2 time-based loop"},
		{Payload: "<#list 1..1000000 as i></#list>", ExpectedResult: "", Engine: "freemarker", Type: "time", Description: "FreeMarker time-based loop"},

		// Error-based payloads
		{Payload: "{{undefined_variable}}", ExpectedResult: "", Engine: "jinja2", Type: "error", Description: "Jinja2 undefined variable"},
		{Payload: "${undefined_variable}", ExpectedResult: "", Engine: "freemarker", Type: "error", Description: "FreeMarker undefined variable"},
		{Payload: "#{undefined_variable}", ExpectedResult: "", Engine: "spring", Type: "error", Description: "Spring EL undefined variable"},

		// URL encoding bypass attempts
		{Payload: "%7B%7B7*7%7D%7D", ExpectedResult: "49", Engine: "jinja2", Type: "bypass", Description: "URL encoded Jinja2 expression"},
		{Payload: "%24%7B7*7%7D", ExpectedResult: "49", Engine: "freemarker", Type: "bypass", Description: "URL encoded FreeMarker expression"},

		// Different bracket styles
		{Payload: "[% 7*7 %]", ExpectedResult: "49", Engine: "custom", Type: "math", Description: "Custom template syntax"},
		{Payload: "<% 7*7 %>", ExpectedResult: "49", Engine: "erb_alt", Type: "math", Description: "Alternative ERB syntax"},
	}

	return &TemplateInjectionPlugin{
		BasePlugin: NewBasePlugin(
			"template",
			"Detects server-side template injection (SSTI) vulnerabilities",
			time.Duration(timeout)*time.Second,
			verbose,
		),
		payloads: payloads,
	}
}

func (p *TemplateInjectionPlugin) IsEnabled(mode string) bool {
	return mode == "active" // Only enabled in active mode due to potentially intrusive tests
}

func (p *TemplateInjectionPlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding

	if p.Verbose {
		fmt.Printf("Running server-side template injection detection tests...\n")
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
		fmt.Printf("Template injection detection completed. Found %d potential issues.\n", len(findings))
	}

	return findings, nil
}

func (p *TemplateInjectionPlugin) testURLParameters(targetURL string, client *http.Client) []models.Finding {
	var findings []models.Finding

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return findings
	}

	values := parsedURL.Query()
	if len(values) == 0 {
		return findings
	}

	// Test each parameter with template injection payloads
	for param := range values {
		for i, payload := range p.payloads {
			if i >= 8 { // Limit to first 8 payloads for URL params
				break
			}

			// Skip time-based payloads for URL parameters to avoid long delays
			if payload.Type == "time" {
				continue
			}

			// Create new URL with template injection payload
			testValues := make(url.Values)
			for k, v := range values {
				if k == param {
					testValues[k] = []string{payload.Payload}
				} else {
					testValues[k] = v
				}
			}

			testURL := fmt.Sprintf("%s://%s%s?%s", parsedURL.Scheme, parsedURL.Host, parsedURL.Path, testValues.Encode())

			if finding := p.makeRequestAndAnalyze(testURL, "GET", "", payload, client); finding != nil {
				finding.Metadata = map[string]string{
					"parameter": param,
					"method":    "GET",
					"type":      payload.Type,
					"engine":    payload.Engine,
				}
				findings = append(findings, *finding)
			}
		}
	}

	return findings
}

func (p *TemplateInjectionPlugin) testForm(form models.Form, client *http.Client) []models.Finding {
	var findings []models.Finding

	if len(form.Fields) == 0 {
		return findings
	}

	// Test each form field with template injection payloads
	for fieldName := range form.Fields {
		for i, payload := range p.payloads {
			if i >= 6 { // Limit to first 6 payloads for forms
				break
			}

			// Skip time-based payloads for forms to avoid long delays
			if payload.Type == "time" {
				continue
			}

			// Create form data with template injection payload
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

			if finding := p.makeRequestAndAnalyze(testURL, form.Method, requestBody, payload, client); finding != nil {
				finding.Metadata = map[string]string{
					"parameter": fieldName,
					"method":    form.Method,
					"form":      "true",
					"type":      payload.Type,
					"engine":    payload.Engine,
				}
				findings = append(findings, *finding)
			}
		}
	}

	return findings
}

func (p *TemplateInjectionPlugin) makeRequestAndAnalyze(targetURL, method, body string, payload TemplatePayload, client *http.Client) *models.Finding {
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
		if responseTime > time.Duration(3)*time.Second {
			return &models.Finding{
				ID:        "TMPL001",
				Title:     "Template Injection - Time Based",
				Severity:  models.SeverityHigh,
				Endpoint:  targetURL,
				Evidence:  fmt.Sprintf("Response time: %v (indicates template processing delay)", responseTime),
				Payload:   payload.Payload,
				Timestamp: time.Now(),
				Metadata: map[string]string{
					"type":          "time-based",
					"response_time": responseTime.String(),
					"engine":        payload.Engine,
				},
			}
		}

	case "math", "concat", "repeat", "power":
		// Mathematical/concatenation expression detection
		if payload.ExpectedResult != "" && strings.Contains(responseStr, payload.ExpectedResult) {
			return &models.Finding{
				ID:        "TMPL002",
				Title:     "Template Injection - Expression Evaluation",
				Severity:  models.SeverityHigh,
				Endpoint:  targetURL,
				Evidence:  fmt.Sprintf("Template expression evaluated: found '%s' in response", payload.ExpectedResult),
				Payload:   payload.Payload,
				Timestamp: time.Now(),
				Metadata: map[string]string{
					"type":            "expression-based",
					"engine":          payload.Engine,
					"expected_result": payload.ExpectedResult,
				},
			}
		}

	case "error":
		// Error-based detection: look for template engine errors
		if evidence := p.detectTemplateErrors(responseStr); evidence != "" {
			return &models.Finding{
				ID:        "TMPL003",
				Title:     "Template Injection - Error Based",
				Severity:  models.SeverityMedium,
				Endpoint:  targetURL,
				Evidence:  evidence,
				Payload:   payload.Payload,
				Timestamp: time.Now(),
				Metadata: map[string]string{
					"type":   "error-based",
					"engine": payload.Engine,
				},
			}
		}

	case "info":
		// Information disclosure through template objects
		if p.detectTemplateInformationDisclosure(responseStr) {
			return &models.Finding{
				ID:        "TMPL004",
				Title:     "Template Injection - Information Disclosure",
				Severity:  models.SeverityMedium,
				Endpoint:  targetURL,
				Evidence:  "Template engine objects or configuration exposed in response",
				Payload:   payload.Payload,
				Timestamp: time.Now(),
				Metadata: map[string]string{
					"type":   "info-disclosure",
					"engine": payload.Engine,
				},
			}
		}

	case "bypass":
		// Encoded payload bypass detection
		if payload.ExpectedResult != "" && strings.Contains(responseStr, payload.ExpectedResult) {
			return &models.Finding{
				ID:        "TMPL005",
				Title:     "Template Injection - Encoding Bypass",
				Severity:  models.SeverityHigh,
				Endpoint:  targetURL,
				Evidence:  fmt.Sprintf("Encoded template expression evaluated: found '%s' in response", payload.ExpectedResult),
				Payload:   payload.Payload,
				Timestamp: time.Now(),
				Metadata: map[string]string{
					"type":            "bypass",
					"engine":          payload.Engine,
					"expected_result": payload.ExpectedResult,
				},
			}
		}
	}

	return nil
}

func (p *TemplateInjectionPlugin) detectTemplateErrors(response string) string {
	templateErrorPatterns := []string{
		// Jinja2 errors
		"jinja2\\.exceptions",
		"TemplateRuntimeError",
		"UndefinedError",
		"TemplateSyntaxError",
		
		// Twig errors
		"Twig_Error",
		"Twig\\\\Error",
		"Unknown function",
		
		// FreeMarker errors
		"freemarker\\.template",
		"TemplateException",
		"InvalidReferenceException",
		
		// Smarty errors
		"Smarty_Internal_Template",
		"SmartyException",
		
		// ERB errors
		"ActionView::Template::Error",
		"undefined method",
		
		// Spring EL errors
		"ELException",
		"PropertyNotFoundException",
		"SpelEvaluationException",
		
		// Generic template errors
		"template engine",
		"template compilation",
		"template parse",
		"template syntax",
	}

	lowerResponse := strings.ToLower(response)
	
	for _, pattern := range templateErrorPatterns {
		re := regexp.MustCompile("(?i)" + pattern)
		if match := re.FindString(lowerResponse); match != "" {
			return fmt.Sprintf("Template engine error detected: %s", match)
		}
	}

	return ""
}

func (p *TemplateInjectionPlugin) detectTemplateInformationDisclosure(response string) bool {
	infoPatterns := []string{
		// Configuration objects
		"<Config",
		"SECRET_KEY",
		"DATABASE_URL",
		"API_KEY",
		
		// Request objects
		"<Request",
		"HTTP_HOST",
		"REQUEST_METHOD",
		
		// Application objects
		"<Application",
		"<Flask",
		"<Django",
		
		// Template engine internals
		"<Environment",
		"<Template",
		"__globals__",
		"__builtins__",
	}

	lowerResponse := strings.ToLower(response)
	
	for _, pattern := range infoPatterns {
		if strings.Contains(lowerResponse, strings.ToLower(pattern)) {
			return true
		}
	}

	return false
}