// ABOUTME: SQL injection detection plugin that tests for various SQLi vulnerabilities.
// ABOUTME: Tests error-based, blind, and time-based SQL injection using multiple payloads and database error patterns.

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

type SQLIPlugin struct {
	BasePlugin
	errorPatterns map[string][]string
	payloads      []SQLIPayload
}

type SQLIPayload struct {
	Payload     string
	Type        string
	Description string
}

func NewSQLIPlugin(timeout int, verbose bool) *SQLIPlugin {
	// Database error patterns for different databases
	errorPatterns := map[string][]string{
		"mysql": {
			"mysql_fetch_array",
			"mysql_connect",
			"mysql_select_db",
			"mysql_query",
			"Warning.*mysql_.*",
			"valid MySQL result",
			"MySqlException",
			"com.mysql.jdbc",
			"Zend_Db_(Adapter|Statement)_Mysql_Exception",
			"Syntax error.*MySQL",
			"valid MySQL result",
			"check the manual that corresponds to your (MySQL|MariaDB) server version",
			"Unknown column",
			"where clause",
			"MySqlClient\\.",
			"com\\.mysql\\.jdbc",
			"Zend_Db_(Adapter|Statement)_Mysql_Exception",
			"Pdo[./_\\\\]Mysql",
			"MySqlException",
		},
		"postgresql": {
			"PostgreSQL.*ERROR",
			"Warning.*\\Wpg_.*",
			"valid PostgreSQL result",
			"Npgsql\\.",
			"PG::SyntaxError",
			"org\\.postgresql\\.util\\.PSQLException",
			"ERROR:\\s\\ssyntax error at or near",
			"ERROR: parser: parse error at or near",
			"PostgreSQL query failed",
			"org\\.postgresql\\.jdbc",
			"Pdo[./_\\\\]Pgsql",
			"PSQLException",
		},
		"mssql": {
			"Driver.* SQL[\\-\\_\\ ]*Server",
			"OLE DB.* SQL Server",
			"(\\W|\\A)SQL Server.*Driver",
			"Warning.*mssql_.*",
			"(\\W|\\A)SQL Server.*[0-9a-fA-F]{8}",
			"Exception.*\\WSystem\\.Data\\.SqlClient\\.",
			"Exception.*\\WRoadhouse\\.Cms\\.",
			"Microsoft SQL Native Client error '[0-9a-fA-F]{8}",
			"\\[SQL Server\\]",
			"ODBC SQL Server Driver",
			"ODBC Driver .* for SQL Server",
			"SQLServer JDBC Driver",
			"com\\.jnetdirect\\.jsql",
			"macromedia\\.jdbc\\.sqlserver",
			"Zend_Db_(Adapter|Statement)_Sqlsrv_Exception",
			"com\\.microsoft\\.sqlserver\\.jdbc",
			"Pdo[./_\\\\](Mssql|SqlSrv)",
			"SQL(Srv|Server)Exception",
		},
		"oracle": {
			"\\bORA-[0-9]{4,5}",
			"Oracle error",
			"Oracle.*Driver",
			"Warning.*\\Woci_.*",
			"Warning.*\\Wora_.*",
			"oracle\\.jdbc\\.driver",
			"Zend_Db_(Adapter|Statement)_Oracle_Exception",
			"Pdo[./_\\\\](Oracle|Oci)",
			"OracleException",
		},
	}

	payloads := []SQLIPayload{
		{Payload: "'", Type: "error", Description: "Single quote - basic SQL syntax error"},
		{Payload: "\"", Type: "error", Description: "Double quote - basic SQL syntax error"},
		{Payload: "' OR '1'='1", Type: "boolean", Description: "Boolean-based blind SQLi"},
		{Payload: "\" OR \"1\"=\"1", Type: "boolean", Description: "Boolean-based blind SQLi with double quotes"},
		{Payload: "' OR 1=1--", Type: "boolean", Description: "Boolean-based SQLi with comment"},
		{Payload: "' OR 1=1#", Type: "boolean", Description: "Boolean-based SQLi with MySQL comment"},
		{Payload: "' UNION SELECT NULL--", Type: "union", Description: "UNION-based SQLi"},
		{Payload: "' AND SLEEP(5)--", Type: "time", Description: "Time-based blind SQLi for MySQL"},
		{Payload: "'; WAITFOR DELAY '0:0:5'--", Type: "time", Description: "Time-based blind SQLi for MSSQL"},
		{Payload: "' AND pg_sleep(5)--", Type: "time", Description: "Time-based blind SQLi for PostgreSQL"},
		{Payload: "1' AND (SELECT * FROM (SELECT COUNT(*),CONCAT(VERSION(),FLOOR(RAND(0)*2))x FROM INFORMATION_SCHEMA.TABLES GROUP BY x)a)--", Type: "error", Description: "MySQL error-based SQLi"},
		{Payload: "' AND EXTRACTVALUE(1, CONCAT(0x7e, VERSION(), 0x7e))--", Type: "error", Description: "MySQL EXTRACTVALUE error-based SQLi"},
		{Payload: "'; SELECT PG_SLEEP(5)--", Type: "time", Description: "PostgreSQL time-based SQLi"},
		{Payload: "1' ORDER BY 10000--", Type: "error", Description: "ORDER BY clause error"},
		{Payload: "1' GROUP BY 10000--", Type: "error", Description: "GROUP BY clause error"},
	}

	return &SQLIPlugin{
		BasePlugin: NewBasePlugin(
			"sqli",
			"Tests for SQL injection vulnerabilities",
			time.Duration(timeout)*time.Second,
			verbose,
		),
		errorPatterns: errorPatterns,
		payloads:      payloads,
	}
}

func (p *SQLIPlugin) IsEnabled(mode string) bool {
	return mode == "active" // Only enabled in active mode
}

func (p *SQLIPlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding

	if p.Verbose {
		fmt.Printf("Running SQL injection detection tests...\n")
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
		fmt.Printf("SQL injection detection completed. Found %d potential issues.\n", len(findings))
	}

	return findings, nil
}

func (p *SQLIPlugin) testURLParameters(targetURL string, client *http.Client) []models.Finding {
	var findings []models.Finding

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return findings
	}

	values := parsedURL.Query()
	if len(values) == 0 {
		return findings
	}

	// Get baseline response
	baselineResp := p.getBaselineResponse(targetURL, client)

	// Test each parameter with each payload
	for param := range values {
		for _, sqliPayload := range p.payloads {
			// Limit time-based payloads to reduce testing time
			if sqliPayload.Type == "time" && len(findings) > 0 {
				continue
			}

			// Create new URL with SQLi payload
			testValues := make(url.Values)
			for k, v := range values {
				if k == param {
					testValues[k] = []string{sqliPayload.Payload}
				} else {
					testValues[k] = v
				}
			}

			testURL := fmt.Sprintf("%s://%s%s?%s", parsedURL.Scheme, parsedURL.Host, parsedURL.Path, testValues.Encode())

			if finding := p.makeRequestAndAnalyze(testURL, "GET", "", sqliPayload, baselineResp, client); finding != nil {
				finding.Metadata = map[string]string{
					"parameter": param,
					"method":    "GET",
					"type":      sqliPayload.Type,
				}
				findings = append(findings, *finding)
				
				// If we found a vulnerability, don't test more payloads for this parameter
				break
			}
		}
	}

	return findings
}

func (p *SQLIPlugin) testForm(form models.Form, client *http.Client) []models.Finding {
	var findings []models.Finding

	if len(form.Fields) == 0 {
		return findings
	}

	// Get baseline response for form
	baselineResp := p.getFormBaselineResponse(form, client)

	// Test each form field with SQL injection payloads
	for fieldName := range form.Fields {
		for _, sqliPayload := range p.payloads {
			// Limit time-based payloads
			if sqliPayload.Type == "time" && len(findings) > 0 {
				continue
			}

			// Create form data with SQLi payload
			formData := url.Values{}
			for field, fieldType := range form.Fields {
				if field == fieldName {
					formData.Set(field, sqliPayload.Payload)
				} else {
					// Set realistic default values for other fields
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

			if finding := p.makeRequestAndAnalyze(testURL, form.Method, requestBody, sqliPayload, baselineResp, client); finding != nil {
				finding.Metadata = map[string]string{
					"parameter": fieldName,
					"method":    form.Method,
					"form":      "true",
					"type":      sqliPayload.Type,
				}
				findings = append(findings, *finding)
				
				// If we found a vulnerability, don't test more payloads for this parameter
				break
			}
		}
	}

	return findings
}

func (p *SQLIPlugin) getBaselineResponse(targetURL string, client *http.Client) *http.Response {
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

func (p *SQLIPlugin) getFormBaselineResponse(form models.Form, client *http.Client) *http.Response {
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

func (p *SQLIPlugin) makeRequestAndAnalyze(targetURL, method, body string, payload SQLIPayload, baseline *http.Response, client *http.Client) *models.Finding {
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
	case "error":
		if evidence := p.detectDatabaseErrors(responseStr); evidence != "" {
			return &models.Finding{
				ID:        "SQL001",
				Title:     "SQL Injection - Error Based",
				Severity:  models.SeverityHigh,
				Endpoint:  targetURL,
				Evidence:  evidence,
				Payload:   payload.Payload,
				Timestamp: time.Now(),
				Metadata: map[string]string{
					"type": "error-based",
				},
			}
		}

	case "time":
		// Time-based detection: check if response took significantly longer
		if responseTime > time.Duration(4)*time.Second {
			return &models.Finding{
				ID:        "SQL002",
				Title:     "SQL Injection - Time Based",
				Severity:  models.SeverityHigh,
				Endpoint:  targetURL,
				Evidence:  fmt.Sprintf("Response time: %v (expected delay: 5s)", responseTime),
				Payload:   payload.Payload,
				Timestamp: time.Now(),
				Metadata: map[string]string{
					"type":          "time-based",
					"response_time": responseTime.String(),
				},
			}
		}

	case "boolean", "union":
		// Boolean-based and union-based: look for differences from baseline
		if baseline != nil {
			defer baseline.Body.Close()
			baselineBody, _ := io.ReadAll(baseline.Body)
			
			if p.detectBooleanSQLI(string(baselineBody), responseStr, resp.StatusCode, baseline.StatusCode) {
				return &models.Finding{
					ID:        "SQL003",
					Title:     fmt.Sprintf("SQL Injection - %s Based", strings.Title(payload.Type)),
					Severity:  models.SeverityHigh,
					Endpoint:  targetURL,
					Evidence:  "Significant response difference detected, indicating possible SQL injection",
					Payload:   payload.Payload,
					Timestamp: time.Now(),
					Metadata: map[string]string{
						"type": payload.Type + "-based",
					},
				}
			}
		}
	}

	return nil
}

func (p *SQLIPlugin) detectDatabaseErrors(response string) string {
	responseBytes := []byte(response)
	
	for dbType, patterns := range p.errorPatterns {
		for _, pattern := range patterns {
			if matched, _ := regexp.Match("(?i)"+pattern, responseBytes); matched {
				// Find the actual match for evidence
				re := regexp.MustCompile("(?i)" + pattern)
				if match := re.FindString(response); match != "" {
					return fmt.Sprintf("Database error detected (%s): %s", dbType, match)
				}
			}
		}
	}
	
	return ""
}

func (p *SQLIPlugin) detectBooleanSQLI(baseline, test string, testStatus, baselineStatus int) bool {
	// Simple heuristic: significant difference in response size or status code
	sizeDiff := len(test) - len(baseline)
	
	// Check for status code changes
	if testStatus != baselineStatus {
		return true
	}
	
	// Check for significant size differences (>20% change)
	if len(baseline) > 0 {
		percentDiff := float64(sizeDiff) / float64(len(baseline)) * 100
		if percentDiff > 20 || percentDiff < -20 {
			return true
		}
	}
	
	return false
}