// ABOUTME: Authentication and session security plugin for detecting auth-related vulnerabilities.
// ABOUTME: Checks for exposed admin endpoints, weak JWT tokens, session management issues, and authentication bypasses.

package plugins

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/config"
	"lightweight-security-scanner/pkg/models"
)

type AuthPlugin struct {
	BasePlugin
	adminPaths []string
	authPaths  []string
}

type JWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

type JWTPayload struct {
	Exp int64  `json:"exp,omitempty"`
	Iat int64  `json:"iat,omitempty"`
	Sub string `json:"sub,omitempty"`
	Aud string `json:"aud,omitempty"`
}

func NewAuthPlugin(timeout int, verbose bool) *AuthPlugin {
	return NewAuthPluginWithConfig(timeout, verbose, nil)
}

func NewAuthPluginWithConfig(timeout int, verbose bool, config *config.AuthConfig) *AuthPlugin {
	adminPaths := []string{
		"/admin", "/administrator", "/admin.php", "/admin/login", "/admin/index.php",
		"/wp-admin", "/wp-login.php", "/phpmyadmin", "/adminer.php",
		"/manager", "/management", "/dashboard", "/control", "/cpanel",
		"/backend", "/backoffice", "/secure", "/private",
		"/login", "/signin", "/auth", "/authentication", "/logon",
		"/signup", "/register", "/registration", "/join",
		"/api/admin", "/api/auth", "/api/login", "/api/users",
		"/console", "/debug", "/dev", "/development", "/test",
	}

	authPaths := []string{
		"/login", "/signin", "/auth", "/authentication", "/logon",
		"/signup", "/register", "/registration", "/join",
		"/logout", "/signout", "/exit", "/disconnect",
		"/forgot", "/reset", "/recovery", "/password",
		"/profile", "/account", "/settings", "/preferences",
	}

	// Use configured paths if provided
	if config != nil {
		if len(config.AdminPaths) > 0 {
			adminPaths = config.AdminPaths
		}
		if len(config.AuthPaths) > 0 {
			authPaths = config.AuthPaths
		}
	}

	return &AuthPlugin{
		BasePlugin: NewBasePlugin(
			"auth",
			"Detects authentication and session management vulnerabilities",
			time.Duration(timeout)*time.Second,
			verbose,
		),
		adminPaths: adminPaths,
		authPaths:  authPaths,
	}
}

func (p *AuthPlugin) IsEnabled(mode string) bool {
	return mode == "active" // Only enabled in active mode due to potentially intrusive tests
}

func (p *AuthPlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding

	if p.Verbose {
		fmt.Printf("Running authentication security checks...\n")
	}

	// Check for exposed admin/auth endpoints
	findings = append(findings, p.checkExposedEndpoints(endpoints, client)...)

	// Check for JWT vulnerabilities
	findings = append(findings, p.checkJWTVulnerabilities(endpoints, client)...)

	// Check for session management issues
	findings = append(findings, p.checkSessionManagement(endpoints, client)...)

	// Check for authentication bypass attempts
	findings = append(findings, p.checkAuthenticationBypass(endpoints, client)...)

	if p.Verbose {
		fmt.Printf("Authentication security check completed. Found %d issues.\n", len(findings))
	}

	return findings, nil
}

func (p *AuthPlugin) checkExposedEndpoints(endpoints []models.Endpoint, client *http.Client) []models.Finding {
	var findings []models.Finding
	baseURLs := make(map[string]bool)

	// Extract base URLs from endpoints
	for _, endpoint := range endpoints {
		if strings.Contains(endpoint.URL, "://") {
			parts := strings.Split(endpoint.URL, "/")
			if len(parts) >= 3 {
				baseURL := strings.Join(parts[:3], "/")
				baseURLs[baseURL] = true
			}
		}
	}

	// Test admin paths on each base URL
	for baseURL := range baseURLs {
		for _, adminPath := range p.adminPaths {
			testURL := baseURL + adminPath
			
			resp, err := MakeRequest(client, "GET", testURL, p.UserAgent, "")
			if err != nil {
				continue
			}
			defer resp.Body.Close()

			// Check if admin endpoint is accessible
			if resp.StatusCode == 200 {
				body, _ := io.ReadAll(resp.Body)
				bodyStr := string(body)
				
				if p.looksLikeAdminPanel(bodyStr) {
					findings = append(findings, CreateFinding(
						"AUTH001",
						"Exposed Admin Panel",
						models.SeverityHigh,
						testURL,
						"Admin panel is publicly accessible",
						"",
					))
				} else if p.looksLikeLoginPage(bodyStr) {
					findings = append(findings, CreateFinding(
						"AUTH002",
						"Exposed Login Page",
						models.SeverityMedium,
						testURL,
						"Login page is accessible without authentication",
						"",
					))
				}
			} else if resp.StatusCode == 401 {
				// 401 indicates auth is required, which is good, but still worth noting
				findings = append(findings, CreateFinding(
					"AUTH003",
					"Admin Endpoint Discovered",
					models.SeverityInfo,
					testURL,
					"Admin endpoint discovered (properly protected with 401)",
					"",
				))
			} else if resp.StatusCode == 403 {
				findings = append(findings, CreateFinding(
					"AUTH004",
					"Admin Endpoint Discovered",
					models.SeverityInfo,
					testURL,
					"Admin endpoint discovered (access forbidden with 403)",
					"",
				))
			}
		}
	}

	return findings
}

func (p *AuthPlugin) checkJWTVulnerabilities(endpoints []models.Endpoint, client *http.Client) []models.Finding {
	var findings []models.Finding

	for _, endpoint := range endpoints {
		resp, err := MakeRequest(client, "GET", endpoint.URL, p.UserAgent, "")
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			continue
		}

		// Look for JWT tokens in response body
		jwtTokens := p.extractJWTTokens(string(body))
		for _, token := range jwtTokens {
			findings = append(findings, p.analyzeJWTToken(endpoint.URL, token)...)
		}

		// Check Authorization header for JWT
		authHeader := resp.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			token := strings.TrimPrefix(authHeader, "Bearer ")
			findings = append(findings, p.analyzeJWTToken(endpoint.URL, token)...)
		}
	}

	return findings
}

func (p *AuthPlugin) checkSessionManagement(endpoints []models.Endpoint, client *http.Client) []models.Finding {
	var findings []models.Finding

	for _, endpoint := range endpoints {
		// Check for session fixation vulnerability
		// First request without session
		resp1, err := MakeRequest(client, "GET", endpoint.URL, p.UserAgent, "")
		if err != nil {
			continue
		}
		resp1.Body.Close()

		sessionCookie1 := p.getSessionCookie(resp1)
		if sessionCookie1 == "" {
			continue
		}

		// Second request with the session cookie
		req2, _ := http.NewRequest("GET", endpoint.URL, nil)
		req2.Header.Set("User-Agent", p.UserAgent)
		req2.Header.Set("Cookie", sessionCookie1)
		
		resp2, err := client.Do(req2)
		if err != nil {
			continue
		}
		resp2.Body.Close()

		sessionCookie2 := p.getSessionCookie(resp2)

		// If session cookie doesn't change, potential session fixation
		if sessionCookie1 == sessionCookie2 && sessionCookie2 != "" {
			findings = append(findings, CreateFinding(
				"AUTH005",
				"Potential Session Fixation Vulnerability",
				models.SeverityMedium,
				endpoint.URL,
				"Session cookie does not change between requests",
				sessionCookie1,
			))
		}
	}

	return findings
}

func (p *AuthPlugin) checkAuthenticationBypass(endpoints []models.Endpoint, client *http.Client) []models.Finding {
	var findings []models.Finding

	bypassHeaders := map[string]string{
		"X-Forwarded-For":    "127.0.0.1",
		"X-Real-IP":          "127.0.0.1",
		"X-Originating-IP":   "127.0.0.1",
		"X-Remote-IP":        "127.0.0.1",
		"X-Client-IP":        "127.0.0.1",
		"X-Forwarded-Host":   "localhost",
		"X-Original-URL":     "/admin",
		"X-Rewrite-URL":      "/admin",
		"User-Agent":         "GoogleBot",
	}

	for _, endpoint := range endpoints {
		if !p.looksLikeProtectedEndpoint(endpoint.URL) {
			continue
		}

		// Get baseline response
		baselineResp, err := MakeRequest(client, "GET", endpoint.URL, p.UserAgent, "")
		if err != nil {
			continue
		}
		baselineResp.Body.Close()

		baselineStatus := baselineResp.StatusCode

		// Try bypass techniques only if baseline shows protection (401, 403)
		if baselineStatus != 401 && baselineStatus != 403 {
			continue
		}

		// Test header-based bypasses
		for header, value := range bypassHeaders {
			req, _ := http.NewRequest("GET", endpoint.URL, nil)
			req.Header.Set("User-Agent", p.UserAgent)
			req.Header.Set(header, value)

			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			resp.Body.Close()

			if resp.StatusCode == 200 && baselineStatus != 200 {
				findings = append(findings, CreateFinding(
					"AUTH006",
					"Authentication Bypass via HTTP Header",
					models.SeverityHigh,
					endpoint.URL,
					fmt.Sprintf("Authentication bypassed using header: %s: %s", header, value),
					fmt.Sprintf("%s: %s", header, value),
				))
			}
		}

		// Test HTTP method bypass
		methods := []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"}
		for _, method := range methods {
			resp, err := MakeRequest(client, method, endpoint.URL, p.UserAgent, "")
			if err != nil {
				continue
			}
			resp.Body.Close()

			if resp.StatusCode == 200 && baselineStatus != 200 {
				findings = append(findings, CreateFinding(
					"AUTH007",
					"Authentication Bypass via HTTP Method",
					models.SeverityHigh,
					endpoint.URL,
					fmt.Sprintf("Authentication bypassed using HTTP method: %s", method),
					method,
				))
			}
		}
	}

	return findings
}

func (p *AuthPlugin) extractJWTTokens(content string) []string {
	// JWT pattern: three base64url encoded parts separated by dots
	jwtPattern := regexp.MustCompile(`([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)`)
	matches := jwtPattern.FindAllString(content, -1)
	
	var validJWTs []string
	for _, match := range matches {
		if p.isValidJWT(match) {
			validJWTs = append(validJWTs, match)
		}
	}
	
	return validJWTs
}

func (p *AuthPlugin) isValidJWT(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}

	// Try to decode the header
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}

	var header JWTHeader
	err = json.Unmarshal(headerBytes, &header)
	if err != nil {
		return false
	}

	// Check if it has typical JWT header fields
	return header.Alg != "" || header.Typ == "JWT"
}

func (p *AuthPlugin) analyzeJWTToken(url, token string) []models.Finding {
	var findings []models.Finding

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return findings
	}

	// Decode and analyze header
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return findings
	}

	var header JWTHeader
	err = json.Unmarshal(headerBytes, &header)
	if err != nil {
		return findings
	}

	// Check for algorithm vulnerabilities
	if strings.ToLower(header.Alg) == "none" {
		findings = append(findings, CreateFinding(
			"AUTH008",
			"JWT Using None Algorithm",
			models.SeverityCritical,
			url,
			"JWT token uses 'none' algorithm, allowing signature bypass",
			token[:50]+"...",
		))
	}

	if strings.ToLower(header.Alg) == "hs256" {
		findings = append(findings, CreateFinding(
			"AUTH009",
			"JWT Using Symmetric Algorithm",
			models.SeverityMedium,
			url,
			"JWT token uses symmetric algorithm (HS256), vulnerable if secret is weak",
			token[:50]+"...",
		))
	}

	// Decode and analyze payload
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return findings
	}

	var payload JWTPayload
	json.Unmarshal(payloadBytes, &payload)

	// Check expiration
	if payload.Exp > 0 {
		expTime := time.Unix(payload.Exp, 0)
		if expTime.After(time.Now().AddDate(1, 0, 0)) {
			findings = append(findings, CreateFinding(
				"AUTH010",
				"Long-Lived JWT Token",
				models.SeverityLow,
				url,
				fmt.Sprintf("JWT token expires in more than 1 year: %s", expTime.Format("2006-01-02")),
				token[:50]+"...",
			))
		}
	} else {
		findings = append(findings, CreateFinding(
			"AUTH011",
			"JWT Token Without Expiration",
			models.SeverityMedium,
			url,
			"JWT token has no expiration time set",
			token[:50]+"...",
		))
	}

	return findings
}

func (p *AuthPlugin) getSessionCookie(resp *http.Response) string {
	for _, cookie := range resp.Cookies() {
		if p.isSessionCookieName(cookie.Name) {
			return fmt.Sprintf("%s=%s", cookie.Name, cookie.Value)
		}
	}
	return ""
}

func (p *AuthPlugin) isSessionCookieName(name string) bool {
	sessionNames := []string{"session", "sessionid", "session_id", "jsessionid", "phpsessid", "aspnet_sessionid"}
	lowerName := strings.ToLower(name)
	for _, sessionName := range sessionNames {
		if strings.Contains(lowerName, sessionName) {
			return true
		}
	}
	return false
}

func (p *AuthPlugin) looksLikeAdminPanel(content string) bool {
	adminIndicators := []string{
		"admin panel", "dashboard", "control panel", "management",
		"administrator", "admin login", "admin interface",
		"user management", "system settings", "database admin",
	}
	
	lowerContent := strings.ToLower(content)
	for _, indicator := range adminIndicators {
		if strings.Contains(lowerContent, indicator) {
			return true
		}
	}
	return false
}

func (p *AuthPlugin) looksLikeLoginPage(content string) bool {
	loginIndicators := []string{
		"<input", "password", "username", "email", "login", "signin",
		"authenticate", "credentials", "form", "submit",
	}
	
	lowerContent := strings.ToLower(content)
	indicatorCount := 0
	for _, indicator := range loginIndicators {
		if strings.Contains(lowerContent, indicator) {
			indicatorCount++
		}
	}
	return indicatorCount >= 3 // Must have at least 3 indicators
}

func (p *AuthPlugin) looksLikeProtectedEndpoint(url string) bool {
	protectedPaths := []string{
		"admin", "dashboard", "management", "control", "secure",
		"private", "api", "backend", "console", "debug",
	}
	
	lowerURL := strings.ToLower(url)
	for _, path := range protectedPaths {
		if strings.Contains(lowerURL, path) {
			return true
		}
	}
	return false
}