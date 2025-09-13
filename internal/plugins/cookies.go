// ABOUTME: Cookie security plugin that checks for secure cookie attributes and configurations.
// ABOUTME: Validates Secure, HttpOnly, SameSite flags and identifies authentication cookies without proper security.

package plugins

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type CookiesPlugin struct {
	BasePlugin
}

func NewCookiesPlugin(timeout int, verbose bool) *CookiesPlugin {
	return &CookiesPlugin{
		BasePlugin: NewBasePlugin(
			"cookies",
			"Checks for insecure cookie configurations and missing security attributes",
			time.Duration(timeout)*time.Second,
			verbose,
		),
	}
}

func (p *CookiesPlugin) IsEnabled(mode string) bool {
	return true // Always enabled for both passive and active modes
}

func (p *CookiesPlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding
	tested := make(map[string]bool)

	if p.Verbose {
		fmt.Printf("Running cookie security checks...\n")
	}

	for _, endpoint := range endpoints {
		// Only test unique URLs to avoid duplicates
		if tested[endpoint.URL] {
			continue
		}
		tested[endpoint.URL] = true

		resp, err := MakeRequest(client, "GET", endpoint.URL, p.UserAgent, "")
		if err != nil {
			if p.Verbose {
				fmt.Printf("Failed to check cookies for %s: %v\n", endpoint.URL, err)
			}
			continue
		}
		resp.Body.Close()

		// Check cookies in response
		cookies := resp.Cookies()
		if len(cookies) > 0 {
			findings = append(findings, p.analyzeCookies(endpoint.URL, cookies)...)
		}

		// Also check Set-Cookie headers directly for more thorough analysis
		setCookieHeaders := resp.Header.Values("Set-Cookie")
		if len(setCookieHeaders) > 0 {
			findings = append(findings, p.analyzeSetCookieHeaders(endpoint.URL, setCookieHeaders)...)
		}
	}

	if p.Verbose {
		fmt.Printf("Cookie security check completed. Found %d issues.\n", len(findings))
	}

	return findings, nil
}

func (p *CookiesPlugin) analyzeCookies(url string, cookies []*http.Cookie) []models.Finding {
	var findings []models.Finding

	for _, cookie := range cookies {
		// Check for missing Secure flag on authentication-related cookies
		if p.isAuthenticationCookie(cookie.Name) && !cookie.Secure {
			findings = append(findings, CreateFinding(
				"COOK001",
				"Authentication Cookie Missing Secure Flag",
				models.SeverityHigh,
				url,
				fmt.Sprintf("Authentication cookie '%s' is missing the Secure flag", cookie.Name),
				"",
			))
		}

		// Check for missing HttpOnly flag on session cookies
		if p.isSessionCookie(cookie.Name) && !cookie.HttpOnly {
			findings = append(findings, CreateFinding(
				"COOK002",
				"Session Cookie Missing HttpOnly Flag",
				models.SeverityMedium,
				url,
				fmt.Sprintf("Session cookie '%s' is missing the HttpOnly flag", cookie.Name),
				"",
			))
		}

		// Check for missing SameSite attribute
		if cookie.SameSite == http.SameSiteDefaultMode && p.isImportantCookie(cookie.Name) {
			findings = append(findings, CreateFinding(
				"COOK003",
				"Important Cookie Missing SameSite Attribute",
				models.SeverityMedium,
				url,
				fmt.Sprintf("Important cookie '%s' is missing SameSite attribute", cookie.Name),
				"",
			))
		}

		// Check for weak SameSite setting
		if cookie.SameSite == http.SameSiteNoneMode && !cookie.Secure {
			findings = append(findings, CreateFinding(
				"COOK004",
				"SameSite=None Cookie Without Secure Flag",
				models.SeverityHigh,
				url,
				fmt.Sprintf("Cookie '%s' has SameSite=None but is missing Secure flag", cookie.Name),
				"",
			))
		}

		// Check for overly permissive cookie domain
		if strings.HasPrefix(cookie.Domain, ".") && len(strings.Split(cookie.Domain, ".")) <= 3 {
			findings = append(findings, CreateFinding(
				"COOK005",
				"Overly Permissive Cookie Domain",
				models.SeverityLow,
				url,
				fmt.Sprintf("Cookie '%s' has overly permissive domain: %s", cookie.Name, cookie.Domain),
				"",
			))
		}

		// Check for long-lived session cookies (no expiration)
		if p.isSessionCookie(cookie.Name) && cookie.MaxAge == 0 && cookie.Expires.IsZero() {
			findings = append(findings, CreateFinding(
				"COOK006",
				"Session Cookie Without Expiration",
				models.SeverityInfo,
				url,
				fmt.Sprintf("Session cookie '%s' has no expiration time set", cookie.Name),
				"",
			))
		}

		// Check for very long-lived cookies (> 1 year)
		if !cookie.Expires.IsZero() && cookie.Expires.After(time.Now().AddDate(1, 0, 0)) {
			findings = append(findings, CreateFinding(
				"COOK007",
				"Long-Lived Cookie Detected",
				models.SeverityLow,
				url,
				fmt.Sprintf("Cookie '%s' expires in more than 1 year: %s", cookie.Name, cookie.Expires.Format("2006-01-02")),
				"",
			))
		}
	}

	return findings
}

func (p *CookiesPlugin) analyzeSetCookieHeaders(url string, setCookieHeaders []string) []models.Finding {
	var findings []models.Finding

	for _, setCookie := range setCookieHeaders {
		cookieName := p.extractCookieName(setCookie)
		
		// Additional checks that might not be caught by Cookie parsing
		
		// Check for cookies set over HTTP instead of HTTPS
		if strings.HasPrefix(url, "http://") && p.isImportantCookie(cookieName) {
			findings = append(findings, CreateFinding(
				"COOK008",
				"Important Cookie Set Over HTTP",
				models.SeverityCritical,
				url,
				fmt.Sprintf("Important cookie '%s' is being set over unencrypted HTTP", cookieName),
				setCookie,
			))
		}

		// Check for potential cookie injection vulnerabilities
		if strings.Contains(setCookie, "\n") || strings.Contains(setCookie, "\r") {
			findings = append(findings, CreateFinding(
				"COOK009",
				"Cookie Header Injection Vulnerability",
				models.SeverityHigh,
				url,
				fmt.Sprintf("Cookie header contains line breaks, potential injection: %s", cookieName),
				setCookie,
			))
		}

		// Check for suspicious cookie names that might indicate debug/development cookies
		if p.isDebugCookie(cookieName) {
			findings = append(findings, CreateFinding(
				"COOK010",
				"Debug/Development Cookie Detected",
				models.SeverityMedium,
				url,
				fmt.Sprintf("Debug or development cookie detected: %s", cookieName),
				setCookie,
			))
		}

		// Check for cookies with sensitive data in the name or value
		if p.containsSensitiveData(setCookie) {
			findings = append(findings, CreateFinding(
				"COOK011",
				"Cookie Contains Potentially Sensitive Data",
				models.SeverityMedium,
				url,
				fmt.Sprintf("Cookie '%s' may contain sensitive information", cookieName),
				setCookie,
			))
		}
	}

	return findings
}

func (p *CookiesPlugin) extractCookieName(setCookieHeader string) string {
	parts := strings.Split(setCookieHeader, "=")
	if len(parts) > 0 {
		return strings.TrimSpace(parts[0])
	}
	return ""
}

func (p *CookiesPlugin) isAuthenticationCookie(name string) bool {
	authCookieNames := []string{
		"session", "sessionid", "session_id", "sess", "token", "auth", "authtoken", 
		"auth_token", "jwt", "bearer", "login", "user", "userid", "user_id",
		"authenticated", "logged_in", "remember", "remember_me", "persistent",
		"jsessionid", "phpsessid", "aspnet_sessionid", "connect.sid",
	}
	
	lowerName := strings.ToLower(name)
	for _, authName := range authCookieNames {
		if strings.Contains(lowerName, authName) {
			return true
		}
	}
	return false
}

func (p *CookiesPlugin) isSessionCookie(name string) bool {
	sessionCookieNames := []string{
		"session", "sessionid", "session_id", "sess", "sid", "jsessionid", 
		"phpsessid", "aspnet_sessionid", "connect.sid", "csrf", "xsrf",
	}
	
	lowerName := strings.ToLower(name)
	for _, sessionName := range sessionCookieNames {
		if strings.Contains(lowerName, sessionName) {
			return true
		}
	}
	return false
}

func (p *CookiesPlugin) isImportantCookie(name string) bool {
	return p.isAuthenticationCookie(name) || p.isSessionCookie(name)
}

func (p *CookiesPlugin) isDebugCookie(name string) bool {
	debugCookieNames := []string{
		"debug", "dev", "development", "test", "testing", "admin", "trace", 
		"profiler", "xdebug", "laravel_session", "symfony", "django",
	}
	
	lowerName := strings.ToLower(name)
	for _, debugName := range debugCookieNames {
		if strings.Contains(lowerName, debugName) {
			return true
		}
	}
	return false
}

func (p *CookiesPlugin) containsSensitiveData(setCookie string) bool {
	sensitivePatterns := []string{
		"password", "passwd", "pwd", "secret", "key", "token", "api",
		"credit", "ssn", "social", "email", "phone", "address",
	}
	
	lowerCookie := strings.ToLower(setCookie)
	for _, pattern := range sensitivePatterns {
		if strings.Contains(lowerCookie, pattern) {
			return true
		}
	}
	return false
}