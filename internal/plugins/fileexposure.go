// ABOUTME: File and directory exposure detection plugin for finding sensitive files and directories.
// ABOUTME: Checks for common backup files, version control directories, configuration files, and debug endpoints.

package plugins

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type FileExposurePlugin struct {
	BasePlugin
	sensitivePaths []SensitivePath
}

type SensitivePath struct {
	Path        string
	Type        string
	Severity    models.Severity
	Description string
}

func NewFileExposurePlugin(timeout int, verbose bool) *FileExposurePlugin {
	sensitivePaths := []SensitivePath{
		// Version control
		{Path: "/.git/", Type: "vcs", Severity: models.SeverityCritical, Description: "Git repository exposed"},
		{Path: "/.git/config", Type: "vcs", Severity: models.SeverityCritical, Description: "Git configuration file"},
		{Path: "/.git/HEAD", Type: "vcs", Severity: models.SeverityCritical, Description: "Git HEAD file"},
		{Path: "/.git/logs/HEAD", Type: "vcs", Severity: models.SeverityCritical, Description: "Git commit logs"},
		{Path: "/.svn/", Type: "vcs", Severity: models.SeverityCritical, Description: "SVN repository exposed"},
		{Path: "/.svn/entries", Type: "vcs", Severity: models.SeverityCritical, Description: "SVN entries file"},
		{Path: "/.hg/", Type: "vcs", Severity: models.SeverityHigh, Description: "Mercurial repository exposed"},
		{Path: "/.bzr/", Type: "vcs", Severity: models.SeverityHigh, Description: "Bazaar repository exposed"},

		// Configuration files
		{Path: "/.env", Type: "config", Severity: models.SeverityCritical, Description: "Environment variables file"},
		{Path: "/.env.local", Type: "config", Severity: models.SeverityCritical, Description: "Local environment file"},
		{Path: "/.env.production", Type: "config", Severity: models.SeverityCritical, Description: "Production environment file"},
		{Path: "/config.php", Type: "config", Severity: models.SeverityHigh, Description: "PHP configuration file"},
		{Path: "/config.json", Type: "config", Severity: models.SeverityHigh, Description: "JSON configuration file"},
		{Path: "/config.yml", Type: "config", Severity: models.SeverityHigh, Description: "YAML configuration file"},
		{Path: "/config.yaml", Type: "config", Severity: models.SeverityHigh, Description: "YAML configuration file"},
		{Path: "/web.config", Type: "config", Severity: models.SeverityHigh, Description: "IIS web configuration file"},
		{Path: "/.htaccess", Type: "config", Severity: models.SeverityMedium, Description: "Apache configuration file"},
		{Path: "/.htpasswd", Type: "config", Severity: models.SeverityHigh, Description: "Apache password file"},
		{Path: "/wp-config.php", Type: "config", Severity: models.SeverityHigh, Description: "WordPress configuration file"},
		{Path: "/app.config", Type: "config", Severity: models.SeverityMedium, Description: "Application configuration file"},
		{Path: "/application.properties", Type: "config", Severity: models.SeverityMedium, Description: "Java application properties"},
		{Path: "/settings.py", Type: "config", Severity: models.SeverityHigh, Description: "Django settings file"},

		// Backup files
		{Path: "/backup.zip", Type: "backup", Severity: models.SeverityHigh, Description: "Backup archive file"},
		{Path: "/backup.tar.gz", Type: "backup", Severity: models.SeverityHigh, Description: "Backup archive file"},
		{Path: "/backup.sql", Type: "backup", Severity: models.SeverityCritical, Description: "Database backup file"},
		{Path: "/dump.sql", Type: "backup", Severity: models.SeverityCritical, Description: "Database dump file"},
		{Path: "/database.sql", Type: "backup", Severity: models.SeverityCritical, Description: "Database file"},
		{Path: "/db.sql", Type: "backup", Severity: models.SeverityCritical, Description: "Database file"},
		{Path: "/site.zip", Type: "backup", Severity: models.SeverityHigh, Description: "Site backup archive"},
		{Path: "/www.zip", Type: "backup", Severity: models.SeverityHigh, Description: "Web backup archive"},

		// Debug and development files
		{Path: "/phpinfo.php", Type: "debug", Severity: models.SeverityHigh, Description: "PHP info page"},
		{Path: "/info.php", Type: "debug", Severity: models.SeverityHigh, Description: "PHP info page"},
		{Path: "/debug.php", Type: "debug", Severity: models.SeverityMedium, Description: "Debug script"},
		{Path: "/test.php", Type: "debug", Severity: models.SeverityMedium, Description: "Test script"},
		{Path: "/debug.log", Type: "debug", Severity: models.SeverityMedium, Description: "Debug log file"},
		{Path: "/error.log", Type: "debug", Severity: models.SeverityMedium, Description: "Error log file"},
		{Path: "/access.log", Type: "debug", Severity: models.SeverityLow, Description: "Access log file"},

		// API documentation
		{Path: "/swagger.json", Type: "api", Severity: models.SeverityMedium, Description: "Swagger API documentation"},
		{Path: "/openapi.json", Type: "api", Severity: models.SeverityMedium, Description: "OpenAPI specification"},
		{Path: "/swagger-ui.html", Type: "api", Severity: models.SeverityMedium, Description: "Swagger UI interface"},
		{Path: "/api-docs", Type: "api", Severity: models.SeverityMedium, Description: "API documentation"},
		{Path: "/docs", Type: "api", Severity: models.SeverityLow, Description: "Documentation directory"},
		{Path: "/redoc", Type: "api", Severity: models.SeverityMedium, Description: "ReDoc API documentation"},

		// Application specific
		{Path: "/composer.json", Type: "app", Severity: models.SeverityLow, Description: "PHP Composer file"},
		{Path: "/composer.lock", Type: "app", Severity: models.SeverityLow, Description: "PHP Composer lock file"},
		{Path: "/package.json", Type: "app", Severity: models.SeverityLow, Description: "Node.js package file"},
		{Path: "/package-lock.json", Type: "app", Severity: models.SeverityLow, Description: "Node.js package lock file"},
		{Path: "/yarn.lock", Type: "app", Severity: models.SeverityLow, Description: "Yarn lock file"},
		{Path: "/Gemfile", Type: "app", Severity: models.SeverityLow, Description: "Ruby Gemfile"},
		{Path: "/requirements.txt", Type: "app", Severity: models.SeverityLow, Description: "Python requirements file"},
		{Path: "/Dockerfile", Type: "app", Severity: models.SeverityLow, Description: "Docker configuration file"},
		{Path: "/docker-compose.yml", Type: "app", Severity: models.SeverityMedium, Description: "Docker Compose file"},

		// Server files
		{Path: "/robots.txt", Type: "server", Severity: models.SeverityInfo, Description: "Robots.txt file"},
		{Path: "/sitemap.xml", Type: "server", Severity: models.SeverityInfo, Description: "Sitemap file"},
		{Path: "/crossdomain.xml", Type: "server", Severity: models.SeverityLow, Description: "Flash crossdomain policy"},
		{Path: "/clientaccesspolicy.xml", Type: "server", Severity: models.SeverityLow, Description: "Silverlight access policy"},

		// Database files
		{Path: "/database.sqlite", Type: "database", Severity: models.SeverityCritical, Description: "SQLite database file"},
		{Path: "/db.sqlite3", Type: "database", Severity: models.SeverityCritical, Description: "SQLite database file"},
		{Path: "/data.db", Type: "database", Severity: models.SeverityCritical, Description: "Database file"},

		// Temporary files
		{Path: "/tmp/", Type: "temp", Severity: models.SeverityMedium, Description: "Temporary directory"},
		{Path: "/temp/", Type: "temp", Severity: models.SeverityMedium, Description: "Temporary directory"},
		{Path: "/.tmp/", Type: "temp", Severity: models.SeverityMedium, Description: "Hidden temporary directory"},
	}

	return &FileExposurePlugin{
		BasePlugin: NewBasePlugin(
			"fileexposure",
			"Detects exposed sensitive files and directories",
			time.Duration(timeout)*time.Second,
			verbose,
		),
		sensitivePaths: sensitivePaths,
	}
}

func (p *FileExposurePlugin) IsEnabled(mode string) bool {
	return true // Always enabled for both passive and active modes
}

func (p *FileExposurePlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding
	baseURLs := make(map[string]bool)

	if p.Verbose {
		fmt.Printf("Running file/directory exposure detection...\n")
	}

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

	// Test sensitive paths on each base URL
	for baseURL := range baseURLs {
		for _, sensitivePath := range p.sensitivePaths {
			testURL := baseURL + sensitivePath.Path
			
			resp, err := MakeRequest(client, "GET", testURL, p.UserAgent, "")
			if err != nil {
				continue
			}
			defer resp.Body.Close()

			if finding := p.analyzeSensitiveFile(testURL, sensitivePath, resp); finding != nil {
				findings = append(findings, *finding)
			}
		}
	}

	if p.Verbose {
		fmt.Printf("File exposure detection completed. Found %d issues.\n", len(findings))
	}

	return findings, nil
}

func (p *FileExposurePlugin) analyzeSensitiveFile(testURL string, sensitivePath SensitivePath, resp *http.Response) *models.Finding {
	// Check if file is accessible
	if resp.StatusCode == 200 {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil
		}

		bodyStr := string(body)
		
		// Verify it's actually the expected file type
		if p.isExpectedFileContent(sensitivePath, bodyStr, resp.Header) {
			finding := CreateFinding(
				"FILE001",
				fmt.Sprintf("Exposed %s: %s", strings.Title(sensitivePath.Type), sensitivePath.Description),
				sensitivePath.Severity,
				testURL,
				p.generateEvidence(sensitivePath, bodyStr),
				"",
			)
			
			finding.Metadata = map[string]string{
				"file_type":   sensitivePath.Type,
				"status_code": fmt.Sprintf("%d", resp.StatusCode),
				"file_size":   fmt.Sprintf("%d", len(bodyStr)),
			}
			
			return &finding
		}
	} else if resp.StatusCode == 403 && sensitivePath.Type == "vcs" {
		// Directory listing forbidden but exists (common for .git)
		finding := CreateFinding(
			"FILE002",
			fmt.Sprintf("Protected %s Directory: %s", strings.Title(sensitivePath.Type), sensitivePath.Description),
			models.SeverityMedium,
			testURL,
			"Directory exists but is protected from listing (may still contain accessible files)",
			"",
		)
		
		finding.Metadata = map[string]string{
			"file_type":   sensitivePath.Type,
			"status_code": "403",
		}
		
		return &finding
	}

	return nil
}

func (p *FileExposurePlugin) isExpectedFileContent(sensitivePath SensitivePath, content string, headers http.Header) bool {
	contentType := headers.Get("Content-Type")
	lowerContent := strings.ToLower(content)
	
	// Skip if content is too short (likely error page)
	if len(content) < 10 {
		return false
	}

	switch sensitivePath.Type {
	case "vcs":
		if strings.Contains(sensitivePath.Path, ".git") {
			return strings.Contains(lowerContent, "ref:") || 
				   strings.Contains(lowerContent, "commit") ||
				   strings.Contains(lowerContent, "tree") ||
				   strings.Contains(contentType, "text/plain")
		}
		if strings.Contains(sensitivePath.Path, ".svn") {
			return strings.Contains(lowerContent, "svn") ||
				   strings.Contains(lowerContent, "entries-props")
		}
		
	case "config":
		return strings.Contains(lowerContent, "password") ||
			   strings.Contains(lowerContent, "secret") ||
			   strings.Contains(lowerContent, "key") ||
			   strings.Contains(lowerContent, "database") ||
			   strings.Contains(lowerContent, "api") ||
			   strings.Contains(contentType, "application/json") ||
			   strings.Contains(contentType, "text/plain")
			   
	case "backup":
		return strings.Contains(contentType, "application/zip") ||
			   strings.Contains(contentType, "application/gzip") ||
			   strings.Contains(contentType, "application/sql") ||
			   strings.Contains(lowerContent, "insert into") ||
			   strings.Contains(lowerContent, "create table")
			   
	case "debug":
		return strings.Contains(lowerContent, "php") ||
			   strings.Contains(lowerContent, "error") ||
			   strings.Contains(lowerContent, "debug") ||
			   strings.Contains(lowerContent, "exception") ||
			   strings.Contains(lowerContent, "phpinfo")
			   
	case "api":
		return strings.Contains(lowerContent, "swagger") ||
			   strings.Contains(lowerContent, "openapi") ||
			   strings.Contains(lowerContent, "paths") ||
			   strings.Contains(lowerContent, "definitions") ||
			   strings.Contains(contentType, "application/json")
			   
	case "database":
		return strings.Contains(contentType, "application/octet-stream") ||
			   strings.Contains(lowerContent, "sqlite") ||
			   len(content) > 100 // Database files are typically larger
			   
	case "app":
		return strings.Contains(lowerContent, "dependencies") ||
			   strings.Contains(lowerContent, "version") ||
			   strings.Contains(lowerContent, "require") ||
			   strings.Contains(contentType, "application/json")
	}

	return true // Default to true if we can't determine
}

func (p *FileExposurePlugin) generateEvidence(sensitivePath SensitivePath, content string) string {
	switch sensitivePath.Type {
	case "config":
		if strings.Contains(strings.ToLower(content), "password") {
			return "File contains password configurations"
		}
		if strings.Contains(strings.ToLower(content), "secret") {
			return "File contains secret keys or tokens"
		}
		if strings.Contains(strings.ToLower(content), "database") {
			return "File contains database configuration"
		}
		return "Configuration file is publicly accessible"
		
	case "vcs":
		return "Version control directory exposed, may contain source code and sensitive information"
		
	case "backup":
		return "Backup file is publicly accessible, may contain sensitive data"
		
	case "debug":
		if strings.Contains(strings.ToLower(content), "phpinfo") {
			return "PHP configuration information disclosed"
		}
		return "Debug file exposed, may reveal system information"
		
	case "api":
		return "API documentation exposed, may reveal internal endpoints and structure"
		
	case "database":
		return "Database file is publicly accessible"
		
	default:
		return fmt.Sprintf("Sensitive %s file is publicly accessible", sensitivePath.Type)
	}
}