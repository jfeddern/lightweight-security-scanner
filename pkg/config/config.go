// ABOUTME: Configuration management for the security scanner with plugin controls and customizable parameters.
// ABOUTME: Handles loading, parsing, and validation of YAML configuration files with defaults and overrides.

package config

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// ScannerConfig holds the complete configuration for the scanner
type ScannerConfig struct {
	Plugins PluginsConfig `yaml:"plugins"`
	Scanner ScanConfig    `yaml:"scanner"`
}

// ScanConfig holds general scanner configuration
type ScanConfig struct {
	Mode     string `yaml:"mode"`
	Timeout  int    `yaml:"timeout"`
	Threads  int    `yaml:"threads"`
	Wordlist string `yaml:"wordlist"`
	Verbose  bool   `yaml:"verbose"`
}

// PluginsConfig holds configuration for all plugins
type PluginsConfig struct {
	Headers      PluginConfig    `yaml:"headers"`
	TLS          PluginConfig    `yaml:"tls"`
	Cookies      PluginConfig    `yaml:"cookies"`
	Auth         AuthConfig      `yaml:"auth"`
	SQLi         InjectionConfig `yaml:"sqli"`
	XSS          InjectionConfig `yaml:"xss"`
	CmdInjection InjectionConfig `yaml:"cmdi"`
	Template     InjectionConfig `yaml:"template"`
	CORS         CORSConfig      `yaml:"cors"`
	FileExposure FileConfig      `yaml:"file_exposure"`
	OpenRedirect RedirectConfig  `yaml:"open_redirect"`
}

// PluginConfig holds basic plugin configuration
type PluginConfig struct {
	Enabled bool `yaml:"enabled"`
}

// AuthConfig holds authentication plugin specific configuration
type AuthConfig struct {
	Enabled    bool     `yaml:"enabled"`
	AdminPaths []string `yaml:"admin_paths"`
	AuthPaths  []string `yaml:"auth_paths"`
}

// InjectionConfig holds injection plugin specific configuration  
type InjectionConfig struct {
	Enabled         bool     `yaml:"enabled"`
	PayloadLimit    int      `yaml:"payload_limit"`
	CustomPayloads  []string `yaml:"custom_payloads"`
	SkipTimeBasedURL bool    `yaml:"skip_time_based_url"`
}

// CORSConfig holds CORS plugin specific configuration
type CORSConfig struct {
	Enabled     bool     `yaml:"enabled"`
	TestOrigins []string `yaml:"test_origins"`
}

// FileConfig holds file exposure plugin specific configuration
type FileConfig struct {
	Enabled         bool     `yaml:"enabled"`
	CustomPaths     []string `yaml:"custom_paths"`
	SkipLowSeverity bool     `yaml:"skip_low_severity"`
}

// RedirectConfig holds open redirect plugin specific configuration
type RedirectConfig struct {
	Enabled        bool     `yaml:"enabled"`
	TestDomains    []string `yaml:"test_domains"`
	PayloadLimit   int      `yaml:"payload_limit"`
	SkipJavaScript bool     `yaml:"skip_javascript"`
}

// LoadConfig loads configuration from a YAML file
func LoadConfig(configPath string) (*ScannerConfig, error) {
	// Start with default configuration
	config := GetDefaultConfig()

	if configPath != "" {
		// Check if config file exists
		if _, err := os.Stat(configPath); os.IsNotExist(err) {
			return nil, fmt.Errorf("config file not found: %s", configPath)
		}

		// Read config file
		file, err := os.Open(configPath)
		if err != nil {
			return nil, fmt.Errorf("failed to open config file: %v", err)
		}
		defer file.Close()

		data, err := io.ReadAll(file)
		if err != nil {
			return nil, fmt.Errorf("failed to read config file: %v", err)
		}

		// Parse YAML and merge with defaults
		err = yaml.Unmarshal(data, config)
		if err != nil {
			return nil, fmt.Errorf("failed to parse config file: %v", err)
		}
	}

	// Validate configuration
	err := config.Validate()
	if err != nil {
		return nil, fmt.Errorf("config validation failed: %v", err)
	}

	return config, nil
}

// GetDefaultConfig returns the default configuration with all plugins disabled
func GetDefaultConfig() *ScannerConfig {
	return &ScannerConfig{
		Scanner: ScanConfig{
			Mode:     "passive",
			Timeout:  30,
			Threads:  10,
			Wordlist: "",
			Verbose:  false,
		},
		Plugins: PluginsConfig{
			Headers: PluginConfig{
				Enabled: false,
			},
			TLS: PluginConfig{
				Enabled: false,
			},
			Cookies: PluginConfig{
				Enabled: false,
			},
			Auth: AuthConfig{
				Enabled: false,
				AdminPaths: []string{
					"/admin", "/administrator", "/admin.php", "/admin/login", "/admin/index.php",
					"/wp-admin", "/wp-login.php", "/phpmyadmin", "/adminer.php",
					"/manager", "/management", "/dashboard", "/control", "/cpanel",
					"/backend", "/backoffice", "/secure", "/private",
					"/login", "/signin", "/auth", "/authentication", "/logon",
					"/signup", "/register", "/registration", "/join",
					"/api/admin", "/api/auth", "/api/login", "/api/users",
					"/console", "/debug", "/dev", "/development", "/test",
				},
				AuthPaths: []string{
					"/login", "/signin", "/auth", "/authentication", "/logon",
					"/signup", "/register", "/registration", "/join",
					"/logout", "/signout", "/exit", "/disconnect",
					"/forgot", "/reset", "/recovery", "/password",
					"/profile", "/account", "/settings", "/preferences",
				},
			},
			SQLi: InjectionConfig{
				Enabled:          false,
				PayloadLimit:     10,
				CustomPayloads:   []string{},
				SkipTimeBasedURL: true,
			},
			XSS: InjectionConfig{
				Enabled:          false,
				PayloadLimit:     15,
				CustomPayloads:   []string{},
				SkipTimeBasedURL: false,
			},
			CmdInjection: InjectionConfig{
				Enabled:          false,
				PayloadLimit:     10,
				CustomPayloads:   []string{},
				SkipTimeBasedURL: true,
			},
			Template: InjectionConfig{
				Enabled:          false,
				PayloadLimit:     8,
				CustomPayloads:   []string{},
				SkipTimeBasedURL: true,
			},
			CORS: CORSConfig{
				Enabled: false,
				TestOrigins: []string{
					"https://evil.com",
					"http://evil.com", 
					"null",
					"https://localhost",
					"https://127.0.0.1",
					"file://",
				},
			},
			FileExposure: FileConfig{
				Enabled:         false,
				CustomPaths:     []string{},
				SkipLowSeverity: false,
			},
			OpenRedirect: RedirectConfig{
				Enabled: false,
				TestDomains: []string{
					"evil.com",
					"google.com",
					"127.0.0.1",
				},
				PayloadLimit:   10,
				SkipJavaScript: true,
			},
		},
	}
}

// Validate checks if the configuration is valid
func (c *ScannerConfig) Validate() error {
	// Validate scanner config
	if c.Scanner.Mode != "passive" && c.Scanner.Mode != "active" {
		return fmt.Errorf("invalid scanner mode: %s (must be 'passive' or 'active')", c.Scanner.Mode)
	}

	if c.Scanner.Timeout < 1 || c.Scanner.Timeout > 300 {
		return fmt.Errorf("invalid timeout: %d (must be between 1-300 seconds)", c.Scanner.Timeout)
	}

	if c.Scanner.Threads < 1 || c.Scanner.Threads > 100 {
		return fmt.Errorf("invalid threads: %d (must be between 1-100)", c.Scanner.Threads)
	}

	// Validate wordlist file if specified
	if c.Scanner.Wordlist != "" {
		if _, err := os.Stat(c.Scanner.Wordlist); os.IsNotExist(err) {
			return fmt.Errorf("wordlist file not found: %s", c.Scanner.Wordlist)
		}
	}

	// Validate plugin configs
	if c.Plugins.SQLi.PayloadLimit < 1 || c.Plugins.SQLi.PayloadLimit > 50 {
		return fmt.Errorf("invalid SQLi payload limit: %d (must be between 1-50)", c.Plugins.SQLi.PayloadLimit)
	}

	if c.Plugins.XSS.PayloadLimit < 1 || c.Plugins.XSS.PayloadLimit > 50 {
		return fmt.Errorf("invalid XSS payload limit: %d (must be between 1-50)", c.Plugins.XSS.PayloadLimit)
	}

	// Validate test domains for open redirect
	for _, domain := range c.Plugins.OpenRedirect.TestDomains {
		if domain == "" {
			return fmt.Errorf("empty test domain in open redirect configuration")
		}
	}

	return nil
}

// SaveConfig saves the configuration to a YAML file
func (c *ScannerConfig) SaveConfig(configPath string) error {
	// Create directory if it doesn't exist
	dir := filepath.Dir(configPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create config directory: %v", err)
	}

	// Marshal to YAML
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %v", err)
	}

	// Write to file
	err = os.WriteFile(configPath, data, 0644)
	if err != nil {
		return fmt.Errorf("failed to write config file: %v", err)
	}

	return nil
}

// GetEnabledPlugins returns a list of enabled plugin names
func (c *ScannerConfig) GetEnabledPlugins() []string {
	var enabled []string

	if c.Plugins.Headers.Enabled {
		enabled = append(enabled, "headers")
	}
	if c.Plugins.TLS.Enabled {
		enabled = append(enabled, "tls")
	}
	if c.Plugins.Cookies.Enabled {
		enabled = append(enabled, "cookies")
	}
	if c.Plugins.Auth.Enabled {
		enabled = append(enabled, "auth")
	}
	if c.Plugins.SQLi.Enabled {
		enabled = append(enabled, "sqli")
	}
	if c.Plugins.XSS.Enabled {
		enabled = append(enabled, "xss")
	}
	if c.Plugins.CmdInjection.Enabled {
		enabled = append(enabled, "cmdi")
	}
	if c.Plugins.Template.Enabled {
		enabled = append(enabled, "template")
	}
	if c.Plugins.CORS.Enabled {
		enabled = append(enabled, "cors")
	}
	if c.Plugins.FileExposure.Enabled {
		enabled = append(enabled, "file_exposure")
	}
	if c.Plugins.OpenRedirect.Enabled {
		enabled = append(enabled, "open_redirect")
	}

	return enabled
}

// MergeCommandLineOptions merges command line options with config file settings
func (c *ScannerConfig) MergeCommandLineOptions(mode, wordlist string, timeout, threads int, verbose bool) {
	// Command line options override config file settings
	if mode != "" {
		c.Scanner.Mode = mode
	}
	if wordlist != "" {
		c.Scanner.Wordlist = wordlist
	}
	if timeout > 0 {
		c.Scanner.Timeout = timeout
	}
	if threads > 0 {
		c.Scanner.Threads = threads
	}
	if verbose {
		c.Scanner.Verbose = verbose
	}
}