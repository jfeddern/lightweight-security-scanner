// ABOUTME: Defines the plugin interface and common utilities for security checks.
// ABOUTME: Provides the Plugin interface that all security check modules must implement.

package plugins

import (
	"net/http"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type Plugin interface {
	// Name returns the plugin name
	Name() string
	
	// Description returns a brief description of what this plugin checks
	Description() string
	
	// Run executes the plugin against the provided endpoints
	Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error)
	
	// IsEnabled returns whether this plugin should be run
	IsEnabled(mode string) bool
}

type BasePlugin struct {
	PluginName        string
	PluginDescription string
	UserAgent         string
	Timeout           time.Duration
	Verbose           bool
}

func (bp *BasePlugin) Name() string {
	return bp.PluginName
}

func (bp *BasePlugin) Description() string {
	return bp.PluginDescription
}

func NewBasePlugin(name, description string, timeout time.Duration, verbose bool) BasePlugin {
	return BasePlugin{
		PluginName:        name,
		PluginDescription: description,
		UserAgent:         "SecurityScanner/1.0",
		Timeout:           timeout,
		Verbose:           verbose,
	}
}

func CreateFinding(id, title string, severity models.Severity, endpoint, evidence, payload string) models.Finding {
	return models.Finding{
		ID:        id,
		Title:     title,
		Severity:  severity,
		Endpoint:  endpoint,
		Evidence:  evidence,
		Payload:   payload,
		Timestamp: time.Now(),
		Metadata:  make(map[string]string),
	}
}

func MakeRequest(client *http.Client, method, url, userAgent string, payload string) (*http.Response, error) {
	var req *http.Request
	var err error
	
	if payload != "" {
		req, err = http.NewRequest(method, url, strings.NewReader(payload))
	} else {
		req, err = http.NewRequest(method, url, nil)
	}
	
	if err != nil {
		return nil, err
	}
	
	req.Header.Set("User-Agent", userAgent)
	
	return client.Do(req)
}