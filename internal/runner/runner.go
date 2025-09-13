// ABOUTME: Main orchestrator module that coordinates discovery, plugin execution, and result aggregation.
// ABOUTME: Manages concurrent execution of security checks and produces comprehensive scan results.

package runner

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"lightweight-security-scanner/internal/crawler"
	"lightweight-security-scanner/internal/plugins"
	"lightweight-security-scanner/pkg/config"
	"lightweight-security-scanner/pkg/models"
)

type Runner struct {
	config  *config.ScannerConfig
	plugins []plugins.Plugin
	client  *http.Client
}

func NewRunner(scannerConfig *config.ScannerConfig) *Runner {
	client := &http.Client{
		Timeout: time.Duration(scannerConfig.Scanner.Timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	// Initialize only enabled plugins
	var pluginsList []plugins.Plugin
	
	if scannerConfig.Plugins.Headers.Enabled {
		pluginsList = append(pluginsList, plugins.NewHeadersPlugin(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose))
	}
	
	if scannerConfig.Plugins.TLS.Enabled {
		pluginsList = append(pluginsList, plugins.NewTLSPlugin(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose))
	}
	
	if scannerConfig.Plugins.Cookies.Enabled {
		pluginsList = append(pluginsList, plugins.NewCookiesPlugin(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose))
	}
	
	if scannerConfig.Plugins.Auth.Enabled {
		pluginsList = append(pluginsList, plugins.NewAuthPluginWithConfig(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose, &scannerConfig.Plugins.Auth))
	}
	
	if scannerConfig.Plugins.SQLi.Enabled {
		pluginsList = append(pluginsList, plugins.NewSQLIPluginWithConfig(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose, &scannerConfig.Plugins.SQLi))
	}
	
	if scannerConfig.Plugins.XSS.Enabled {
		pluginsList = append(pluginsList, plugins.NewXSSPluginWithConfig(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose, &scannerConfig.Plugins.XSS))
	}
	
	if scannerConfig.Plugins.CmdInjection.Enabled {
		pluginsList = append(pluginsList, plugins.NewCmdInjectionPluginWithConfig(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose, &scannerConfig.Plugins.CmdInjection))
	}
	
	if scannerConfig.Plugins.Template.Enabled {
		pluginsList = append(pluginsList, plugins.NewTemplateInjectionPluginWithConfig(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose, &scannerConfig.Plugins.Template))
	}
	
	if scannerConfig.Plugins.CORS.Enabled {
		pluginsList = append(pluginsList, plugins.NewCORSPluginWithConfig(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose, &scannerConfig.Plugins.CORS))
	}
	
	if scannerConfig.Plugins.FileExposure.Enabled {
		pluginsList = append(pluginsList, plugins.NewFileExposurePluginWithConfig(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose, &scannerConfig.Plugins.FileExposure))
	}
	
	if scannerConfig.Plugins.OpenRedirect.Enabled {
		pluginsList = append(pluginsList, plugins.NewOpenRedirectPluginWithConfig(scannerConfig.Scanner.Timeout, scannerConfig.Scanner.Verbose, &scannerConfig.Plugins.OpenRedirect))
	}

	return &Runner{
		config:  scannerConfig,
		plugins: pluginsList,
		client:  client,
	}
}

func (r *Runner) Run(target string) (*models.ScanResult, error) {
	startTime := time.Now()

	if r.config.Scanner.Verbose {
		fmt.Printf("Starting security scan of %s\n", target)
		fmt.Printf("Mode: %s, Timeout: %ds, Threads: %d\n", r.config.Scanner.Mode, r.config.Scanner.Timeout, r.config.Scanner.Threads)
	}

	// Step 1: Discovery phase
	crawler, err := crawler.NewCrawler(target, r.config.Scanner.Timeout, r.config.Scanner.Verbose)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize crawler: %v", err)
	}

	endpoints, err := crawler.Discover(r.config.Scanner.Wordlist)
	if err != nil {
		return nil, fmt.Errorf("discovery failed: %v", err)
	}

	if r.config.Scanner.Verbose {
		fmt.Printf("Discovery completed. Found %d endpoints.\n", len(endpoints))
	}

	if len(endpoints) == 0 {
		if r.config.Scanner.Verbose {
			fmt.Printf("No endpoints found to scan.\n")
		}
		// Still create a basic endpoint for the target URL for header/TLS checks
		endpoints = append(endpoints, models.Endpoint{
			URL:    target,
			Method: "GET",
		})
	}

	// Step 2: Run security plugins
	allFindings := r.runPlugins(endpoints)

	endTime := time.Now()
	duration := endTime.Sub(startTime)

	// Step 3: Aggregate results
	summary := r.calculateSummary(allFindings)

	// Convert config for result
	legacyConfig := models.Config{
		Mode:     r.config.Scanner.Mode,
		Wordlist: r.config.Scanner.Wordlist,
		Timeout:  r.config.Scanner.Timeout,
		Threads:  r.config.Scanner.Threads,
	}

	result := &models.ScanResult{
		Target:     target,
		StartTime:  startTime,
		EndTime:    endTime,
		Duration:   duration.String(),
		Findings:   allFindings,
		Summary:    summary,
		ScanConfig: legacyConfig,
	}

	if r.config.Scanner.Verbose {
		fmt.Printf("Scan completed in %s. Total findings: %d\n", duration.String(), len(allFindings))
	}

	return result, nil
}

func (r *Runner) runPlugins(endpoints []models.Endpoint) []models.Finding {
	var allFindings []models.Finding
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Channel to limit concurrent plugin execution
	sem := make(chan struct{}, r.config.Scanner.Threads)

	for _, plugin := range r.plugins {
		// Skip plugins that are not enabled for current mode
		if !plugin.IsEnabled(r.config.Scanner.Mode) {
			if r.config.Scanner.Verbose {
				fmt.Printf("Skipping plugin %s (not enabled for mode: %s)\n", plugin.Name(), r.config.Scanner.Mode)
			}
			continue
		}

		wg.Add(1)
		go func(p plugins.Plugin) {
			defer wg.Done()
			
			sem <- struct{}{} // Acquire semaphore
			defer func() { <-sem }() // Release semaphore

			if r.config.Scanner.Verbose {
				fmt.Printf("Running plugin: %s\n", p.Name())
			}

			startTime := time.Now()
			findings, err := p.Run(endpoints, r.client)
			duration := time.Since(startTime)

			if err != nil {
				if r.config.Scanner.Verbose {
					fmt.Printf("Plugin %s failed: %v\n", p.Name(), err)
				}
				return
			}

			if r.config.Scanner.Verbose {
				fmt.Printf("Plugin %s completed in %v. Found %d issues.\n", 
					p.Name(), duration, len(findings))
			}

			// Thread-safe append to findings
			mu.Lock()
			allFindings = append(allFindings, findings...)
			mu.Unlock()

		}(plugin)
	}

	wg.Wait()
	return allFindings
}

func (r *Runner) calculateSummary(findings []models.Finding) models.Summary {
	summary := models.Summary{}

	for _, finding := range findings {
		summary.TotalFindings++
		
		switch finding.Severity {
		case models.SeverityCritical:
			summary.CriticalFindings++
		case models.SeverityHigh:
			summary.HighFindings++
		case models.SeverityMedium:
			summary.MediumFindings++
		case models.SeverityLow:
			summary.LowFindings++
		case models.SeverityInfo:
			summary.InfoFindings++
		}
	}

	return summary
}

func (r *Runner) ListPlugins() []string {
	var pluginInfo []string
	
	for _, plugin := range r.plugins {
		status := "enabled"
		if !plugin.IsEnabled(r.config.Scanner.Mode) {
			status = "disabled"
		}
		
		pluginInfo = append(pluginInfo, fmt.Sprintf("%s: %s (%s)", 
			plugin.Name(), plugin.Description(), status))
	}
	
	return pluginInfo
}