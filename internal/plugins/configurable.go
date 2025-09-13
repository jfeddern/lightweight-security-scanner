// ABOUTME: Configuration-aware plugin constructors for all security plugins.
// ABOUTME: Provides wrapper constructors that accept configuration parameters for customization.

package plugins

import (
	"lightweight-security-scanner/pkg/config"
)

// Configuration-aware constructors for plugins that don't need custom logic yet
// These can be enhanced later with specific configuration handling

func NewSQLIPluginWithConfig(timeout int, verbose bool, cfg *config.InjectionConfig) *SQLIPlugin {
	plugin := NewSQLIPlugin(timeout, verbose)
	// TODO: Apply configuration customizations (payload limits, custom payloads)
	return plugin
}

func NewXSSPluginWithConfig(timeout int, verbose bool, cfg *config.InjectionConfig) *XSSPlugin {
	plugin := NewXSSPlugin(timeout, verbose)
	// TODO: Apply configuration customizations (payload limits, custom payloads)
	return plugin
}

func NewCmdInjectionPluginWithConfig(timeout int, verbose bool, cfg *config.InjectionConfig) *CmdInjectionPlugin {
	plugin := NewCmdInjectionPlugin(timeout, verbose)
	// TODO: Apply configuration customizations (payload limits, custom payloads)
	return plugin
}

func NewTemplateInjectionPluginWithConfig(timeout int, verbose bool, cfg *config.InjectionConfig) *TemplateInjectionPlugin {
	plugin := NewTemplateInjectionPlugin(timeout, verbose)
	// TODO: Apply configuration customizations (payload limits, custom payloads)
	return plugin
}

func NewCORSPluginWithConfig(timeout int, verbose bool, cfg *config.CORSConfig) *CORSPlugin {
	plugin := NewCORSPlugin(timeout, verbose)
	// TODO: Apply configuration customizations (test origins)
	return plugin
}

func NewFileExposurePluginWithConfig(timeout int, verbose bool, cfg *config.FileConfig) *FileExposurePlugin {
	plugin := NewFileExposurePlugin(timeout, verbose)
	// TODO: Apply configuration customizations (custom paths, severity filtering)
	return plugin
}

func NewOpenRedirectPluginWithConfig(timeout int, verbose bool, cfg *config.RedirectConfig) *OpenRedirectPlugin {
	plugin := NewOpenRedirectPlugin(timeout, verbose)
	// TODO: Apply configuration customizations (test domains, payload limits)
	return plugin
}