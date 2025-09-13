// ABOUTME: Main entrypoint for the security scanner CLI application.
// ABOUTME: Handles command-line argument parsing and initiates scanning operations.

package main

import (
	"fmt"
	"log"
	"os"

	"github.com/spf13/cobra"
	"lightweight-security-scanner/internal/reporter"
	"lightweight-security-scanner/internal/runner"
	"lightweight-security-scanner/pkg/config"
)

var (
	configFile string
	mode       string
	jsonOutput bool
	wordlist   string
	timeout    int
	threads    int
	verbose    bool
)

var rootCmd = &cobra.Command{
	Use:   "scanner [target]",
	Short: "Lightweight security scanner for common vulnerabilities",
	Long: `A lightweight security scanner that detects common misconfigurations 
and vulnerabilities (OWASP Top 10) in web applications.

Examples:
  scanner https://example.com
  scanner https://example.com --mode active
  scanner https://example.com --json-output
  scanner https://example.com --wordlist /path/to/wordlist.txt`,
	Args: cobra.ExactArgs(1),
	Run:  runScan,
}

func init() {
	rootCmd.Flags().StringVarP(&configFile, "config", "c", "", "Path to configuration file (default: config.yaml)")
	rootCmd.Flags().StringVarP(&mode, "mode", "m", "", "Scan mode: passive or active (overrides config)")
	rootCmd.Flags().BoolVarP(&jsonOutput, "json-output", "j", false, "Output results in JSON format")
	rootCmd.Flags().StringVarP(&wordlist, "wordlist", "w", "", "Path to wordlist for directory brute-forcing (overrides config)")
	rootCmd.Flags().IntVarP(&timeout, "timeout", "t", 0, "Request timeout in seconds (overrides config)")
	rootCmd.Flags().IntVar(&threads, "threads", 0, "Number of concurrent threads (overrides config)")
	rootCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output (overrides config)")
}

func runScan(cmd *cobra.Command, args []string) {
	target := args[0]
	
	// Load configuration
	var configPath string
	if configFile != "" {
		configPath = configFile
	} else if _, err := os.Stat("config.yaml"); err == nil {
		configPath = "config.yaml"
	}
	
	scannerConfig, err := config.LoadConfig(configPath)
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Merge command line options with config
	scannerConfig.MergeCommandLineOptions(mode, wordlist, timeout, threads, verbose)

	if scannerConfig.Scanner.Verbose {
		fmt.Printf("Starting scan of %s\n", target)
		fmt.Printf("Mode: %s, Threads: %d, Timeout: %ds\n", 
			scannerConfig.Scanner.Mode, 
			scannerConfig.Scanner.Threads, 
			scannerConfig.Scanner.Timeout)
		
		enabledPlugins := scannerConfig.GetEnabledPlugins()
		if len(enabledPlugins) == 0 {
			fmt.Printf("WARNING: No plugins are enabled! Enable plugins in config file or use default settings.\n")
		} else {
			fmt.Printf("Enabled plugins: %v\n", enabledPlugins)
		}
	}

	scanRunner := runner.NewRunner(scannerConfig)
	result, err := scanRunner.Run(target)
	if err != nil {
		log.Fatalf("Scan failed: %v", err)
	}

	// Generate output using reporter
	rep := reporter.NewReporter(scannerConfig.Scanner.Verbose)
	
	if jsonOutput {
		output, err := rep.GenerateJSONReport(result)
		if err != nil {
			log.Fatalf("Failed to generate JSON report: %v", err)
		}
		fmt.Println(output)
	} else {
		output := rep.GenerateConsoleReport(result)
		fmt.Print(output)
	}

	// Exit with non-zero code if critical or high severity issues found
	if result.Summary.CriticalFindings > 0 || result.Summary.HighFindings > 0 {
		os.Exit(1)
	}
}


func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}