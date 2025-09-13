// ABOUTME: Report generation module for console and JSON output formatting.
// ABOUTME: Handles formatted output of scan results with severity-based organization and color coding.

package reporter

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type Reporter struct {
	verbose bool
}

func NewReporter(verbose bool) *Reporter {
	return &Reporter{
		verbose: verbose,
	}
}

func (r *Reporter) GenerateJSONReport(result *models.ScanResult) (string, error) {
	// Sort findings by severity for consistent output
	sortedFindings := r.sortFindingsBySeverity(result.Findings)
	result.Findings = sortedFindings

	output, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal JSON: %v", err)
	}

	return string(output), nil
}

func (r *Reporter) GenerateConsoleReport(result *models.ScanResult) string {
	var output strings.Builder

	// Header
	output.WriteString("\n=== Security Scan Results ===\n")
	output.WriteString(fmt.Sprintf("Target: %s\n", result.Target))
	output.WriteString(fmt.Sprintf("Start Time: %s\n", result.StartTime.Format(time.RFC3339)))
	output.WriteString(fmt.Sprintf("Duration: %s\n", result.Duration))
	output.WriteString(fmt.Sprintf("Total Findings: %d\n\n", result.Summary.TotalFindings))

	// Summary section
	r.writeSummary(&output, result.Summary)

	// No findings case
	if len(result.Findings) == 0 {
		output.WriteString("✅ No vulnerabilities detected!\n")
		return output.String()
	}

	// Findings by severity
	r.writeFindings(&output, result.Findings)

	// Footer with recommendations
	r.writeRecommendations(&output, result.Summary)

	return output.String()
}

func (r *Reporter) writeSummary(output *strings.Builder, summary models.Summary) {
	output.WriteString("=== Summary ===\n")
	
	if summary.CriticalFindings > 0 {
		output.WriteString(fmt.Sprintf("🔴 Critical: %d\n", summary.CriticalFindings))
	}
	if summary.HighFindings > 0 {
		output.WriteString(fmt.Sprintf("🟠 High:     %d\n", summary.HighFindings))
	}
	if summary.MediumFindings > 0 {
		output.WriteString(fmt.Sprintf("🟡 Medium:   %d\n", summary.MediumFindings))
	}
	if summary.LowFindings > 0 {
		output.WriteString(fmt.Sprintf("🟢 Low:      %d\n", summary.LowFindings))
	}
	if summary.InfoFindings > 0 {
		output.WriteString(fmt.Sprintf("🔵 Info:     %d\n", summary.InfoFindings))
	}
	
	output.WriteString("\n")
}

func (r *Reporter) writeFindings(output *strings.Builder, findings []models.Finding) {
	// Sort findings by severity
	sortedFindings := r.sortFindingsBySeverity(findings)

	// Group findings by severity
	severityGroups := r.groupFindingsBySeverity(sortedFindings)

	// Display each severity group
	severityOrder := []models.Severity{
		models.SeverityCritical,
		models.SeverityHigh,
		models.SeverityMedium,
		models.SeverityLow,
		models.SeverityInfo,
	}

	for _, severity := range severityOrder {
		groupFindings, exists := severityGroups[severity]
		if !exists || len(groupFindings) == 0 {
			continue
		}

		icon := r.getSeverityIcon(severity)
		output.WriteString(fmt.Sprintf("=== %s (%d findings) ===\n", icon, len(groupFindings)))
		
		for i, finding := range groupFindings {
			r.writeFinding(output, finding, i+1)
		}
		
		output.WriteString("\n")
	}
}

func (r *Reporter) writeFinding(output *strings.Builder, finding models.Finding, index int) {
	output.WriteString(fmt.Sprintf("%d. [%s] %s\n", index, finding.ID, finding.Title))
	output.WriteString(fmt.Sprintf("   Endpoint: %s\n", finding.Endpoint))
	
	if finding.Evidence != "" {
		// Truncate long evidence for readability
		evidence := finding.Evidence
		if len(evidence) > 150 {
			evidence = evidence[:150] + "..."
		}
		output.WriteString(fmt.Sprintf("   Evidence: %s\n", evidence))
	}
	
	if finding.Payload != "" {
		// Truncate long payloads for readability
		payload := finding.Payload
		if len(payload) > 100 {
			payload = payload[:100] + "..."
		}
		output.WriteString(fmt.Sprintf("   Payload:  %s\n", payload))
	}
	
	if r.verbose && len(finding.Metadata) > 0 {
		output.WriteString("   Metadata:\n")
		for key, value := range finding.Metadata {
			output.WriteString(fmt.Sprintf("     %s: %s\n", key, value))
		}
	}
	
	output.WriteString(fmt.Sprintf("   Time:     %s\n", finding.Timestamp.Format("15:04:05")))
	output.WriteString("\n")
}

func (r *Reporter) writeRecommendations(output *strings.Builder, summary models.Summary) {
	if summary.TotalFindings == 0 {
		return
	}

	output.WriteString("=== Recommendations ===\n")

	if summary.CriticalFindings > 0 {
		output.WriteString("🔴 CRITICAL issues found! Address immediately:\n")
		output.WriteString("   - These vulnerabilities pose severe security risks\n")
		output.WriteString("   - May allow complete system compromise\n")
		output.WriteString("   - Prioritize fixes for critical findings\n\n")
	}

	if summary.HighFindings > 0 {
		output.WriteString("🟠 HIGH severity issues require urgent attention:\n")
		output.WriteString("   - Could lead to significant security breaches\n")
		output.WriteString("   - Address within 24-48 hours\n\n")
	}

	if summary.MediumFindings > 0 {
		output.WriteString("🟡 MEDIUM severity issues should be addressed:\n")
		output.WriteString("   - May create security weaknesses\n")
		output.WriteString("   - Plan fixes within 1-2 weeks\n\n")
	}

	if summary.LowFindings > 0 {
		output.WriteString("🟢 LOW severity issues are recommended fixes:\n")
		output.WriteString("   - Improve overall security posture\n")
		output.WriteString("   - Address during regular maintenance\n\n")
	}

	output.WriteString("General recommendations:\n")
	output.WriteString("- Review and implement security headers\n")
	output.WriteString("- Keep SSL/TLS configuration up to date\n")
	output.WriteString("- Validate and sanitize all user inputs\n")
	output.WriteString("- Regular security assessments\n")
}

func (r *Reporter) sortFindingsBySeverity(findings []models.Finding) []models.Finding {
	sorted := make([]models.Finding, len(findings))
	copy(sorted, findings)

	severityWeight := map[models.Severity]int{
		models.SeverityCritical: 5,
		models.SeverityHigh:     4,
		models.SeverityMedium:   3,
		models.SeverityLow:      2,
		models.SeverityInfo:     1,
	}

	sort.Slice(sorted, func(i, j int) bool {
		weightI := severityWeight[sorted[i].Severity]
		weightJ := severityWeight[sorted[j].Severity]
		
		if weightI == weightJ {
			// If same severity, sort by timestamp (newest first)
			return sorted[i].Timestamp.After(sorted[j].Timestamp)
		}
		
		return weightI > weightJ
	})

	return sorted
}

func (r *Reporter) groupFindingsBySeverity(findings []models.Finding) map[models.Severity][]models.Finding {
	groups := make(map[models.Severity][]models.Finding)

	for _, finding := range findings {
		groups[finding.Severity] = append(groups[finding.Severity], finding)
	}

	return groups
}

func (r *Reporter) getSeverityIcon(severity models.Severity) string {
	switch severity {
	case models.SeverityCritical:
		return "🔴 CRITICAL"
	case models.SeverityHigh:
		return "🟠 HIGH"
	case models.SeverityMedium:
		return "🟡 MEDIUM"
	case models.SeverityLow:
		return "🟢 LOW"
	case models.SeverityInfo:
		return "🔵 INFO"
	default:
		return strings.ToUpper(string(severity))
	}
}

func (r *Reporter) GenerateCompactSummary(result *models.ScanResult) string {
	if result.Summary.TotalFindings == 0 {
		return fmt.Sprintf("✅ %s - No vulnerabilities found", result.Target)
	}

	return fmt.Sprintf("🔍 %s - %d issues found: %d Critical, %d High, %d Medium, %d Low, %d Info",
		result.Target,
		result.Summary.TotalFindings,
		result.Summary.CriticalFindings,
		result.Summary.HighFindings,
		result.Summary.MediumFindings,
		result.Summary.LowFindings,
		result.Summary.InfoFindings,
	)
}