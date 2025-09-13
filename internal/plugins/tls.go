// ABOUTME: TLS/SSL security plugin that checks certificate validity, configuration, and vulnerabilities.
// ABOUTME: Validates certificate expiration, weak ciphers, protocol versions, and SSL/TLS best practices.

package plugins

import (
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"lightweight-security-scanner/pkg/models"
)

type TLSPlugin struct {
	BasePlugin
}

func NewTLSPlugin(timeout int, verbose bool) *TLSPlugin {
	return &TLSPlugin{
		BasePlugin: NewBasePlugin(
			"tls",
			"Checks TLS/SSL configuration and certificate security",
			time.Duration(timeout)*time.Second,
			verbose,
		),
	}
}

func (p *TLSPlugin) IsEnabled(mode string) bool {
	return true // Always enabled for both passive and active modes
}

func (p *TLSPlugin) Run(endpoints []models.Endpoint, client *http.Client) ([]models.Finding, error) {
	var findings []models.Finding
	tested := make(map[string]bool)

	if p.Verbose {
		fmt.Printf("Running TLS/SSL security checks...\n")
	}

	for _, endpoint := range endpoints {
		parsedURL, err := url.Parse(endpoint.URL)
		if err != nil {
			continue
		}

		// Only test HTTPS endpoints
		if parsedURL.Scheme != "https" {
			continue
		}

		host := parsedURL.Host
		if !strings.Contains(host, ":") {
			host += ":443"
		}

		// Only test unique hosts (avoid duplicates)
		if tested[host] {
			continue
		}
		tested[host] = true

		tlsFindings := p.checkTLSConfig(host, endpoint.URL)
		findings = append(findings, tlsFindings...)
	}

	if p.Verbose {
		fmt.Printf("TLS check completed. Found %d issues.\n", len(findings))
	}

	return findings, nil
}

func (p *TLSPlugin) checkTLSConfig(host, url string) []models.Finding {
	var findings []models.Finding

	// Test different TLS configurations
	findings = append(findings, p.checkCertificateValidity(host, url)...)
	findings = append(findings, p.checkProtocolVersions(host, url)...)
	findings = append(findings, p.checkWeakCiphers(host, url)...)

	return findings
}

func (p *TLSPlugin) checkCertificateValidity(host, url string) []models.Finding {
	var findings []models.Finding

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: p.Timeout}, "tcp", host, &tls.Config{})
	if err != nil {
		if strings.Contains(err.Error(), "certificate verify failed") ||
		   strings.Contains(err.Error(), "x509") {
			findings = append(findings, CreateFinding(
				"TLS001",
				"Invalid SSL Certificate",
				models.SeverityHigh,
				url,
				fmt.Sprintf("SSL certificate validation failed: %v", err),
				"",
			))
		}
		return findings
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return findings
	}

	cert := state.PeerCertificates[0]

	// Check certificate expiration
	now := time.Now()
	if cert.NotAfter.Before(now) {
		findings = append(findings, CreateFinding(
			"TLS002",
			"Expired SSL Certificate",
			models.SeverityCritical,
			url,
			fmt.Sprintf("Certificate expired on %s", cert.NotAfter.Format("2006-01-02")),
			"",
		))
	} else if cert.NotAfter.Before(now.Add(30 * 24 * time.Hour)) {
		findings = append(findings, CreateFinding(
			"TLS003",
			"SSL Certificate Expiring Soon",
			models.SeverityMedium,
			url,
			fmt.Sprintf("Certificate expires on %s (within 30 days)", cert.NotAfter.Format("2006-01-02")),
			"",
		))
	}

	// Check if certificate is not yet valid
	if cert.NotBefore.After(now) {
		findings = append(findings, CreateFinding(
			"TLS004",
			"SSL Certificate Not Yet Valid",
			models.SeverityHigh,
			url,
			fmt.Sprintf("Certificate not valid until %s", cert.NotBefore.Format("2006-01-02")),
			"",
		))
	}

	// Check for self-signed certificates
	if cert.Issuer.String() == cert.Subject.String() {
		findings = append(findings, CreateFinding(
			"TLS005",
			"Self-Signed SSL Certificate",
			models.SeverityHigh,
			url,
			"Certificate is self-signed",
			"",
		))
	}

	// Check key size for RSA certificates
	if cert.PublicKeyAlgorithm.String() == "RSA" {
		if rsaKey, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			keySize := rsaKey.Size() * 8
			if keySize < 2048 {
				findings = append(findings, CreateFinding(
					"TLS006",
					"Weak SSL Certificate Key Size",
					models.SeverityHigh,
					url,
					fmt.Sprintf("RSA key size is %d bits (should be at least 2048)", keySize),
					"",
				))
			}
		}
	}

	// Check signature algorithm
	weakAlgorithms := []string{"SHA1", "MD5", "MD2"}
	sigAlg := cert.SignatureAlgorithm.String()
	for _, weak := range weakAlgorithms {
		if strings.Contains(strings.ToUpper(sigAlg), weak) {
			findings = append(findings, CreateFinding(
				"TLS007",
				"Weak Certificate Signature Algorithm",
				models.SeverityHigh,
				url,
				fmt.Sprintf("Certificate uses weak signature algorithm: %s", sigAlg),
				"",
			))
			break
		}
	}

	return findings
}

func (p *TLSPlugin) checkProtocolVersions(host, url string) []models.Finding {
	var findings []models.Finding

	// Test for weak TLS/SSL versions
	weakVersions := map[uint16]string{
		tls.VersionSSL30: "SSL 3.0",
		tls.VersionTLS10: "TLS 1.0",
		tls.VersionTLS11: "TLS 1.1",
	}

	for version, versionName := range weakVersions {
		config := &tls.Config{
			MinVersion: version,
			MaxVersion: version,
		}

		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: p.Timeout}, "tcp", host, config)
		if err == nil {
			conn.Close()
			
			severity := models.SeverityHigh
			if version == tls.VersionSSL30 {
				severity = models.SeverityCritical
			}
			
			findings = append(findings, CreateFinding(
				"TLS008",
				fmt.Sprintf("Weak TLS Protocol Supported: %s", versionName),
				severity,
				url,
				fmt.Sprintf("Server supports weak protocol version: %s", versionName),
				"",
			))
		}
	}

	return findings
}

func (p *TLSPlugin) checkWeakCiphers(host, url string) []models.Finding {
	var findings []models.Finding

	// Test for weak cipher suites
	weakCiphers := []uint16{
		tls.TLS_RSA_WITH_RC4_128_SHA,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	}

	config := &tls.Config{
		CipherSuites: weakCiphers,
	}

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: p.Timeout}, "tcp", host, config)
	if err == nil {
		state := conn.ConnectionState()
		conn.Close()

		cipherName := getCipherName(state.CipherSuite)
		
		findings = append(findings, CreateFinding(
			"TLS009",
			"Weak Cipher Suite Supported",
			models.SeverityMedium,
			url,
			fmt.Sprintf("Server supports weak cipher: %s", cipherName),
			"",
		))
	}

	return findings
}

func getCipherName(cipherSuite uint16) string {
	cipherNames := map[uint16]string{
		tls.TLS_RSA_WITH_RC4_128_SHA:              "TLS_RSA_WITH_RC4_128_SHA",
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:         "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	}

	if name, exists := cipherNames[cipherSuite]; exists {
		return name
	}
	return fmt.Sprintf("Unknown cipher suite: %d", cipherSuite)
}