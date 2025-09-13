# Lightweight Security Scanner

A modular Go-based CLI security scanner that detects common misconfigurations and vulnerabilities (OWASP Top 10). Designed for ad-hoc scanning of web applications with easy containerization for Kubernetes deployments.

## Features

### 🔍 Security Checks

#### 🔒 Basic Security Hygiene
- **Security Headers**: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, X-XSS-Protection
- **TLS/SSL Configuration**: Certificate validation, protocol versions, weak ciphers, expired certificates
- **Cookie Security**: Secure, HttpOnly, SameSite flags validation, authentication cookie analysis

#### 🧑‍💻 Authentication & Session Management
- **Exposed Admin/Auth Endpoints**: `/admin`, `/login`, `/phpmyadmin`, etc.
- **JWT Security**: Weak algorithms (`alg=none`), symmetric secrets, long-lived tokens
- **Session Management**: Session fixation, authentication bypass attempts
- **Authentication Bypass**: Header-based bypasses, HTTP method tampering

#### 💉 Injection & Input Validation
- **SQL Injection**: Error-based, boolean-based, time-based detection across multiple databases
- **Cross-Site Scripting (XSS)**: Reflected, attribute-based, filter bypass, context breaking
- **Command Injection**: OS command injection for both Unix and Windows systems
- **Template Injection (SSTI)**: Server-side template injection for Jinja2, Twig, FreeMarker, ERB, Smarty

#### 🌍 Configuration & Infrastructure
- **CORS Misconfigurations**: Wildcard origins, credential exposure, null origin acceptance
- **File/Directory Exposure**: `.git/`, `.env`, backup files, config files, debug endpoints
- **Open Redirects**: Unvalidated redirects, encoding bypasses, protocol-relative URLs

#### 📊 Detection Coverage
- **60+ security checks** across **11 specialized plugins**
- **OWASP Top 10 coverage**: A01-A10 including injection, broken auth, security misconfigurations
- **200+ payload variants** for comprehensive testing
- **Multi-platform support**: Unix, Windows, and web-specific vulnerabilities

### 🚀 Capabilities
- **Discovery**: Crawls links, analyzes forms, checks robots.txt
- **Wordlist Support**: Directory brute-forcing with custom wordlists
- **Concurrent Scanning**: Multi-threaded execution for fast results
- **Multiple Output Formats**: Human-readable console output and structured JSON
- **Container Ready**: Dockerfile included for Kubernetes deployments

## Installation

### From Source
```bash
git clone <repository-url>
cd lightweight-security-scanner
go build -o scanner ./cmd/scanner
```

### Using Docker
```bash
docker build -t security-scanner .
```

## Usage

### Basic Scanning
```bash
# Passive scan (headers, TLS only)
./scanner https://example.com

# Active scan (includes XSS, SQLi tests)
./scanner https://example.com --mode active

# JSON output
./scanner https://example.com --json-output

# Verbose output
./scanner https://example.com --verbose
```

### Advanced Options
```bash
# Custom wordlist for directory discovery
./scanner https://example.com --mode active --wordlist /path/to/wordlist.txt

# Custom timeout and thread count
./scanner https://example.com --timeout 60 --threads 20
```

### Docker Usage
```bash
# Basic scan
docker run security-scanner https://example.com

# Active scan with JSON output
docker run security-scanner https://example.com --mode active --json-output

# Mount custom wordlist
docker run -v /path/to/wordlist.txt:/app/wordlist.txt \
    security-scanner https://example.com --wordlist /app/wordlist.txt
```

## Configuration

### Command Line Options
- `--mode, -m`: Scan mode (`passive` or `active`) - Default: `passive`
- `--json-output, -j`: Output results in JSON format
- `--wordlist, -w`: Path to wordlist for directory brute-forcing
- `--timeout, -t`: Request timeout in seconds - Default: `30`
- `--threads`: Number of concurrent threads - Default: `10`
- `--verbose, -v`: Enable verbose output

### Scan Modes
- **Passive Mode**: Non-intrusive checks (headers, TLS configuration)
- **Active Mode**: Includes testing with payloads (XSS, SQLi)

## Output Formats

### Console Output
```
=== Security Scan Results ===
Target: https://example.com
Duration: 2.5s
Total Findings: 3

=== 🟠 HIGH (2 findings) ===
1. [HDR001] Missing HSTS Header
   Endpoint: https://example.com
   Evidence: The Strict-Transport-Security header is not set
   Time: 14:30:15

2. [TLS001] Invalid SSL Certificate
   Endpoint: https://example.com
   Evidence: SSL certificate validation failed
   Time: 14:30:16

=== 🟡 MEDIUM (1 findings) ===
1. [HDR005] Missing Content Security Policy
   Endpoint: https://example.com
   Evidence: The Content-Security-Policy header is not set
   Time: 14:30:15
```

### JSON Output
```json
{
  "target": "https://example.com",
  "start_time": "2023-12-07T14:30:13Z",
  "end_time": "2023-12-07T14:30:16Z",
  "duration": "2.5s",
  "findings": [
    {
      "id": "HDR001",
      "title": "Missing HSTS Header",
      "severity": "high",
      "endpoint": "https://example.com",
      "evidence": "The Strict-Transport-Security header is not set",
      "timestamp": "2023-12-07T14:30:15Z"
    }
  ],
  "summary": {
    "total_findings": 3,
    "critical_findings": 0,
    "high_findings": 2,
    "medium_findings": 1,
    "low_findings": 0,
    "info_findings": 0
  }
}
```

## Kubernetes Deployment

### Job Example
```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: security-scan
spec:
  template:
    spec:
      containers:
      - name: scanner
        image: security-scanner:latest
        args: ["https://your-app.example.com", "--mode", "active", "--json-output"]
      restartPolicy: Never
  backoffLimit: 1
```

### CronJob Example
```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: security-scan-cronjob
spec:
  schedule: "0 2 * * *"  # Daily at 2 AM
  jobTemplate:
    spec:
      template:
        spec:
          containers:
          - name: scanner
            image: security-scanner:latest
            args: ["https://your-app.example.com", "--mode", "active", "--json-output"]
          restartPolicy: Never
```

## Exit Codes

- `0`: Scan completed successfully with no critical or high severity findings
- `1`: Critical or high severity vulnerabilities found, or scan failed

## Development

### Running Tests
```bash
go test ./...
```

### Building
```bash
go build -o scanner ./cmd/scanner
```

### Project Structure
```
scanner/
├── cmd/
│   └── scanner/           # CLI entrypoint
├── internal/
│   ├── crawler/           # Discovery logic
│   ├── plugins/           # Security check plugins
│   │   ├── headers.go     # Security headers
│   │   ├── tls.go         # TLS/SSL checks
│   │   ├── xss.go         # XSS detection
│   │   └── sqli.go        # SQL injection
│   ├── runner/            # Orchestration
│   └── reporter/          # Output formatting
├── pkg/
│   └── models/            # Data structures
└── Dockerfile
```

## Limitations

This tool is designed for:
- Development and staging environments
- Quick security assessments
- CI/CD pipeline integration
- Basic vulnerability detection

**Not intended as a replacement for:**
- Professional security testing tools (Burp Suite, OWASP ZAP)
- Comprehensive penetration testing
- Compliance scanning
- Deep application security analysis

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass: `go test ./...`
5. Submit a pull request

## License

MIT License - see LICENSE file for details.