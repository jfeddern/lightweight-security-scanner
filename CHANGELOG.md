# Changelog

All notable changes to this project will be documented in this file.

## [v0.2.0] - 2023-12-07 - Comprehensive Security Scanner

### Added

#### Major Security Plugin Expansion
- **Cookie Security Plugin**: 11 checks for Secure/HttpOnly/SameSite flags, authentication cookies, debug cookies
- **Authentication & Session Plugin**: JWT security, exposed admin panels, session fixation, auth bypass techniques
- **Command Injection Plugin**: 25+ payloads for Unix/Windows command injection with time/error/boolean detection
- **Template Injection Plugin**: 20+ payloads for SSTI across Jinja2, Twig, FreeMarker, ERB, Smarty engines
- **CORS Misconfiguration Plugin**: 11 checks for wildcard origins, credential exposure, header bypass
- **File/Directory Exposure Plugin**: 50+ sensitive paths including .git/, .env, backup files, debug endpoints
- **Open Redirect Plugin**: 25+ payloads for URL redirection vulnerabilities with encoding/bypass techniques

#### Enhanced XSS Detection
- **35+ XSS payloads** including attribute-based, context-breaking, filter bypass techniques
- HTML5 event handlers, CSS-based XSS, data URLs, Unicode bypasses
- Mixed case and encoding bypass attempts

#### Comprehensive Security Coverage
- **60+ total security checks** across 11 specialized plugins
- **200+ payload variants** for thorough vulnerability testing
- **Full OWASP Top 10 2021 coverage** (A01-A10)

### Security Checks by Category

#### 🔒 Basic Security Hygiene (Enhanced)
- TLS/SSL: Certificate validation, weak ciphers, protocol versions
- Security Headers: 17 comprehensive header validations
- Cookie Security: Complete cookie flag and security analysis

#### 🧑‍💻 Authentication & Session Management (New)
- Exposed admin endpoints: `/admin`, `/phpmyadmin`, `/wp-admin`, etc.
- JWT vulnerabilities: `alg=none`, symmetric secrets, expiration issues
- Session management: Session fixation, authentication bypass
- Header-based auth bypass: X-Forwarded-For, X-Real-IP manipulation

#### 💉 Injection & Input Validation (Massively Enhanced)
- SQL Injection: Multi-database support (MySQL, PostgreSQL, MSSQL, Oracle)
- XSS: Attribute-based, context-breaking, filter bypass techniques
- Command Injection: Unix/Windows command execution detection
- Template Injection: Multi-engine SSTI detection

#### 🌍 Configuration & Infrastructure (New)
- CORS: Wildcard origins, credential exposure, origin reflection
- File Exposure: Version control, config files, backup files, debug endpoints
- Open Redirects: External URLs, encoding bypasses, protocol manipulation

### Technical Improvements

#### Plugin Architecture
- Modular plugin system with consistent interface
- Mode-based plugin activation (passive vs active)
- Comprehensive error handling and timeout management
- Concurrent plugin execution with configurable threading

#### Detection Techniques
- Time-based detection for blind vulnerabilities
- Error-based detection with database-specific patterns
- Boolean-based detection with response analysis
- Encoding bypass detection (URL, double, Unicode)

### Performance & Reliability

#### Request Management
- Intelligent payload limitation by context
- Configurable timeout and thread settings  
- Request deduplication to avoid redundant tests
- Baseline response comparison for accuracy

#### Payload Optimization
- Context-aware payload selection
- Progressive payload testing (stop on first success)
- Skip dangerous payloads in URL parameters
- Encoding bypass attempts with fallbacks

## [v0.1.0] - 2023-12-07

### Added

#### Core Features
- Modular CLI security scanner built in Go
- Support for passive and active scanning modes
- Concurrent scanning with configurable thread count
- JSON and console output formats
- Exit code integration for CI/CD pipelines

#### Security Plugins
- **Security Headers Plugin**: Validates HSTS, CSP, X-Frame-Options, X-Content-Type-Options, X-XSS-Protection, Referrer-Policy, and Server headers
- **TLS/SSL Plugin**: Checks certificate validity, protocol versions, cipher suites, and configuration
- **XSS Detection Plugin**: Tests for reflected XSS using multiple payload types
- **SQL Injection Plugin**: Detects error-based, boolean-based, and time-based SQL injection vulnerabilities

#### Discovery Features
- Web crawler with configurable depth
- Form parsing and parameter extraction
- robots.txt analysis
- Directory brute-forcing with wordlist support

#### Output & Reporting
- Color-coded console output with severity indicators
- Structured JSON output for automation
- Comprehensive scan summaries with recommendations
- Verbose mode for detailed logging

#### Containerization
- Multi-stage Dockerfile for minimal production images
- Kubernetes Job and CronJob examples
- Non-root container execution for security

#### Development & Testing
- Comprehensive unit test coverage
- Integration tests for security plugins
- Makefile for common development tasks
- CI/CD friendly exit codes

### Technical Details

#### Architecture
- Plugin-based modular design
- Concurrent execution with goroutines
- Clean separation of concerns (crawler, plugins, runner, reporter)
- Type-safe models with proper JSON serialization

#### Security Checks
- **17 security header validations**
- **9 TLS/SSL configuration checks**
- **14 XSS payload variants**
- **15 SQL injection test vectors**
- **Database error pattern matching** for MySQL, PostgreSQL, MSSQL, Oracle

#### Performance
- Configurable timeout and concurrency settings
- Efficient HTTP client with connection pooling
- Memory-efficient crawling with visited URL tracking
- Background scanning capabilities

### Usage Examples

```bash
# Basic passive scan
./scanner https://example.com

# Active scan with all plugins
./scanner https://example.com --mode active

# JSON output for automation
./scanner https://example.com --json-output

# Custom configuration
./scanner https://example.com --mode active --threads 20 --timeout 60
```

### Known Limitations

- XSS and SQLi detection limited to basic payload sets
- No authentication handling
- Limited JavaScript execution context analysis
- Basic heuristic-based vulnerability detection

### Dependencies

- Go 1.21+
- github.com/spf13/cobra v1.10.1
- Standard library only for core functionality