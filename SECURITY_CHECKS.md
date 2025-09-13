# Security Checks Reference

This document provides a comprehensive overview of all security checks performed by the lightweight security scanner.

## 🔒 Basic Security Hygiene

### TLS/HTTPS Checks
- [x] **Weak Ciphers**: Detects RC4, 3DES, and other weak cipher suites
- [x] **TLS Version**: Identifies support for SSL 3.0, TLS 1.0, TLS 1.1
- [x] **Certificate Validation**: Expired certificates, self-signed certificates, invalid dates
- [x] **Certificate Key Strength**: RSA key size validation, weak signature algorithms
- [x] **Certificate Expiration**: Certificates expiring within 30 days

### Security Headers
- [x] **Strict-Transport-Security**: Missing HSTS, weak configuration, missing includeSubDomains
- [x] **Content-Security-Policy**: Missing CSP, unsafe-inline, unsafe-eval, wildcard usage
- [x] **X-Frame-Options**: Missing header, misconfigured values
- [x] **X-Content-Type-Options**: Missing nosniff directive
- [x] **X-XSS-Protection**: Missing or disabled XSS protection
- [x] **Referrer-Policy**: Missing or weak referrer policies
- [x] **Server Header**: Information disclosure through server banners

### Cookie Security
- [x] **Secure Flag**: Authentication cookies missing Secure flag
- [x] **HttpOnly Flag**: Session cookies missing HttpOnly flag
- [x] **SameSite Attribute**: Missing or weak SameSite configuration
- [x] **Cookie Domain**: Overly permissive cookie domains
- [x] **Cookie Expiration**: Long-lived or session cookies without expiration
- [x] **Cookie Injection**: Header injection vulnerabilities in Set-Cookie
- [x] **Debug Cookies**: Detection of development/debug cookies
- [x] **Sensitive Data**: Cookies potentially containing sensitive information

## 🧑‍💻 Authentication & Session Management

### Exposed Authentication Endpoints
- [x] **Admin Panels**: `/admin`, `/administrator`, `/wp-admin`, `/phpmyadmin`
- [x] **Login Pages**: `/login`, `/signin`, `/auth`, accessible without authentication
- [x] **Management Interfaces**: `/manager`, `/dashboard`, `/control`, `/console`
- [x] **Debug Endpoints**: `/debug`, `/dev`, `/test`, development interfaces

### JWT Token Security
- [x] **None Algorithm**: JWT using `alg=none` vulnerability
- [x] **Symmetric Algorithms**: HS256 and other symmetric signing methods
- [x] **Token Expiration**: Long-lived tokens (>1 year) or missing expiration
- [x] **Token Extraction**: JWT tokens exposed in responses or headers

### Session Management
- [x] **Session Fixation**: Session cookies not changing between requests
- [x] **Session Validation**: Session cookie analysis and validation

### Authentication Bypass
- [x] **Header Bypass**: X-Forwarded-For, X-Real-IP, X-Original-URL manipulation
- [x] **HTTP Method Bypass**: Testing different HTTP methods to bypass auth
- [x] **User-Agent Bypass**: GoogleBot and other crawler user-agent bypasses

## 💉 Injection & Input Validation

### SQL Injection
- [x] **Error-Based**: Database error detection (MySQL, PostgreSQL, MSSQL, Oracle)
- [x] **Boolean-Based**: True/false condition testing
- [x] **Time-Based**: SLEEP, WAITFOR, pg_sleep delay testing
- [x] **UNION-Based**: UNION SELECT injection attempts
- [x] **Order/Group By**: ORDER BY and GROUP BY clause errors

**Database Coverage:**
- MySQL/MariaDB error patterns and functions
- PostgreSQL error patterns and functions  
- Microsoft SQL Server error patterns and functions
- Oracle Database error patterns and functions

### Cross-Site Scripting (XSS)
- [x] **Script-Based**: `<script>` tag injection
- [x] **Event Handler**: onclick, onerror, onload event injection
- [x] **Attribute Breaking**: Breaking out of HTML attributes with quotes
- [x] **HTML5 Events**: Modern event handlers (onpointerover, onanimationstart)
- [x] **Context Breaking**: Breaking out of title, textarea, style tags
- [x] **JavaScript URLs**: javascript: protocol injection
- [x] **Data URLs**: data: protocol with XSS payloads
- [x] **Filter Bypasses**: Mixed case, encoding, nested tags
- [x] **CSS-Based**: Style-based XSS injection

### Command Injection
- [x] **Time-Based**: sleep, timeout, ping commands for delay detection
- [x] **Error-Based**: id, whoami, ls, dir command execution detection
- [x] **Boolean-Based**: true/false command testing
- [x] **Command Substitution**: $(command) and `command` injection
- [x] **Special Characters**: Semicolon, pipe, ampersand command chaining
- [x] **Encoding Bypass**: URL encoding and IFS variable bypasses

**Platform Coverage:**
- Unix/Linux commands and error patterns
- Windows commands and error patterns
- Cross-platform commands (whoami, etc.)

### Template Injection (SSTI)
- [x] **Mathematical Expressions**: {{7*7}}, ${7*7}, #{7*7} evaluation
- [x] **String Operations**: String concatenation and repetition
- [x] **Template Engines**: Jinja2, Twig, FreeMarker, Smarty, ERB, Spring EL
- [x] **Information Disclosure**: Template object access (config, request, self)
- [x] **Error-Based**: Template syntax errors and exceptions
- [x] **Encoding Bypasses**: URL encoded template expressions
- [x] **Polyglot Payloads**: Multi-engine compatible expressions

## 🌍 Configuration & Infrastructure

### CORS Misconfigurations
- [x] **Wildcard Origins**: Access-Control-Allow-Origin: *
- [x] **Credentials with Wildcard**: Dangerous * with credentials enabled
- [x] **Origin Reflection**: Arbitrary origin reflection without validation
- [x] **Null Origin**: Accepting 'null' origin value
- [x] **Dangerous Methods**: PUT, DELETE, PATCH, TRACE allowed
- [x] **Sensitive Headers**: Authorization, Cookie headers exposed
- [x] **Long Cache Times**: Excessive preflight cache duration
- [x] **File Protocol**: file:// protocol acceptance
- [x] **Localhost Origins**: Development oversight in production

### File/Directory Exposure
- [x] **Version Control**: .git/, .svn/, .hg/, .bzr/ repositories
- [x] **Configuration Files**: .env, config.php, web.config, wp-config.php
- [x] **Backup Files**: backup.zip, dump.sql, database.sql
- [x] **Debug Files**: phpinfo.php, debug.log, error.log
- [x] **API Documentation**: swagger.json, openapi.json, api-docs
- [x] **Application Files**: package.json, composer.json, requirements.txt
- [x] **Database Files**: database.sqlite, data.db
- [x] **Temporary Directories**: /tmp/, /temp/, /.tmp/

### Open Redirects
- [x] **External URLs**: Direct external domain redirects
- [x] **Protocol-Relative**: // protocol-relative URL bypasses
- [x] **URL Encoding**: Single and double URL encoding bypasses
- [x] **IP Addresses**: Redirect to IP addresses (decimal, hex, octal)
- [x] **JavaScript URLs**: javascript: protocol redirects
- [x] **Data URLs**: data: protocol with redirect payloads
- [x] **Path Traversal**: ../../../ path traversal attempts
- [x] **CRLF Injection**: Header injection for redirects
- [x] **Subdomain Confusion**: evil.com.legitimate.com bypasses

## 📊 Plugin Coverage Matrix

| Plugin | Passive Mode | Active Mode | Checks | Severity Levels |
|--------|--------------|-------------|---------|-----------------|
| Headers | ✅ | ✅ | 17 | Info to High |
| TLS | ✅ | ✅ | 9 | Medium to Critical |
| Cookies | ✅ | ✅ | 11 | Info to Critical |
| Auth | ❌ | ✅ | 11 | Info to Critical |
| SQLi | ❌ | ✅ | 15+ payloads | Medium to High |
| XSS | ❌ | ✅ | 35+ payloads | Medium to High |
| Command Injection | ❌ | ✅ | 25+ payloads | Medium to High |
| Template Injection | ❌ | ✅ | 20+ payloads | Medium to High |
| CORS | ❌ | ✅ | 11 | Low to Critical |
| File Exposure | ✅ | ✅ | 50+ paths | Info to Critical |
| Open Redirect | ❌ | ✅ | 25+ payloads | Low to Critical |

## 🎯 OWASP Top 10 2021 Coverage

- **A01 - Broken Access Control**: Auth bypass, exposed admin panels, CORS
- **A02 - Cryptographic Failures**: TLS configuration, weak ciphers, certificate issues
- **A03 - Injection**: SQL injection, command injection, template injection, XSS
- **A04 - Insecure Design**: Open redirects, authentication flaws
- **A05 - Security Misconfiguration**: Security headers, file exposure, debug endpoints
- **A06 - Vulnerable Components**: File exposure (dependency files)
- **A07 - Identification and Authentication Failures**: JWT issues, session management
- **A08 - Software and Data Integrity Failures**: Template injection, file exposure
- **A09 - Security Logging and Monitoring Failures**: Debug file exposure, error disclosure
- **A10 - Server-Side Request Forgery**: Open redirect detection (related)

## 🔧 Customization

### Adding New Checks
1. Implement the `Plugin` interface in `internal/plugins/`
2. Add constructor to `internal/runner/runner.go`
3. Define finding IDs and severities consistently
4. Add comprehensive test coverage

### Severity Guidelines
- **Critical**: Immediate system compromise (RCE, credential exposure)
- **High**: Significant security impact (SQLi, XSS, auth bypass)
- **Medium**: Security weakness requiring attention (missing headers, CORS issues)
- **Low**: Hardening recommendations (cookie flags, info disclosure)
- **Info**: Informational findings (exposed endpoints, version disclosure)

### Performance Considerations
- Passive mode: ~50 requests per target
- Active mode: ~500-1000 requests per target (with all plugins)
- Configurable timeouts and thread limits
- Intelligent payload limitation based on context