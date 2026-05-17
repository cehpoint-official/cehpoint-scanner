# Cehpoint Enterprise Security Scanner

**Enterprise-Grade Autonomous Penetration Testing Platform**

[![Version](https://img.shields.io/badge/version-5.1-blue.svg)]()
[![Python](https://img.shields.io/badge/python-3.9%2B-green.svg)]()
[![License](https://img.shields.io/badge/license-MIT-orange.svg)]()
[![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20%7C%20ASVS%20%7C%20WSTG-red)]()
[![Tests](https://img.shields.io/badge/tests-50%20passing-brightgreen)]()

A python-based autonomous security auditor covering web applications, networks, source code, and cloud infrastructure.

> **v5.1** — Features have been audited and wired to ensure accuracy. The scanner focuses on deterministic verification and includes an integration test suite for major vulnerability classes.

---

## Features

### Core Scanning
- **Injection Testing** — Detects SQLi, XSS, CMDi, SSTI, and LFI across discovered endpoints. (Confirmed by `tests/integration/test_dvwa.py`)
- **API Security** — REST endpoint discovery, basic auth bypass testing, and rate-limit analysis.
- **Authentication Auditing** — JWT scanning (alg:none, weak HMAC brute-force) and default credential checks.
- **Network Scanning** — Port scanning and basic SSL/TLS cipher audit.
- **Dependency Scanning** — Parses manifests (pip/npm/composer/gem) and looks up real CVEs via OSV.dev API with a small offline fallback. Generates CycloneDX SBOM.
- **Misconfiguration Checks** — Detects security headers, CORS wildcard configurations, and exposed debug endpoints.

### Dedicated Scanner Modules
| Module | File | Coverage |
|--------|------|----------|
| **HTTP Smuggling** | `http_smuggling_scanner.py` | Detects HTTP Smuggling variants |
| **XXE** | `xxe_scanner.py` | Detects XML External Entity injections |
| **JWT** | `jwt_scanner.py` | Detects JWT vulnerabilities (Alg none, weak HMAC) |
| **Padding Oracle** | `padding_oracle_scanner.py` | CBC-PKCS7 timing attack |
| **Deserialization** | `deserialization_scanner.py` | Detects insecure deserialization |

### Active Validation
- **Exploit Validator** (`--validate`, default: on) — Confirms findings with safe, non-destructive payloads.
- **Finding Verifier** — Actively verifies findings and checks exploitability without relying on missing headers for false assurance.

### Headless Browser
- **Playwright Chromium** (`--headless`, default: on) — JavaScript rendering, SPA crawling, DOM XSS detection, postMessage handler analysis
- **PDF Report Generation** (`--pdf`) — A4-format PDF via Playwright screenshot-to-PDF pipeline
- **Auto-Installs** — Chromium downloaded on first use if missing

### AI-Powered Analysis
- **OpenRouter Integration** — Real models including DeepSeek Chat, Claude 3.5 Haiku, and Llama 3.3.
- **Intelligent Analysis** — Provides attack chaining ideas and remediation advice based on findings.
- **Zero-config fallback** — Works without API key via deterministic fallback engine that summarizes the vulnerabilities identified.

### Reporting
| Format | Description |
|--------|-------------|
| **HTML** | Interactive report with executive summary, severity bar & radar charts + trend chart over multiple scans (embedded Chart.js, no CDN), sortable/filterable/searchable findings table, compliance matrix (PCI DSS/HIPAA/SOC 2/GDPR/NIST 800-53), coverage metrics, attack timeline, remediation code examples per vuln type |
| **DOCX** | Professional document with cover page, TOC, executive summary, methodology reference, remediation roadmap, compliance crosswalk |
| **JSON** | Raw findings in structured JSON |
| **JSONL** | Newline-delimited JSON for stream processing |
| **SARIF v2.1.0** | Full specification with provenance, baselineState, artifactLocation, codeFlow/threadFlow, fixes with code remediation, GitHub Advanced Security / DefectDojo / CI/CD integration |
| **CSV** | Spreadsheet-ready with CVSS score, verification status, methodology, compliance mapping |
| **PDF** | A4-format portable document via Playwright |
| **SBOM** | CycloneDX 1.5 software bill of materials (`--sbom`) |

### Infrastructure
- **Token Bucket Rate Limiter** — Per-domain rate limiting with configurable rate + burst, blocks when bucket empty
- **Adaptive Rate Limiting** — Automatic exponential backoff on 429 responses (`2 ^ consecutive_429`), recovery after 10 consecutive OKs
- **Scan Profiles** — Pre-configured profiles: `full`, `quick`, `compliance`, `api`, `network` (`--profile`)
- **YAML/JSON Config** — Configuration file support with profile merging
- **Legal Authorization** — `--authorized` flag + interactive prompt with legal disclaimer
- **Structured Logging** — JSON-formatted structured logs with event types and module context
- **WAF Bypass** — IP rotation, user-agent rotation, cache busters, rate-limit header injection
- **Proxy Support** (`--proxy`) — Full request routing via HTTP/HTTPS proxy (Burp Suite, mitmproxy)
- **Smart Retry** — 3 retries with exponential backoff on timeout/connection errors

---

## Quick Start

```bash
# No arguments needed — full scan with all features on by default
python main.py https://example.com

# First run flow:
# 1. Prompt for OpenRouter API key (optional, press Enter to skip)
# 2. Auto-install Python dependencies
# 3. Auto-install Playwright Chromium (for headless browser)
# 4. Legal authorization prompt (unless --authorized)
# 5. Ask "Ready to start scanning?" — press Enter
# 6. Scan begins with real-time progress

# Scan with a specific profile
python main.py https://example.com --profile quick
python main.py https://example.com --profile compliance

# Source code audit
python main.py --source ./my-project

# Combined web + source code audit
python main.py https://example.com --source ./my-project --combined

# Interactive menu mode
python main.py --interactive

# SBOM generation
python main.py https://example.com --sbom

# CI/CD pipeline with SARIF output
python main.py --source ./app --sarif --output ./reports --authorized
```

---

## CLI Reference

### Scan Control
| Flag | Default | Description |
|------|---------|-------------|
| `url` | — | Target URL (positional) |
| `--deep` / `--no-deep` | on | Advanced recon, fuzzing, deeper crawling |
| `--source, -s` | — | Source code directory for SAST audit |
| `--combined` | off | Web + source code audit together |
| `--methodology, -m` | all | Filter: `all`, `owasp`, `asvs`, `wstg`, `nist`, `ptes`, `osstmm` |
| `--profile` | full | Scan profile: `full`, `quick`, `compliance`, `api`, `network` |

### Authentication
| Flag | Description |
|------|-------------|
| `--cookie` | Session cookie for authenticated scanning (e.g. `"session=abc123"`) |
| `--auth-header` | Custom authorization header (e.g. `"Authorization: Bearer xyz"`) |
| `--username` | Username for form-based login authentication |
| `--password` | Password for form-based login authentication |

### Active Validation
| Flag | Default | Description |
|------|---------|-------------|
| `--validate` / `--no-validate` | on | Active exploit execution to confirm findings |
| `--headless` / `--no-headless` | on | Playwright Chromium for JS rendering, SPA crawl, DOM XSS |

### Output
| Flag | Description |
|------|-------------|
| `--output, -o` | Output directory (default: `./reports/`) |
| `--pdf` | Generate PDF report via headless browser |
| `--sarif` | Generate SARIF v2.1.0 output for CI/CD |
| `--sbom` | Generate CycloneDX SBOM (`reports/sbom.json`) |
| `--proxy` | Proxy URL (e.g. `http://127.0.0.1:8080`) |

### Legal & Safety
| Flag | Description |
|------|-------------|
| `--authorized` | Skip interactive legal authorization prompt (for CI/CD) |

### Information
| Flag | Description |
|------|-------------|
| `--guide, -g` | Detailed user guide |
| `--interactive, -i` | Interactive menu mode |
| `--no-ai` | Disable AI-powered analysis |
| `--list-methodologies` | List all supported testing methodologies |
| `--list-models` | List available OpenRouter AI models |
| `--version` | Show version |

### Examples
```bash
# Full scan (all features on by default)
python main.py https://target.com

# Minimal scan (no deep, no validate, no headless)
python main.py https://target.com --no-deep --no-validate --no-headless

# Quick scan (fewer phases, faster)
python main.py https://target.com --profile quick

# Compliance-focused scan
python main.py https://target.com --profile compliance

# Authenticated scan with form login
python main.py https://target.com --username admin --password secret123

# Scan via Burp Suite proxy with PDF report
python main.py https://target.com --proxy http://127.0.0.1:8080 --pdf

# OWASP Top 10 methodology only
python main.py https://target.com -m owasp

# SAST + SARIF for CI/CD pipeline
python main.py --source ./app --sarif --output ./reports --authorized

# Generate SBOM
python main.py https://target.com --sbom

# Interactive menu
python main.py --interactive
```

---

## Scan Pipeline (12 Phases)

```
Phase  1: Reconnaissance        — OSINT, DNS, WHOIS, subdomain enumeration, technology fingerprinting
Phase  2: Crawling              — Web crawling, form discovery, endpoint extraction, JS file detection,
                                   postMessage listener discovery, web storage analysis
Phase  3: Network Scan          — Port scan (30+ services), SSL/TLS audit (versions/ciphers/Heartbleed/
                                   FREAK/Logjam/DROWN/ROCA/PFS/TLS 1.3/OCSP), DNS security (SPF/DMARC/
                                   DNSSEC), security headers (COOP/COEP/CORP/HSTS/CSP/XCTO/Referrer-Policy/
                                   Permissions-Policy), HTTP/2 h2c downgrade, K8s API + Docker socket
Phase  4: Advanced Recon        — crt.sh certificate transparency, Google dorking, S3 bucket discovery,
                                   subdomain takeover
Phase  5: Fuzzing               — Parameter fuzzing, hidden file/directory/backup discovery, WAF detection
Phase  6: Web Scan              — OWASP Top 10, cache poisoning (unkeyed headers + smuggling), GraphQL
                                   introspection + DOS, WebSocket discovery + active fuzzing + CSRF, DOM XSS,
                                   clickjacking, CORS wildcard+credentials, WebDAV, file upload, unnecessary
                                   HTTP methods, IDOR, mass assignment, SSI injection, config file exposure,
                                   Firebase/Elasticsearch/S3 probes, version control leakage, SAML/OIDC,
                                   CORS trust chaining, cloud metadata, container escape, session fixation,
                                   business logic flaws, param pollution, path traversal (symlink/UNC/overlong),
                                   deep SSTI (7 syntaxes), admin/actuator/swagger interface discovery,
                                   padding oracle, deserialization (Java/PHP/Python/.NET/Node.js)
Phase  7: API Scan              — REST API discovery, BOLA/BLVD, mass assignment, GraphQL DOS (depth/
                                   aliasing), OpenAPI spec import, gRPC reflection, rate-limit analysis,
                                   auth bypass, parameter tampering
Phase  8: Auth Scan             — Dedicated JWT scanner (none/HS256/kid/jku/jwk/weak HMAC/JWKS), OAuth2
                                   redirect_uri bypass (8 variants), SAML XML signature wrapping, OIDC token
                                   injection + issuer confusion, CORS misconfig + trust chaining, session
                                   entropy/fixation, MFA bypass, default credentials (30×6), account
                                   enumeration, password reset flaws, credential stuffing, brute-force
Phase  9: Injection Testing     — 35+ injection types (SQLi error/union/blind time-based/second-order, XSS,
                                   SSTI 7 syntaxes, LFI, SSRF, XXE classic/OOB/XInclude/SVG/error-based/SOAP,
                                   NoSQLi MongoDB/Cassandra/CouchDB, JNDI, DNS rebinding, LDAP, XPath boolean,
                                   XSLT, EL SpEL/OGNL/MVEL, ORM HQL/Django/ActiveRecord, YAML, CSV, OData,
                                   Prototype Pollution, CRLF, HTTP smuggling CL.TE/TE.CL/TE.TE/h2c, SSI)
Phase 10: OAST Callback          — Blind XXE/SSRF detection via interact.sh out-of-band callbacks (async
                                   polling, 45s timeout, HTTP + DNS callback patterns)
Phase 11: Exploit Validation    — Safe payload execution + multi-method verification: SSTI arithmetic/
                                   blind/time-delay, race 20-parallel, JWT none/HS256/kid, SSRF OOB, blind
                                   SQLi timing statistics, retry wrappers, PoC generation
Phase 12: AI Analysis           — Attack chain chaining, prioritization, false-positive detection, CVSS
                                   adjustment, business impact quantification, compliance mapping
```

---

## Supported Standards

### Security Methodologies
- **OWASP Top 10 (2021)** — A01–A10 full coverage with per-methodology filtering
- **OWASP ASVS v4.0.3** — V1–V14 architecture, auth, session, access control, validation, crypto, comms, config
- **OWASP WSTG v4.2** — INFO–LOGIC across all 12 testing categories (100+ test cases)
- **NIST SP 800-115** — Access control, auth, audit, encryption, configuration, patch management
- **NIST SP 800-53** — AC, AU, IA, SC, SI control family mapping in reports
- **PTES** — Intelligence gathering through reporting (6 phases)
- **OSSTMM** — Channel security, spectrum, communications, human factors, operational security

### Compliance Frameworks
- **PCI DSS v4.0** — Requirements 6.5 (secure coding), 10.x (logging), 11.x (testing), 4.1 (encryption), 8.2 (authentication) — full mapping in reports
- **GDPR** — Article 32 (security of processing), Art. 33 (breach notification), Art. 25 (data protection by design), Art. 5(1)(f) (integrity/confidentiality)
- **HIPAA** — 164.312(a) (access control), 164.312(b) (audit), 164.312(c) (integrity), 164.312(d) (authentication), 164.312(e) (transmission security)
- **ISO 27001** — A.12.6.1 (vulnerability management), A.14.2.1 (secure development), A.8.2 (information classification)
- **SOC 2** — CC6 (logical/physical access controls), CC7 (system monitoring), CC6.7 (encryption), CC6.1 (access provisioning)
- **FedRAMP** — AC-2, AC-3, AU-2, IA-5, SC-8, SC-13, SI-10 control mapping

---

## Architecture

```
main.py                             120 lines — thin entry point (imports + main())
│
├── cli/                            # User interface layer
│   ├── __init__.py                 RICH_AVAIL singleton + Console
│   ├── parser.py                   Argument parser (all CLI flags)
│   ├── ui.py                       Banner, phase helpers, console_print
│   ├── display.py                  Results summary, finding details panels
│   ├── guide.py                    Full user guide renderer (--guide/-g)
│   └── interactive.py              Menu-driven interactive mode (--interactive/-i)
│
├── core/                           # Shared infrastructure
│   ├── ai_engine.py                OpenRouter AI client + deterministic fallback
│   ├── environment.py              Setup: API key prompt, dep check, Playwright, ready confirm
│   ├── cvss.py                     CVSS 3.1 calculator, business impact, remediation, compliance mapping
│   ├── storage.py                  SQLite scan history storage for trend analysis
│   ├── dependency_manager.py       Auto-installer for pip packages + Playwright Chromium
│   ├── headless_browser.py         Playwright-based headless browser wrapper
│   └── branding.py                 Brand assets, colors, phase icons
│
├── scanner/                        # All scanning modules (27 modules)
│   ├── launcher.py                 scan_target(), scan_target_rich() (was in main.py)
│   ├── orchestrator.py             12-phase scan pipeline coordinator
│   ├── crawler.py                  Web crawler with form/endpoint/JS extraction
│   ├── injection_engine.py         35+ injection types + WAF bypass + blind SQLi statistics
│   ├── vulnerability_scanner.py    OWASP Top 10, cache poisoning, GraphQL, DOM XSS, WebSocket,
│   │                               exposed interfaces, cloud metadata, business logic,
│   │                               param pollution, clickjacking, CORS, WebDAV, file upload,
│   │                               IDOR, mass assignment, S3 buckets, SSI, deserialization,
│   │                               padding oracle, postMessage, web storage
│   ├── auth_scanner.py             JWT (none/HS256/kid SQLi/kid path traversal), OAuth2/OIDC,
│   │                               SAML, CORS trust chaining, session entropy/fixation,
│   │                               MFA bypass, default credentials, account enumeration,
│   │                               password reset, brute-force detection
│   ├── api_scanner.py              REST API security, BOLA/BLVD, mass assignment, GraphQL DOS,
│   │                               OpenAPI import, gRPC reflection
│   ├── recon_scanner.py            OSINT, DNS, WHOIS, technology fingerprinting
│   ├── advanced_recon.py           crt.sh, Google dorking, S3 buckets, subdomain takeover
│   ├── network_scanner.py          Port scanning, SSL/TLS audit (versions/ciphers/Heartbleed/
│   │                               FREAK/Logjam/DROWN/ROCA/PFS/OCSP), DNS security,
│   │                               security headers (COOP/CORP/HSTS/CSP), h2c downgrade,
│   │                               K8s API + Docker socket exposure
│   ├── http_smuggling_scanner.py   CL.TE/TE.CL/TE.TE + h2c downgrade + cache poison smuggling
│   ├── xxe_scanner.py              Classic/OOB/XInclude/SVG/error-based/SOAP XXE
│   ├── jwt_scanner.py              Alg none/HS256/jku/jwk/kid injection + JWKS + weak HMAC
│   ├── padding_oracle_scanner.py   CBC-PKCS7 padding oracle via cookie/param differential
│   ├── deserialization_scanner.py  Java/PHP/Python pickle/.NET/Node.js deserialization
│   ├── exploit_engine.py           PoC generation per vulnerability type
│   ├── exploit_validator.py        Confirmation with safe payloads
│   ├── verifier.py                 Multi-method verification: SSTI arithmetic/blind/time-delay,
│   │                               race 20-parallel, JWT none/HS256/kid, retry + rate-limiting
│   ├── fuzzer.py                   Parameter fuzzing, hidden file/backup discovery
│   ├── infrastructure.py           Session management, WAF bypass, proxy, token bucket rate limiter
│   ├── source_code_scanner.py      SAST: 10+ vuln patterns, 21+ secret patterns
│   ├── dependency_scanner.py       Manifest parsing + NVD API v2.0 + OSV.dev + GitHub Advisory
│   │                               transitive deps + JS library fingerprint + SBOM + EOL check
│   ├── oast_detector.py            interact.sh async callback detection for blind XXE/SSRF
│   ├── form_authenticator.py       CSRF-aware form-based login automation
│   ├── config.py                   Scan profiles, YAML/JSON config loading, profile merging
│   ├── poc_generator.py            Alias for ExploitEngine
│   └── openrouter_ai.py            Compatibility alias re-exporting SuperpowerAI
│
├── reporter/                       # Report generation
│   ├── __init__.py                 generate_reports(), _generate_csv(), _generate_pdf()
│   ├── report_generator.py         HTML with Chart.js, executive summary, compliance matrix
│   │                               (PCI/HIPAA/SOC 2/GDPR/NIST), remediation code examples,
│   │                               coverage metrics, trend chart, search/filter, real-time
│   │                               progress callback
│   ├── docx_reporter.py            Professional DOCX with cover page, TOC, roadmap
│   └── sarif_exporter.py           SARIF v2.1.0 full spec (provenance/baseline/artifact/
│                                    codeFlow/fixes) for GitHub Advanced Security + CI/CD
│
├── tests/                          # Test infrastructure (50 tests)
│   ├── conftest.py                 Pytest fixtures (sample findings, mock response)
│   ├── test_helpers.py             URL validation, severity enum, thread pool
│   ├── test_main.py                CLI parser flags (positional, defaults, flags)
│   ├── test_report_generator.py    SARIF export, HTML report, CSV export
│   ├── test_vulnerability_scanner.py  Constructor + config
│   ├── test_injection_engine.py    Init, build_url, param extraction
│   ├── test_infrastructure.py      Token bucket + infrastructure manager
│   └── test_verifier.py            Verifier: observational, recheck, pass/fail, type-specific
│
├── utils/
│   └── helpers.py                  URL validation, VulnSeverity enum, safe_tpe,
│                                    StructuredLogger (JSON-formatted logs)
│
├── .env                            API key configuration (auto-created)
├── reports/                        Generated reports (HTML, DOCX, JSON, SARIF, CSV, PDF, JSONL, SBOM)
├── config.yaml / config.json       Optional scan configuration files
├── .github/
│   ├── dependabot.yml              Weekly automated dependency updates (pip + GHA)
│   └── workflows/
│       └── security-scan.yml       CI/CD: CodeQL, SBOM, quality gating, Slack notify, PR comments
├── .pre-commit-config.yaml         Pre-commit hooks: linting, secrets, SAST (bandit/flake8/detect-secrets)
└── .secrets.baseline               Detect-secrets baseline for pre-commit hook
```

---

## CI/CD Integration

The scanner integrates with GitHub Actions via `.github/workflows/security-scan.yml`:

- **Triggers**: Push, PR, weekly schedule (Sun 2am), manual `workflow_dispatch`
- **Steps**: Scan → CodeQL analysis → SBOM generation → Quality gate (fail on critical/high) → SARIF upload to GitHub Security tab → PR comment with summary → Artifact upload → Slack notification
- **Flags**: `--sarif`, `--authorized`, `--output ./reports`

### Pre-commit Hooks

Configured in `.pre-commit-config.yaml`:
- `trailing-whitespace`, `end-of-file-fixer`, `check-yaml/json`
- `detect-private-key`, `detect-secrets`
- `bandit` (SAST on `scanner/` directory)
- `flake8` (style linting)

### Dependabot

`.github/dependabot.yml` configured for weekly automated PRs on:
- `pip` ecosystem (all dependencies)
- `github-actions` ecosystem

---

## Scan Profiles

| Profile | Deep | Validate | Headless | Phases | Use Case |
|---------|------|----------|----------|--------|----------|
| `full` | on | on | on | 1–12 | Comprehensive audit (default) |
| `quick` | off | off | off | 1, 2, 5, 6 | Fast initial reconnaissance |
| `compliance` | on | on | on | 1, 3, 6, 9, 11 | PCI DSS / HIPAA / SOC 2 audits |
| `api` | on | on | off | 6, 7, 9 | API security testing |
| `network` | off | on | off | 3, 10 | Infrastructure / network audit |

```bash
python main.py https://target.com --profile quick
python main.py https://target.com --profile compliance
python main.py https://target.com --profile api
python main.py https://target.com --profile network
```

---

## Requirements

- **Python 3.9+** required
- **Internet connection** for API-based scans, NVD API v2.0 / OSV.dev queries, and interact.sh OAST polling
- **OpenRouter API key** (optional) — [Get free key](https://openrouter.ai/keys) for AI analysis
- **Playwright Chromium** (auto-installed on first headless/PDF use) — for JS rendering, DOM XSS, PDF generation

All Python dependencies (`requests`, `dnspython`, `playwright`, `websockets`, `pyyaml`, etc.) and Playwright Chromium auto-install on first run — **no manual setup needed**. For development, install test dependencies with `pip install pytest`.

---

## Test Suite

```bash
pip install pytest
python -m pytest tests/ -v    # 50 tests
```

The test suite covers: URL validation, severity enum, thread pool safety, CLI argument parsing, SARIF export, HTML report generation, CSV export, scanner initialization, token bucket rate limiting, infrastructure manager, and verifier/recheck logic (observational auto-verify, severity-based auto-verify, type-specific verifier dispatch).

---

## Author

**Jit Banerjee** (colourfulhacker) — Cehpoint

- GitHub: [github.com/colourfulhacker](https://github.com/colourfulhacker)
- Website: [cehpoint.co.in](https://cehpoint.co.in)
- Email: jit@cehpoint.co.in

---

## License

MIT — See [LICENSE](LICENSE) for details.
