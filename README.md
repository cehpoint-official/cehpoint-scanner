# Cehpoint Enterprise Security Scanner

**Enterprise-Grade Autonomous Penetration Testing Platform**

[![Version](https://img.shields.io/badge/version-4.3-blue.svg)]()
[![Python](https://img.shields.io/badge/python-3.9%2B-green.svg)]()
[![License](https://img.shields.io/badge/license-MIT-orange.svg)]()
[![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20%7C%20ASVS%20%7C%20WSTG-red)]()

A 12-phase autonomous security auditor covering **web applications, APIs, networks, and source code** — featuring active exploit validation, headless browser JS rendering, AI-powered analysis, and 13+ vulnerability classes.

---

## Features

### Core Scanning
- **OWASP Top 10 (2021)** — Full coverage A01–A10 with per-methodology filtering
- **13+ Injection Types** — SQLi, XSS (reflected/stored/DOM), CMDi, SSTI, LFI, SSRF, XXE, NoSQLi, LDAP, XPath, CRLF Injection, Prototype Pollution, Race Condition, HTTP Request Smuggling (CL.TE/TE.CL/TE.TE), Open Redirect
- **API Security** — REST endpoint discovery, GraphQL introspection, auth bypass testing, rate-limit analysis
- **Authentication Auditing** — JWT cracking, OAuth misconfiguration, CORS analysis, session fingerprinting, brute-force detection, form-based login
- **Network Scanning** — Port scan (30+ services), SSL/TLS cipher audit, DNS security (SPF, DMARC, DNSSEC)
- **SAST Source Code Scan** — 10+ vulnerability patterns, 21+ secret patterns, SARIF output
- **Cache Poisoning / Web Cache Deception** — Unkeyed header injection (`X-Forwarded-Host`, `X-Original-URL`), `X-Cache`/`CF-Cache-Status` analysis
- **WebSocket Discovery** — Passive detection of `ws://`/`wss://` endpoints in crawled HTML and JavaScript
- **Dependency Scanning** — Parses `requirements.txt`, `package.json`, `composer.json`, `Gemfile` + lock files; live CVE lookup via OSV.dev API (58+ packages in embedded DB)

### Active Validation
- **Exploit Validator** (`--validate`, default: on) — Confirms findings with safe, non-destructive payloads; retry logic with exponential backoff
- **OAST Callback Detection** — Out-of-band blind XXE/SSRF detection via `interact.sh` polling
- **Finding Verifier** — Multi-method verification, confidence rating, automatic severity downgrade for unverifiable findings

### Headless Browser
- **Playwright Chromium** (`--headless`, default: on) — JavaScript rendering, SPA crawling, DOM XSS detection
- **PDF Report Generation** (`--pdf`) — A4-format PDF via Playwright screenshot-to-PDF pipeline
- **Auto-Installs** — Chromium downloaded on first use if missing

### AI-Powered Analysis
- **OpenRouter Integration** — Models: DeepSeek V4 Flash, MiniMax M2.5, GLM-4.5 Air (free tier available)
- **Intelligent Analysis** — Attack path chaining, priority ordering, false-positive detection, CVSS adjustment, business impact quantification in dollars
- **Exploit Payload Generation** — Per-vuln-type payload crafting with WAF bypass variants
- **Zero-config fallback** — Works without API key via deterministic fallback engine

### Reporting
| Format | Description |
|--------|-------------|
| **HTML** | Interactive report with executive summary, severity bar & radar charts (embedded Chart.js, no CDN), sortable/filterable findings table, compliance matrix, attack timeline |
| **DOCX** | Professional document with cover page, TOC, executive summary, methodology reference, remediation roadmap |
| **JSON** | Raw findings in structured JSON |
| **JSONL** | Newline-delimited JSON for stream processing |
| **SARIF v2.1.0** | GitHub Advanced Security / DefectDojo / CI/CD integration |
| **CSV** | Spreadsheet-ready with CVSS score, verification status, methodology |
| **PDF** | A4-format portable document via Playwright |

### Infrastructure
- **Adaptive Rate Limiting** — Automatic exponential backoff on 429 responses, recovery on success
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
# 4. Ask "Ready to start scanning?" — press Enter
# 5. Scan begins with real-time progress

# Source code audit
python main.py --source ./my-project

# Combined web + source code audit
python main.py https://example.com --source ./my-project --combined

# Interactive menu mode
python main.py --interactive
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
| `--proxy` | Proxy URL (e.g. `http://127.0.0.1:8080`) |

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

# Authenticated scan with form login
python main.py https://target.com --username admin --password secret123

# Scan via Burp Suite proxy with PDF report
python main.py https://target.com --proxy http://127.0.0.1:8080 --pdf

# OWASP Top 10 methodology only
python main.py https://target.com -m owasp

# SAST + SARIF for CI/CD pipeline
python main.py --source ./app --sarif --output ./reports
```

---

## Scan Pipeline (12 Phases)

```
Phase  1: Reconnaissance      — OSINT, DNS, WHOIS, subdomain enumeration, technology fingerprinting
Phase  2: Crawling            — Web crawling, form discovery, endpoint extraction, JS file detection
Phase  3: Network Scan        — Port scan (30+ services), SSL/TLS audit, DNS security (SPF/DMARC/DNSSEC)
Phase  4: Advanced Recon      — crt.sh certificate transparency, Google dorking, S3 bucket discovery, subdomain takeover
Phase  5: Fuzzing             — Parameter fuzzing, hidden file/directory discovery, WAF detection
Phase  6: Web Scan            — OWASP Top 10 checks, cache poisoning, GraphQL introspection, WebSocket discovery
Phase  7: API Scan            — REST API discovery, auth testing, rate-limit analysis, parameter tampering
Phase  8: Auth Scan           — JWT cracking, OAuth testing, CORS misconfiguration, brute-force detection
Phase  9: Injection Testing   — 13+ injection types (SQLi, XSS, SSTI, LFI, SSRF, etc.), HTTP smuggling
Phase 10: OAST Callback        — Blind XXE/SSRF detection via interact.sh out-of-band callbacks
Phase 11: Exploit Validation  — Safe payload execution to confirm findings, PoC generation
Phase 12: AI Analysis         — Attack chain chaining, prioritization, false-positive detection, business impact
```

---

## Supported Standards

### Security Methodologies
- **OWASP Top 10 (2021)** — A01–A10 full coverage
- **OWASP ASVS** — V2–V9 authentication, session, access control, validation, crypto, communications
- **OWASP WSTG** — INFO–LOGIC across all 12 testing categories
- **NIST SP 800-115** — Access control, auth, audit, encryption, configuration, patch management
- **PTES** — Intelligence gathering through reporting (6 phases)
- **OSSTMM** — Channel security, spectrum, communications, human factors, operational security

### Compliance Frameworks
- **PCI DSS** — Requirements 6.5 (secure coding), 10.x (logging), 11.x (testing)
- **GDPR** — Article 32 (security of processing), Article 33 (breach notification)
- **HIPAA** — Administrative, physical, technical safeguards
- **ISO 27001** — A.12.6.1 (vulnerability management), A.14.2.1 (secure development)
- **SOC 2** — CC6 (logical and physical access controls), CC7 (system monitoring)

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
│   ├── guide.py                    Full user guide renderer
│   └── interactive.py              Menu-driven interactive mode
│
├── core/                           # Shared infrastructure
│   ├── ai_engine.py                OpenRouter AI client + deterministic fallback
│   ├── environment.py              Setup: API key prompt, dep check, Playwright, ready confirm
│   ├── cvss.py                     CVSS 3.1 calculator, business impact, remediation, compliance
│   ├── storage.py                  SQLite scan history storage
│   ├── dependency_manager.py       Auto-installer for pip packages + Playwright Chromium
│   ├── headless_browser.py         Playwright-based headless browser wrapper
│   └── branding.py                 Brand assets, colors, phase icons
│
├── scanner/                        # All scanning modules
│   ├── launcher.py                 scan_target(), scan_target_rich() (was in main.py)
│   ├── orchestrator.py             12-phase scan pipeline coordinator
│   ├── crawler.py                  Web crawler with form/endpoint/JS extraction
│   ├── injection_engine.py         13+ injection types + HTTP smuggling
│   ├── vulnerability_scanner.py    OWASP Top 10, cache poisoning, GraphQL, DOM XSS, WebSocket
│   ├── auth_scanner.py             JWT, OAuth, CORS, session, brute-force detection
│   ├── api_scanner.py              REST API security testing
│   ├── recon_scanner.py            OSINT, DNS, WHOIS, technology fingerprinting
│   ├── advanced_recon.py           crt.sh, Google dorking, S3 buckets, subdomain takeover
│   ├── network_scanner.py          Port scanning, SSL/TLS audit, DNS security
│   ├── exploit_engine.py           PoC generation per vulnerability type
│   ├── exploit_validator.py        Confirmation with safe payloads
│   ├── verifier.py                 Multi-method verification with retry + rate-limiting
│   ├── fuzzer.py                   Parameter fuzzing, hidden file discovery
│   ├── infrastructure.py           Session management, WAF bypass, proxy, adaptive rate limiting
│   ├── source_code_scanner.py      SAST: 10+ vuln patterns, 21+ secret patterns
│   ├── dependency_scanner.py       Manifest parsing + OSV.dev / GitHub Advisory live queries
│   ├── oast_detector.py            interact.sh callback detection for blind XXE/SSRF
│   ├── form_authenticator.py       CSRF-aware form-based login automation
│   └── poc_generator.py            Alias for ExploitEngine
│
├── reporter/                       # Report generation
│   ├── __init__.py                 generate_reports(), _generate_csv(), _generate_pdf()
│   ├── report_generator.py         HTML with embedded Chart.js, executive summary, compliance matrix
│   ├── docx_reporter.py            Professional DOCX with cover page, TOC, remediation roadmap
│   └── sarif_exporter.py           SARIF v2.1.0 for GitHub Advanced Security / CI/CD
│
├── utils/
│   └── helpers.py                  URL validation, severity enum, thread pool utilities
│
├── .env                            API key configuration (auto-created)
├── reports/                        Generated reports (HTML, DOCX, JSON, SARIF, CSV, PDF, JSONL)
└── .github/workflows/
    └── security-scan.yml           GitHub Actions CI/CD pipeline
```

---

## Requirements

- **Python 3.9+** required
- **Internet connection** for API-based scans and OSV.dev queries
- **OpenRouter API key** (optional) — [Get free key](https://openrouter.ai/keys) for AI analysis

All Python dependencies and Playwright Chromium auto-install on first run — **no manual setup needed**.

---

## Author

**Jit Banerjee** (colourfulhacker) — Cehpoint

- GitHub: [github.com/colourfulhacker](https://github.com/colourfulhacker)
- Website: [cehpoint.co.in](https://cehpoint.co.in)
- Email: jit@cehpoint.co.in

---

## License

MIT — See [LICENSE](LICENSE) for details.
