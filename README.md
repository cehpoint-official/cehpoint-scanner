# Cehpoint Enterprise Security Scanner

**Enterprise-Grade Autonomous Penetration Testing Platform**

[![Version](https://img.shields.io/badge/version-4.3-blue.svg)]()
[![Python](https://img.shields.io/badge/python-3.9%2B-green.svg)]()
[![License](https://img.shields.io/badge/license-MIT-orange.svg)]()

Comprehensive security auditing tool covering web applications, APIs, networks, and source code — with active exploit validation, headless browser JS rendering, and AI-powered analysis.

---

## Features

- **OWASP Top 10 (2021)** — Full coverage A01–A10
- **15 Injection Types** — SQLi, XSS, CMDi, SSTI, LFI, SSRF, XXE, NoSQLi, LDAP, XPath, CRLF, Prototype Pollution, Race Condition, HTTP Smuggling, Open Redirect
- **API Security** — REST, GraphQL, auth bypass, rate limiting
- **Authentication Auditing** — JWT cracking, OAuth, CORS, session analysis, brute force detection
- **Network Scanning** — Port scan (30+ ports), SSL/TLS, DNS security (SPF, DMARC, DNSSEC)
- **SAST Source Code Scan** — 25+ vulnerability patterns, 21+ secret patterns, SARIF output
- **Active Exploit Validation** (`--validate`) — Executes safe, non-destructive payloads to confirm findings
- **Headless Browser** (`--headless`) — Playwright for JS rendering, SPA crawling, DOM XSS detection
- **AI-Powered Analysis** — OpenRouter integration (DeepSeek V4 Flash) for attack chains, prioritization, remediation
- **CVSS 3.1 Scoring** — Auto-scored with business impact, remediation, compliance mapping
- **Multi-Format Reports** — Interactive HTML, professional DOCX, JSON, SARIF v2.1.0
- **SQLite Scan History** — Save, compare, tag scans for regression tracking
- **Zero Setup** — All dependencies auto-install on first run

---

## Quick Start

```bash
# Basic web audit (dependencies auto-install)
python main.py https://example.com

# With active exploit validation
python main.py https://example.com --validate

# Full power: deep scan + validation + headless browser
python main.py https://example.com --deep --validate --headless

# Source code audit (SAST)
python main.py --source ./project

# Interactive menu mode
python main.py --interactive
```

---

## Documentation

Full developer documentation is available at [`docs/index.html`](docs/index.html) — covers architecture, module reference, CLI reference, data model, changelog, and roadmap.

---

## All CLI Flags

| Flag | Description |
|------|-------------|
| `url` | Target URL (positional) |
| `--source, -s` | Source code directory for SAST |
| `--deep` | Deep scan (advanced recon, fuzzing) |
| `--validate` | Active exploit execution to confirm findings |
| `--headless` | Playwright for JS rendering + DOM XSS |
| `--cookie` | Session cookie for authenticated scanning |
| `--auth-header` | Custom authorization header |
| `--methodology, -m` | Filter by standard (owasp/asvs/wstg/nist/ptes/osstmm) |
| `--no-ai` | Disable AI analysis |
| `--output, -o` | Output directory for reports |
| `--sarif` | Generate SARIF output for CI/CD |
| `--combined` | Web + source code audit together |
| `--interactive, -i` | Interactive menu mode |
| `--guide, -g` | Show user guide |
| `--list-methodologies` | List supported testing standards |
| `--list-models` | List available AI models |
| `--version` | Show version |

---

## Supported Standards

**Security Methodologies:** OWASP Top 10 (2021), OWASP ASVS, OWASP WSTG, NIST SP 800-115, PTES, OSSTMM

**Compliance Frameworks:** PCI DSS, GDPR, HIPAA, ISO 27001, SOC 2, CWE

---

## Reports

| Format | Description |
|--------|-------------|
| **HTML** | Interactive report with search, filters, severity charts, compliance dashboard |
| **DOCX** | Professional document with cover page, TOC, executive summary, remediation roadmap |
| **JSON** | Machine-readable raw findings for CI/CD integration |
| **SARIF** | v2.1.0 format for GitHub Advanced Security / DefectDojo |

---

## Architecture

```
core/               Shared infrastructure (AI, CVSS, storage, dependency manager, headless browser)
scanner/            All scanning modules (12-phase pipeline)
reporter/           HTML + DOCX report generation
utils/              Helper functions and enums
```

See [`docs/index.html`](docs/index.html#architecture) for the full dependency graph.

---

## Requirements

- Python 3.9+
- Internet connection for API-based scans
- OpenRouter API key (optional, for AI analysis)

All Python dependencies auto-install on first run.

---

## Author

**Jit Banerjee** (colourfulhacker) — Cehpoint

- GitHub: [github.com/colourfulhacker](https://github.com/colourfulhacker)
- Website: [cehpoint.co.in](https://cehpoint.co.in)
