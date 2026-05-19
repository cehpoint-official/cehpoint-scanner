<div align="center">

# Cehpoint Enterprise Security Scanner

**Autonomous penetration testing platform for web applications, APIs, infrastructure, and source code.**

[![Tests](https://img.shields.io/badge/tests-83%20passing-brightgreen)](#testing)
[![Version](https://img.shields.io/badge/version-v5.4-blue)](#whats-new)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-orange.svg)](LICENSE)
[![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20%7C%20ASVS%20%7C%20WSTG-red)](#standards)
[![CVE Sources](https://img.shields.io/badge/CVE%20data-OSV.dev%20%7C%20NVD%20%7C%20GitHub%20Advisory-success)](#dependency-scanning)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0-blue)](#reports)

</div>

---

## What this is

A multi-phase security audit pipeline that combines **web reconnaissance, active vulnerability scanning, source-code analysis, dependency CVE lookups, and AI-assisted triage** into a single tool driven by a single command. Built for:

- **Internal security teams** auditing client websites under formal scope
- **Bug-bounty researchers** working on programs with written authorization
- **DevSecOps pipelines** that need SARIF output for GitHub Advanced Security, DefectDojo, or any SARIF-aware sink
- **Compliance audits** mapping findings to PCI-DSS, HIPAA, SOC 2, GDPR, and ISO 27001 controls

The tool is **deterministic by default**. AI is used to *prioritise and explain* findings — never to fabricate them. Every reported vulnerability has either a deterministic signal (response body, timing differential, header presence) or an active exploit confirmation behind it.

> **Authorisation is mandatory.** The scanner refuses to run against a target until `--authorized` is passed or the legal-notice prompt is accepted. Do not point this at systems you do not own or have explicit written permission to test.

---

## Quick start

```bash
# 1. Clone
git clone https://github.com/cehpoint-official/cehpoint-scanner.git
cd cehpoint-scanner

# 2. First run — auto-installs all Python deps + Playwright Chromium
python main.py https://target.example.com
```

### Zero-friction Windows experience (just double-click)

`run.bat` is now a complete first-time-launch flow. Double-click it from Explorer:

1. **Checks Python** (3.9+) and the path.
2. **Auto-installs every Python dependency** if missing (`requirements.txt`).
3. **Installs Playwright's Chromium** if missing (~150 MB, one-time).
4. **Creates `.env` if missing** and **inline-prompts for your OpenRouter API key** — paste once, never asked again.
5. **Live-verifies the AI link** with a real `/chat/completions` request and a 5-model fallback chain, so you find out *immediately* if the key is wrong, expired, rate-limited, or blocked — not 90% into a scan.
6. Drops you into the **Main Menu** with 9 ready-to-run audit profiles (Full / Deep / Kitchen Sink / Quick / Authenticated / SAST / Combined / CI-CD / SBOM), plus shortcuts to the Desktop GUI, interactive CLI menu, and an "Re-enter API key" option.

The `[3] Kitchen Sink` profile is the answer to "I don't care about speed, I want every bug you can find" — it runs every methodology (OWASP, ASVS, WSTG, NIST, PTES, OSSTMM), every injection family (35+), active exploit validation, the verifier recheck pass, Playwright DOM + Stored XSS, AI triage, the SBOM generator, and ships **HTML + JSON + JSONL + SARIF + CSV + DOCX + PDF** at the end.
The first run will:
1. Verify Python ≥ 3.9
2. Install Python dependencies from `requirements.txt`
3. Install Playwright's Chromium browser engine (~150 MB, one-time)
4. Create a `.env` scaffold for an optional OpenRouter API key (for AI analysis)
5. Prompt for written-authorization confirmation
6. Begin the audit

---

## Twelve-phase pipeline

Each phase below corresponds to actual code in `scanner/orchestrator.py`. Parallel phases run concurrently; serial phases gate on prior phases.

| # | Phase                  | Module                              | Runs     |
|---|------------------------|-------------------------------------|----------|
| 1 | Reconnaissance         | `scanner/recon_scanner.py`          | Serial   |
| 2 | Advanced Recon         | `scanner/advanced_recon.py`         | Parallel |
| 3 | Web Crawling           | `scanner/crawler.py`                | Parallel |
| 4 | Network Scan           | `scanner/network_scanner.py`        | Parallel |
| 5 | Fuzzing                | `scanner/fuzzer.py`                 | Serial   |
| 6 | Web Vulnerability Scan | `scanner/vulnerability_scanner.py`  | Parallel |
| 6 | API Scan               | `scanner/api_scanner.py`            | Parallel |
| 6 | Auth Scan              | `scanner/auth_scanner.py`           | Parallel |
| 6 | XXE Scan               | `scanner/xxe_scanner.py`            | Parallel |
| 6 | HTTP Smuggling Scan    | `scanner/http_smuggling_scanner.py` | Parallel |
| 6 | Padding Oracle Scan    | `scanner/padding_oracle_scanner.py` | Parallel |
| 6 | JWT Scan               | `scanner/jwt_scanner.py`            | Parallel |
| 6 | Deserialization Scan   | `scanner/deserialization_scanner.py`| Parallel |
| 7 | Injection Engine       | `scanner/injection_engine.py`       | Serial   |
| 8 | AI Business Logic      | `scanner/ai_business_logic.py`      | Serial   |
| 8 | Stored XSS (Playwright)| `scanner/stored_xss_scanner.py`     | Serial   |
| 9 | Dependency CVE Scan    | `scanner/dependency_scanner.py`     | Serial   |
| 10| Exploit Validation     | `scanner/exploit_validator.py`      | Optional |
| 11| Finding Verification   | `scanner/verifier.py`               | Always   |
| 12| Re-check of Unverified | `scanner/verifier.py`               | Always   |
| 13| AI Analysis            | `core/ai_engine.py`                 | Optional |
| 14| AI Triage              | `scanner/ai_triage.py`              | Always   |

A regression test (`tests/test_orchestrator_wiring.py`) asserts that every dedicated scanner is imported by the orchestrator and exposed as a phase method, so a scanner can never silently become dead code again.

---

## What the scanner actually detects

Each item below maps to a deterministic check in the codebase — no marketing.

**Injection** &nbsp; `scanner/injection_engine.py`
- Error-based, union-based, boolean-based, and time-based SQL injection
- Reflected and stored XSS with payload-reflection differential
- Command injection (Linux + Windows variants)
- SSTI for 7 template engines (Jinja2, Tornado, Mako, Smarty, Velocity, JS template literals, Spring SpEL)
- LFI / path traversal (URL-encoded, double-encoded, UTF-8 overlong, UNC, symlink)
- SSRF including AWS/GCP/Azure metadata host probing
- NoSQLi for MongoDB, Cassandra CQL, CouchDB
- LDAP, XPath, XSLT, JNDI, CRLF, prototype pollution, race condition, HTTP method override, host-header injection, EL/OGNL/MVEL, ORM HQL

**OWASP Top 10 (2021)** &nbsp; `scanner/vulnerability_scanner.py`
- Full A01–A10 coverage with per-methodology filtering (`--methodology owasp|asvs|wstg|nist|ptes|osstmm`)
- Clickjacking, CORS wildcard + credentials, WebDAV enumeration, file upload bypasses, IDOR brute-force, mass assignment, S3 bucket discovery, postMessage analysis, web-storage exposure

**Authentication & Session** &nbsp; `scanner/auth_scanner.py` + `scanner/jwt_scanner.py`
- JWT: `alg:none`, RS256→HS256 key confusion, `kid` SQLi/path-traversal, `jku`/`jwk` header injection, weak HMAC brute-force, JWKS extraction
- OAuth2 redirect_uri bypass variants
- SAML XML signature wrapping
- Session entropy, fixation, MFA bypass, default-credential dictionary, account enumeration via timing, password-reset token prediction

**API** &nbsp; `scanner/api_scanner.py`
- REST endpoint discovery, BOLA/BLVD, mass assignment, rate-limit analysis, OAuth2 flow discovery
- GraphQL introspection + depth/aliasing DoS
- OpenAPI spec import, gRPC reflection

**Network & TLS** &nbsp; `scanner/network_scanner.py`
- Port scan (30+ services), TLS cipher audit, weak version enumeration
- Heartbleed (CVE-2014-0160), FREAK, Logjam, DROWN, ROCA
- DNS security (SPF, DMARC, DNSSEC), security headers (HSTS, CSP, COOP/COEP/CORP, XFO, Referrer-Policy, Permissions-Policy)
- K8s API anonymous auth, Docker socket exposure, HTTP/2 h2c downgrade

**Specialised scanners**
- XXE: classic, blind OOB, XInclude, SVG, error-based, SOAP, DTD retrieval
- HTTP Request Smuggling: CL.TE, TE.CL, TE.TE (3 obfuscations), h2c downgrade, cache poisoning
- Padding Oracle: CBC-PKCS7 via cookie + parameter differential
- Insecure Deserialization: Java (`rO0AB`), PHP (`O:`/`a:`/`s:`), Python pickle (`\x80\x04`), .NET ViewState, Node.js prototype pollution

**Source-code (SAST)** &nbsp; `scanner/source_code_scanner.py`
- 45+ vulnerability patterns: SQLi, XSS, CMDi, SSTI, LFI, SSRF, deserialization, JWT secrets, CSRF, CORS, file-upload, HPP, log-forging, race conditions, timing attacks, cache exposure, weak crypto, weak TLS, insecure randomness, debug endpoints, hardcoded creds, CRLF, ReDoS
- 85+ secret patterns covering AWS, GCP, Azure, GitHub, Slack, Stripe, Twilio, SendGrid, OpenAI, Anthropic, Hugging Face, Vercel, Netlify, K8s service accounts, Vault, Snowflake, Auth0, Salesforce, and more
- SARIF v2.1.0 output for CI/CD integration

**Dependency CVEs** &nbsp; `scanner/dependency_scanner.py`
- Manifest parsing: `requirements.txt`, `Pipfile`, `pyproject.toml`, `package.json`, `composer.json`, `Gemfile`
- Live CVE lookup via **OSV.dev** (primary), **NVD API v2.0**, and **GitHub Advisory** (fallback)
- Transitive resolution via `pipdeptree` / `npm ls`
- JavaScript library fingerprinting → OSV.dev lookup (no hardcoded CVE list; `tests/test_orchestrator_wiring.py` fails the build if a placeholder CVE ever sneaks back in)
- CycloneDX 1.5 SBOM (`--sbom`)
- EOL-software detection (PHP, Python, Node.js, MySQL, WordPress)

---

## What this scanner does that signature-based scanners can't

These are the capabilities that close the gap between "automated scanner" and "junior penetration tester". Each one ships as a module the orchestrator runs on every full scan.

### Business-logic flaws — AI proposes, scanner verifies
[`scanner/ai_business_logic.py`](scanner/ai_business_logic.py) sends the discovered routes, forms, and parameter names to the LLM and asks it to propose concrete test cases for flaws no signature can catch: IDOR via sequential or UUID enumeration, mass-assignment of privileged fields (`role`, `is_admin`, `permissions`), negative-quantity arithmetic abuse, coupon stacking, multi-step flow skipping, and role escalation. The module then executes each AI-proposed test deterministically — every destructive verb (`delete`, `drop`, `truncate`, `purge`) is rejected before execution, and only responses that show a real signal (privilege markers in JSON, success markers on a tampered request) are reported. If the LLM is unavailable, a deterministic fallback plan is generated from the crawl output.

### Stored / persistent XSS — confirmed in a real browser
[`scanner/stored_xss_scanner.py`](scanner/stored_xss_scanner.py) plants uniquely-marked payloads via every discovered form, then revisits every crawled page in a real Chromium tab and watches for the payload to *fire* (dialog handler + JS-marker collector). Only payloads that actually execute JavaScript are reported. No "echo without execution" false positives.

### Multi-step / SSO / JS-heavy login — Playwright fallback
[`scanner/form_authenticator.py`](scanner/form_authenticator.py) tries a fast `requests`-based form login first. If the target's login form is rendered by JavaScript (Auth0, Okta, SPA logins, multi-step OTP screens), it falls back to a Playwright Chromium session: detects username/password inputs by heuristic, fills them, submits, and harvests the resulting cookie jar for the rest of the scan.

### AI false-positive triage — every finding gets a senior review
[`scanner/ai_triage.py`](scanner/ai_triage.py) runs after every scanner has finished. The LLM is given the structured findings array and acts as the senior reviewer: it tags likely false positives, adjusts severity when context lifts the risk (e.g. an open redirect on an OAuth callback becomes Critical, not Medium), and constructs multi-vulnerability attack chains (SSRF → metadata service → IAM creds → S3 read). Every adjustment is recorded transparently in the finding's `ai_triage` field so a human can audit every change. Verified Criticals are *never* silently down-ranked.

### Pre-flight health check — fail fast, not mid-scan
[`core/environment.py:health_check()`](core/environment.py) probes every subsystem before the scan begins: Python imports, Playwright Chromium launch, OpenRouter API reachability, target HTTP status, and outbound network. The user sees a clear `✓ all systems ready` panel — or a labelled failure — before authorising the scan.

### Active validation, not just reporting

Most automated scanners stop at "this header is missing, this parameter looks injectable". This one keeps going:

- **`scanner/exploit_validator.py`** — for every Critical/High finding, attempts a safe, non-destructive confirmation: timing-based SQLi (`SLEEP(3)` and MSSQL `WAITFOR`), boolean-divergence SQLi, payload-reflection XSS, marker-based command injection. Only findings that pass active validation are marked `verified: true`.
- **`scanner/verifier.py`** — a second pass with retry/backoff that re-checks unverified findings via independent methods (arithmetic eval for SSTI, JWT decode, race condition with 20 parallel requests, etc.).
- **Severity downgrade** — at the end of the pipeline, any Critical/High finding that *cannot* be verified by either path is downgraded to Info with `note: 'Unverifiable - severity downgraded from automated scan'`. This is the opposite of the typical "scanner spam" problem.

---

## AI analysis

When `OPENROUTER_API_KEY` is configured in `.env`, the AI layer:

- Generates an executive summary tailored to the actual findings
- Identifies multi-vulnerability attack chains
- Flags likely false positives so a human reviewer can de-prioritise them
- Maps findings to specific compliance clauses (PCI-DSS 6.5, GDPR Art. 32, HIPAA 164.312, SOC 2 CC6/CC7, ISO 27001 A.12.6.1)

Models used (in fallback order): `anthropic/claude-haiku-4.5`, `deepseek/deepseek-chat`, `meta-llama/llama-3.3-70b-instruct:free`, `openrouter/auto:free`.

**Without an API key**, the tool uses a deterministic fallback engine that computes an estimated remediation cost from actual finding counts (no marketing template). AI is never used to invent findings.

---

## Reports

Every scan produces a timestamped report set in `./reports/`:

| Format          | Audience              | Notes |
|-----------------|-----------------------|-------|
| **HTML**        | Stakeholders / clients| Self-contained, embedded Chart.js, search/filter, compliance matrix |
| **DOCX**        | Auditors              | Cover page, TOC, executive summary, remediation roadmap |
| **PDF**         | Print / sign-off      | A4 via Playwright (`--pdf`) |
| **JSON**        | Machines              | Full structured findings |
| **JSONL**       | Streaming pipelines   | Newline-delimited |
| **SARIF 2.1.0** | CI/CD                 | GitHub Advanced Security / DefectDojo / any SARIF sink (`--sarif`) |
| **CSV**         | Spreadsheets          | CVSS, verification status, methodology, compliance mapping |
| **SBOM**        | Supply chain          | CycloneDX 1.5 (`--sbom`) |

---

## Scope, safety, and rate limiting

```bash
# Restrict to specific hosts (default: target host only — subdomains require explicit --scope)
python main.py https://app.client.com --scope app.client.com --scope api.client.com

# Exclude paths (e.g. logout, payment, account-deletion endpoints)
python main.py https://app.client.com --exclude /logout --exclude /payment

# Cap requests per second across the entire scan (production scans)
# --rate-limit installs a process-wide token bucket via a one-time patch
# of requests.Session.send, so every scanner module — not just the
# orchestrator — honours the cap. Recommended values:
#   5  — bug bounty / shared infrastructure (conservative)
#   10 — authorized client production (moderate)
#   0  — authorized staging / dedicated host (uncapped, default)
python main.py https://app.client.com --rate-limit 5

# Authenticated scan via cookie
python main.py https://app.client.com --cookie "session=abc123" --authorized

# Authenticated scan via form login
python main.py https://app.client.com --username admin --password secret --authorized

# Proxy through Burp Suite / mitmproxy for traffic inspection
python main.py https://app.client.com --proxy http://127.0.0.1:8080
```

Findings outside scope or matching an `--exclude` pattern are filtered before they are added to the report — they never appear in any output format.

---

## CLI reference

```text
python main.py [URL] [options]

Positional:
  URL                       Target URL (https://...). Optional if --source is given.

Scan control:
  --deep / --no-deep        Deep recon, 500-page crawl, full injection params  [default: on]
  --validate / --no-validate  Active exploit confirmation                       [default: on]
  --headless / --no-headless  Playwright JS rendering + DOM XSS                 [default: on]
  --methodology, -m         all | owasp | asvs | wstg | nist | ptes | osstmm  [default: all]
  --source, -s PATH         Source code directory for SAST audit
  --combined                Run web + SAST together
  --profile                 full | quick | compliance | api | network          [default: full]

Authentication:
  --cookie  STR             Session cookie (e.g. "session=abc123")
  --auth-header STR         Custom auth header (e.g. "Authorization: Bearer x")
  --username / --password   Form-based login credentials

Scope & safety:
  --scope HOST              Allowed host (repeat for multiple)
  --exclude PATTERN         Skip URLs containing this substring (repeat)
  --rate-limit N            Max requests/second per host (0 = no limit)
  --authorized              Skip the interactive legal-notice prompt
  --proxy URL               Route all requests through a proxy

Output:
  --output, -o DIR          Report output directory                           [default: ./reports]
  --pdf                     Generate PDF (requires Playwright)
  --sarif                   Generate SARIF v2.1.0 for CI/CD
  --sbom                    Generate CycloneDX 1.5 SBOM
  --scan-id ID              Unique ID embedded in report filenames

Information & UX:
  --interactive, -i         Rich-UI menu mode
  --guide, -g               Full user guide
  --list-methodologies      List supported testing methodologies
  --list-models             List available OpenRouter AI models
  --no-ai                   Skip the AI analysis phase
  --version                 Show version
=======
5. **Inline-prompt for the OpenRouter API key and live-verify it against OpenRouter**
6. Prompt for written-authorization confirmation
7. Begin the audit

---

## Desktop App (GUI)

The scanner also ships as a **premium dark-cyber PySide6 desktop client** that wraps the same orchestrator in a 7-tab workspace — no terminal required.

```bash
# From source
pip install -r requirements.txt
pip install PySide6
python gui.py

# Or, on Windows, just double-click run_gui.bat
```

### Tabs

| Tab | What it does |
|-----|--------------|
| **Dashboard** | Pick a scan profile (Full Web / Quick / SAST / Deep), enter a URL **or** a source folder, supply optional credentials + rate limit, engage the scan. The Browse button only appears when the SAST profile is selected so there is no ambiguity about what to upload. |
| **Pre-flight Health** | Live status for Python, third-party imports, Playwright Chromium, OpenRouter AI channel and outbound network. Includes a one-click *Install Playwright Browser* action. |
| **Live Scan** | Phase-by-phase status, real-time findings counter, elapsed timer, full audit log, and a working Stop button. |
| **Vulnerability Analyzer** | Severity-coloured findings table with text + severity filters. Selecting a row shows evidence, AI-generated example payloads (on demand), remediation, and per-finding compliance mapping. |
| **AI Security Chat** | Ask the OpenRouter copilot follow-up questions about payloads, fixes or compliance. |
| **Reports Explorer** | Browse every generated artefact (HTML / JSON / JSONL / SARIF / CSV / DOCX / PDF) with size + timestamp. Open with the system viewer or reveal in Explorer. |
| **Settings** | Save / clear OpenRouter API key (written locally to your `.env`), view user-data and reports folders, see the build version. |

### Build the standalone Windows EXE

A single-file `.exe` build is produced with PyInstaller — the supplied spec already lists every dynamic scanner import, hidden module, and runtime data file:

```powershell
python -m PyInstaller --noconfirm CehpointScanner.spec
# Output: dist\CehpointScanner.exe   (~120 MB self-contained)
```

The resulting EXE has no Python dependency on the target machine. Reports, the `.env` file, and the scan history database are written to `%USERPROFILE%\Documents\CehpointScanner\` (configurable in the Settings tab).

### Frozen-EXE engineering

The GUI is engineered to behave correctly when packaged as a single-file PyInstaller EXE:

- All file writes target a deterministic user-data directory under `%USERPROFILE%\Documents\CehpointScanner\` with a cascading fallback to `%USERPROFILE%\CehpointScanner\` then `%TEMP%\CehpointScanner\`, so first launch never crashes on a redirected or read-only Documents folder.
- Stream redirection happens **inside** the worker thread and is restored in a `finally` block — the main GUI thread's `stdout`/`stderr` are never hijacked.
- Cross-thread UI updates go through a `QObject`-backed main-thread invoker so plain `threading.Thread` workers can post results back to widgets without tripping Qt's "Timers can only be used with threads started with QThread" warning.
- The PyInstaller spec calls `collect_submodules('cli')`, `collect_submodules('core')`, `collect_submodules('scanner')`, `collect_submodules('reporter')` and `collect_submodules('utils')` so dynamically-imported scanner classes are bundled into the EXE.
- The dashboard contains an explicit *"I have written authorization to audit this target"* checkbox that is off by default — the GUI cannot bypass the legal control that the CLI enforces via `--authorized`.

---

## What's new — v5.4 hardening pass

v5.4 closes the last detection-quality gaps in WAF evasion, CSRF-aware injection, XSS false-positive reduction, and report completeness. All changes merged from the `fixes/` branch.

### WAF fingerprinting + auto-throttle

`scanner/orchestrator.py` now runs `WAFDetector` as the **very first step** of every scan — before any other module touches the target. If a WAF is detected (Cloudflare, Akamai, AWS WAF, ModSecurity, F5, Imperva, Sucuri, and 10+ more), the rate limit is automatically lowered to the WAF's `recommended_rate`. Only the user's explicit `--rate-limit` can prevent further lowering. The WAF vendor, detected headers, and auto-chosen rate appear in the scan summary and HTML report.

### Correlated browser UA profiles

`scanner/infrastructure.py` replaces the flat list of 10 random User-Agent strings with 8 full **browser UA profiles** — each one pairs a UA with the correlated secondary headers that the real browser sends:

- `Sec-CH-UA`, `Sec-CH-UA-Mobile`, `Sec-CH-UA-Platform` (Chrome / Edge)
- `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`
- Firefox and Safari profiles intentionally omit `Sec-CH-UA` (browser-correct)

A WAF fingerprinting by header inconsistency (e.g., Chrome UA + `Accept: */*` with no `Sec-Fetch-*`) would previously catch the scanner. It no longer does. `build_hardened_session()` atomically applies the full profile to every new session.

### CSRF-aware POST injection

`InjectionEngine._test_via_post()` now GETs the target page before every POST and scrapes for CSRF / anti-forgery tokens using 5 patterns covering Django, Rails, ASP.NET, Laravel, and Angular:

```python
csrf_token, csrfmiddlewaretoken, authenticity_token,
__RequestVerificationToken, <meta name="csrf-token">
```

The extracted token is automatically included in every POST body. Without this, 40–60% of POST-based injection tests on CSRF-protected apps were silently returning HTTP 403/422 and producing no finding — not because the app was safe, but because the server rejected the request before evaluating the payload.

### DOM-aware XSS context verification

A new `_verify_xss_context(payload, html)` function in `injection_engine.py` uses BeautifulSoup to confirm that a reflected payload is actually exploitable before reporting it. It checks 4 contexts in priority order:

1. Payload inside a `<script>` block (high confidence)
2. Payload in an event-handler attribute (`onclick`, `onerror`, `onload`, …) or `javascript:` URI (high)
3. Payload parsed as a live HTML element by the browser (high)
4. Payload reflected unencoded in visible tag text (medium)

Payloads reflected inside `<textarea>`, HTML comments, `<title>`, `<noscript>`, or `<style>` are explicitly skipped. This eliminates the class of false positives where a WAF encodes `<script>` to `&lt;script&gt;` but the substring check still fires.

### `capture_evidence()` — structured HTTP evidence

A new helper `capture_evidence(session, method, url, **kwargs)` in `scanner/infrastructure.py` wraps every HTTP request and returns a structured dict:

```python
{
    'evidence': 'GET https://target.com/page?x=…  →  200 OK (1423 B)',
    'http': {
        'method': 'GET', 'url': '…', 'request_headers': {…},
        'status_code': 200, 'response_headers': {…},
        'body_excerpt': '…first 2 KB…',
        'response_obj': <Response>   # for callers that need raw access
    }
}
```

All XSS findings now use `capture_evidence()` so the `evidence` field in HTML/PDF reports contains the exact HTTP exchange — not just `"Payload reflected in response body"`.

### Compliant-state report

`reporter/report_generator.py` now handles the zero-findings case correctly. When no vulnerabilities are found:

- A green **"[+] Status: Compliant"** banner is shown instead of an empty findings table
- The search/filter controls, charts, timeline, AI analysis, and compliance matrix sections are all hidden
- The report does not look broken

---

## What's new — quality upgrades (v5.3 and earlier)

The scanner was rebuilt around the realisation that **quality of evidence is more important than scan speed**. These features make the difference between a scanner that produces noise and one that produces shippable findings.

### Out-of-band detection (OAST)

[`scanner/oast.py`](scanner/oast.py) talks to projectdiscovery's free public `interact.sh` server (or any self-hosted collaborator via `--oast-server`). When the verifier cannot confirm a blind SSRF or blind RCE through in-band response inspection, it falls back to OAST: it issues a unique callback URL/DNS, sends the payload, and polls for an out-of-band hit. **Blind vulns that produce no observable on-channel response become detectable** — the single biggest detection gap in any black-box scanner.

OAST currently confirms:
- Blind SSRF (target fetches our URL with no in-band reflection)
- Blind RCE via `nslookup` / `curl` injection
- Foundation for blind XXE and Log4Shell-style JNDI lookups in future modules

### Per-finding evidence capture

[`scanner/evidence_capture.py`](scanner/evidence_capture.py) is a new pipeline phase that runs after the AI analysis. For each of the top 25–80 findings (sorted by severity) it captures:

- **`raw_request`**: full HTTP/1.1-style transcript of the exact request the scanner sent
- **`raw_response`**: full status line, headers, and a 4 KB body excerpt of the target's reply
- **`screenshot`**: full-page PNG rendered through headless Chromium, saved under `reports/evidence/<finding-id>/screenshot.png` (deep-scan default; force-enable on quick scan with `--screenshots`)

This is what turns a scanner report into something a triage engineer can reproduce **without re-running the scanner**.

### Subdomain takeover — active confirmation, not heuristic

[`scanner/advanced_recon.py`](scanner/advanced_recon.py) used to issue one HTTP request per fingerprint per subdomain and then short-circuit after the first iteration. Rewritten to fetch each subdomain **once**, evaluate every takeover fingerprint against the single response, and cross-reference against a CNAME-suffix database of known third-party services (S3, CloudFront, Azure, GitHub Pages, Heroku, Vercel, Netlify, Shopify, Fastly, Pantheon, Ghost, Bitbucket, Surge, Tumblr, Unbounce). A dangling CNAME pointing at a 404/410 from a known-takeover-prone service is now flagged High with `verified: true`.

### Custom wordlists

`--wordlist /path/to/SecLists/Discovery/Web-Content/big.txt` (or `-w`) replaces the built-in 500-entry list with your own. Comments (`#`) and blank lines are stripped. SecLists, raft-style, ffuf-friendly — all work.

### JS-aware crawl fallback

[`scanner/crawler.py`](scanner/crawler.py) now detects React/Vue/Angular/Next.js/Nuxt SPA shells after the async HTTP crawl finishes. If it sees `<div id="app">`, `<div id="root">`, `window.__NEXT_DATA__`, `data-reactroot`, `ng-version`, etc., **and** the static crawl found ≤ 4 pages or ≤ 8 endpoints, it spins up Playwright Chromium, renders the seed URL, and harvests both the post-JS `<a href>` set and every XHR/fetch call the SPA made. Those become the attack surface for the rest of the pipeline.

### Cooperative scan cancellation

The orchestrator's `_run_phase` now checks `_gui_stop` at every phase boundary. The GUI's Stop button used to call `QThread.terminate()` (Qt explicitly warns against this — it can corrupt `requests.Session`, the SQLite history DB, and the thread pool). It now sets the cooperative flag, waits 8 s for the current phase to finish, and only force-terminates as a last resort.

### CLI flags added

```text
--wordlist, -w PATH     Custom wordlist for fuzzer / hidden-path discovery
--oast-server URL       OAST collaborator base URL (default: oast.fun)
--screenshots           Force per-finding screenshots even on quick scans
## CI/CD integration

`.github/workflows/security-scan.yml` runs the scanner on push, PR, and weekly cron, then uploads SARIF to GitHub Advanced Security.

```yaml
- name: Run security scan
  run: python main.py ${{ inputs.target_url }} --sarif --authorized --output ./reports
- name: Upload to GHAS
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ./reports/findings_*.sarif
```

Pre-commit hooks (`.pre-commit-config.yaml`) run `bandit`, `flake8`, `detect-secrets`, and `detect-private-key` on every commit.

---

## Standards

| Methodology           | Coverage |
|-----------------------|----------|
| **OWASP Top 10 2021** | A01–A10 with per-methodology filter |
| **OWASP ASVS v4.0.3** | V1–V14 (architecture, auth, session, access control, validation, crypto, comms, config) |
| **OWASP WSTG v4.2**   | INFO–LOGIC across 12 testing categories |
| **NIST SP 800-115**   | Access control, auth, audit, encryption, configuration, patch management |
| **NIST SP 800-53**    | AC, AU, IA, SC, SI control family mapping in reports |
| **PTES**              | Intelligence gathering through reporting (6 phases) |
| **OSSTMM**            | Channel security, spectrum, communications, human, operational |

=======
## Desktop GUI — UX upgrades

These changes landed alongside the quality work:

- **23 phase rows** in the Live Scan panel (was 16). Every phase the orchestrator emits — `xxe_scan`, `smuggling_scan`, `oracle_scan`, `jwt_scan`, `deserialization_scan`, `wordpress_scan`, `js_bundle_scan`, `evidence_capture` — is visible with running/done/error/cancelled state.
- **Findings stream into the analyzer table in real time** during the scan, deduplicated by `(type, url, param, evidence-prefix)`. A 30-minute deep scan no longer looks frozen.
- **Analyzer detail pane now renders everything the scanner captured**: the actual payload that fired (separate from AI-generated alternates), CVSS 3.1 score + vector, CWE, methodology tags, verification status, reproduction steps from the PoC generator, plus per-finding actions (*Generate via AI*, *Copy HackerOne-style Markdown*, *Open Target URL*).
- **HackerOne-style markdown export** in one click: every finding's writeup with summary, payload, evidence, repro steps, impact, remediation, CVSS, CWE, target — formatted ready to paste into a bug-bounty disclosure form.
- **Keyboard shortcuts**: `Ctrl+1..7` switch tabs · `F5` refresh active tab · `Esc` stop scan · `Ctrl+R` re-run diagnostics · `Ctrl+L` focus URL input · `Ctrl+Q` quit.
- **Post-scan toast** with severity breakdown, "Open HTML Report", "Open Reports Folder", "Go to Analyzer" actions.
- **Health-row word-wrap** — long Playwright errors and report paths no longer truncate off the right edge.
- **AI chat placeholder cleanup** — the "[AI is thinking…]" line is replaced (not appended) when the reply arrives.

---

## Twelve-phase pipeline

Each phase below corresponds to actual code in `scanner/orchestrator.py`. Parallel phases run concurrently; serial phases gate on prior phases.

| # | Phase                  | Module                              | Runs     |
|---|------------------------|-------------------------------------|----------|
| 1 | Reconnaissance         | `scanner/recon_scanner.py`          | Serial   |
| 2 | Advanced Recon         | `scanner/advanced_recon.py`         | Parallel |
| 3 | Web Crawling           | `scanner/crawler.py`                | Parallel |
| 4 | Network Scan           | `scanner/network_scanner.py`        | Parallel |
| 5 | Fuzzing                | `scanner/fuzzer.py`                 | Serial   |
| 6 | Web Vulnerability Scan | `scanner/vulnerability_scanner.py`  | Parallel |
| 6 | API Scan               | `scanner/api_scanner.py`            | Parallel |
| 6 | Auth Scan              | `scanner/auth_scanner.py`           | Parallel |
| 6 | XXE Scan               | `scanner/xxe_scanner.py`            | Parallel |
| 6 | HTTP Smuggling Scan    | `scanner/http_smuggling_scanner.py` | Parallel |
| 6 | Padding Oracle Scan    | `scanner/padding_oracle_scanner.py` | Parallel |
| 6 | JWT Scan               | `scanner/jwt_scanner.py`            | Parallel |
| 6 | Deserialization Scan   | `scanner/deserialization_scanner.py`| Parallel |
| 7 | Injection Engine       | `scanner/injection_engine.py`       | Serial   |
| 8 | AI Business Logic      | `scanner/ai_business_logic.py`      | Serial   |
| 8 | Stored XSS (Playwright)| `scanner/stored_xss_scanner.py`     | Serial   |
| 9 | Dependency CVE Scan    | `scanner/dependency_scanner.py`     | Serial   |
| 10| Exploit Validation     | `scanner/exploit_validator.py`      | Optional |
| 11| Finding Verification   | `scanner/verifier.py`               | Always   |
| 12| Re-check of Unverified | `scanner/verifier.py`               | Always   |
| 13| AI Analysis            | `core/ai_engine.py`                 | Optional |
| 14| AI Triage              | `scanner/ai_triage.py`              | Always   |

A regression test (`tests/test_orchestrator_wiring.py`) asserts that every dedicated scanner is imported by the orchestrator and exposed as a phase method, so a scanner can never silently become dead code again.

---

## What the scanner actually detects

Each item below maps to a deterministic check in the codebase — no marketing.

**Injection** &nbsp; `scanner/injection_engine.py`
- Error-based, union-based, boolean-based, and time-based SQL injection
- Reflected and stored XSS with payload-reflection differential
- Command injection (Linux + Windows variants)
- SSTI for 7 template engines (Jinja2, Tornado, Mako, Smarty, Velocity, JS template literals, Spring SpEL)
- LFI / path traversal (URL-encoded, double-encoded, UTF-8 overlong, UNC, symlink)
- SSRF including AWS/GCP/Azure metadata host probing
- NoSQLi for MongoDB, Cassandra CQL, CouchDB
- LDAP, XPath, XSLT, JNDI, CRLF, prototype pollution, race condition, HTTP method override, host-header injection, EL/OGNL/MVEL, ORM HQL

**OWASP Top 10 (2021)** &nbsp; `scanner/vulnerability_scanner.py`
- Full A01–A10 coverage with per-methodology filtering (`--methodology owasp|asvs|wstg|nist|ptes|osstmm`)
- Clickjacking, CORS wildcard + credentials, WebDAV enumeration, file upload bypasses, IDOR brute-force, mass assignment, S3 bucket discovery, postMessage analysis, web-storage exposure

**Authentication & Session** &nbsp; `scanner/auth_scanner.py` + `scanner/jwt_scanner.py`
- JWT: `alg:none`, RS256→HS256 key confusion, `kid` SQLi/path-traversal, `jku`/`jwk` header injection, weak HMAC brute-force, JWKS extraction
- OAuth2 redirect_uri bypass variants
- SAML XML signature wrapping
- Session entropy, fixation, MFA bypass, default-credential dictionary, account enumeration via timing, password-reset token prediction

**API** &nbsp; `scanner/api_scanner.py`
- REST endpoint discovery, BOLA/BLVD, mass assignment, rate-limit analysis, OAuth2 flow discovery
- GraphQL introspection + depth/aliasing DoS
- OpenAPI spec import, gRPC reflection

**Network & TLS** &nbsp; `scanner/network_scanner.py`
- Port scan (30+ services), TLS cipher audit, weak version enumeration
- Heartbleed (CVE-2014-0160), FREAK, Logjam, DROWN, ROCA
- DNS security (SPF, DMARC, DNSSEC), security headers (HSTS, CSP, COOP/COEP/CORP, XFO, Referrer-Policy, Permissions-Policy)
- K8s API anonymous auth, Docker socket exposure, HTTP/2 h2c downgrade

**Specialised scanners**
- XXE: classic, XInclude, SVG, error-based, SOAP, DTD retrieval *(blind OOB requires `--oast-server` — not yet shipped, see `KNOWN_ISSUES.md [P1] #3`)*
- HTTP Request Smuggling: CL.TE, TE.CL, TE.TE (3 obfuscations), h2c downgrade, cache poisoning
- Padding Oracle: CBC-PKCS7 via cookie + parameter differential
- Insecure Deserialization: Java (`rO0AB`), PHP (`O:`/`a:`/`s:`), Python pickle (`\x80\x04`), .NET ViewState, Node.js prototype pollution

**Source-code (SAST)** &nbsp; `scanner/source_code_scanner.py`
- 45+ vulnerability patterns: SQLi, XSS, CMDi, SSTI, LFI, SSRF, deserialization, JWT secrets, CSRF, CORS, file-upload, HPP, log-forging, race conditions, timing attacks, cache exposure, weak crypto, weak TLS, insecure randomness, debug endpoints, hardcoded creds, CRLF, ReDoS
- 85+ secret patterns covering AWS, GCP, Azure, GitHub, Slack, Stripe, Twilio, SendGrid, OpenAI, Anthropic, Hugging Face, Vercel, Netlify, K8s service accounts, Vault, Snowflake, Auth0, Salesforce, and more
- SARIF v2.1.0 output for CI/CD integration

**Dependency CVEs** &nbsp; `scanner/dependency_scanner.py`
- Manifest parsing: `requirements.txt`, `Pipfile`, `pyproject.toml`, `package.json`, `composer.json`, `Gemfile`
- Live CVE lookup via **OSV.dev** (primary), **NVD API v2.0**, and **GitHub Advisory** (fallback)
- Transitive resolution via `pipdeptree` / `npm ls`
- JavaScript library fingerprinting → OSV.dev lookup (no hardcoded CVE list; `tests/test_orchestrator_wiring.py` fails the build if a placeholder CVE ever sneaks back in)
- CycloneDX 1.5 SBOM (`--sbom`)
- EOL-software detection (PHP, Python, Node.js, MySQL, WordPress)

---

## What this scanner does that signature-based scanners can't

These are the capabilities that close the gap between "automated scanner" and "junior penetration tester". Each one ships as a module the orchestrator runs on every full scan.

### Business-logic flaws — AI proposes, scanner verifies
[`scanner/ai_business_logic.py`](scanner/ai_business_logic.py) sends the discovered routes, forms, and parameter names to the LLM and asks it to propose concrete test cases for flaws no signature can catch: IDOR via sequential or UUID enumeration, mass-assignment of privileged fields (`role`, `is_admin`, `permissions`), negative-quantity arithmetic abuse, coupon stacking, multi-step flow skipping, and role escalation. The module then executes each AI-proposed test deterministically — every destructive verb (`delete`, `drop`, `truncate`, `purge`) is rejected before execution, and only responses that show a real signal (privilege markers in JSON, success markers on a tampered request) are reported. If the LLM is unavailable, a deterministic fallback plan is generated from the crawl output.

### Stored / persistent XSS — confirmed in a real browser
[`scanner/stored_xss_scanner.py`](scanner/stored_xss_scanner.py) plants uniquely-marked payloads via every discovered form, then revisits every crawled page in a real Chromium tab and watches for the payload to *fire* (dialog handler + JS-marker collector). Only payloads that actually execute JavaScript are reported. No "echo without execution" false positives.

### Multi-step / SSO / JS-heavy login — Playwright fallback
[`scanner/form_authenticator.py`](scanner/form_authenticator.py) tries a fast `requests`-based form login first. If the target's login form is rendered by JavaScript (Auth0, Okta, SPA logins, multi-step OTP screens), it falls back to a Playwright Chromium session: detects username/password inputs by heuristic, fills them, submits, and harvests the resulting cookie jar for the rest of the scan.

### AI false-positive triage — every finding gets a senior review
[`scanner/ai_triage.py`](scanner/ai_triage.py) runs after every scanner has finished. The LLM is given the structured findings array and acts as the senior reviewer: it tags likely false positives, adjusts severity when context lifts the risk (e.g. an open redirect on an OAuth callback becomes Critical, not Medium), and constructs multi-vulnerability attack chains (SSRF → metadata service → IAM creds → S3 read). Every adjustment is recorded transparently in the finding's `ai_triage` field so a human can audit every change. Verified Criticals are *never* silently down-ranked.

### Pre-flight health check — fail fast, not mid-scan
[`core/environment.py:health_check()`](core/environment.py) probes every subsystem before the scan begins: Python imports, Playwright Chromium launch, OpenRouter API reachability, target HTTP status, and outbound network. The user sees a clear `✓ all systems ready` panel — or a labelled failure — before authorising the scan.

### Active validation, not just reporting

Most automated scanners stop at "this header is missing, this parameter looks injectable". This one keeps going:

- **`scanner/exploit_validator.py`** — for every Critical/High finding, attempts a safe, non-destructive confirmation: timing-based SQLi (`SLEEP(3)` and MSSQL `WAITFOR`), boolean-divergence SQLi, payload-reflection XSS, marker-based command injection. Only findings that pass active validation are marked `verified: true`.
- **`scanner/verifier.py`** — a second pass with retry/backoff that re-checks unverified findings via independent methods (arithmetic eval for SSTI, JWT decode, race condition with 20 parallel requests, etc.).
- **Severity downgrade** — at the end of the pipeline, any Critical/High finding that *cannot* be verified by either path is downgraded to Info with `note: 'Unverifiable - severity downgraded from automated scan'`. This is the opposite of the typical "scanner spam" problem.

---

## AI analysis

When `OPENROUTER_API_KEY` is configured in `.env`, the AI layer:

- Generates an executive summary tailored to the actual findings
- Identifies multi-vulnerability attack chains
- Flags likely false positives so a human reviewer can de-prioritise them
- Maps findings to specific compliance clauses (PCI-DSS 6.5, GDPR Art. 32, HIPAA 164.312, SOC 2 CC6/CC7, ISO 27001 A.12.6.1)

Models used (in fallback order): `anthropic/claude-haiku-4.5`, `deepseek/deepseek-chat`, `meta-llama/llama-3.3-70b-instruct:free`, `openrouter/auto:free`.

**Without an API key**, the tool uses a deterministic fallback engine that computes an estimated remediation cost from actual finding counts (no marketing template). AI is never used to invent findings.

---

## Reports

Every scan produces a timestamped report set in `./reports/`:

| Format          | Audience              | Notes |
|-----------------|-----------------------|-------|
| **HTML**        | Stakeholders / clients| Self-contained, embedded Chart.js, search/filter, compliance matrix |
| **DOCX**        | Auditors              | Cover page, TOC, executive summary, remediation roadmap |
| **PDF**         | Print / sign-off      | A4 via Playwright (`--pdf`) |
| **JSON**        | Machines              | Full structured findings |
| **JSONL**       | Streaming pipelines   | Newline-delimited |
| **SARIF 2.1.0** | CI/CD                 | GitHub Advanced Security / DefectDojo / any SARIF sink (`--sarif`) |
| **CSV**         | Spreadsheets          | CVSS, verification status, methodology, compliance mapping |
| **SBOM**        | Supply chain          | CycloneDX 1.5 (`--sbom`) |

---

## Scope, safety, and rate limiting

```bash
# Restrict to specific hosts (default: target host only — subdomains require explicit --scope)
python main.py https://app.client.com --scope app.client.com --scope api.client.com

# Exclude paths (e.g. logout, payment, account-deletion endpoints)
python main.py https://app.client.com --exclude /logout --exclude /payment

# Cap requests per second across the entire scan (production scans)
# --rate-limit installs a process-wide token bucket via a one-time patch
# of requests.Session.send, so every scanner module — not just the
# orchestrator — honours the cap. Recommended values:
#   5  — bug bounty / shared infrastructure (conservative)
#   10 — authorized client production (moderate)
#   0  — authorized staging / dedicated host (uncapped, default)
python main.py https://app.client.com --rate-limit 5

# Authenticated scan via cookie
python main.py https://app.client.com --cookie "session=abc123" --authorized

# Authenticated scan via form login
python main.py https://app.client.com --username admin --password secret --authorized

# Proxy through Burp Suite / mitmproxy for traffic inspection
python main.py https://app.client.com --proxy http://127.0.0.1:8080
```

Findings outside scope or matching an `--exclude` pattern are filtered before they are added to the report — they never appear in any output format.

---

## CLI reference

```text
python main.py [URL] [options]

Positional:
  URL                       Target URL (https://...). Optional if --source is given.

Scan control:
  --deep / --no-deep        Deep recon, 500-page crawl, full injection params  [default: on]
  --validate / --no-validate  Active exploit confirmation                       [default: on]
  --headless / --no-headless  Playwright JS rendering + DOM XSS                 [default: on]
  --methodology, -m         all | owasp | asvs | wstg | nist | ptes | osstmm  [default: all]
  --source, -s PATH         Source code directory for SAST audit
  --combined                Run web + SAST together
  --profile                 full | quick | compliance | api | network          [default: full]

Authentication:
  --cookie  STR             Session cookie (e.g. "session=abc123")
  --auth-header STR         Custom auth header (e.g. "Authorization: Bearer x")
  --username / --password   Form-based login credentials

Scope & safety:
  --scope HOST              Allowed host (repeat for multiple)
  --exclude PATTERN         Skip URLs containing this substring (repeat)
  --rate-limit N            Max requests/second per host (0 = no limit)
  --authorized              Skip the interactive legal-notice prompt
  --proxy URL               Route all requests through a proxy

Output:
  --output, -o DIR          Report output directory                           [default: ./reports]
  --pdf                     Generate PDF (requires Playwright)
  --sarif                   Generate SARIF v2.1.0 for CI/CD
  --sbom                    Generate CycloneDX 1.5 SBOM
  --scan-id ID              Unique ID embedded in report filenames

Information & UX:
  --interactive, -i         Rich-UI menu mode
  --guide, -g               Full user guide
  --list-methodologies      List supported testing methodologies
  --list-models             List available OpenRouter AI models
  --no-ai                   Skip the AI analysis phase
  --version                 Show version
```

---

## CI/CD integration

`.github/workflows/security-scan.yml` runs the scanner on push, PR, and weekly cron, then uploads SARIF to GitHub Advanced Security.

```yaml
- name: Run security scan
  run: python main.py ${{ inputs.target_url }} --sarif --authorized --output ./reports
- name: Upload to GHAS
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ./reports/findings_*.sarif
```

Pre-commit hooks (`.pre-commit-config.yaml`) run `bandit`, `flake8`, `detect-secrets`, and `detect-private-key` on every commit.

---

## Standards

| Methodology           | Coverage |
|-----------------------|----------|
| **OWASP Top 10 2021** | A01–A10 with per-methodology filter |
| **OWASP ASVS v4.0.3** | V1–V14 (architecture, auth, session, access control, validation, crypto, comms, config) |
| **OWASP WSTG v4.2**   | INFO–LOGIC across 12 testing categories |
| **NIST SP 800-115**   | Access control, auth, audit, encryption, configuration, patch management |
| **NIST SP 800-53**    | AC, AU, IA, SC, SI control family mapping in reports |
| **PTES**              | Intelligence gathering through reporting (6 phases) |
| **OSSTMM**            | Channel security, spectrum, communications, human, operational |

**Compliance mapping in reports:** PCI-DSS v4.0, GDPR, HIPAA, ISO 27001, SOC 2, FedRAMP.

---

## Testing

```bash
pip install pytest
python -m pytest tests/ --ignore=tests/integration -v       # 83 unit tests
docker compose up -d                                        # start DVWA + Juice Shop
python -m pytest tests/integration -v -m integration        # vs real vulnerable apps
```

The test suite includes:

- **`test_orchestrator_wiring.py`** — regression test that fails if any dedicated scanner becomes dead code, if fake OpenRouter model IDs reappear, if the `$500K-$2M` marketing template comes back, or if placeholder CVE IDs sneak into the dependency dict.
- **`test_verifier.py`** — parametrised tests across observational, active, and recheck paths
- **`tests/integration/test_dvwa.py`** — runs the full pipeline against DVWA and Juice Shop, asserts that the injection engine flags DVWA's SQLi-low endpoint, and that the SAST scanner detects seeded secrets

---

## Architecture

```
main.py                          Entry point
├── cli/
│   ├── parser.py                argparse + scope/exclude/rate-limit
│   ├── interactive.py           Rich-UI menu mode
│   ├── guide.py                 In-tool user guide
│   ├── display.py               Result summary & finding details
│   └── ui.py                    Banner, phases, console helpers
├── core/
│   ├── ai_engine.py             OpenRouter integration + deterministic fallback
│   ├── cvss.py                  CVSS 3.1 calculator + business-impact + compliance map
│   ├── storage.py               SQLite scan history for trend charts
│   ├── environment.py           First-run setup (deps, Playwright, API key, legal)
│   ├── dependency_manager.py    Auto-installer (pip + Playwright Chromium)
│   ├── headless_browser.py      Playwright wrapper (SPA crawl, DOM XSS, PDF)
│   └── branding.py              Brand assets / colors / icons
├── scanner/
│   ├── orchestrator.py          12-phase pipeline coordinator
│   ├── launcher.py              scan_target() / scan_target_rich()
│   ├── crawler.py               Async crawler with form / endpoint / JS extraction
│   ├── recon_scanner.py         OSINT, DNS, WHOIS, tech fingerprint
│   ├── advanced_recon.py        crt.sh, Google dorking, S3 enumeration, takeover
│   ├── network_scanner.py       Ports, TLS, DNS security, security headers
│   ├── vulnerability_scanner.py Web vuln engine (OWASP Top 10 + 30+ extras)
│   ├── api_scanner.py           REST, GraphQL, gRPC, OpenAPI
│   ├── auth_scanner.py          JWT/OAuth/SAML/OIDC/MFA/session
│   ├── jwt_scanner.py           Dedicated JWT attacks
│   ├── xxe_scanner.py           Classic / OOB / XInclude / SVG / error-based / SOAP
│   ├── http_smuggling_scanner.py CL.TE / TE.CL / TE.TE / h2c
│   ├── padding_oracle_scanner.py CBC-PKCS7 oracle
│   ├── deserialization_scanner.py Java / PHP / Python / .NET / Node.js
│   ├── injection_engine.py      35+ injection types + CSRF-aware POST + DOM-aware XSS
│   ├── fuzzer.py                Param fuzzing, hidden files, WAF detection
│   ├── source_code_scanner.py   SAST: 45+ patterns + 85+ secrets
│   ├── dependency_scanner.py    OSV.dev + NVD + GitHub Advisory
│   ├── exploit_engine.py        PoC generation
│   ├── exploit_validator.py     Safe active confirmation
│   ├── verifier.py              Multi-method verification + recheck
│   ├── infrastructure.py        Sessions, WAF bypass, proxy, token-bucket rate limiter
│   ├── form_authenticator.py    CSRF-aware form login automation
│   ├── oast_detector.py         Out-of-band callback (used by XXE scanner)
│   └── ai_business_logic.py     LLM-proposed test cases + deterministic fallback
├── reporter/
│   ├── report_generator.py      HTML with Chart.js, compliance matrix
│   ├── docx_reporter.py         Professional DOCX
│   ├── sarif_exporter.py        SARIF v2.1.0
│   └── __init__.py              JSON / JSONL / CSV / PDF wiring
├── tests/
│   ├── test_orchestrator_wiring.py  Regression: dead-code + marketing-text guard
│   ├── test_verifier.py             Parametrised verifier behaviour
│   ├── test_injection_engine.py     Engine init + URL building
│   ├── test_vulnerability_scanner.py
│   ├── test_report_generator.py     SARIF / HTML / CSV
│   ├── test_infrastructure.py       Token bucket + manager
│   ├── test_helpers.py              URL validation + severity enum + thread pool
│   ├── test_main.py                 CLI parser
│   └── integration/test_dvwa.py     DVWA + Juice Shop end-to-end
├── utils/
│   └── helpers.py               URL validation + VulnSeverity enum + safe TPE + StructuredLogger
├── docker-compose.yml           DVWA + Juice Shop targets for integration tests
├── requirements.txt
└── run.bat                      Windows menu wrapper with auto-install
```

---

## Authorization & legal

This tool performs **active security testing**. Many of its checks are indistinguishable from real attacks to a defender. **You must have written authorization from the target's owner before running it.** Unauthorised scanning may violate computer-misuse statutes including the US CFAA, the UK Computer Misuse Act 1990, and equivalent legislation worldwide.

For bug-bounty work: use this tool only against targets explicitly listed in a program's scope. Read the program's rules of engagement before pointing the scanner anywhere — many programs prohibit automated scanners outright.

The `--authorized` flag exists for CI/CD use; outside CI/CD, the tool prompts you to confirm authorization interactively.

Vulnerability disclosure for this tool itself: see [SECURITY.md](SECURITY.md). Contributing guidelines: [CONTRIBUTING.md](CONTRIBUTING.md). Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## Author

**Jit Banerjee** — Cehpoint

- GitHub: [github.com/colourfulhacker](https://github.com/colourfulhacker)
- Website: [cehpoint.co.in](https://cehpoint.co.in)
- Email: jit@cehpoint.co.in

## License

MIT — see [LICENSE](LICENSE).
