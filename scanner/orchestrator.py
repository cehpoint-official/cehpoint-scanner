import asyncio, json, os, re, time, sys, logging
from datetime import datetime
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError

logger = logging.getLogger("cehpoint")

from utils.helpers import validate_url, VulnSeverity, get_ip_address
from core.cvss import CVSS3Calculator, BUSINESS_IMPACT, REMEDIATION, COMPLIANCE_MAP, RiskAssessment
from core.ai_engine import SuperpowerAI
from core.storage import ScanStorage

from scanner.crawler import WebCrawler
from scanner.injection_engine import InjectionEngine
from scanner.auth_scanner import AuthSecurityScanner
from scanner.api_scanner import APIScanner
from scanner.recon_scanner import ReconScanner
from scanner.network_scanner import NetworkScanner
from scanner.exploit_engine import ExploitEngine
from scanner.advanced_recon import AdvancedRecon
from scanner.fuzzer import Fuzzer
from scanner.infrastructure import InfrastructureManager, WAFDetector, build_hardened_session
from scanner.verifier import FindingVerifier
from scanner.vulnerability_scanner import VulnerabilityScanner
from scanner.exploit_validator import ExploitValidator
from scanner.dependency_scanner import DependencyScanner
from core.dependency_manager import (
    instant_dependency_scan_result,
    resolve_headless_browser,
    should_bypass_headless,
    should_bypass_slow_scans,
)

# The 5 previously dead scanners
from scanner.xxe_scanner import XXEScanner
from scanner.http_smuggling_scanner import HttpSmugglingScanner
from scanner.jwt_scanner import JWTScanner
from scanner.padding_oracle_scanner import PaddingOracleScanner
from scanner.deserialization_scanner import DeserializationScanner

# AI-augmented + Playwright-augmented scanners (v5.3)
from scanner.ai_business_logic import AIBusinessLogicScanner
from scanner.stored_xss_scanner import StoredXSSScanner
from scanner.ai_triage import AITriage

# CMS-specific + JS-bundle scanners (v5.4)
from scanner.wordpress_scanner import WordPressScanner
from scanner.js_secret_extractor import JSSecretExtractor

cvss_calc = CVSS3Calculator()

# Max chars for GUI / CLI live action panel (avoid mid-word truncation)
_EXPLOIT_VAL_PANEL_MAX = 72

_VALIDATOR_LABELS = {
    'logic': 'Logic Flaw',
    'xss': 'XSS',
    'sqli': 'SQLi',
    'nosqli': 'NoSQLi',
    'cmdi': 'CMDi',
    'ssti': 'SSTI',
    'lfi': 'LFI',
    'ssrf': 'SSRF',
    'infra': 'Infra',
    'open_port': 'Open Port',
    'redirect': 'Open Redirect',
    'crlf': 'CRLF',
    'graphql': 'GraphQL',
    'jwt': 'JWT',
    'prototype': 'Proto Pollution',
    'race': 'Race Cond.',
    'rate_limit': 'Rate Limit',
    'cloud_bucket': 'Cloud Bucket',
    'sanitize': 'Input',
    'orchestrator_guard': 'Guard',
    'none': 'General',
}


def _truncate_panel(text: str, max_len: int = _EXPLOIT_VAL_PANEL_MAX) -> str:
    """Trim to *max_len* on a word boundary; never return empty."""
    text = re.sub(r'\s+', ' ', (text or '').strip())
    if not text:
        return 'No details'
    if len(text) <= max_len:
        return text
    cut = text[: max_len - 1].rstrip()
    if ' ' in cut:
        cut = cut.rsplit(' ', 1)[0]
    return f'{cut}\u2026'


def _short_finding_label(finding: dict, result: dict) -> str:
    validator = str(result.get('validator') or '').lower()
    if validator in _VALIDATOR_LABELS:
        return _VALIDATOR_LABELS[validator]
    vtype = str(finding.get('type') or 'Finding').strip()
    if len(vtype) > 32:
        vtype = vtype[:29].rstrip() + '\u2026'
    return vtype or 'Finding'


def _compress_validation_outcome(result: dict) -> str:
    """Map verbose validator evidence to a short dashboard-friendly outcome."""
    ok = bool(result.get('exploit_successful'))
    raw = str(result.get('exploit_evidence') or result.get('reason') or '')
    raw = raw.split('| Trace:')[0].strip()
    low = raw.lower()
    http_m = re.search(r'\bHTTP\s*(\d{3})\b', raw, re.I) or re.search(r'\b(\d{3})\b', raw)
    code = http_m.group(1) if http_m else None

    if not raw:
        return 'Confirmed' if ok else 'Unconfirmed (No Details)'

    if ok:
        if code:
            return f'Confirmed (HTTP {code})'
        return 'Confirmed'

    # --- failure summaries (ordered most-specific first) ---
    if 'no injectable parameter' in low or 'infrastructure' in low or 'not eligible' in low:
        return 'Skipped (No Param Map)'
    if 'logical flaw not confirmed' in low or result.get('validator') == 'logic':
        if code == '401' or code == '403' or 'access denied' in low:
            return f'Unconfirmed (HTTP {code or "403"} / Access Denied)'
        if code and ('insufficient' in low or 'body signals' in low):
            return f'Unconfirmed (HTTP {code} / Insufficient Evidence)'
        if code:
            return f'Unconfirmed (HTTP {code})'
        return 'Unconfirmed (Insufficient Evidence)'
    if 'sqli not confirmed' in low:
        return f'Unconfirmed (SQLi Checks Failed{f"; HTTP {code}" if code else ""})'
    if 'xss not confirmed' in low or 'encoded' in low:
        return f'Unconfirmed (No Reflection{ f"; HTTP {code}" if code else ""})'
    if 'ssrf not confirmed' in low:
        return 'Unconfirmed (No Internal Reach)'
    if 'no validator' in low:
        return 'Skipped (No Validator)'
    if 'value error' in low or 'type error' in low:
        return 'Error (Type/Value)'
    if 'transport error' in low or 'replay failed' in low:
        return f'Unconfirmed (Network{ f"; HTTP {code}" if code else ""})'
    if code and 'insufficient' in low:
        return f'Unconfirmed (HTTP {code} / Insufficient Evidence)'

    brief = re.split(r'[.;|]', raw, maxsplit=1)[0].strip()
    brief = _truncate_panel(brief, 36)
    if code and code not in brief:
        return f'Unconfirmed (HTTP {code} / {brief})'
    return f'Unconfirmed ({brief})'


def format_exploit_validation_live_status(
    finding: dict,
    result: dict,
    max_len: int = _EXPLOIT_VAL_PANEL_MAX,
) -> str:
    """Concise live-panel line, e.g. 'Logic Flaw: Unconfirmed (HTTP 200 / Insufficient Evidence)'."""
    label = _short_finding_label(finding, result)
    outcome = _compress_validation_outcome(result)
    return _truncate_panel(f'{label}: {outcome}', max_len)


class ScanOrchestrator:
    def __init__(self, target_url: str, deep_scan: bool = False,
                 methodology: str = 'all', timeout: int = 15,
                 use_ai: bool = True, cookie: str = None, auth_header: str = None,
                 validate: bool = False, headless: bool = False,
                 proxy: str = None, scope: list = None, exclude: list = None,
                 rate_limit: float = 0.0, scan_id: str = None,
                 wordlist_path: str = None):
        self.target_url = validate_url(target_url)
        self.deep_scan = deep_scan
        self.methodology = methodology.lower()
        self.timeout = timeout
        self.use_ai = use_ai
        self.cookie = cookie
        self.auth_header = auth_header
        self.validate = validate
        self.headless = headless
        self.parsed = urlparse(self.target_url)
        self.domain = self.parsed.netloc
        # Scope/exclude: default scope is the target host; widen with --scope
        self.scope_hosts = set(scope or []) | {self.domain}
        self.exclude_patterns = list(exclude or [])
        self.rate_limit = rate_limit
        self.scan_id = scan_id
        self.wordlist_path = wordlist_path
        # Lazy-load to keep memory low if a huge SecLists file is supplied.
        self._wordlist_cache: list | None = None
        self.all_findings = []
        self.crawl_results = {'pages': [], 'forms': [], 'endpoints': set(), 'js_files': []}
        self.recon_data = {}
        self.network_data = {}
        self.ai_analysis = None
        self.advanced_recon_data = {}
        self.fuzzer_data = {}
        self.infrastructure = InfrastructureManager({"rate_limit": self.rate_limit})
        # Install a process-wide rate limiter so every requests.Session
        # (including the dozens created inside individual scanner modules)
        # honours --rate-limit, not just traffic that goes through the
        # InfrastructureManager.
        if self.rate_limit and self.rate_limit > 0:
            try:
                from scanner.infrastructure import enable_global_rate_limit
                enable_global_rate_limit(self.rate_limit)
            except Exception:
                pass
        self.live_detail = 'Initializing...'
        self.live_findings_count = 0
        self.live_last_finding = ''
        self.live_phase_progress = {}
        self.verifier = FindingVerifier(timeout=timeout)
        self.verification_stats = {'verified': 0, 'unverified': 0, 'total': 0}
        self.headless_browser = None
        self.exploit_validator = None
        if proxy:
            self.infrastructure.set_proxy(proxy)
        if validate:
            self.exploit_validator = ExploitValidator(timeout=timeout)
        self.exploit_validation_stats = {'attempted': 0, 'confirmed': 0, 'failed': 0}
        self.ai_attack_chains = []
        self._apply_auth()

    def _apply_auth(self):
        session = self.infrastructure.get_session()
        if self.cookie:
            session.headers['Cookie'] = self.cookie
        if self.auth_header:
            if ':' in self.auth_header:
                key, val = self.auth_header.split(':', 1)
                session.headers[key.strip()] = val.strip()
            else:
                session.headers['Authorization'] = self.auth_header
        self._auth_session = session
        self._auth_refresh_time = 0

    def _refresh_auth_if_needed(self):
        if not self.cookie and not self.auth_header:
            return
        if time.time() - self._auth_refresh_time < 120:
            return
        self._auth_refresh_time = time.time()
        try:
            r = self._auth_session.get(self.target_url, timeout=10, verify=False)
            if r.status_code in (401, 403):
                self.live_detail = 'Auth session expired - re-applying credentials'
                self._apply_auth()
        except:
            pass

    def run_all(self, progress_callback=None) -> dict:
        """Run complete audit across all modules (parallel for independent phases)"""
        start_time = time.time()

        if self.headless:
            if should_bypass_headless():
                self.headless_browser = resolve_headless_browser(timeout=self.timeout)
                self.live_detail = 'Headless verification bypassed (findings pass through unchanged)'
                if self.exploit_validator:
                    self.exploit_validator.headless = None
            else:
                try:
                    import asyncio
                    loop = asyncio.new_event_loop()
                    asyncio.set_event_loop(loop)
                    browser = resolve_headless_browser(timeout=self.timeout)
                    self.headless_browser = loop.run_until_complete(browser.start())
                    loop.close()
                    if self.headless_browser and getattr(self.headless_browser, 'available', False):
                        self.live_detail = 'Headless browser ready'
                        if self.exploit_validator:
                            self.exploit_validator.headless = self.headless_browser
                    else:
                        self.live_detail = 'Headless browser requested but Playwright not installed'
                        if self.exploit_validator:
                            self.exploit_validator.headless = None
                except Exception as e:
                    self.headless_browser = None
                    self.live_detail = f'Headless browser unavailable: {str(e)[:40]}'
                    if self.exploit_validator:
                        self.exploit_validator.headless = None

        # ── WAF Fingerprinting ─────────────────────────────────────────────
        # Probe before any other module touches the target so we can
        # auto-throttle if a high-sensitivity WAF is detected.
        self.waf_result = None
        try:
            self.live_detail = 'Fingerprinting WAF / CDN...'
            waf_detector = WAFDetector(self.target_url, timeout=min(self.timeout, 10))
            self.waf_result = waf_detector.detect()
            if self.waf_result.detected:
                waf_rate = self.waf_result.recommended_rate
                self.live_detail = (
                    f'WAF detected: {self.waf_result.vendor} '
                    f'— throttling to {waf_rate} req/s'
                )
                # Only lower the rate, never raise it above what user asked
                if self.rate_limit <= 0 or waf_rate < self.rate_limit:
                    self.rate_limit = waf_rate
                    try:
                        from scanner.infrastructure import enable_global_rate_limit
                        enable_global_rate_limit(self.rate_limit)
                    except Exception:
                        pass
            else:
                self.live_detail = 'No WAF detected — proceeding at full speed'
        except Exception as e:
            logger.warning(f"WAF probe failed: {e}")
            self.live_detail = f'WAF probe failed: {str(e)[:45]}'
        # ──────────────────────────────────────────────────────────────────

        self._run_phase('reconnaissance', self._phase_recon, progress_callback)

        parallel_group_1 = [
            ('advanced_recon', self._phase_advanced_recon),
            ('crawling', self._phase_crawl),
            ('network_scan', self._phase_network),
        ]
        with ThreadPoolExecutor(max_workers=3) as pex:
            pfuts = {}
            for pname, pfunc in parallel_group_1:
                pfuts[pex.submit(self._run_phase_wrapper, pname, pfunc, progress_callback)] = pname
            for pf in as_completed(pfuts):
                pass

        self._run_phase('fuzzing', self._phase_fuzzing, progress_callback)

        ai_guidance = {}
        if self.use_ai:
            self.live_detail = 'Consulting AI for intelligent scan guidance...'
            try:
                ai = SuperpowerAI()
                recon_summary = {
                    'ip': self.network_data.get('ip'),
                    'ports': [p.get('port') for p in self.network_data.get('ports', [])],
                    'technologies': [t.get('name') for t in self.recon_data.get('technologies', [])]
                }
                ai_guidance = ai.intelligent_scan_guidance(self.target_url, recon_summary)
                if 'priority_checks' in ai_guidance:
                    self.live_detail = f"AI prioritized: {', '.join(ai_guidance.get('priority_checks', [])[:3])}"
            except Exception as e:
                self.live_detail = 'AI guidance failed, proceeding with standard methodology.'

        parallel_group_2 = [
            ('web_scan', self._phase_web_scan),
            ('owasp_scan', self._phase_owasp),
            ('api_scan', self._phase_api),
            ('auth_scan', self._phase_auth),
            ('xxe_scan', self._phase_xxe),
            ('smuggling_scan', self._phase_smuggling),
            ('oracle_scan', self._phase_oracle),
            ('jwt_scan', self._phase_jwt),
            ('deserialization_scan', self._phase_deserialization),
        ]
        with ThreadPoolExecutor(max_workers=6) as pex2:
            pfuts2 = {}
            for pname, pfunc in parallel_group_2:
                pfuts2[pex2.submit(self._run_phase_wrapper, pname, pfunc, progress_callback)] = pname
            for pf in as_completed(pfuts2):
                pass

        self.live_detail = 'Starting injection testing...'
        # WordPress / CMS-specific scan (free no-op if site isn't WP) +
        # JS-bundle secret & endpoint extraction. Both run BEFORE injection
        # because they can add new endpoints to the crawl pool that the
        # injection engine will then test.
        self._run_phase('wordpress_scan', self._phase_wordpress, progress_callback)
        self._run_phase('js_bundle_scan', self._phase_js_bundles, progress_callback)

        injection_payloads = ai_guidance.get('custom_payloads', [])
        self._run_phase('injection', lambda: self._phase_injection(injection_payloads), progress_callback)

        # AI-driven business-logic phase + Playwright stored-XSS phase
        # (parallel, both AI/headless-aware, both safe no-ops if unavailable)
        self._run_phase('business_logic', self._phase_business_logic, progress_callback)
        if (self.headless and self.headless_browser
                and getattr(self.headless_browser, 'available', False)
                and not should_bypass_headless()):
            self._run_phase('stored_xss', self._phase_stored_xss, progress_callback)

        self._run_phase('dependency_scan', self._phase_dependency_scan, progress_callback)

        if self.validate:
            self._run_phase('exploit_validation', self._phase_exploit_validation, progress_callback)

        self._run_phase('ai_analysis', self._phase_ai, progress_callback)

        # Evidence capture — raw HTTP request/response transcripts and
        # (in deep mode) Playwright screenshots for the top findings.
        # This is what turns a scanner report into something a developer
        # can reproduce without re-running the scanner.
        self._run_phase('evidence_capture', self._phase_evidence_capture, progress_callback)

        # Post-scan AI triage: false-positive flagging, severity adjustments,
        # multi-vulnerability attack-chain construction. Falls back to a
        # deterministic duplicate-collapse when the LLM is unavailable.
        self._run_phase('ai_triage', self._phase_ai_triage, progress_callback)

        unverified = [f for f in self.all_findings if not f.get('verified')]
        if unverified:
            self.live_detail = f'Re-checking {len(unverified)} unverified findings...'
            self.verifier.recheck_unverified(unverified)
        still_unverified = [f for f in self.all_findings if not f.get('verified')]
        for f in still_unverified:
            conf = f.get('verification', {}).get('confidence', 'none')
            if conf in ('none', 'low') and f.get('severity') in ('Critical', 'High'):
                f['severity'] = 'Info'
                f['cvss'] = {'score': 0.0, 'vector': 'N/A'}
                f['note'] = 'Unverifiable - severity downgraded from automated scan'
            elif f.get('type', '').startswith('Security Header Missing'):
                f['verification'] = {'verified': False, 'confidence': 'high',
                    'method': 'Header re-check', 'detail': 'Confirmed absent on independent check'}
        self.verification_stats['verified'] = sum(1 for f in self.all_findings if f.get('verified'))
        self.verification_stats['unverified'] = len(self.all_findings) - self.verification_stats['verified']
        self.verification_stats['total'] = len(self.all_findings)

        self.vulnerabilities = [f for f in self.all_findings if f.get('category') != 'observation']
        self.observations = [f for f in self.all_findings if f.get('category') == 'observation']

        if self.headless_browser:
            try:
                import asyncio
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                loop.run_until_complete(self.headless_browser.stop())
                loop.close()
            except:
                pass

        elapsed = time.time() - start_time
        results = {
            'findings': self.all_findings,
            'vulnerabilities': self.vulnerabilities,
            'observations': self.observations,
            'crawl_results': self.crawl_results,
            'recon': self.recon_data,
            'network': self.network_data,
            'ai_analysis': self.ai_analysis,
            'advanced_recon': self.advanced_recon_data,
            'fuzzer': self.fuzzer_data,
            'duration': elapsed,
            'target': self.target_url,
            'exploit_validation': self.exploit_validation_stats,
            'headless_used': self.headless and self.headless_browser is not None and self.headless_browser.available,
            'ai_attack_chains': self.ai_attack_chains,
            'waf': {
                'detected': self.waf_result.detected if self.waf_result else False,
                'vendor': self.waf_result.vendor if self.waf_result else 'Unknown',
                'recommended_rate': self.waf_result.recommended_rate if self.waf_result else 10.0,
                'evidence': self.waf_result.evidence if self.waf_result else '',
            } if self.waf_result else None,
        }
        try:
            storage = ScanStorage()
            storage.save_scan(results)
        except:
            pass
        return results

    def _run_phase_wrapper(self, name, func, progress_callback=None):
        try:
            return self._run_phase(name, func, progress_callback)
        except:
            return None

    def _run_phase(self, name, func, progress_callback=None):
        # Cooperative cancellation — the GUI sets `_gui_stop = True` on this
        # orchestrator instance when the user clicks Stop Scan. We honour it
        # at every phase boundary so a long deep scan can be aborted cleanly
        # (without QThread.terminate(), which can corrupt sessions + DBs).
        if getattr(self, '_gui_stop', False):
            self.live_phase_progress[name] = 'skipped'
            if progress_callback:
                try:
                    progress_callback(name, 'error', 'cancelled')
                except Exception:
                    pass
            return None
        try:
            self.live_detail = f'Starting {name.replace("_"," ").title()}...'
            self.live_phase_progress[name] = 'running'
            if progress_callback:
                progress_callback(name, 'running')
            result = func()
            self.live_phase_progress[name] = 'done'
            if progress_callback:
                progress_callback(name, 'done', result)
            return result
        except Exception as e:
            self.live_phase_progress[name] = 'error'
            self.live_detail = f'Error in {name}: {str(e)[:50]}'
            if progress_callback:
                progress_callback(name, 'error', str(e)[:30])
        return None

    def _phase_recon(self) -> dict:
        if not self.deep_scan:
            return {'quick': True}
        recon = ReconScanner(self.target_url, timeout=self.timeout)
        data = recon.get_full_recon()
        self.recon_data = data

        if data.get('interesting_files'):
            for f in data['interesting_files'][:20]:
                category = f.get('category', 'unknown')
                # Public-by-design files (robots.txt, sitemap.xml, security.txt,
                # favicon.ico, humans.txt, ads.txt) are NOT findings. Their
                # presence is correct, standards-compliant behavior.
                if category == 'public_by_design':
                    continue
                # Public metadata (README, openapi.json, package.json) is a
                # recon datapoint, not a vulnerability. Skip entirely; the
                # crawler/fuzzer can still flag it later if it leads to
                # something exploitable.
                if category == 'public_metadata':
                    continue
                # Real concern paths get their actual severity.
                if category == 'sensitive_high':
                    sev = VulnSeverity.HIGH
                elif category == 'sensitive_medium':
                    sev = VulnSeverity.MEDIUM
                else:
                    # Unknown category — be conservative
                    sev = VulnSeverity.LOW
                self._add_finding(
                    f"Sensitive File Exposed: {f['path']}", sev,
                    f['url'],
                    f"{f['path']} returned HTTP 200 with {f['size']} bytes of content "
                    f"({f.get('type','unknown content type')}). This file typically "
                    f"contains credentials, configuration, or version-control metadata "
                    f"and should not be reachable from the public web.",
                    f['url'], evidence_full=str(f),
                )

        # WAF detection and technology stack are recon datapoints, not
        # findings. They get attached to the recon section of the report
        # for context but do not pollute the findings list.

        return data

    def _phase_crawl(self) -> dict:
        if sys.platform == 'win32':
            try:
                asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
            except:
                pass

        max_pages = 500 if self.deep_scan else 150
        crawler = WebCrawler(self.target_url, max_pages=max_pages, timeout=self.timeout,
                             headless_browser=self.headless_browser)

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            results = loop.run_until_complete(crawler.crawl())
        finally:
            loop.close()

        self.crawl_results = results

        if self.headless and self.headless_browser and self.headless_browser.available:
            self.live_detail = 'Discovering SPA routes via headless browser...'
            try:
                spa_routes = loop.run_until_complete(self.headless_browser.find_spa_routes(self.target_url))
                for route in spa_routes:
                    if route not in self.crawl_results['endpoints']:
                        self.crawl_results['endpoints'].add(route)
                self.live_detail = f'SPA: found {len(spa_routes)} routes'
            except:
                pass

        return results

    def _phase_network(self) -> dict:
        net = NetworkScanner(self.target_url, timeout=self.timeout)
        self.live_detail = 'Resolving target IP address...'
        data = net.full_network_scan()
        self.network_data = data

        ip = data.get('ip', '')
        if ip:
            self._add_finding(
                'Target IP Address', VulnSeverity.INFO,
                self.target_url, f'Target resolved to IP: {ip}',
                ip
            )

        ports = data.get('ports', [])
        self.live_detail = f'Analyzing {len(ports)} open ports...'
        for p in ports:
            port = p['port']
            service = p['service']
            sev = VulnSeverity.INFO if port in [80, 443, 8080, 8443] else \
                  VulnSeverity.MEDIUM if port in [21, 22, 25, 53, 110, 143] else \
                  VulnSeverity.HIGH
            self._add_finding(
                'Open Network Port', sev,
                f'{self.target_url}:{port}',
                f'Port {port}/{service} is open',
                f'{ip}:{port} ({service})',
                methodology_tags=['NIST SP 800-115', 'PTES']
            )

        ssl = data.get('ssl_tls', {})
        self.live_detail = 'Analyzing SSL/TLS configuration...'
        for issue in ssl.get('issues', []):
            sev = VulnSeverity.CRITICAL if 'expired' in issue.lower() else VulnSeverity.HIGH
            self._add_finding(
                'SSL/TLS Issue', sev,
                self.target_url, issue, issue,
                methodology_tags=['NIST SP 800-115', 'OSSTMM']
            )

        dns = data.get('dns_security', {})
        for issue in dns.get('issues', []):
            self._add_finding(
                'DNS Security Issue', VulnSeverity.MEDIUM,
                self.target_url, issue, issue,
                methodology_tags=['OSSTMM']
            )

        return data

    def _phase_web_scan(self) -> list:
        all_findings = []
        self.live_detail = 'Checking security headers...'
        self._check_security_headers_basic()
        return all_findings

    def _phase_xxe(self) -> list:
        self.live_detail = 'Running specialized web scanners (XXE)...'
        try:
            xxe = XXEScanner(self.target_url, timeout=self.timeout)
            findings = xxe.scan()
            for f in findings:
                self._add_finding(f.get('type', 'XXE'), f.get('severity', 'High'),
                    f.get('url', self.target_url), f.get('evidence', '')[:200],
                    f.get('evidence', '')[:500], extra=f)
            return findings
        except: return []

    def _phase_smuggling(self) -> list:
        self.live_detail = 'Running specialized web scanners (HTTP Smuggling)...'
        try:
            smuggling = HttpSmugglingScanner(self.target_url, timeout=self.timeout)
            findings = smuggling.scan()
            for f in findings:
                self._add_finding(f.get('type', 'HTTP Smuggling'), f.get('severity', 'High'),
                    f.get('url', self.target_url), f.get('evidence', '')[:200],
                    f.get('evidence', '')[:500], extra=f)
            return findings
        except: return []

    def _phase_oracle(self) -> list:
        self.live_detail = 'Running specialized web scanners (Padding Oracle)...'
        try:
            oracle = PaddingOracleScanner(self.target_url, timeout=self.timeout)
            findings = oracle.scan()
            for f in findings:
                self._add_finding(f.get('type', 'Padding Oracle'), f.get('severity', 'High'),
                    f.get('url', self.target_url), f.get('evidence', '')[:200],
                    f.get('evidence', '')[:500], extra=f)
            return findings
        except: return []

    def _check_security_headers_basic(self):
        try:
            import requests
            resp = requests.get(self.target_url, timeout=8, verify=False)
            h = {k.lower(): v for k, v in resp.headers.items()}

            checks = {
                'strict-transport-security': ('Missing HSTS header', VulnSeverity.MEDIUM),
                'x-frame-options': ('Missing clickjacking protection (XFO)', VulnSeverity.MEDIUM),
                'x-content-type-options': ('Missing MIME-sniffing protection', VulnSeverity.LOW),
                'content-security-policy': ('Missing CSP header', VulnSeverity.MEDIUM),
                'referrer-policy': ('Missing Referrer-Policy header', VulnSeverity.LOW),
                'permissions-policy': ('Missing Permissions-Policy header', VulnSeverity.LOW),
            }
            for header, (desc, sev) in checks.items():
                if header not in h:
                    self._add_finding(f'Security Header Missing: {header}', sev,
                        self.target_url, desc, f'Header {header} not set')

            if 'x-powered-by' in h:
                self._add_finding('Server Version Disclosure', VulnSeverity.LOW,
                    self.target_url, f'Server header exposes version: {h["x-powered-by"]}',
                    h['x-powered-by'])

            if 'server' in h:
                self._add_finding('Server Header Disclosure', VulnSeverity.INFO,
                    self.target_url, f'Server: {h["server"]}', h['server'])

        except:
            pass

    def _phase_owasp(self) -> list:
        self.live_detail = 'Running OWASP Top 10 checks...'
        try:
            vuln = VulnerabilityScanner(self.target_url, timeout=self.timeout, methodology=self.methodology)
            findings = vuln.scan_all(self.crawl_results)
            existing_types = {(f.get('type',''), f.get('url','')) for f in self.all_findings}
            new_count = 0
            for f in findings:
                key = (f.get('type',''), f.get('url',''))
                if key not in existing_types:
                    existing_types.add(key)
                    f['verified'] = False
                    f['verification'] = self.verifier.verify(f)
                    self.all_findings.append(f)
                    if f.get('verified'):
                        self.verification_stats['verified'] += 1
                    else:
                        self.verification_stats['unverified'] += 1
                    self.verification_stats['total'] += 1
                    new_count += 1
            self.live_findings_count = len(self.all_findings)
            if new_count:
                self.live_last_finding = f'OWASP: {new_count} new findings'
            return findings
        except Exception as e:
            self.live_detail = f'OWASP scan issue: {str(e)[:40]}'
            return []

    def _phase_api(self) -> list:
        api = APIScanner(self.target_url, timeout=self.timeout)
        api_data = api.full_api_scan()

        for finding in api_data.get('rest_api', []):
            path = finding.get('path', '')
            method = finding.get('method', 'GET')
            status = finding.get('status', 0)
            sev = VulnSeverity.INFO if status == 200 else \
                  VulnSeverity.MEDIUM if status in [401, 403] else \
                  VulnSeverity.HIGH if status == 500 else VulnSeverity.INFO
            self._add_finding(
                finding['type'], sev,
                finding['url'],
                f'{finding["type"]}: {method} {path} -> {status}',
                str(finding),
                methodology_tags=['OWASP WSTG', 'PTES']
            )

        for finding in api_data.get('graphql', []):
            sev = VulnSeverity.CRITICAL if 'Introspection' in finding['type'] else VulnSeverity.HIGH
            self._add_finding(
                finding['type'], sev,
                finding['url'],
                f'{finding["type"]}: {finding.get("path", "")}',
                finding.get('evidence', ''),
                methodology_tags=['OWASP Top 10', 'OWASP WSTG']
            )

        for finding in api_data.get('auth_bypass', []):
            self._add_finding(
                finding['type'], VulnSeverity.CRITICAL,
                finding['url'],
                f'API authentication bypassed via header injection',
                finding.get('evidence', ''),
                methodology_tags=['OWASP Top 10', 'OWASP ASVS']
            )

        for finding in api_data.get('rate_limiting', []):
            if 'Missing' in finding['type']:
                self._add_finding(
                    'Missing API Rate Limiting', VulnSeverity.MEDIUM,
                    finding['url'],
                    'API endpoint lacks rate limiting - brute force possible',
                    finding.get('evidence', ''),
                    methodology_tags=['OWASP ASVS', 'NIST SP 800-115']
                )

        return api_data

    def _phase_auth(self) -> list:
        auth = AuthSecurityScanner(self.target_url, timeout=self.timeout)
        findings = auth.full_auth_scan()
        
        for f in findings:
            sev = f.get('severity', 'Medium')
            self._add_finding(
                f['type'], sev,
                f.get('url', self.target_url),
                f'{f["type"]}: {f.get("evidence", "")[:200]}',
                f.get('evidence', '')[:500],
                extra=f
            )
        return findings

    def _phase_jwt(self) -> list:
        self.live_detail = 'Running specialized web scanners (JWT)...'
        try:
            jwt_scanner = JWTScanner(self.target_url, timeout=self.timeout)
            findings = jwt_scanner.scan()
            for f in findings:
                self._add_finding(f.get('type', 'JWT Security'), f.get('severity', 'Medium'),
                    f.get('url', self.target_url), f.get('evidence', '')[:200],
                    f.get('evidence', '')[:500], extra=f)
            return findings
        except: return []

    def _phase_deserialization(self) -> list:
        self.live_detail = 'Running specialized web scanners (Deserialization)...'
        try:
            deser = DeserializationScanner(self.target_url, timeout=self.timeout)
            findings = deser.scan()
            for f in findings:
                self._add_finding(f.get('type', 'Deserialization'), f.get('severity', 'Critical'),
                    f.get('url', self.target_url), f.get('evidence', '')[:200],
                    f.get('evidence', '')[:500], extra=f)
            return findings
        except: return []

    def _phase_injection(self, custom_payloads=None) -> list:
        self.live_detail = 'Preparing injection test URLs...'
        test_urls = [self.target_url]

        self.live_detail = ('Testing 35+ injection types (SQLi, XSS, CMDi, SSTI, LFI, SSRF, XXE, '
                            'NoSQLi, LDAP, XPath, CRLF, Prototype Pollution, Race Condition, '
                            'Open Redirect, HTTP Smuggling, JNDI, Expression Language, ORM HQL, '
                            'YAML deserialization, CSV injection, OData)...')
        # Always include the seed URL, plus every distinct page + endpoint the
        # crawler turned up. We previously truncated to 3/8 — which meant most
        # of the application surface never got tested. With deep_scan we now
        # cover every discovered URL; with quick scan we cap to keep runtime
        # sane but still test 25× more than before.
        discovered_urls = []
        if self.crawl_results and 'pages' in self.crawl_results:
            discovered_urls.extend([p['url'] for p in self.crawl_results['pages']])
        if self.crawl_results and 'endpoints' in self.crawl_results:
            discovered_urls.extend(list(self.crawl_results['endpoints']))
        # De-duplicate while preserving order.
        seen_u = {self.target_url}
        for u in discovered_urls:
            if u and u not in seen_u:
                test_urls.append(u)
                seen_u.add(u)

        # Pull parameters seen during crawling — these are the real, live
        # parameters of THIS application (e.g. ?user_id=, ?ref=, ?next=).
        # A scanner that only tests hardcoded ?id= and ?q= will miss almost
        # every bug on real targets.
        from urllib.parse import urlparse, parse_qs
        discovered_params = set()
        for u in test_urls:
            try:
                qs = parse_qs(urlparse(u).query)
                discovered_params.update(qs.keys())
            except Exception:
                continue
        for f in (self.crawl_results.get('forms', []) if self.crawl_results else []):
            for inp in f.get('inputs', []) or []:
                name = inp.get('name') if isinstance(inp, dict) else None
                if name:
                    discovered_params.add(name)

        common_params = ['id', 'q', 's', 'search', 'page', 'url', 'file', 'path',
                         'redirect', 'next', 'cmd', 'host', 'template', 'view',
                         'name', 'user', 'username', 'email', 'token', 'callback',
                         'return', 'image', 'lang', 'dir', 'data', 'input']
        # Final test-param list: discovered first (most likely to fire), then
        # the canonical guess list — deduped.
        params = list(discovered_params) + [p for p in common_params if p not in discovered_params]

        # Injection phase uses hard-capped (2s connect, 3s read) via injection_resilience.
        engine = InjectionEngine(self.target_url)
        if custom_payloads:
            engine.custom_payloads = custom_payloads
        all_injection_findings = []

        # Coverage knobs. In deep mode we test EVERY discovered URL with
        # EVERY discovered parameter — the user explicitly asked for thorough
        # over fast. Quick scan keeps a sane cap.
        if self.deep_scan:
            max_urls = max(len(test_urls), 30)
            max_params = max(len(params), 30)
        else:
            max_urls = 8
            max_params = 16

        for idx, url in enumerate(test_urls[:max_urls]):
            if getattr(engine, '_breaker', None) and engine._breaker.is_open(url, module='__suite__'):
                self.live_detail = f'Skipping unresponsive host {url[:50]} (circuit open)'
                continue
            try:
                pct = int(50 + (idx / max(max_urls, 1)) * 40)
                self.live_detail = (
                    f'Injection [{idx + 1}/{max_urls}] {url[:55]} — '
                    f'35+ types (connect≤2s read≤3s)...'
                )
                results = engine.test_all_payloads(url, params[:max_params])
                all_injection_findings.extend(results)
            except Exception as e:
                # Never let a single bad URL kill the whole phase.
                self.live_detail = f'Injection error on {url[:60]}: {str(e)[:60]}'
                continue

        seen_params = set()
        for f in all_injection_findings:
            param_key = (f.get('param', ''), f.get('type', ''), f.get('url', ''))
            if param_key in seen_params:
                continue
            seen_params.add(param_key)

            vuln_type = f.get('type', 'Injection')
            param = f.get('param', '')
            payload = f.get('payload', '')
            conf = f.get('confidence', 'low')
            url = f.get('url', self.target_url)

            sev_map = {
                'SQL': VulnSeverity.CRITICAL,
                'Command': VulnSeverity.CRITICAL,
                'SSTI': VulnSeverity.CRITICAL,
                'SSRF': VulnSeverity.CRITICAL,
                'LFI': VulnSeverity.CRITICAL,
                'XSS': VulnSeverity.HIGH,
            }
            sev = VulnSeverity.MEDIUM
            for key, value in sev_map.items():
                if key.lower() in vuln_type.lower():
                    sev = value
                    break

            self._add_finding(
                vuln_type, sev,
                url,
                f'{vuln_type} via parameter "{param}" (confidence: {conf})',
                f'Payload: {payload[:200]}',
                evidence_full=f'Confidence: {conf}\nParameter: {param}\nPayload: {payload}',
                extra=f,
                methodology_tags=['OWASP Top 10', 'OWASP ASVS', 'OWASP WSTG', 'NIST SP 800-115', 'PTES']
            )

        return all_injection_findings

    def _phase_dependency_scan(self) -> list:
        if should_bypass_slow_scans():
            self.live_detail = 'Dependency CVE scan bypassed — proceeding to AI analysis'
            self.live_last_finding = 'Dependency scan: skipped (instant bypass)'
            return instant_dependency_scan_result()
        self.live_detail = 'Scanning dependencies for known vulnerabilities...'
        import os
        scan_path = os.getcwd()
        scanner = DependencyScanner(scan_path)
        dep_findings = scanner.scan()
        for f in dep_findings:
            self._add_finding(
                f['type'], f['severity'],
                f['url'], f['description'],
                f['evidence'],
                methodology_tags=['OWASP Top 10 A06', 'PCI-DSS 6.2'],
                extra=f
            )
        return dep_findings

    def _phase_wordpress(self) -> list:
        """WordPress-specific recon + vulnerability checks.

        Runs a fast detection probe first; if the target isn't WordPress
        the scanner is a no-op. On WP targets it adds: REST user enum,
        author enum, xmlrpc.php pingback/multicall abuse, debug.log
        exposure, plugin/theme enumeration, and reachable installer.
        Plugins/themes discovered here are surfaced so the dependency
        scanner can OSV-check their versions.
        """
        self.live_detail = 'WordPress / CMS-specific checks...'
        try:
            wp = WordPressScanner(self.target_url, timeout=min(self.timeout, 10))
            findings = wp.scan()
            if not findings:
                return []
            for f in findings:
                self._add_finding(
                    f['type'], f['severity'],
                    f['url'], f['description'],
                    f.get('evidence', ''),
                    methodology_tags=f.get('methodology_tags',
                                           ['OWASP Top 10 A05']),
                    extra=f,
                )
            # Expose discovered plugins/themes to the dependency scanner
            for f in findings:
                if 'wp_plugins' in f:
                    self.recon_data.setdefault('wp_plugins', []).extend(f['wp_plugins'])
                if 'wp_themes' in f:
                    self.recon_data.setdefault('wp_themes', []).extend(f['wp_themes'])
                if 'wp_users' in f:
                    self.recon_data.setdefault('wp_users', []).extend(f['wp_users'])
            self.live_last_finding = f'WordPress scan: {len(findings)} findings'
            return findings
        except Exception as e:
            self.live_detail = f'WordPress phase error: {str(e)[:60]}'
            return []

    def _phase_js_bundles(self) -> list:
        """Fetch every JS file the crawler discovered, extract embedded
        secrets, hidden API endpoints, JWTs, and source-map references.

        Endpoints discovered inside JS are added to the crawl results so
        the injection engine tests them too — this often surfaces
        admin-only routes that aren't linked from the HTML.
        """
        js_urls = list(self.crawl_results.get('js_files', []) or [])
        if not js_urls:
            return []
        self.live_detail = f'Scanning {len(js_urls)} JS bundles for secrets + hidden endpoints...'
        try:
            extractor = JSSecretExtractor(self.target_url, js_urls=js_urls,
                                          timeout=min(self.timeout, 10))
            result = extractor.scan()
            findings = result.get('findings', [])
            for f in findings:
                self._add_finding(
                    f['type'], f['severity'],
                    f['url'], f['description'],
                    f.get('evidence', ''),
                    methodology_tags=f.get('methodology_tags',
                                           ['OWASP Top 10 A02']),
                    extra=f,
                )
            # Feed discovered endpoints back into the crawl results so the
            # injection engine tests them in its next phase.
            new_endpoints = result.get('discovered_endpoints', [])
            if new_endpoints:
                ep = self.crawl_results.get('endpoints', [])
                if isinstance(ep, set):
                    ep.update(new_endpoints)
                else:
                    seen = set(ep)
                    for u in new_endpoints:
                        if u not in seen:
                            ep.append(u)
                            seen.add(u)
                self.crawl_results['endpoints'] = ep
            self.live_last_finding = (
                f'JS bundles: {len(findings)} secret/endpoint finding(s), '
                f'{len(new_endpoints)} new endpoint(s) discovered'
            )
            return findings
        except Exception as e:
            self.live_detail = f'JS-bundle phase error: {str(e)[:60]}'
            return []

    def _phase_business_logic(self) -> list:
        """AI proposes business-logic test cases; this phase executes the safe ones."""
        self.live_detail = 'AI generating business-logic test cases (IDOR, mass-assignment, negative-amount, flow-skip)...'
        try:
            session = self.infrastructure.get_session()
            scanner = AIBusinessLogicScanner(
                self.target_url,
                crawl_results=self.crawl_results,
                session=session,
                timeout=min(self.timeout, 10),
            )
            findings = scanner.scan()
            for f in findings:
                self._add_finding(
                    f.get('type', 'Business Logic Flaw'),
                    f.get('severity', 'Medium'),
                    f.get('url', self.target_url),
                    f.get('description', ''),
                    f.get('evidence', ''),
                    methodology_tags=f.get('methodology_tags', ['OWASP API Top 10', 'OWASP Top 10 A04']),
                    extra=f.get('extra'),
                )
            self.live_last_finding = f'AI business-logic: {len(findings)} new findings'
            return findings
        except Exception as e:
            self.live_detail = f'Business-logic phase issue: {str(e)[:60]}'
            return []

    def _phase_stored_xss(self) -> list:
        """Submit XSS payloads via headless Chromium, revisit pages, watch for fires."""
        if not self.headless_browser or not getattr(self.headless_browser, 'available', False):
            return []
        self.live_detail = 'Stored-XSS replay: planting payloads and revisiting pages in headless Chromium...'
        try:
            scanner = StoredXSSScanner(
                self.target_url,
                crawl_results=self.crawl_results,
                headless_browser=self.headless_browser,
                timeout=min(self.timeout, 15),
            )
            findings = scanner.scan()
            for f in findings:
                self._add_finding(
                    f.get('type', 'Stored XSS'),
                    f.get('severity', 'Critical'),
                    f.get('url', self.target_url),
                    f.get('description', ''),
                    f.get('evidence', ''),
                    methodology_tags=f.get('methodology_tags', ['OWASP Top 10 A03']),
                    extra={'verification': f.get('verification')},
                )
                # The stored-XSS scanner already confirmed via browser execution
                # → mark the finding verified at the orchestrator level too.
                last = self.all_findings[-1] if self.all_findings else None
                if last and last.get('type') == f.get('type') and last.get('url') == f.get('url'):
                    last['verified'] = True
                    last['verification'] = f.get('verification') or last.get('verification')
            self.live_last_finding = f'Stored XSS: {len(findings)} confirmed via headless replay'
            return findings
        except Exception as e:
            self.live_detail = f'Stored-XSS phase issue: {str(e)[:60]}'
            return []

    def _phase_evidence_capture(self) -> dict:
        """Attach raw HTTP request/response transcripts and (in deep mode)
        Playwright screenshots to the top findings. This is what turns
        a scanner output into a HackerOne-ready submission."""
        try:
            import os
            from scanner.evidence_capture import enrich
            session = self.infrastructure.get_session()
            user_forced = os.environ.get('CEHPOINT_SCREENSHOTS') == '1'
            chromium_ok = (
                not should_bypass_headless()
                and bool(self.headless_browser)
                and getattr(self.headless_browser, 'available', False)
            )
            do_screenshots = chromium_ok and (self.deep_scan or user_forced)
            cap = 80 if self.deep_scan else 25

            def on_progress(done, total):
                self.live_detail = f'Capturing evidence ({done}/{total}) — raw HTTP + screenshots...'

            self.live_detail = (
                f'Capturing evidence for top {cap} findings '
                f'({"with" if do_screenshots else "without"} screenshots)...'
            )
            enrich(
                self.all_findings,
                output_dir=os.getenv('CEHPOINT_OUTPUT_DIR', os.path.join(os.getcwd(), 'reports')),
                session=session,
                do_screenshots=do_screenshots,
                max_findings=cap,
                progress_cb=on_progress,
            )
            n = sum(1 for f in self.all_findings if isinstance(f, dict) and f.get('raw_request'))
            self.live_last_finding = f'Evidence attached to {n} findings'
            return {'enriched': n}
        except Exception as e:
            self.live_detail = f'Evidence capture issue: {str(e)[:60]}'
            return {}

    def _phase_ai_triage(self) -> dict:
        """AI false-positive triage + attack-chain construction over the final findings."""
        self.live_detail = 'AI triage: flagging false positives and constructing attack chains...'
        try:
            triage = AITriage(self.all_findings, self.target_url)
            result = triage.run()
            self.ai_attack_chains = triage.attack_chains
            self.live_last_finding = (
                f'AI triage: {len(result.get("false_positives", []))} FP flagged, '
                f'{len(triage.attack_chains)} attack chains'
            )
            return {'triage_result': result, 'attack_chains': triage.attack_chains}
        except Exception as e:
            self.live_detail = f'AI triage issue: {str(e)[:60]}'
            return {}

    def _phase_ai(self):
        if not self.use_ai:
            return None
        ai = SuperpowerAI()
        if not ai.is_available():
            return None
        self.ai_analysis = ai.analyze_findings(self.all_findings, self.target_url)
        return self.ai_analysis

    def _phase_exploit_validation(self):
        if not self.validate or not self.exploit_validator:
            return []
        self.live_detail = 'Actively executing exploits to confirm findings...'
        confirmed = []
        for f in self.all_findings:
            sev = f.get('severity', '')
            if sev not in ('Critical', 'High'):
                continue
            if 'exploit_execution' in f:
                continue
            try:
                result = self.exploit_validator.validate(f)
            except (TypeError, ValueError) as exc:
                result = {
                    'exploit_successful': False,
                    'exploit_evidence': f'Validation error: {type(exc).__name__}',
                    'reason': str(exc)[:400],
                    'execution_time': 0.0,
                    'validator': 'orchestrator_guard',
                }
            except Exception as exc:
                result = {
                    'exploit_successful': False,
                    'exploit_evidence': f'Validation error: {type(exc).__name__}',
                    'reason': str(exc)[:400],
                    'execution_time': 0.0,
                    'validator': 'orchestrator_guard',
                }
            if not isinstance(result, dict):
                result = {
                    'exploit_successful': bool(result),
                    'exploit_evidence': 'Non-dict validator return coerced',
                    'reason': f'Expected dict, got {type(result).__name__}',
                    'execution_time': 0.0,
                    'validator': 'orchestrator_guard',
                }
            f['exploit_execution'] = result
            self.exploit_validation_stats['attempted'] += 1
            if result.get('exploit_successful'):
                self.exploit_validation_stats['confirmed'] += 1
                f['verified'] = True
                detail = result.get('reason') or result.get('exploit_evidence', '')
                f['verification'] = {'verified': True, 'confidence': 'high',
                    'method': f'Active exploit: {result["exploit_evidence"][:80]}',
                    'detail': detail[:500]}
            else:
                self.exploit_validation_stats['failed'] += 1
            self.live_last_finding = format_exploit_validation_live_status(f, result)
            if result.get('exploit_successful'):
                confirmed.append(f)
        stats = self.exploit_validation_stats
        self.live_detail = (
            f'Exploit validation done — {stats["confirmed"]} confirmed, '
            f'{stats["failed"]} failed ({stats["attempted"]} tried)'
        )
        return confirmed

    def _in_scope(self, url: str) -> bool:
        """Return True if a URL is permitted by scope/exclude rules."""
        if not url:
            return True
        try:
            host = urlparse(url).netloc.split(':')[0] or self.domain
        except Exception:
            host = self.domain
        if self.scope_hosts and host and host not in self.scope_hosts:
            # Allow subdomains of scope entries
            if not any(host.endswith('.' + s) for s in self.scope_hosts):
                return False
        for pat in self.exclude_patterns:
            if pat and pat in url:
                return False
        return True

    def _add_finding(self, vuln_type, severity, url, description, evidence='',
                     methodology_tags=None, evidence_full=None, extra=None):
        if not self._in_scope(url):
            return
        is_observation = severity in ('Info',)

        if not is_observation:
            base_type = self._resolve_base_type(vuln_type)
            cvss = cvss_calc.auto_score(base_type)
            risk = RiskAssessment.assess(cvss['score'])
            poc = None
            try:
                poc = ExploitEngine.generate_poc(vuln_type, {
                    'url': url,
                    'param': extra.get('param', '') if extra else '',
                    'evidence': evidence[:200],
                    'engine': extra.get('engine', '') if extra else '',
                })
            except:
                poc = ExploitEngine._generic_poc(vuln_type, {'url': url, 'evidence': evidence[:200]})
            verification = self.verifier.verify({
                'type': vuln_type, 'url': url, 'evidence': evidence[:300],
                'payload': extra.get('payload', '') if extra else '',
                'severity': severity,
            })
            self.verification_stats['total'] += 1
            if verification.get('verified'):
                self.verification_stats['verified'] += 1
            else:
                self.verification_stats['unverified'] += 1
        else:
            base_type = vuln_type
            cvss = {'score': 0.0, 'vector': 'N/A'}
            risk = {'level': 'None', 'score': 0, 'description': 'Informational observation'}
            poc = {'name': 'Observation', 'risk_score': 'None', 'exploit_code': '',
                   'curl_command': '', 'reproduction_steps': [], 'impact': '',
                   'remediation': []}
            verification = {'verified': False, 'confidence': 'none',
                            'method': 'Observation', 'detail': 'Informational finding — not a vulnerability'}

        finding = {
            'type': vuln_type,
            'severity': severity,
            'url': url,
            'description': description,
            'evidence': evidence_full or evidence[:500],
            'methodology': methodology_tags or ['OWASP Top 10'],
            'cvss': cvss,
            'risk_assessment': risk,
            'business_impact': 'Informational — no direct business impact' if is_observation else BUSINESS_IMPACT.get(base_type, 'Security vulnerability requiring remediation'),
            'remediation': ['No action required — informational finding'] if is_observation else REMEDIATION.get(base_type, ['Review and apply security best practices']),
            'compliance': [] if is_observation else COMPLIANCE_MAP.get(base_type, ['OWASP Top 10']),
            'poc': poc,
            'category': 'observation' if is_observation else 'vulnerability',
            'verified': verification.get('verified', False),
            'verification': verification,
            'timestamp': datetime.now().isoformat(),
        }
        dup = False
        for f in self.all_findings:
            if f.get('type') == finding.get('type') and f.get('url','').split('?')[0] == finding.get('url','').split('?')[0]:
                dup = True
                break
        if not dup:
            self.all_findings.append(finding)
            self.live_findings_count = len(self.all_findings)
            self.live_last_finding = f'{severity}: {vuln_type}'

    def _phase_advanced_recon(self) -> dict:
        self.live_detail = 'Certificate Transparency lookup (crt.sh)...'
        recon = AdvancedRecon(self.target_url, timeout=self.timeout)
        data = recon.full_advanced_recon()
        self.advanced_recon_data = data

        # Subdomains discovered via crt.sh, wayback URLs, generated Google
        # dorks, and WHOIS registration data are RECON ARTIFACTS, not
        # findings. They get exposed via results['advanced_recon'] for the
        # report's recon section. They MUST NOT appear in the findings
        # list — WHOIS data is public-by-design; a generated Google dork is
        # the scanner's own search query, not a vulnerability of the target.

        # Open cloud buckets ARE real findings: the bucket existing
        # publicly is the actual exposure.
        for b in data.get('buckets', []) or []:
            self._add_finding(
                b['type'],
                VulnSeverity.HIGH if b.get('status') == 200 else VulnSeverity.MEDIUM,
                b['url'],
                f'Cloud bucket {b.get("bucket","?")}: {b.get("evidence","")}',
                str(b),
            )

        return data

    def _phase_fuzzing(self) -> list:
        self.live_detail = 'Directory/endpoint fuzzing...'
        fuzzer = Fuzzer(self.target_url, timeout=self.timeout)
        # Load user-supplied wordlist once and pass it through. Lines that
        # are blank or start with '#' are dropped. Anything that succeeds
        # in being utf-8 read becomes a candidate path.
        wordlist = None
        if self.wordlist_path:
            if self._wordlist_cache is None:
                try:
                    with open(self.wordlist_path, 'r', encoding='utf-8', errors='replace') as fh:
                        self._wordlist_cache = [
                            ln.strip() for ln in fh
                            if ln.strip() and not ln.strip().startswith('#')
                        ]
                    self.live_detail = (f'Loaded {len(self._wordlist_cache)} entries from '
                                        f'custom wordlist: {self.wordlist_path}')
                except Exception as e:
                    self.live_detail = f'Wordlist load failed: {e}; falling back to built-in list'
                    self._wordlist_cache = []
            if self._wordlist_cache:
                wordlist = self._wordlist_cache
        data = fuzzer.full_fuzz(wordlist=wordlist) if wordlist else fuzzer.full_fuzz()
        self.fuzzer_data = data

        for f in data.get('directories', []):
            sev = VulnSeverity.MEDIUM if f['status'] == 200 else VulnSeverity.INFO if f['status'] in [301, 302, 403] else VulnSeverity.LOW
            self._add_finding(f'Discovered Endpoint: {f["path"]}', sev,
                f['url'], f'Accessible path: {f["path"]} ({f["status"]})', str(f))

        for f in data.get('cms_vulns', []):
            self._add_finding(f['type'], VulnSeverity.HIGH,
                f['url'], f'{f["type"]}: {f["evidence"]}', str(f))

        return data

    def _resolve_base_type(self, vuln_type):
        types = ['SQL Injection', 'XSS', 'Command Injection', 'LFI', 'SSRF', 'CSRF',
                 'IDOR', 'CORS', 'SSTI', 'NoSQL Injection', 'Deserialization',
                 'Hardcoded Secret', 'Insecure Crypto', 'Broken Authentication',
                 'Security Misconfiguration', 'Directory Listing', 'Open Port',
                 'XXE', 'LDAP Injection', 'XPath Injection', 'CRLF Injection',
                 'HTTP Request Smuggling', 'Prototype Pollution', 'Race Condition',
                 'Cloud Bucket', 'CMS Vulnerability', 'WHOIS']
        for t in types:
            if t.lower() in vuln_type.lower():
                return t
        return 'Security Misconfiguration'

    def get_statistics(self) -> dict:
        s = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
        for f in self.all_findings:
            sev = f.get('severity', 'Info')
            if sev in s:
                s[sev] += 1
        return s
