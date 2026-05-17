"""AI-driven business logic flaw detector.

Most automated scanners stop at injection and configuration issues because
business-logic flaws require *understanding* an application's intent. This
module asks the LLM to act as a senior pen-tester: it feeds the model the
discovered routes, forms, and parameter names, and asks it to propose
concrete, safe-by-default test cases (negative amounts, IDOR patterns,
multi-step bypass, coupon stacking, race conditions, role escalation).
Each proposed test is executed deterministically by this module, and only
the ones that produce a verifiable signal are reported.

The AI is the *brain* — it decides what to try.
This module is the *hands* — it executes the tests safely.

If the AI is unavailable, the module falls back to a deterministic set of
business-logic probes derived from the crawler output (negative quantity,
sequential ID enumeration, mass-assignment field injection, coupon abuse).
"""
from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

from core.ai_engine import SuperpowerAI


# Test cases that the AI is *not* allowed to propose because they could
# cause data loss or financial impact on a real target.
DESTRUCTIVE_KEYWORDS = (
    'delete', 'drop', 'truncate', 'destroy', 'remove', 'purge',
    'rm -rf', 'format', 'shutdown', 'reboot',
)

SAFE_PROBE_TIMEOUT = 8


def _is_destructive(test_case: dict) -> bool:
    blob = json.dumps(test_case, default=str).lower()
    return any(k in blob for k in DESTRUCTIVE_KEYWORDS)


class AIBusinessLogicScanner:
    """Generate + execute business-logic test cases under AI guidance."""

    def __init__(self, target_url: str, crawl_results: dict | None = None,
                 session: requests.Session | None = None, timeout: int = SAFE_PROBE_TIMEOUT):
        self.target_url = target_url
        self.crawl_results = crawl_results or {}
        self.session = session or self._default_session()
        self.timeout = timeout
        self.ai = SuperpowerAI()
        self.findings: list[dict] = []

    @staticmethod
    def _default_session() -> requests.Session:
        s = requests.Session()
        s.verify = False
        s.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        })
        return s

    # ------------------------------------------------------------------
    # AI plan generation
    # ------------------------------------------------------------------

    def _summarise_attack_surface(self, max_forms: int = 12, max_endpoints: int = 30) -> dict:
        forms = self.crawl_results.get('forms', []) or []
        endpoints = list(self.crawl_results.get('endpoints', []) or [])
        pages = self.crawl_results.get('pages', []) or []

        return {
            'target': self.target_url,
            'page_count': len(pages),
            'form_count': len(forms),
            'endpoint_count': len(endpoints),
            'sample_forms': [
                {
                    'action': f.get('action', ''),
                    'method': f.get('method', 'GET'),
                    'inputs': [i.get('name') for i in f.get('inputs', []) if i.get('name')],
                }
                for f in forms[:max_forms]
            ],
            'sample_endpoints': endpoints[:max_endpoints],
        }

    def _request_ai_plan(self) -> list[dict]:
        if not self.ai.is_available():
            return []

        surface = self._summarise_attack_surface()
        prompt = (
            "You are a senior application-security tester. Below is the discovered "
            "attack surface of a target the user has WRITTEN AUTHORIZATION to test.\n\n"
            f"Attack surface JSON:\n{json.dumps(surface, indent=2)}\n\n"
            "Propose up to 8 business-logic test cases that:\n"
            "- Cannot cause data loss or financial loss\n"
            "- Avoid destructive verbs (delete/drop/truncate/purge)\n"
            "- Each test should be reproducible with one HTTP request\n"
            "- Focus on flaws no signature-based scanner can find: IDOR via sequential "
            "or UUID enumeration, mass-assignment of privileged fields (role/is_admin/"
            "permissions), negative-quantity or zero-price arithmetic abuse, coupon "
            "stacking, multi-step flow skipping (POST step 3 without doing steps 1-2), "
            "and role escalation via tampered hidden fields.\n\n"
            'Respond with JSON ONLY of this shape: {"tests":[{"name":"...","kind":'
            '"idor|mass_assignment|negative_amount|coupon|flow_skip|role_escalation",'
            '"method":"GET|POST","url":"https://...","params":{...},"reason":"..."'
            ',"expect":"what response indicates the flaw (e.g. http 200 with admin=true)'
            '"}]}'
        )

        result = self.ai._query_llm(prompt) or {}
        tests = result.get('tests', [])
        if not isinstance(tests, list):
            return []
        return [t for t in tests if isinstance(t, dict) and not _is_destructive(t)]

    # ------------------------------------------------------------------
    # Deterministic fallback plan (no AI)
    # ------------------------------------------------------------------

    def _deterministic_plan(self) -> list[dict]:
        tests: list[dict] = []
        forms = self.crawl_results.get('forms', []) or []

        # Negative-amount / zero-price probes against likely commerce forms
        for form in forms[:20]:
            inputs = [i.get('name', '') for i in form.get('inputs', [])]
            commerce_signal = any(
                k in (i or '').lower() for i in inputs
                for k in ('quantity', 'qty', 'amount', 'price', 'total', 'cost')
            )
            if not commerce_signal:
                continue
            action = form.get('action', '') or self.target_url
            method = (form.get('method') or 'POST').upper()
            params = {i: 'test' for i in inputs if i}
            for field in inputs:
                if field and any(k in field.lower() for k in ('quantity', 'qty', 'amount', 'price', 'total', 'cost')):
                    for bad_val in ('-1', '0', '-100'):
                        p = dict(params); p[field] = bad_val
                        tests.append({
                            'name': f'Negative/zero {field} on {action[:40]}',
                            'kind': 'negative_amount',
                            'method': method,
                            'url': urljoin(self.target_url, action),
                            'params': p,
                            'expect': 'HTTP 200/302 indicating server accepted negative amount',
                        })

        # Mass-assignment field injection
        for form in forms[:10]:
            inputs = [i.get('name', '') for i in form.get('inputs', [])]
            if not inputs:
                continue
            action = form.get('action', '') or self.target_url
            method = (form.get('method') or 'POST').upper()
            params = {i: 'test' for i in inputs if i}
            for extra in ('role', 'is_admin', 'isAdmin', 'is_superuser', 'permissions', 'verified'):
                p = dict(params); p[extra] = 'admin' if 'role' in extra else 'true'
                tests.append({
                    'name': f'Mass-assignment {extra} on {action[:40]}',
                    'kind': 'mass_assignment',
                    'method': method,
                    'url': urljoin(self.target_url, action),
                    'params': p,
                    'expect': 'HTTP 200 with no rejection — extra privilege field accepted',
                })

        # Sequential IDOR enumeration on numeric path segments
        for ep in list(self.crawl_results.get('endpoints', []))[:25]:
            m = re.search(r'/(\d+)(/|$)', ep)
            if not m:
                continue
            current = m.group(1)
            for delta in (-1, 1):
                new_id = max(1, int(current) + delta)
                if str(new_id) == current:
                    continue
                new_url = ep.replace(f'/{current}/', f'/{new_id}/').replace(
                    f'/{current}', f'/{new_id}') if current in ep else ep
                tests.append({
                    'name': f'IDOR enumeration (id {current}→{new_id})',
                    'kind': 'idor',
                    'method': 'GET',
                    'url': new_url,
                    'params': {},
                    'expect': 'HTTP 200 returning a different user\'s data',
                })
        return tests

    # ------------------------------------------------------------------
    # Test execution + verification
    # ------------------------------------------------------------------

    def _execute_test(self, test: dict) -> dict | None:
        method = (test.get('method') or 'GET').upper()
        url = test.get('url') or self.target_url
        params = test.get('params') or {}
        kind = test.get('kind', 'business_logic')
        name = test.get('name', kind)
        try:
            if method == 'POST':
                r = self.session.post(url, data=params, timeout=self.timeout,
                                      verify=False, allow_redirects=True)
            else:
                r = self.session.get(url, params=params, timeout=self.timeout,
                                     verify=False, allow_redirects=True)
        except requests.RequestException:
            return None

        signal = self._classify_response(r, test)
        if not signal:
            return None

        return {
            'type': f'Business Logic Flaw ({kind})',
            'severity': signal['severity'],
            'url': url,
            'description': f'{name}: {signal["reason"]}',
            'evidence': (
                f'{method} {url} params={json.dumps(params)[:200]} → '
                f'HTTP {r.status_code} ({len(r.text)} bytes). {signal["reason"]}'
            ),
            'methodology_tags': ['OWASP API Top 10 — Broken Object/Function Level Authorization',
                                 'OWASP Top 10 A04 (Insecure Design)'],
            'extra': {'test': test, 'response_status': r.status_code,
                      'response_length': len(r.text), 'ai_generated': bool(test.get('_ai'))},
            'confidence': signal['confidence'],
        }

    @staticmethod
    def _classify_response(resp: requests.Response, test: dict) -> dict | None:
        text = resp.text or ''
        text_lower = text.lower()
        kind = test.get('kind', '')
        if resp.status_code in (401, 403):
            return None
        if resp.status_code >= 500:
            return None

        privilege_markers = ('"role":"admin"', 'is_admin":true', 'isadmin":true',
                             '"superuser":true', '"permissions":["*"]')
        success_markers = ('order confirmed', 'successfully created', 'thank you for your order',
                           'transaction successful', 'item added', 'profile updated')

        if kind == 'mass_assignment':
            if any(m in text_lower for m in privilege_markers):
                return {'severity': 'Critical', 'confidence': 'high',
                        'reason': 'Privilege field reflected in response — mass assignment confirmed'}
            if resp.status_code == 200 and any(m in text_lower for m in success_markers):
                return {'severity': 'High', 'confidence': 'medium',
                        'reason': 'Extra privileged field accepted without rejection (200 + success indicator)'}
            return None

        if kind == 'negative_amount':
            if resp.status_code in (200, 302) and any(m in text_lower for m in success_markers):
                return {'severity': 'High', 'confidence': 'medium',
                        'reason': 'Negative/zero amount accepted (200/302 + success indicator)'}
            return None

        if kind == 'idor':
            if resp.status_code == 200 and len(text) > 200:
                return {'severity': 'High', 'confidence': 'low',
                        'reason': 'Modified resource ID returned content — manual confirmation required'}
            return None

        if kind == 'flow_skip':
            if resp.status_code in (200, 302):
                return {'severity': 'Medium', 'confidence': 'low',
                        'reason': 'Multi-step flow accepted out-of-order request'}
            return None

        if kind == 'coupon':
            if resp.status_code == 200 and any(m in text_lower for m in ('discount applied', 'coupon valid', 'price reduced')):
                return {'severity': 'High', 'confidence': 'medium',
                        'reason': 'Coupon abuse signal in response'}
            return None

        if kind == 'role_escalation':
            if any(m in text_lower for m in privilege_markers):
                return {'severity': 'Critical', 'confidence': 'high',
                        'reason': 'Tampered role field accepted — privilege markers reflected'}
            return None

        return None

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def scan(self) -> list[dict]:
        ai_tests = self._request_ai_plan()
        for t in ai_tests:
            t['_ai'] = True
        plan = ai_tests + self._deterministic_plan()

        # Bounded parallel execution; bounded to keep traffic low on real targets
        max_workers = 4
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(self._execute_test, t) for t in plan[:32]]
            for fut in as_completed(futures, timeout=60):
                try:
                    out = fut.result(timeout=self.timeout + 2)
                except Exception:
                    out = None
                if out:
                    self.findings.append(out)

        return self.findings
