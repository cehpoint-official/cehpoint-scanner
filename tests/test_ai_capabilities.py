"""Regression tests for the v5.3 AI + Playwright capabilities.

These tests must pass without an OpenRouter API key and without Playwright
Chromium being available — every new module is designed to no-op safely
when its prerequisites are missing.
"""
import pytest


class TestAIBusinessLogic:
    def test_module_imports(self):
        from scanner.ai_business_logic import AIBusinessLogicScanner
        assert AIBusinessLogicScanner is not None

    def test_destructive_test_cases_are_rejected(self):
        from scanner.ai_business_logic import _is_destructive
        assert _is_destructive({'name': 'DELETE all users', 'kind': 'flow_skip'})
        assert _is_destructive({'name': 'drop the table', 'params': {}})
        assert _is_destructive({'name': 'truncate accounts', 'params': {}})
        assert not _is_destructive({'name': 'IDOR test', 'kind': 'idor'})
        assert not _is_destructive({'name': 'Negative quantity test', 'kind': 'negative_amount'})

    def test_deterministic_plan_without_ai(self):
        """Without an API key, the scanner should still produce sensible test cases."""
        from scanner.ai_business_logic import AIBusinessLogicScanner
        crawl = {
            'forms': [
                {'action': '/cart/add', 'method': 'POST',
                 'inputs': [{'name': 'product_id', 'type': 'hidden'},
                            {'name': 'quantity', 'type': 'number'},
                            {'name': 'price', 'type': 'hidden'}]},
                {'action': '/profile/update', 'method': 'POST',
                 'inputs': [{'name': 'name', 'type': 'text'},
                            {'name': 'email', 'type': 'email'}]},
            ],
            'endpoints': {'https://example.com/users/1/profile',
                          'https://example.com/orders/42'},
        }
        s = AIBusinessLogicScanner('https://example.com', crawl_results=crawl, timeout=2)
        plan = s._deterministic_plan()
        assert isinstance(plan, list)
        kinds = {t.get('kind') for t in plan}
        # We expect negative-amount, mass-assignment, and IDOR probes from this surface
        assert 'negative_amount' in kinds
        assert 'mass_assignment' in kinds
        assert 'idor' in kinds

    def test_classify_response_requires_signal(self):
        """A bare 200 with no signal markers must not be reported."""
        from scanner.ai_business_logic import AIBusinessLogicScanner

        class FakeResp:
            status_code = 200
            text = '<html><body>hello world</body></html>'

        signal = AIBusinessLogicScanner._classify_response(
            FakeResp(), {'kind': 'mass_assignment'}
        )
        assert signal is None  # no privilege marker, no success marker

    def test_classify_response_flags_privilege_marker(self):
        from scanner.ai_business_logic import AIBusinessLogicScanner

        class FakeResp:
            status_code = 200
            text = '{"user":"alice","role":"admin","ok":true}'

        signal = AIBusinessLogicScanner._classify_response(
            FakeResp(), {'kind': 'mass_assignment'}
        )
        assert signal is not None
        assert signal['severity'] == 'Critical'


class TestStoredXSSScanner:
    def test_module_imports(self):
        from scanner.stored_xss_scanner import StoredXSSScanner
        assert StoredXSSScanner is not None

    def test_marker_is_unique_per_call(self):
        from scanner.stored_xss_scanner import _marker
        markers = {_marker() for _ in range(20)}
        assert len(markers) == 20  # all unique

    def test_payloads_embed_the_marker(self):
        from scanner.stored_xss_scanner import StoredXSSScanner
        s = StoredXSSScanner('https://example.com')
        payloads = s._build_payloads('TESTMARKER')
        for p in payloads:
            assert 'TESTMARKER' in p
        # Cover multiple sinks (script, img, svg, iframe srcdoc)
        joined = ' '.join(payloads)
        assert '<script>' in joined
        assert 'onerror' in joined
        assert 'onload' in joined

    def test_scan_without_headless_returns_empty(self):
        """No Playwright → no findings, no crash."""
        from scanner.stored_xss_scanner import StoredXSSScanner
        s = StoredXSSScanner('https://example.com',
                             crawl_results={'forms': [], 'pages': []},
                             headless_browser=None)
        assert s.scan() == []


class TestAITriage:
    def test_module_imports(self):
        from scanner.ai_triage import AITriage
        assert AITriage is not None

    def test_deterministic_triage_collapses_duplicates(self):
        """When the same finding type+URL appears twice unverified, the second is FP."""
        from scanner.ai_triage import AITriage
        findings = [
            {'type': 'Missing HSTS', 'url': 'https://example.com', 'severity': 'Medium',
             'verified': False},
            {'type': 'Missing HSTS', 'url': 'https://example.com?ref=1', 'severity': 'Medium',
             'verified': False},
            {'type': 'Missing HSTS', 'url': 'https://example.com?ref=2', 'severity': 'Medium',
             'verified': False},
        ]
        t = AITriage(findings, 'https://example.com')
        # Force the deterministic path by emptying the API key
        result = t._deterministic_triage()
        assert len(result['false_positives']) >= 1
        # The first finding must NOT be flagged
        assert findings[0].get('ai_triage', {}).get('false_positive') is not True

    def test_deterministic_triage_preserves_verified_critical(self):
        from scanner.ai_triage import AITriage
        verified_critical = {
            'type': 'SQL Injection', 'url': 'https://x', 'severity': 'Critical',
            'verified': True,
        }
        duplicate_unverified = {
            'type': 'SQL Injection', 'url': 'https://x', 'severity': 'Critical',
            'verified': False,
        }
        t = AITriage([verified_critical, duplicate_unverified], 'https://x')
        t._deterministic_triage()
        assert verified_critical['severity'] == 'Critical'
        assert verified_critical.get('ai_triage', {}).get('false_positive') is not True


class TestHealthCheck:
    def test_health_check_returns_dict(self):
        from core.environment import health_check
        report = health_check(target_url=None)
        # Every subsystem reports a status
        for key in ('python', 'imports', 'playwright', 'ai', 'target', 'internet'):
            assert key in report
            assert 'ok' in report[key]
            assert 'detail' in report[key]

    def test_health_check_handles_no_target(self):
        from core.environment import health_check
        report = health_check(target_url=None)
        # No target → status is None (not False)
        assert report['target']['ok'] is None


class TestOrchestratorWiring:
    def test_new_scanners_imported(self):
        """Guard against the v5.3 modules silently disconnecting."""
        from scanner import orchestrator as om
        for cls in ('AIBusinessLogicScanner', 'StoredXSSScanner', 'AITriage'):
            assert hasattr(om, cls), f'{cls} not imported in orchestrator.py'

    def test_new_phases_exist(self):
        from scanner.orchestrator import ScanOrchestrator
        for phase in ('_phase_business_logic', '_phase_stored_xss', '_phase_ai_triage'):
            assert hasattr(ScanOrchestrator, phase)
            assert callable(getattr(ScanOrchestrator, phase))

    def test_orchestrator_init_exposes_attack_chains(self):
        from scanner.orchestrator import ScanOrchestrator
        o = ScanOrchestrator('https://example.com', deep_scan=False, validate=False, headless=False)
        assert hasattr(o, 'ai_attack_chains')
        assert isinstance(o.ai_attack_chains, list)
