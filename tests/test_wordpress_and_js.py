"""Unit tests for the v5.4 power-up modules:

  - scanner/wordpress_scanner.py
  - scanner/js_secret_extractor.py
  - scanner/crawler.py  (the URL-normalisation + sitemap-seeding rewrite)

These run without docker / without a live target — they exercise the
parsing/classification/filtering paths only.
"""


# ----------------------------------------------------------------------
# Crawler — URL normalisation, dedup, tracking-param stripping
# ----------------------------------------------------------------------
class TestCrawlerNormalisation:
    def test_strips_fragment(self):
        from scanner.crawler import _normalise_url
        assert _normalise_url("https://x.com/page#section") == "https://x.com/page"

    def test_strips_trailing_slash(self):
        from scanner.crawler import _normalise_url
        # Root is preserved (`/`), nested paths lose trailing slash
        assert _normalise_url("https://x.com/foo/") == "https://x.com/foo"
        assert _normalise_url("https://x.com/") == "https://x.com/"

    def test_strips_default_ports(self):
        from scanner.crawler import _normalise_url
        assert _normalise_url("http://x.com:80/p") == "http://x.com/p"
        assert _normalise_url("https://x.com:443/p") == "https://x.com/p"

    def test_strips_tracking_params(self):
        from scanner.crawler import _normalise_url
        canonical = _normalise_url(
            "https://x.com/p?utm_source=fb&fbclid=abc&id=42&gclid=xyz")
        assert "utm_source" not in canonical
        assert "fbclid" not in canonical
        assert "gclid" not in canonical
        assert "id=42" in canonical

    def test_sorts_query_params(self):
        """`?b=2&a=1` and `?a=1&b=2` should canonicalise the same."""
        from scanner.crawler import _normalise_url
        a = _normalise_url("https://x.com/p?b=2&a=1")
        b = _normalise_url("https://x.com/p?a=1&b=2")
        assert a == b

    def test_skippable_extensions(self):
        from scanner.crawler import _looks_skippable
        for ext in ("image.png", "video.mp4", "doc.pdf", "vendor.woff2",
                    "icon.ico", "archive.zip"):
            assert _looks_skippable(f"https://x.com/{ext}")
        assert not _looks_skippable("https://x.com/page")
        assert not _looks_skippable("https://x.com/app.js")  # JS not skipped


class TestCrawlerProtocolHandling:
    def test_javascript_url_skipped(self):
        from scanner.crawler import _looks_skippable
        assert _looks_skippable("javascript:alert(1)")
        assert _looks_skippable("mailto:x@y.com")
        assert _looks_skippable("tel:+15551234")
        assert _looks_skippable("data:text/html;base64,xxx")


# ----------------------------------------------------------------------
# WordPress scanner — classification + filtering only
# ----------------------------------------------------------------------
class TestWordPressScanner:
    def test_module_imports(self):
        from scanner.wordpress_scanner import WordPressScanner
        s = WordPressScanner("https://example.com")
        assert s.is_wordpress is False
        assert s.findings == []

    def test_plugin_slugs_are_well_known(self):
        """Plugin enumeration list shouldn't have typos or duplicates."""
        from scanner.wordpress_scanner import WordPressScanner
        slugs = WordPressScanner.COMMON_PLUGIN_SLUGS
        assert len(slugs) == len(set(slugs)), "Duplicate plugin slug"
        # Real plugin slugs are lowercase with hyphens
        for s in slugs:
            assert s == s.lower()
            assert all(c.isalnum() or c == '-' for c in s), \
                f"Suspicious plugin slug: {s}"

    def test_theme_slugs_are_well_known(self):
        from scanner.wordpress_scanner import WordPressScanner
        slugs = WordPressScanner.COMMON_THEME_SLUGS
        assert len(slugs) == len(set(slugs)), "Duplicate theme slug"

    def test_scan_noops_when_not_wordpress(self, monkeypatch):
        """If detect() returns False, scan() returns []."""
        from scanner.wordpress_scanner import WordPressScanner
        s = WordPressScanner("https://example.com")
        monkeypatch.setattr(s, "detect", lambda: False)
        assert s.scan() == []


# ----------------------------------------------------------------------
# JS extractor — secret patterns + endpoint extraction
# ----------------------------------------------------------------------
class TestJSSecretExtractor:
    def test_module_imports(self):
        from scanner.js_secret_extractor import JSSecretExtractor
        ex = JSSecretExtractor("https://example.com", [])
        assert ex.findings == []

    def test_detects_aws_access_key(self):
        """AKIA* keys are flagged unless they contain 'EXAMPLE' (AWS doc
        sentinel) or 'XXXXX' (obvious placeholder)."""
        from scanner.js_secret_extractor import JSSecretExtractor
        ex = JSSecretExtractor("https://example.com", [])
        # AKIA + 16 chars that don't contain the placeholder words
        body = 'var cfg = { region: "us-east-1", key: "AKIAQYR3LZ2H5KJD7M8P" };'
        ex._scan_for_secrets(body, "https://example.com/app.js")
        assert any('AWS' in f['type'] for f in ex.findings), (
            f"Expected AWS finding; got {[f['type'] for f in ex.findings]}"
        )

    def test_aws_documented_example_key_is_filtered(self):
        """`AKIAIOSFODNN7EXAMPLE` is AWS's own documented sentinel value.
        Reporting it is a guaranteed false positive."""
        from scanner.js_secret_extractor import JSSecretExtractor
        ex = JSSecretExtractor("https://example.com", [])
        body = 'AKIAIOSFODNN7EXAMPLE'
        ex._scan_for_secrets(body, "https://example.com/app.js")
        assert ex.findings == [], (
            "AWS documentation's own example key triggered a finding — "
            "false positive."
        )

    def test_detects_stripe_live_secret(self):
        from scanner.js_secret_extractor import JSSecretExtractor
        ex = JSSecretExtractor("https://example.com", [])
        body = 'const k = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"'
        ex._scan_for_secrets(body, "https://example.com/app.js")
        finding = next((f for f in ex.findings if 'Stripe' in f['type']), None)
        assert finding is not None
        # Stripe live secret keys are upgraded to Critical
        assert finding['severity'] == 'Critical'

    def test_placeholder_tokens_are_skipped(self):
        """`AKIAXXXXXXXXXXXXXXXX` and `sk_live_xxxxxxxxxxxxxxxxxxxxxxxx`
        match the regex but are obvious placeholders — must NOT report."""
        from scanner.js_secret_extractor import JSSecretExtractor
        ex = JSSecretExtractor("https://example.com", [])
        body = (
            'AKIAXXXXXXXXXXXXXXXX '
            'sk_live_xxxxxxxxxxxxxxxxxxxxxxxx '
            'YOUR_API_KEY_HERE'
        )
        ex._scan_for_secrets(body, "https://example.com/app.js")
        assert ex.findings == []

    def test_invalid_jwt_shape_skipped(self):
        """JWT regex matches `eyJ.eyJ.x` but the header must decode."""
        from scanner.js_secret_extractor import JSSecretExtractor
        ex = JSSecretExtractor("https://example.com", [])
        # Three base64-looking segments but the first isn't valid JSON
        body = 'token = "eyJnotvalid.eyJnotvalid.signaturepart"'
        ex._scan_for_secrets(body, "https://example.com/app.js")
        # JWT-shaped findings only fire for real JWTs whose header decodes
        jwt_findings = [f for f in ex.findings if 'JWT' in f['type']]
        assert jwt_findings == []

    def test_real_jwt_with_alg_none_is_critical(self):
        import base64, json
        from scanner.js_secret_extractor import JSSecretExtractor
        ex = JSSecretExtractor("https://example.com", [])
        # Build a real-looking JWT with alg:none in the header
        header = {"alg": "none", "typ": "JWT"}
        payload = {"user": "admin"}
        h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b'=').decode()
        p = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b'=').decode()
        sig = "anysignaturestring1234567"
        token = f"{h}.{p}.{sig}"
        body = f'const t = "{token}";'
        ex._scan_for_secrets(body, "https://example.com/app.js")
        jwt_findings = [f for f in ex.findings if 'JWT' in f['type']]
        assert jwt_findings, "Real JWT must be reported"
        assert jwt_findings[0]['severity'] == 'Critical', \
            "alg=none JWT must be Critical"

    def test_extracts_api_endpoints_from_fetch(self):
        from scanner.js_secret_extractor import JSSecretExtractor
        ex = JSSecretExtractor("https://example.com", [])
        body = '''
            fetch("/api/v2/users/me").then(...)
            axios.post("/api/v2/login", creds)
            const u = "/wp-json/wp/v2/users";
            $.get("/admin/dashboard")
        '''
        ex._scan_for_endpoints(body, "https://example.com/app.js")
        # All four should be picked up
        assert "https://example.com/api/v2/users/me" in ex.endpoints
        assert "https://example.com/api/v2/login" in ex.endpoints
        assert "https://example.com/wp-json/wp/v2/users" in ex.endpoints
        assert "https://example.com/admin/dashboard" in ex.endpoints

    def test_cross_origin_endpoints_dropped(self):
        """Calls to third-party APIs shouldn't pollute the target's
        endpoint list — we'd injection-test the wrong host."""
        from scanner.js_secret_extractor import JSSecretExtractor
        ex = JSSecretExtractor("https://example.com", [])
        body = 'fetch("https://stripe.com/v1/charges")'
        ex._scan_for_endpoints(body, "https://example.com/app.js")
        # Cross-origin path must not be queued
        assert not any('stripe.com' in u for u in ex.endpoints)


# ----------------------------------------------------------------------
# Orchestrator wiring — both phases exist and are referenced in run_all
# ----------------------------------------------------------------------
class TestOrchestratorV54Wiring:
    def test_new_modules_imported(self):
        from scanner import orchestrator as om
        assert hasattr(om, 'WordPressScanner')
        assert hasattr(om, 'JSSecretExtractor')

    def test_phase_methods_exist(self):
        from scanner.orchestrator import ScanOrchestrator
        assert hasattr(ScanOrchestrator, '_phase_wordpress')
        assert hasattr(ScanOrchestrator, '_phase_js_bundles')
        assert callable(ScanOrchestrator._phase_wordpress)
        assert callable(ScanOrchestrator._phase_js_bundles)

    def test_phases_are_scheduled_in_run_all(self):
        """Regression guard: phases must appear in the run_all body so
        they actually execute. (Previously five scanners were imported
        but never called — this is the same defect class.)"""
        import inspect
        from scanner.orchestrator import ScanOrchestrator
        src = inspect.getsource(ScanOrchestrator.run_all)
        assert "'wordpress_scan'" in src or '_phase_wordpress' in src
        assert "'js_bundle_scan'" in src or '_phase_js_bundles' in src
