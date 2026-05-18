"""Regression tests against the false-positive classes that surfaced in
a real scan of a normal WordPress site (drop.org.in, May 2026).

That scan reported 4 "Medium severity" findings for things that are not
vulnerabilities:

  1. /robots.txt           -> standards-mandated public file (RFC 9309)
  2. /sitemap.xml          -> public by design (sitemaps.org)
  3. /sitemap_index.xml    -> public by design
  4. WHOIS Email           -> registrar boilerplate + package version
                              string falsely matched by email regex
  5. Google Dork Templates -> the scanner's *own* search queries
  6. Technology Stack      -> recon datapoint, not a finding
  7. Compliance "92% PCI"  -> fabricated, no real audit basis

Each test below pins one of those defects so it can never regress.
"""
import pytest


# ----------------------------------------------------------------------
# Recon-scanner file classification
# ----------------------------------------------------------------------
class TestPublicByDesignNotReported:
    @pytest.mark.parametrize("path", [
        "/robots.txt",
        "/sitemap.xml",
        "/sitemap_index.xml",
        "/security.txt",
        "/.well-known/security.txt",
        "/humans.txt",
        "/favicon.ico",
        "/ads.txt",
        "/app-ads.txt",
    ])
    def test_path_is_classified_public_by_design(self, path):
        from scanner.recon_scanner import ReconScanner
        assert ReconScanner._classify_path(path) == "public_by_design", (
            f"{path} is standards-mandated public content and must NOT be "
            f"reported as a vulnerability."
        )

    @pytest.mark.parametrize("path", [
        "/.env",
        "/.git/config",
        "/.git/HEAD",
        "/wp-config.php",
        "/.htpasswd",
        "/db_backup.sql",
        "/database.yml",
    ])
    def test_credential_files_classified_high(self, path):
        from scanner.recon_scanner import ReconScanner
        assert ReconScanner._classify_path(path) == "sensitive_high"

    @pytest.mark.parametrize("path", [
        "/config.php",
        "/web.config",
        "/Dockerfile",
        "/phpinfo.php",
        "/server-status",
        "/actuator/env",
    ])
    def test_config_and_debug_paths_classified_medium(self, path):
        from scanner.recon_scanner import ReconScanner
        assert ReconScanner._classify_path(path) == "sensitive_medium"


# ----------------------------------------------------------------------
# WHOIS email extraction
# ----------------------------------------------------------------------
class TestWhoisEmailFiltering:
    def test_filters_godaddy_boilerplate(self):
        from scanner.advanced_recon import AdvancedRecon
        out = AdvancedRecon._filter_registrar_emails([
            "abuse@godaddy.com",
            "reg_admin@godaddy.com",
            "real-customer@example.com",
        ])
        assert "abuse@godaddy.com" not in out
        assert "reg_admin@godaddy.com" not in out
        assert "real-customer@example.com" in out

    def test_filters_other_registrar_boilerplate(self):
        from scanner.advanced_recon import AdvancedRecon
        boilerplate = [
            "abuse@namecheap.com",
            "abuse@enom.com",
            "abuse@networksolutions.com",
            "compliance@cloudflare.com",
            "dns-admin@google.com",
        ]
        out = AdvancedRecon._filter_registrar_emails(boilerplate)
        assert out == [], f"Registrar boilerplate leaked: {out}"

    def test_filters_package_version_strings(self):
        """The old email regex matched `altcha@2.2.4` as an email."""
        from scanner.advanced_recon import AdvancedRecon
        out = AdvancedRecon._filter_registrar_emails([
            "altcha@2.2.4",     # package@version, not email
            "vue@3.4.21",       # same
            "lodash@4.17.21",   # same
            "owner@example.com",
        ])
        # Numeric TLDs are not valid TLDs — the filter must drop these
        assert "altcha@2.2.4" not in out
        assert "vue@3.4.21" not in out
        assert "lodash@4.17.21" not in out
        assert "owner@example.com" in out


# ----------------------------------------------------------------------
# Orchestrator no longer turns recon noise into findings
# ----------------------------------------------------------------------
class TestNoReconNoiseInFindings:
    def test_orchestrator_does_not_emit_google_dork_finding(self):
        """The orchestrator's _phase_advanced_recon must not call
        _add_finding for 'Google Dork Templates'."""
        import inspect
        from scanner import orchestrator
        src = inspect.getsource(orchestrator.ScanOrchestrator._phase_advanced_recon)
        assert "Google Dork" not in src, (
            "Generated Google dorks are the scanner's own search queries, "
            "not vulnerabilities of the target. They must not appear in "
            "the findings list."
        )

    def test_orchestrator_does_not_emit_whois_email_finding(self):
        import inspect
        from scanner import orchestrator
        src = inspect.getsource(orchestrator.ScanOrchestrator._phase_advanced_recon)
        assert "WHOIS Email Disclosure" not in src, (
            "WHOIS data is public by design. It must not be reported as "
            "a 'Low severity' finding requiring remediation."
        )

    def test_orchestrator_does_not_emit_tech_stack_finding(self):
        import inspect
        from scanner import orchestrator
        src = inspect.getsource(orchestrator.ScanOrchestrator._phase_recon)
        assert "'Technology Stack'" not in src and "\"Technology Stack\"" not in src, (
            "Detected technology stack is a recon datapoint that belongs "
            "in the recon section of the report, not the findings list."
        )

    def test_orchestrator_does_not_emit_waf_detection_finding(self):
        import inspect
        from scanner import orchestrator
        src = inspect.getsource(orchestrator.ScanOrchestrator._phase_recon)
        assert "WAF Detected:" not in src, (
            "A WAF being present is not a vulnerability."
        )


# ----------------------------------------------------------------------
# Compliance percentages are no longer fabricated
# ----------------------------------------------------------------------
class TestCompliancePercentagesRemoved:
    def test_no_hardcoded_controls_counts(self):
        """The old code carried `'PCI DSS': 12, 'GDPR': 8, ...` as a
        fictional 'controls' count to compute fake percentages. The new
        code computes counts from actual finding `compliance` tags."""
        import inspect
        from reporter import report_generator
        # The fallback bar renderer must NOT carry the fictional controls dict
        src = inspect.getsource(report_generator._render_fallback_compliance)
        assert "'PCI DSS': 12" not in src, (
            "Fabricated PCI DSS controls count came back."
        )
        assert "fail_score * 0.3" not in src, (
            "Fake 'compliance percentage from severity * 0.3' formula returned."
        )

    def test_compliance_section_omitted_when_no_findings(self):
        """An empty findings list must produce no compliance section."""
        from reporter.report_generator import ReportGenerator
        # Minimal instantiation — _render_compliance is the new signature
        gen = ReportGenerator("https://example.com", [], {})
        html = gen._render_compliance({"Critical": 0, "High": 0, "Medium": 0,
                                       "Low": 0, "Info": 0}, [])
        assert html == "", (
            "When no findings reference any compliance framework, the "
            "compliance section must be omitted entirely instead of "
            "showing fabricated percentages."
        )

    def test_compliance_section_renders_real_finding_counts(self):
        from reporter.report_generator import ReportGenerator
        findings = [
            {"type": "SQL Injection", "severity": "Critical",
             "compliance": ["PCI DSS 6.5", "OWASP Top 10 A03"],
             "category": "vulnerability"},
            {"type": "Missing HSTS", "severity": "Medium",
             "compliance": ["PCI DSS 4.1"], "category": "vulnerability"},
        ]
        gen = ReportGenerator("https://example.com", findings, {})
        html = gen._render_compliance({"Critical": 1, "High": 0, "Medium": 1,
                                       "Low": 0, "Info": 0}, findings)
        # PCI DSS should be referenced (real findings reference it)
        assert "PCI DSS" in html
        # The count of findings referencing PCI DSS must appear
        assert "<td>2</td>" in html or "2 findings" in html or "2 finding" in html
        # The actual PCI requirement tags must be surfaced
        assert "PCI DSS 6.5" in html and "PCI DSS 4.1" in html
        # No fabricated "X% Compliant" / "X/12" percentage scoring
        assert "Compliant" not in html
        assert "/12" not in html and "/8" not in html and "/14" not in html
