"""Unit tests for the FindingVerifier.

These tests assert real behaviour (state transitions, classification),
not just that the API returns a dict with a key.
"""
import pytest
from scanner.verifier import FindingVerifier


@pytest.fixture
def verifier():
    return FindingVerifier(timeout=5)


class TestVerifierInit:
    def test_timeout_persisted(self, verifier):
        assert verifier.timeout == 5

    def test_session_disables_tls_verification(self, verifier):
        # Scanner verifies against possibly broken-TLS targets — verify=False is intentional
        assert verifier.session is not None
        assert verifier.session.verify is False


class TestObservational:
    @pytest.mark.parametrize("vuln_type,severity", [
        ("Clickjacking",            "Info"),
        ("CORS Misconfiguration",   "Medium"),
        ("WebDAV Methods Enabled",  "Medium"),
        ("postMessage Misconfig",   "Medium"),
        ("Web Storage Exposure",    "Medium"),
        ("IDOR",                    "High"),
    ])
    def test_observational_paths_return_unverified(self, verifier, vuln_type, severity):
        finding = {
            "type": vuln_type,
            "severity": severity,
            "url": "https://unreachable.invalid",
            "evidence": "synthetic",
        }
        result = verifier.verify(finding)
        # Observation handler must never claim active verification
        assert result["verified"] is False
        assert "Observation" in result.get("method", "")


class TestActiveVerifiers:
    def test_sqli_without_params_fails_cleanly(self, verifier):
        finding = {
            "type": "SQL Injection",
            "severity": "Critical",
            "url": "https://unreachable.invalid",
            "evidence": "",
        }
        result = verifier.verify(finding)
        assert result["verified"] is False
        assert any(s in result.get("detail", "") for s in (
            "No parameters", "Verification failed", "Re-check failed"
        ))

    def test_xss_unreflected_payload_fails(self, verifier):
        finding = {
            "type": "XSS",
            "severity": "High",
            "url": "https://unreachable.invalid",
            "payload": "<script>alert(1)</script>",
            "evidence": "",
        }
        result = verifier.verify(finding)
        assert result["verified"] is False

    def test_unknown_type_uses_default_fail(self, verifier):
        finding = {
            "type": "TotallyUnknownVulnerability",
            "severity": "High",
            "url": "https://example.com",
            "evidence": "",
        }
        result = verifier.verify(finding)
        assert result["verified"] is False
        assert result["confidence"] == "none"


class TestRecheck:
    def test_empty_input_returns_empty(self, verifier):
        assert verifier.recheck_unverified([]) == []

    def test_already_verified_is_not_touched(self, verifier):
        original = {"verified": True, "type": "SQL Injection", "url": "https://x"}
        out = verifier.recheck_unverified([original])
        assert out[0]["verified"] is True

    def test_low_severity_stays_unverified_on_recheck(self, verifier):
        f = {
            "verified": False,
            "type": "Weak TLS",
            "severity": "Low",
            "url": "https://unreachable.invalid",
            "evidence": "TLS 1.0 enabled",
        }
        out = verifier.recheck_unverified([f])
        assert out[0]["verified"] is False


class TestPassFailHelpers:
    def test_pass_helper_returns_high_confidence(self, verifier):
        r = verifier._pass("Confirmed via timing", "elapsed=2.1s")
        assert r["verified"] is True
        assert r["confidence"] == "high"
        assert r["detail"] == "elapsed=2.1s"

    def test_fail_helper_returns_none_confidence(self, verifier):
        r = verifier._fail("no diff")
        assert r["verified"] is False
        assert r["confidence"] == "none"
