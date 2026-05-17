import pytest
import json
from scanner.verifier import FindingVerifier


@pytest.fixture
def verifier():
    return FindingVerifier(timeout=5)


class TestVerifier:
    def test_init(self, verifier):
        assert verifier is not None
        assert verifier.timeout == 5

    def test_verify_observational_info(self, verifier):
        finding = {
            'type': 'Clickjacking',
            'severity': 'Info',
            'url': 'https://example.com',
            'evidence': 'X-Frame-Options header missing'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False
        assert 'Observation' in result.get('method', '')

    def test_verify_observational_known_type(self, verifier):
        finding = {
            'type': 'CORS Misconfiguration',
            'severity': 'Medium',
            'url': 'https://example.com',
            'evidence': 'Wildcard origin with credentials'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False
        assert 'Observation' in result.get('method', '')

    def test_verify_observational_webdav(self, verifier):
        finding = {
            'type': 'WebDAV Methods Enabled',
            'severity': 'Medium',
            'url': 'https://example.com',
            'evidence': 'PROPFIND enabled'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False
        assert 'Observation' in result.get('method', '')

    def test_verify_observational_idor(self, verifier):
        finding = {
            'type': 'IDOR',
            'severity': 'High',
            'url': 'https://example.com',
            'evidence': 'Insecure direct object reference'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False
        assert 'Observation' in result.get('method', '')

    def test_verify_sqli_known(self, verifier):
        finding = {
            'type': 'SQL Injection',
            'severity': 'Critical',
            'url': 'https://example.com/page?id=1',
            'evidence': 'SQL error: syntax error near'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False
        assert result.get('confidence') == 'none'

    def test_verify_xss_known(self, verifier):
        finding = {
            'type': 'XSS',
            'severity': 'High',
            'url': 'https://example.com/page?q=<script>alert(1)</script>',
            'payload': '<script>alert(1)</script>',
            'evidence': 'Reflected XSS'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False
        assert result.get('confidence') == 'none'

    def test_verify_default_fallback(self, verifier):
        finding = {
            'type': 'Unknown Custom Type',
            'severity': 'High',
            'url': 'https://example.com',
            'evidence': 'Some unknown vuln'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False


class TestRecheck:
    def test_recheck_unverified_empty(self, verifier):
        result = verifier.recheck_unverified([])
        assert result == []

    def test_recheck_already_verified_unchanged(self, verifier):
        findings = [{'verified': True, 'type': 'SQL Injection', 'url': 'https://example.com'}]
        result = verifier.recheck_unverified(findings)
        assert result[0].get('verified') is True

    def test_recheck_low_severity_observation(self, verifier):
        findings = [{
            'verified': False,
            'type': 'Weak TLS',
            'severity': 'Low',
            'url': 'https://example.com',
            'evidence': 'TLS 1.0 enabled'
        }]
        result = verifier.recheck_unverified(findings)
        assert result[0].get('verified') is False

    def test_recheck_info_severity_observation(self, verifier):
        findings = [{
            'verified': False,
            'type': 'Technology Stack Detection',
            'severity': 'Info',
            'url': 'https://example.com',
            'evidence': 'nginx/1.20.1'
        }]
        result = verifier.recheck_unverified(findings)
        assert result[0].get('verified') is False


class TestPassFail:
    def test_pass_returns_verified_true(self, verifier):
        result = verifier._pass('Test passed', 'Detail here')
        assert result['verified'] is True
        assert result['confidence'] == 'high'
        assert result['method'] == 'Test passed'
        assert result['detail'] == 'Detail here'

    def test_fail_returns_verified_false(self, verifier):
        result = verifier._fail('Test failed')
        assert result['verified'] is False
        assert result['confidence'] == 'none'
        assert result['detail'] == 'Test failed'

    def test_verify_returns_verified_key(self, verifier):
        finding = {
            'type': 'Clickjacking',
            'severity': 'Info',
            'url': 'https://example.com',
            'evidence': 'Missing header'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False
        assert 'Observation' in result.get('method', '')


class TestVerifySpecific:
    def test_verify_observational_security_header(self, verifier):
        finding = {
            'type': 'Security Header Missing: X-Frame-Options',
            'severity': 'Medium',
            'url': 'https://example.com',
            'evidence': 'X-Frame-Options not set'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False
        assert 'Observation' in result.get('method', '')

    def test_verify_observational_postmessage(self, verifier):
        finding = {
            'type': 'postMessage Misconfiguration',
            'severity': 'Medium',
            'url': 'https://example.com',
            'evidence': 'Wildcard origin in postMessage'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False
        assert 'Observation' in result.get('method', '')

    def test_verify_observational_web_storage(self, verifier):
        finding = {
            'type': 'Web Storage Exposure',
            'severity': 'Medium',
            'url': 'https://example.com',
            'evidence': 'Sensitive data in localStorage'
        }
        result = verifier.verify(finding)
        assert result.get('verified') is False
        assert 'Observation' in result.get('method', '')
