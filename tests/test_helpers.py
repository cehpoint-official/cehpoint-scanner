import pytest, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.helpers import validate_url, VulnSeverity, safe_tpe

class TestValidateURL:
    def test_valid_https(self):
        assert validate_url('https://example.com') == 'https://example.com'
    def test_valid_http(self):
        assert validate_url('http://example.com') == 'http://example.com'
    def test_invalid_no_protocol(self):
        assert validate_url('example.com') == 'https://example.com'
    def test_invalid_empty(self):
        with pytest.raises(ValueError):
            validate_url('')
    def test_invalid_ftp(self):
        result = validate_url('ftp://example.com')
        assert isinstance(result, str)

class TestVulnSeverity:
    def test_values(self):
        assert VulnSeverity.CRITICAL == 'Critical'
        assert VulnSeverity.HIGH == 'High'
        assert VulnSeverity.MEDIUM == 'Medium'
        assert VulnSeverity.LOW == 'Low'
        assert VulnSeverity.INFO == 'Info'
    def test_all_defined(self):
        for v in ['Critical', 'High', 'Medium', 'Low', 'Info']:
            assert hasattr(VulnSeverity, v.upper() if v != 'Info' else 'INFO')

class TestSafeTPE:
    def test_basic(self):
        with safe_tpe(max_workers=2) as ex:
            fut = ex.submit(lambda x: x*2, 21)
            assert fut.result() == 42
    def test_timeout(self):
        import time
        with safe_tpe(max_workers=1) as ex:
            fut = ex.submit(time.sleep, 3)
            with pytest.raises(Exception):
                fut.result(timeout=2)
