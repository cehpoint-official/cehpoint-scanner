import pytest, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.injection_engine import InjectionEngine

class TestInjectionEngine:
    def test_init(self):
        engine = InjectionEngine('https://example.com', timeout=15)
        assert engine.target_url == 'https://example.com'
        assert engine.timeout == 15
    def test_build_url(self):
        engine = InjectionEngine('https://example.com', timeout=15)
        url = engine._build_url('https://example.com/page', 'q', "test")
        assert 'q=test' in url
    def test_check_post_params(self):
        engine = InjectionEngine('https://example.com/page?id=1&name=test', timeout=15)
        params = engine._check_post_params('https://example.com/page?id=1&name=test')
        assert isinstance(params, list)
        assert len(params) <= 8
        assert all(isinstance(p, str) for p in params)
