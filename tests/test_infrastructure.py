import pytest, sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.infrastructure import TokenBucket, InfrastructureManager

class TestTokenBucket:
    def test_init(self):
        bucket = TokenBucket(rate=10, burst=20)
        assert bucket.rate == 10
        assert bucket.burst == 20
    def test_consume_no_wait(self):
        bucket = TokenBucket(rate=1000, burst=100)
        wait = bucket.consume(tokens=1)
        assert wait >= 0
        assert wait < 0.1
    def test_consume_exhaust(self):
        bucket = TokenBucket(rate=10, burst=5)
        for _ in range(5):
            bucket.consume(1)
        # 6th should wait
        wait = bucket.consume(1)
        assert wait > 0

class TestInfrastructureManager:
    def test_init(self):
        mgr = InfrastructureManager()
        assert isinstance(mgr.config, dict)
        assert mgr.config['global_timeout'] == 30
    def test_rate_limiter(self):
        mgr = InfrastructureManager()
        wait = mgr.wait_for_rate_limit(1)
        assert wait >= 0
