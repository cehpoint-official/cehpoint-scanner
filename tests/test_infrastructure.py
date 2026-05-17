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
    def test_rate_limit_config_is_applied(self):
        """--rate-limit=2 must produce a TokenBucket configured at rate=2."""
        mgr = InfrastructureManager({"rate_limit": 2.0})
        assert mgr.rate_limiter.rate == 2.0
    def test_default_is_effectively_unlimited(self):
        """Default rate-limit (0) must not throttle anything."""
        mgr = InfrastructureManager()  # no rate_limit override
        # The bucket should be set to the effectively-unlimited value
        assert mgr.rate_limiter.rate >= 1000


class TestGlobalRateLimitPatch:
    def teardown_method(self):
        # Always clear the global bucket between tests so we don't leak state
        try:
            from scanner.infrastructure import disable_global_rate_limit
            disable_global_rate_limit()
        except Exception:
            pass

    def test_enable_global_rate_limit_actually_throttles(self):
        """6 token consumes at rate=4 burst=2 must spend ~1s in the limiter.

        After the burst (2 free tokens) is drained, the remaining 4 consumes
        each refill 1 token at rate=4 → 0.25s sleep each → ~1s total.
        """
        from scanner.infrastructure import enable_global_rate_limit, disable_global_rate_limit
        import scanner.infrastructure as inf
        enable_global_rate_limit(rate=4, burst=2)
        bucket = inf._GLOBAL_RATE_BUCKET
        assert bucket is not None
        assert bucket.rate == 4
        assert bucket.burst == 2

        start = time.monotonic()
        for _ in range(6):
            bucket.consume(1)
        elapsed = time.monotonic() - start
        # 2 instant + 4 throttled at 4/s = ~1.0s. Allow 0.7s slack for CI jitter.
        assert elapsed >= 0.7, f'rate limiter did not throttle (elapsed={elapsed:.2f}s)'
        # Generous upper bound so a slow box doesn't fail this
        assert elapsed <= 3.0, f'rate limiter blocked too long (elapsed={elapsed:.2f}s)'
        disable_global_rate_limit()

    def test_disable_clears_global_bucket(self):
        from scanner.infrastructure import (
            enable_global_rate_limit, disable_global_rate_limit)
        import scanner.infrastructure as inf
        enable_global_rate_limit(rate=5)
        assert inf._GLOBAL_RATE_BUCKET is not None
        disable_global_rate_limit()
        assert inf._GLOBAL_RATE_BUCKET is None

    def test_zero_rate_is_noop(self):
        """rate_limit <= 0 must NOT enable any throttling."""
        from scanner.infrastructure import enable_global_rate_limit
        import scanner.infrastructure as inf
        enable_global_rate_limit(0)
        assert inf._GLOBAL_RATE_BUCKET is None
        enable_global_rate_limit(-1)
        assert inf._GLOBAL_RATE_BUCKET is None
