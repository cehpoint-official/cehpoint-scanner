"""
Defensive HTTP layer for Advanced Injection Testing.

Hard-caps connect/read timeouts, tracks consecutive socket failures per
endpoint/parameter/module, applies adaptive backoff on 429/503, and ensures
thread-pool workers release immediately on transport errors.
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeoutError
from typing import Any, Callable, Optional, Tuple
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

logger = logging.getLogger(__name__)

# --- Hard network caps (never rely on global socket default) ----------------
INJECTION_CONNECT_TIMEOUT: float = 2.0
INJECTION_READ_TIMEOUT: float = 3.0
INJECTION_REQUEST_TIMEOUT: Tuple[float, float] = (
    INJECTION_CONNECT_TIMEOUT,
    INJECTION_READ_TIMEOUT,
)

# Short-circuit after this many consecutive ReadTimeout/ConnectTimeout per key
MAX_CONSECUTIVE_TIMEOUTS: int = 3

# Adaptive backoff for rate limiting / upstream saturation
BACKOFF_BASE_SECONDS: float = 0.5
BACKOFF_MAX_SECONDS: float = 2.0


class EndpointSkipped(Exception):
    """Raised when a circuit is open — callers should skip remaining payloads."""


def clamp_injection_timeout(timeout: Any = None) -> Tuple[float, float]:
    """Normalize any timeout value to (connect<=2s, read<=3s)."""
    if timeout is None:
        return INJECTION_REQUEST_TIMEOUT
    if isinstance(timeout, (tuple, list)) and len(timeout) >= 2:
        return (
            min(float(timeout[0]), INJECTION_CONNECT_TIMEOUT),
            min(float(timeout[1]), INJECTION_READ_TIMEOUT),
        )
    if isinstance(timeout, (int, float)):
        return (INJECTION_CONNECT_TIMEOUT, min(float(timeout), INJECTION_READ_TIMEOUT))
    return INJECTION_REQUEST_TIMEOUT


class InjectionCircuitBreaker:
    """Tracks consecutive timeouts and rate-limit pressure per endpoint key."""

    def __init__(self, max_consecutive: int = MAX_CONSECUTIVE_TIMEOUTS) -> None:
        self.max_consecutive = max_consecutive
        self._timeout_streak: dict[str, int] = defaultdict(int)
        self._open_keys: set[str] = set()
        self._consecutive_503: int = 0
        self._backoff_level: int = 0

    @staticmethod
    def make_key(
        url: str,
        *,
        param: Optional[str] = None,
        module: Optional[str] = None,
    ) -> str:
        parsed = urlparse(url)
        parts = [parsed.netloc or '', parsed.path or '/']
        if param:
            parts.append(f'param:{param}')
        if module:
            parts.append(f'module:{module}')
        return '|'.join(parts)

    def is_open(
        self,
        url: str,
        *,
        param: Optional[str] = None,
        module: Optional[str] = None,
    ) -> bool:
        return self.make_key(url, param=param, module=module) in self._open_keys

    def record_timeout(
        self,
        url: str,
        *,
        param: Optional[str] = None,
        module: Optional[str] = None,
    ) -> None:
        key = self.make_key(url, param=param, module=module)
        self._timeout_streak[key] += 1
        if self._timeout_streak[key] >= self.max_consecutive:
            self._open_keys.add(key)
            logger.debug(
                'Injection circuit OPEN for %s after %d consecutive timeouts',
                key,
                self._timeout_streak[key],
            )

    def record_success(
        self,
        url: str,
        *,
        param: Optional[str] = None,
        module: Optional[str] = None,
    ) -> None:
        key = self.make_key(url, param=param, module=module)
        self._timeout_streak[key] = 0

    def adaptive_sleep_rate_limit(self) -> None:
        """429 — exponential pause 0.5s → 2s cap."""
        self._backoff_level = min(self._backoff_level + 1, 4)
        delay = min(BACKOFF_BASE_SECONDS * (2 ** (self._backoff_level - 1)), BACKOFF_MAX_SECONDS)
        logger.debug('Injection adaptive backoff (429): sleeping %.2fs', delay)
        time.sleep(delay)

    def adaptive_sleep_service_unavailable(self) -> None:
        """503 — shorter consecutive-aware pause."""
        self._consecutive_503 += 1
        delay = min(
            BACKOFF_BASE_SECONDS * (2 ** min(self._consecutive_503 - 1, 3)),
            BACKOFF_MAX_SECONDS,
        )
        logger.debug('Injection adaptive backoff (503): sleeping %.2fs', delay)
        time.sleep(delay)

    def note_success_response(self) -> None:
        self._consecutive_503 = 0
        if self._backoff_level > 0:
            self._backoff_level -= 1


class ResilientInjectionSession(requests.Session):
    """
    Session that enforces injection timeouts on every request() call,
    trips circuits on consecutive timeouts, and backs off on 429/503.
    """

    def __init__(
        self,
        breaker: InjectionCircuitBreaker,
        *,
        max_retries: int = 1,
    ) -> None:
        super().__init__()
        self.breaker = breaker
        self.verify = False
        retry_strategy = Retry(
            total=max_retries,
            connect=1,
            read=1,
            backoff_factor=0.3,
            status_forcelist=[500, 502, 504],
            allowed_methods=['HEAD', 'GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry_strategy, pool_connections=4, pool_maxsize=8)
        self.mount('https://', adapter)
        self.mount('http://', adapter)

    def request(self, method: str, url: str, **kwargs) -> requests.Response:
        param = kwargs.pop('_circuit_param', None)
        module = kwargs.pop('_circuit_module', None)

        if self.breaker.is_open(url, param=param, module=module):
            raise EndpointSkipped(
                f'Circuit open for {self.breaker.make_key(url, param=param, module=module)}'
            )

        kwargs['timeout'] = clamp_injection_timeout(kwargs.get('timeout'))
        kwargs.setdefault('verify', False)

        try:
            resp = super().request(method, url, **kwargs)
        except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectTimeout) as exc:
            self.breaker.record_timeout(url, param=param, module=module)
            logger.debug('Injection timeout on %s %s: %s', method, url[:80], exc)
            raise
        except requests.exceptions.ConnectionError as exc:
            self.breaker.record_timeout(url, param=param, module=module)
            logger.debug('Injection connection error on %s %s: %s', method, url[:80], exc)
            raise

        if resp.status_code == 429:
            self.breaker.adaptive_sleep_rate_limit()
        elif resp.status_code == 503:
            self.breaker.adaptive_sleep_service_unavailable()
        else:
            self.breaker.note_success_response()
            self.breaker.record_success(url, param=param, module=module)

        return resp


def run_injection_test_suite(
    engine: Any,
    url: str,
    params: list,
    tests: list[tuple[str, Callable]],
    *,
    max_workers: int = 3,
    suite_timeout: float = 90.0,
    per_test_timeout: float = 25.0,
) -> list:
    """
    Execute injection test callables with concurrency queue protection.

    Workers never block the pool on hung sockets: futures time out, cancel,
    and return [] so the orchestrator can advance to the next URL/module.
    """
    breaker: InjectionCircuitBreaker = getattr(
        engine.session, 'breaker', InjectionCircuitBreaker()
    )
    all_findings: list = []

    if breaker.is_open(url, module='__suite__'):
        logger.debug('Skipping injection suite for %s — suite circuit open', url[:80])
        return []

    def _safe_run(test_name: str, test_fn: Callable) -> list:
        if breaker.is_open(url, module=test_name):
            return []
        try:
            return test_fn(url, params) or []
        except EndpointSkipped:
            return []
        except (
            requests.exceptions.ReadTimeout,
            requests.exceptions.ConnectTimeout,
            requests.exceptions.ConnectionError,
        ) as exc:
            breaker.record_timeout(url, module=test_name)
            logger.debug('Injection test %s transport fail: %s', test_name, exc)
            return []
        except Exception as exc:
            logger.debug('Injection test %s error: %s', test_name, exc)
            return []

    executor = ThreadPoolExecutor(max_workers=max_workers)
    futures = {
        executor.submit(_safe_run, name, fn): name
        for name, fn in tests
    }
    try:
        for future in as_completed(futures, timeout=suite_timeout):
            test_name = futures[future]
            try:
                # Per-test ceiling — drop worker allocation if a module stalls
                results = future.result(timeout=per_test_timeout)
                all_findings.extend(results)
            except FuturesTimeoutError:
                future.cancel()
                breaker.record_timeout(url, module=test_name)
                logger.debug('Injection test %s dropped (future timeout)', test_name)
            except Exception as exc:
                future.cancel()
                logger.debug('Injection test %s dropped: %s', test_name, exc)
    except FuturesTimeoutError:
        for fut in futures:
            fut.cancel()
        breaker.record_timeout(url, module='__suite__')
        logger.debug('Injection suite global timeout for %s', url[:80])
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    return all_findings
