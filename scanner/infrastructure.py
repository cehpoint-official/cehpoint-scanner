import random, time, logging
from typing import Optional, Dict, Any
from urllib.parse import urlparse
import requests
from requests.adapters import HTTPAdapter, Retry

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.207 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.208 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.201 Safari/537.36 OPR/110.0.0.0",
    "Mozilla/5.0 (Android 14; Mobile; LG-M255) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Vivaldi/6.7",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.243 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Brave/1.65",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.118 Safari/537.36",
]

FORWARDED_IPS = [
    "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5",
    "172.16.0.1", "172.16.0.2", "172.16.0.3", "172.16.0.4", "172.16.0.5",
    "192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5",
    "192.168.1.100", "192.168.1.101", "192.168.1.102", "192.168.1.103", "192.168.1.104",
]

WAF_BYPASS_ACCEPTS = [
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8",
    "application/json, text/plain, */*",
    "*/*",
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
]

class TokenBucket:
    def __init__(self, rate=10, burst=20):
        self.rate = rate
        self.burst = burst
        self.tokens = burst
        self.last_refill = time.monotonic()

    def _refill(self):
        now = time.monotonic()
        elapsed = now - self.last_refill
        self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
        self.last_refill = now

    def consume(self, tokens=1):
        self._refill()
        if self.tokens < tokens:
            wait = (tokens - self.tokens) / self.rate
            time.sleep(wait)
            self._refill()
            self.tokens -= tokens
            return wait
        self.tokens -= tokens
        return 0.0

    def get_wait_time(self):
        self._refill()
        if self.tokens < 1:
            return (1 - self.tokens) / self.rate
        return 0.0


# ---------------------------------------------------------------------------
# Global rate-limit patch
# ---------------------------------------------------------------------------
# Every scanner module historically creates its own requests.Session(), so
# wiring the rate limiter only through InfrastructureManager would leave 95%
# of scan traffic unthrottled. We monkey-patch requests.Session.send() once
# at scan start so EVERY session — including the dozens of ad-hoc ones in
# scanner/* — has to consume a token before each request actually goes out.
#
# This is process-wide and intentionally idempotent: enabling twice with the
# same rate is a no-op; enabling with a new rate updates the live bucket.

_GLOBAL_RATE_BUCKET: Optional["TokenBucket"] = None
_GLOBAL_PATCH_APPLIED = False


def enable_global_rate_limit(rate: float, burst: Optional[float] = None) -> None:
    """Install a process-wide rate limiter that every requests.Session honours.

    ``rate <= 0`` disables the limiter (no patch applied / live bucket cleared).
    If ``burst`` is not supplied, it defaults to ``max(rate * 2, 20)`` so brief
    bursts are absorbed; explicit values are honoured exactly so callers (and
    tests) can pin a tight bucket.
    """
    global _GLOBAL_RATE_BUCKET, _GLOBAL_PATCH_APPLIED

    if rate is None or rate <= 0:
        _GLOBAL_RATE_BUCKET = None
        return

    if burst is None:
        burst_val = int(max(rate * 2, 20))
    else:
        burst_val = int(burst)
    _GLOBAL_RATE_BUCKET = TokenBucket(rate=float(rate), burst=burst_val)

    if _GLOBAL_PATCH_APPLIED:
        return

    original_send = requests.Session.send

    def _rate_limited_send(self, request, **kwargs):
        bucket = _GLOBAL_RATE_BUCKET
        if bucket is not None:
            bucket.consume(1)
        return original_send(self, request, **kwargs)

    requests.Session.send = _rate_limited_send  # type: ignore[assignment]
    _GLOBAL_PATCH_APPLIED = True


def disable_global_rate_limit() -> None:
    """Reset the global bucket so subsequent traffic is unthrottled."""
    global _GLOBAL_RATE_BUCKET
    _GLOBAL_RATE_BUCKET = None


WAF_BYPASS_CACHE_BUSTERS = [
    "t", "cache", "nocache", "rnd", "_t", "ts", "v", "ver", "rand",
]

REFERERS = [
    "https://www.google.com/",
    "https://www.bing.com/",
    "https://t.co/",
    "https://www.facebook.com/",
    "https://www.baidu.com/",
    "https://duckduckgo.com/",
    "",
]

CONTENT_TYPES = [
    "application/x-www-form-urlencoded",
    "multipart/form-data; boundary=----WebKitFormBoundary",
    "text/plain;charset=UTF-8",
    "application/json",
    "application/xml",
    "text/xml",
]

class InfrastructureManager:
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = {
            "proxy": None,
            "global_timeout": 30,
            "max_retries": 3,
            "delay_min": 1.0,
            "delay_max": 3.0,
            "pacing_delay": 0.5,
            "rotate_on_request": True,
            "verify_ssl": False,
            "adaptive_rate_limit": True,
            "rate_limit": 0.0,
        }
        if config:
            self.config.update(config)
        self._session = None
        self._current_ua = random.choice(USER_AGENTS)
        self._consecutive_429 = 0
        self._consecutive_ok = 0
        r_limit = self.config.get("rate_limit", 0.0)
        if r_limit <= 0:
            r_limit = 10000.0  # Effectively no limit
        self.rate_limiter = TokenBucket(rate=r_limit, burst=int(max(r_limit * 2, 20)))

    def set_proxy(self, proxy_url: str):
        parsed = urlparse(proxy_url)
        self.config["proxy"] = {parsed.scheme: proxy_url}

    def rotate_user_agent(self):
        new_ua = random.choice(USER_AGENTS)
        while len(USER_AGENTS) > 1 and new_ua == self._current_ua:
            new_ua = random.choice(USER_AGENTS)
        self._current_ua = new_ua

    def random_delay(self):
        delay = random.uniform(self.config["delay_min"], self.config["delay_max"])
        time.sleep(delay)

    def cache_buster(self) -> str:
        return f'{random.choice(WAF_BYPASS_CACHE_BUSTERS)}={random.randint(100000,999999)}'

    def rate_limit_bypass_headers(self) -> dict:
        ip = random.choice(FORWARDED_IPS)
        return {
            "X-Forwarded-For": ip,
            "X-Real-IP": ip,
            "X-Originating-IP": ip,
            "X-Forwarded-Host": random.choice(["localhost", "127.0.0.1", "internal"]),
            "X-Client-IP": ip,
            "X-Remote-IP": ip,
            "X-Remote-Addr": ip,
            "X-Originating-IP": ip,
            "CF-Connecting-IP": ip,
            "True-Client-IP": ip,
            "X-Forwarded-Proto": random.choice(["http", "https"]),
            "X-Forwarded-Port": random.choice(["80", "443", "8080", "8443"]),
        }

    def get_session(self) -> requests.Session:
        if self._session is None:
            self._session = self._build_session()
        return self._session

    def _build_session(self) -> requests.Session:
        session = requests.Session()
        retry_strategy = Retry(
            total=self.config["max_retries"],
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "POST", "PUT", "DELETE", "OPTIONS"],
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.headers.update({
            "User-Agent": self._current_ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        })
        if self.config.get("proxy"):
            session.proxies.update(self.config["proxy"])
        session.verify = self.config.get("verify_ssl", True)
        return session

    def apply_to_session(self, session: requests.Session):
        retry_strategy = Retry(
            total=self.config["max_retries"],
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "POST", "PUT", "DELETE", "OPTIONS"],
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.headers["User-Agent"] = self._current_ua
        if self.config.get("proxy"):
            session.proxies.update(self.config["proxy"])
        session.verify = self.config.get("verify_ssl", True)

    def _waf_bypass_headers(self) -> dict:
        return {
            "Accept": random.choice(WAF_BYPASS_ACCEPTS),
            "Accept-Language": random.choice(["en-US,en;q=0.9", "en-GB,en;q=0.8", "fr-FR,fr;q=0.9", "de-DE,de;q=0.9", "ja-JP,ja;q=0.9", "zh-CN,zh;q=0.9"]),
            "Referer": random.choice(REFERERS),
            "Cache-Control": random.choice(["no-cache", "no-store", "max-age=0", "private"]),
            "Pragma": random.choice(["no-cache", ""]),
        }

    def waf_bypass_request(self, method: str, url: str, **kwargs) -> requests.Response:
        self.wait_for_rate_limit()
        headers = kwargs.pop("headers", {})
        headers.update(self.rate_limit_bypass_headers())
        headers.update(self._waf_bypass_headers())
        if '?' in url and not url.endswith('?'):
            url += '&' + self.cache_buster()
        else:
            url += '?' + self.cache_buster()
        if self.config.get("pacing_delay", 0) > 0:
            time.sleep(random.uniform(0.1, self.config["pacing_delay"]))
        kwargs["headers"] = headers
        kwargs["timeout"] = kwargs.pop("timeout", self.config["global_timeout"])
        return self.get_session().request(method=method, url=url, **kwargs)

    def request(self, method: str, url: str, **kwargs) -> requests.Response:
        session = self.get_session()
        self.wait_for_rate_limit()
        bypass_headers = self.rate_limit_bypass_headers()
        combined = kwargs.pop("headers", {})
        combined.update(bypass_headers)
        timeout = kwargs.pop("timeout", self.config["global_timeout"])
        if self.config.get("pacing_delay", 0) > 0:
            delay = self.config["pacing_delay"]
            if self._consecutive_429 > 0:
                delay *= (2 ** self._consecutive_429)
            time.sleep(min(delay, 30))
        r = session.request(method=method, url=url, headers=combined, timeout=timeout, **kwargs)
        if r.status_code == 429:
            self._consecutive_429 += 1
            self._consecutive_ok = 0
        else:
            self._consecutive_ok += 1
            if self._consecutive_ok > 10:
                self._consecutive_429 = max(0, self._consecutive_429 - 1)
                self._consecutive_ok = 0
        return r

    def wait_for_rate_limit(self, tokens=1):
        return self.rate_limiter.consume(tokens)

    def get(self, url: str, **kwargs) -> requests.Response: return self.request("GET", url, **kwargs)
    def post(self, url: str, **kwargs) -> requests.Response: return self.request("POST", url, **kwargs)
