import random, time, logging
from typing import Optional, Dict, Any
from urllib.parse import urlparse
import requests
from requests.adapters import HTTPAdapter, Retry

logger = logging.getLogger("cehpoint")

# ---------------------------------------------------------------------------
# Browser UA profiles — each entry pairs a UA with the correlated secondary
# headers that the real browser sends. Sending Chrome 125 with Accept: */*
# is a trivial bot fingerprint; sending the full profile is not.
# Firefox and Safari do NOT send Sec-CH-UA (intentional).
# ---------------------------------------------------------------------------
UA_PROFILES = [
    # Chrome 125 / Windows
    {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        'Sec-CH-UA': '"Chromium";v="125", "Google Chrome";v="125", "Not-A.Brand";v="99"',
        'Sec-CH-UA-Mobile': '?0',
        'Sec-CH-UA-Platform': '"Windows"',
        'Sec-Fetch-Dest': 'document',
        'Sec-Fetch-Mode': 'navigate',
        'Sec-Fetch-Site': 'none',
    },
    # Chrome 124 / macOS
    {
        'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.208 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        'Sec-CH-UA': '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
        'Sec-CH-UA-Mobile': '?0',
        'Sec-CH-UA-Platform': '"macOS"',
        'Sec-Fetch-Dest': 'document',
        'Sec-Fetch-Mode': 'navigate',
        'Sec-Fetch-Site': 'none',
    },
    # Firefox 127 / Windows — no Sec-CH-UA
    {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
    },
    # Firefox 127 / Linux — no Sec-CH-UA
    {
        'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
    },
    # Safari 17.5 / macOS — no Sec-CH-UA
    {
        'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
    },
    # Edge 125 / Windows
    {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        'Sec-CH-UA': '"Microsoft Edge";v="125", "Chromium";v="125", "Not-A.Brand";v="99"',
        'Sec-CH-UA-Mobile': '?0',
        'Sec-CH-UA-Platform': '"Windows"',
        'Sec-Fetch-Dest': 'document',
        'Sec-Fetch-Mode': 'navigate',
        'Sec-Fetch-Site': 'none',
    },
    # Chrome 125 / Android Mobile
    {
        'User-Agent': 'Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        'Sec-CH-UA': '"Chromium";v="125", "Google Chrome";v="125", "Not-A.Brand";v="99"',
        'Sec-CH-UA-Mobile': '?1',
        'Sec-CH-UA-Platform': '"Android"',
        'Sec-Fetch-Dest': 'document',
        'Sec-Fetch-Mode': 'navigate',
        'Sec-Fetch-Site': 'none',
    },
    # Safari / iOS — no Sec-CH-UA
    {
        'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
    },
]

# Keep a flat UA list for code that only needs a string (InfrastructureManager._current_ua)
USER_AGENTS = [p['User-Agent'] for p in UA_PROFILES]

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


# ---------------------------------------------------------------------------
# Hardened session factory
# ---------------------------------------------------------------------------
# Every scanner module historically creates its own bare requests.Session()
# with a static User-Agent and zero retry logic. A single network hiccup
# silently skips tests. This factory gives every module retry/backoff,
# randomised UA, and proper TLS settings in a single line of code.

def build_hardened_session(timeout: int = 15, max_retries: int = 3) -> requests.Session:
    """Create a requests.Session pre-configured with retry/backoff, a randomly
    selected full browser UA profile (UA + correlated secondary headers), and
    TLS verification disabled.

    Drop-in replacement for ``requests.Session()`` in any scanner module.
    """
    session = requests.Session()
    retry_strategy = Retry(
        total=max_retries,
        backoff_factor=1,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["HEAD", "GET", "POST", "PUT", "DELETE", "OPTIONS"],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    # Pick a full browser profile so UA and secondary headers are consistent
    profile = random.choice(UA_PROFILES)
    session.headers.update(profile)
    session.verify = False
    return session


def capture_evidence(session: requests.Session, method: str, url: str, **kwargs) -> dict:
    """Execute one HTTP request and return a structured evidence dict.

    The returned dict has two keys: ``evidence`` (a concise string suitable
    for finding reports) and ``http`` (full request/response detail for
    verbose output or PDF appendices). The raw ``requests.Response`` is
    available as ``http['response_obj']`` for callers that need it.

    Usage::

        result = capture_evidence(self.session, 'GET', test_url, verify=False, timeout=10)
        resp = result['http']['response_obj']
        if resp.status_code == 200 and payload in resp.text:
            finding['evidence'] = result['evidence']
            finding['http_evidence'] = result['http']
    """
    kwargs.setdefault('verify', False)
    try:
        from scanner.injection_resilience import clamp_injection_timeout
        kwargs['timeout'] = clamp_injection_timeout(kwargs.get('timeout'))
        resp = session.request(method, url, **kwargs)

        req_headers = dict(resp.request.headers) if resp.request else {}
        req_body = None
        if resp.request and resp.request.body:
            body = resp.request.body
            req_body = body.decode('utf-8', errors='replace') if isinstance(body, bytes) else str(body)
            if len(req_body) > 500:
                req_body = req_body[:500] + '… [truncated]'

        try:
            resp_snippet = resp.text[:800] if resp.text else ''
        except (UnicodeDecodeError, AttributeError):
            try:
                resp_snippet = resp.content[:800].decode('utf-8', errors='replace') if resp.content else ''
            except Exception:
                resp_snippet = ''

        evidence_line = (
            f'{method} {url} → HTTP {resp.status_code} '
            f'({len(resp.content)} bytes, Content-Type: {resp.headers.get("Content-Type", "unknown")})'
        )

        return {
            'evidence': evidence_line,
            'http': {
                'method': method,
                'url': url,
                'request_headers': req_headers,
                'request_body': req_body,
                'status_code': resp.status_code,
                'response_headers': dict(resp.headers),
                'response_snippet': resp_snippet,
                'response_obj': resp,
            },
        }
    except Exception as exc:
        logger.error(f"Error in capture_evidence: {exc}")
        return {
            'evidence': f'{method} {url} → connection or processing error: {exc}',
            'http': {'method': method, 'url': url, 'error': str(exc), 'response_obj': None},
        }


# ---------------------------------------------------------------------------
# WAF fingerprinting
# ---------------------------------------------------------------------------
# Before the active scan begins, we probe the target with a handful of
# benign requests and inspect response headers / bodies for well-known WAF
# signatures. When a WAF is detected we recommend a safe scan speed so the
# scanner doesn't get IP-banned mid-run.

class WAFResult:
    """Holds the outcome of a WAF fingerprinting probe."""
    __slots__ = ('detected', 'vendor', 'recommended_rate', 'evidence')

    def __init__(self, detected: bool = False, vendor: str = 'None',
                 recommended_rate: float = 10.0, evidence: str = ''):
        self.detected = detected
        self.vendor = vendor
        self.recommended_rate = recommended_rate
        self.evidence = evidence

    def __repr__(self):
        return (f'WAFResult(detected={self.detected}, vendor={self.vendor!r}, '
                f'rate={self.recommended_rate}, evidence={self.evidence!r})')


# Header-name → (substring to match in value, vendor name, safe req/s)
_WAF_HEADER_SIGNATURES = [
    # Cloudflare
    ('server', 'cloudflare', 'Cloudflare', 2.0),
    ('cf-ray', '', 'Cloudflare', 2.0),
    ('cf-cache-status', '', 'Cloudflare', 2.0),
    # AWS
    ('x-amzn-requestid', '', 'AWS WAF / CloudFront', 3.0),
    ('x-amz-cf-id', '', 'AWS CloudFront', 3.0),
    ('x-amz-apigw-id', '', 'AWS API Gateway', 3.0),
    # Akamai
    ('x-akamai-transformed', '', 'Akamai', 2.0),
    ('akamai-origin-hop', '', 'Akamai', 2.0),
    # Sucuri
    ('x-sucuri-id', '', 'Sucuri WAF', 1.5),
    ('x-sucuri-cache', '', 'Sucuri WAF', 1.5),
    # Imperva / Incapsula
    ('x-iinfo', '', 'Imperva Incapsula', 1.5),
    ('x-cdn', 'incapsula', 'Imperva Incapsula', 1.5),
    # Fastly
    ('x-served-by', '', 'Fastly', 3.0),
    ('x-fastly-request-id', '', 'Fastly', 3.0),
    # F5 BIG-IP
    ('server', 'big-ip', 'F5 BIG-IP', 2.0),
    ('x-wa-info', '', 'F5 BIG-IP', 2.0),
    # ModSecurity
    ('server', 'mod_security', 'ModSecurity', 3.0),
    # Barracuda
    ('server', 'barracuda', 'Barracuda WAF', 2.0),
    # Wordfence (WordPress)
    ('server', 'wordfence', 'Wordfence', 1.5),
    # DDoS-Guard
    ('server', 'ddos-guard', 'DDoS-Guard', 1.5),
    # Vercel (edge functions)
    ('server', 'vercel', 'Vercel Edge', 3.0),
    ('x-vercel-id', '', 'Vercel Edge', 3.0),
    # Netlify
    ('server', 'netlify', 'Netlify', 3.0),
    # Azure
    ('x-azure-ref', '', 'Azure Front Door', 3.0),
    # Google Cloud Armor
    ('server', 'google frontend', 'Google Cloud Armor', 3.0),
]

# Body substrings that appear on common WAF block pages
_WAF_BODY_SIGNATURES = [
    ('attention required! | cloudflare', 'Cloudflare', 2.0),
    ('enable javascript and cookies to continue', 'Cloudflare', 2.0),
    ('access denied | sucuri', 'Sucuri WAF', 1.5),
    ('sucuri website firewall', 'Sucuri WAF', 1.5),
    ('request unsuccessful. incapsula', 'Imperva Incapsula', 1.5),
    ('powered by incapsula', 'Imperva Incapsula', 1.5),
    ('403 forbidden', 'Generic WAF', 3.0),
    ('this request was blocked by the security rules', 'Generic WAF', 2.0),
    ('web application firewall', 'Generic WAF', 2.0),
    ('ddos-guard', 'DDoS-Guard', 1.5),
    ('wordfence', 'Wordfence', 1.5),
]


class WAFDetector:
    """Probes a target URL to fingerprint its WAF before scanning begins.

    Usage::

        waf = WAFDetector('https://example.com')
        result = waf.detect()
        if result.detected:
            print(f'WAF: {result.vendor}  →  safe rate: {result.recommended_rate} req/s')
    """

    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url.rstrip('/')
        self.timeout = timeout
        self.session = build_hardened_session(timeout=timeout, max_retries=1)

    def detect(self) -> WAFResult:
        """Run header + body + trigger checks and return a WAFResult."""
        # 1. Normal GET — check response headers
        result = self._check_headers()
        if result.detected:
            return result

        # 2. Check the response body for block-page signatures
        result = self._check_body()
        if result.detected:
            return result

        # 3. Send a suspicious-looking request to trigger the WAF
        result = self._trigger_probe()
        if result.detected:
            return result

        return WAFResult(detected=False, vendor='None',
                         recommended_rate=10.0,
                         evidence='No WAF signatures detected')

    def _check_headers(self) -> WAFResult:
        """Send a clean GET and inspect response headers."""
        try:
            r = self.session.get(self.target_url, timeout=self.timeout,
                                 allow_redirects=True)
        except requests.RequestException:
            return WAFResult()

        lower_headers = {k.lower(): v.lower() for k, v in r.headers.items()}

        for hdr_name, substr, vendor, rate in _WAF_HEADER_SIGNATURES:
            val = lower_headers.get(hdr_name, '')
            if val and (not substr or substr in val):
                return WAFResult(
                    detected=True, vendor=vendor,
                    recommended_rate=rate,
                    evidence=f'Header {hdr_name}: {r.headers.get(hdr_name, "")}'
                )
        return WAFResult()

    def _check_body(self) -> WAFResult:
        """Inspect the body of the initial response for block-page text."""
        try:
            r = self.session.get(self.target_url, timeout=self.timeout,
                                 allow_redirects=True)
        except requests.RequestException:
            return WAFResult()

        body = (r.text or '').lower()
        for substr, vendor, rate in _WAF_BODY_SIGNATURES:
            if substr in body:
                return WAFResult(
                    detected=True, vendor=vendor,
                    recommended_rate=rate,
                    evidence=f'Body contains: "{substr[:60]}"'
                )
        return WAFResult()

    def _trigger_probe(self) -> WAFResult:
        """Send a benign but suspicious-looking request to see if a WAF blocks it."""
        from urllib.parse import quote
        # Benign payload that looks like SQLi but is harmless in a query string
        trigger_param = quote("1' OR '1'='1")
        sep = '&' if '?' in self.target_url else '?'
        trigger_url = f"{self.target_url}{sep}__waftest={trigger_param}"

        try:
            r = self.session.get(trigger_url, timeout=self.timeout,
                                 allow_redirects=True)
        except requests.RequestException:
            return WAFResult()

        # If the trigger request got blocked (403/406/429) but the normal
        # request succeeded, a WAF is actively filtering
        if r.status_code in (403, 406, 429, 503):
            # Try to identify the vendor from the block response
            lower_headers = {k.lower(): v.lower() for k, v in r.headers.items()}
            for hdr_name, substr, vendor, rate in _WAF_HEADER_SIGNATURES:
                val = lower_headers.get(hdr_name, '')
                if val and (not substr or substr in val):
                    return WAFResult(
                        detected=True, vendor=vendor,
                        recommended_rate=rate,
                        evidence=f'Trigger blocked ({r.status_code}), header {hdr_name}'
                    )
            # Generic block detection
            body = (r.text or '').lower()
            for substr, vendor, rate in _WAF_BODY_SIGNATURES:
                if substr in body:
                    return WAFResult(
                        detected=True, vendor=vendor,
                        recommended_rate=rate,
                        evidence=f'Trigger blocked ({r.status_code}), body: "{substr[:40]}"'
                    )
            return WAFResult(
                detected=True, vendor='Unknown WAF',
                recommended_rate=2.0,
                evidence=f'Trigger request blocked with HTTP {r.status_code}'
            )
        return WAFResult()

