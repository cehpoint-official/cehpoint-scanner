"""Extract secrets and endpoint references from served JavaScript.

Modern web apps embed API keys, JWTs, GraphQL endpoints, internal admin
routes, and feature-flag toggles into JS bundles served to every visitor.
A web scanner that only looks at HTML misses all of it. This module
fetches every JS file the crawler discovered and runs:

  1. Secret regex (reuses the SAST 85+ provider patterns)
  2. Endpoint extraction (fetch / axios / xhr / hard-coded path literals)
  3. JWT detection (and flags `alg: none` if decodable)
  4. Source-map URL detection (`//# sourceMappingURL=` — if reachable,
     the original source code is one fetch away)

Each hit becomes a finding tagged with the JS file URL so a triager can
click straight to the evidence.
"""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import urljoin, urlparse

import requests


# A trimmed subset of the SAST secret patterns — only those that actually
# tend to show up in browser-shipped JS bundles (frontend devs leaking
# tokens into config objects). The full pattern list lives in
# scanner/source_code_scanner.py.
_JS_SECRET_PATTERNS = {
    'AWS Access Key': r'AKIA[0-9A-Z]{16}',
    'GitHub Token (classic)': r'gh[ps]_[A-Za-z0-9]{36,}',
    'GitHub App Token': r'ghu_[A-Za-z0-9]{36,}',
    'Slack Token': r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}',
    'Slack Webhook': r'https://hooks\.slack\.com/services/[A-Za-z0-9/]{40,}',
    'Google API Key': r'AIza[0-9A-Za-z\-_]{35}',
    'Stripe Live Secret Key': r'sk_live_[0-9a-zA-Z]{24,}',
    'Stripe Webhook Secret': r'whsec_[A-Za-z0-9]{24,}',
    'SendGrid API Key': r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}',
    'Mailgun API Key': r'key-[0-9a-f]{32}',
    'Telegram Bot Token': r'\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b',
    'OpenAI API Key': r'sk-[A-Za-z0-9]{20,}',
    'Anthropic API Key': r'sk-ant-[A-Za-z0-9_-]{40,}',
    'Hugging Face Token': r'hf_[A-Za-z0-9]{34,}',
    'DigitalOcean PAT': r'dop_v1_[0-9a-f]{64}',
    'GitLab PAT': r'glpat-[A-Za-z0-9\-_]{20,}',
    'Mapbox Token': r'pk\.[A-Za-z0-9]{60}\.[A-Za-z0-9]{40}',
    'Square Access Token': r'EAAA[A-Za-z0-9]{50,}',
    'Discord Bot Token': r'[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27}',
    'Firebase URL': r'https://[A-Za-z0-9_-]+\.firebaseio\.com',
    'Sentry DSN': r'https://[0-9a-f]{32}@[A-Za-z0-9_.]+\.ingest\.sentry\.io/\d+',
    'JWT-shaped Token': r'eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}',
}

# Endpoint references inside JS bodies. We're permissive: any string
# literal that looks like a same-origin API path gets queued for the
# orchestrator's injection engine to test.
_JS_ENDPOINT_RE = re.compile(
    r'''(?x)
    (?:fetch|axios\.(?:get|post|put|patch|delete)|XMLHttpRequest[^;]{0,80}\.open)
    \s*\(\s*[\'"`]([^\'"`?]+)[\'"`]
    |
    [\'"`](/(?:api|wp-json|graphql|v\d+|admin|users?|auth|account|settings|internal)[^\'"`\s?#]*)[\'"`]
    '''
)

# A *.map source-map reference inside the JS body
_SOURCEMAP_RE = re.compile(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)')


def _jwt_decode_header(token: str) -> dict | None:
    try:
        header_b64 = token.split('.', 1)[0]
        pad = '=' * (-len(header_b64) % 4)
        return json.loads(base64.urlsafe_b64decode(header_b64 + pad))
    except Exception:
        return None


class JSSecretExtractor:
    """Fetch served JS files and flag embedded secrets + hidden endpoints."""

    # Don't bother fetching files larger than this — likely vendor bundles
    # that explode runtime. Most "leaked secret" hits come from app bundles
    # of <2MB anyway.
    MAX_FILE_BYTES = 2 * 1024 * 1024

    # Cap total JS files fetched per scan to keep network use bounded
    MAX_FILES = 60

    def __init__(self, target_url: str, js_urls: list[str] | None = None,
                 timeout: int = 10):
        self.target_url = target_url
        self.target_host = urlparse(target_url).netloc.lower()
        self.js_urls = js_urls or []
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'application/javascript,text/javascript,*/*;q=0.8',
        })
        self.findings: list[dict] = []
        self.endpoints: set[str] = set()

    # ------------------------------------------------------------------
    def _fetch_js(self, url: str) -> str | None:
        try:
            with self.session.get(url, timeout=self.timeout, stream=True) as r:
                if r.status_code != 200:
                    return None
                ct = (r.headers.get('Content-Type') or '').lower()
                if 'html' in ct:
                    return None
                # Bound the read so a huge bundle can't OOM us
                content = r.raw.read(self.MAX_FILE_BYTES + 1, decode_content=True)
                if len(content) > self.MAX_FILE_BYTES:
                    return None
                return content.decode('utf-8', errors='replace')
        except requests.RequestException:
            return None

    def _scan_for_secrets(self, body: str, src_url: str):
        for name, pattern in _JS_SECRET_PATTERNS.items():
            for m in re.finditer(pattern, body):
                value = m.group(0)
                # Skip if the matched token is clearly a placeholder
                if any(ph in value.lower() for ph in
                       ('xxxxxxxx', 'placeholder', 'example', 'your_', 'changeme')):
                    continue
                # JWT detection: distinguish real-looking from sample tokens
                extra = {}
                sev = 'High'
                if name == 'JWT-shaped Token':
                    header = _jwt_decode_header(value)
                    if header is None:
                        continue  # not a decodable JWT, false match
                    extra['jwt_header'] = header
                    if str(header.get('alg', '')).lower() == 'none':
                        sev = 'Critical'
                        extra['note'] = 'alg=none — token signature can be stripped'
                elif name == 'Stripe Live Secret Key':
                    sev = 'Critical'
                # Trim long evidence
                disp = value if len(value) < 80 else value[:60] + '... ' + value[-12:]
                self.findings.append({
                    'type': f'Secret Leaked in JS Bundle: {name}',
                    'severity': sev,
                    'url': src_url,
                    'description': (
                        f'A `{name}` token was embedded in the JavaScript '
                        f'bundle served from {src_url}. Anything shipped '
                        f'to the browser is readable by every visitor — '
                        f'this credential should be considered compromised '
                        f'and rotated.'
                    ),
                    'evidence': f'Matched {name} at offset {m.start()}: {disp}',
                    'remediation': [
                        f'Rotate the leaked {name} immediately.',
                        'Move the credential server-side. The browser should '
                        'call a same-origin API that proxies to the third '
                        'party using a server-held secret.',
                        'Audit git history — this token has likely been in '
                        'every JS deploy since it was first committed.',
                    ],
                    'methodology_tags': ['OWASP Top 10 A02 (Cryptographic Failures)',
                                         'OWASP ASVS V14'],
                    'category': 'vulnerability',
                    'extra': extra,
                })

    def _scan_for_endpoints(self, body: str, src_url: str):
        base = self.target_url
        for m in _JS_ENDPOINT_RE.finditer(body):
            ref = m.group(1) or m.group(2)
            if not ref:
                continue
            # Same-origin only — we don't want to add third-party URLs
            try:
                full = urljoin(base, ref)
                host = urlparse(full).netloc.lower()
            except Exception:
                continue
            if host and host != self.target_host:
                continue
            self.endpoints.add(full)

    def _check_sourcemap(self, body: str, src_url: str):
        m = _SOURCEMAP_RE.search(body[-2048:])  # source-map comment is at end
        if not m:
            return
        ref = m.group(1).strip()
        if ref.startswith('data:'):
            return  # inline source maps are not a leak per se
        try:
            sm_url = urljoin(src_url, ref)
            r = self.session.get(sm_url, timeout=self.timeout, allow_redirects=True)
            if r.status_code != 200:
                return
            preview = (r.text or '')[:200]
            if '"sources"' not in r.text and '"sourcesContent"' not in r.text:
                return
        except requests.RequestException:
            return
        self.findings.append({
            'type': 'JavaScript Source Map Exposed',
            'severity': 'Medium',
            'url': sm_url,
            'description': (
                f'The JS bundle at {src_url} references a source map at '
                f'{sm_url} which is publicly reachable and contains the '
                f'original (unminified) source plus often the full file '
                f'tree of the build. Source maps regularly expose internal '
                f'API paths, dev-only routes, and occasional in-comment '
                f'credentials.'
            ),
            'evidence': f'{sm_url} -> 200; preview: {preview!r}',
            'remediation': [
                'Stop shipping `.map` files to production, OR block them '
                'at the web-server level (`Deny from all` on *.map).',
                'If source maps are required for monitoring, restrict '
                'access to authenticated internal IPs only.',
            ],
            'methodology_tags': ['OWASP Top 10 A05 (Misconfiguration)'],
            'category': 'vulnerability',
        })

    # ------------------------------------------------------------------
    def scan(self) -> dict:
        seen = set()
        for raw_url in self.js_urls[: self.MAX_FILES]:
            url = raw_url.strip()
            if not url or url in seen:
                continue
            seen.add(url)
            if not (url.lower().endswith('.js') or '.js?' in url.lower()
                    or '/js/' in url.lower()):
                # Be permissive but skip obvious non-JS
                if url.lower().endswith(('.css', '.png', '.jpg', '.svg', '.ico')):
                    continue
            body = self._fetch_js(url)
            if not body:
                continue
            self._scan_for_secrets(body, url)
            self._scan_for_endpoints(body, url)
            self._check_sourcemap(body, url)
        return {
            'findings': self.findings,
            'discovered_endpoints': sorted(self.endpoints),
        }
