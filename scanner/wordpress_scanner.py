"""WordPress-specific reconnaissance and vulnerability scanner.

WordPress runs ~43% of the public web. A general-purpose injection
engine that doesn't know about /wp-json, /xmlrpc.php, /wp-content, or
/?author=N enumeration will miss the top-of-funnel attack surface on
almost every real client engagement.

Each check below produces a finding ONLY when the response shows real
evidence of exposure — not just because the host is WordPress.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

import requests


class WordPressScanner:
    """Detect WordPress, then enumerate users / plugins / themes /
    debug logs and probe xmlrpc.php for pingback abuse."""

    # Plugins that have appeared in real exploit chains and are worth
    # confirming. The presence of any of these on a stale version is
    # likely already on the dependency scanner's radar — this list is
    # for ENUMERATION, not version-based CVE matching.
    COMMON_PLUGIN_SLUGS = (
        'akismet', 'jetpack', 'yoast', 'contact-form-7', 'wpforms-lite',
        'elementor', 'woocommerce', 'wordfence', 'all-in-one-seo-pack',
        'duplicator', 'updraftplus', 'wp-super-cache', 'w3-total-cache',
        'really-simple-ssl', 'classic-editor', 'litespeed-cache',
        'all-in-one-wp-migration', 'redirection', 'wp-mail-smtp',
    )
    COMMON_THEME_SLUGS = (
        'twentytwentyfour', 'twentytwentythree', 'twentytwentytwo',
        'astra', 'oceanwp', 'generatepress', 'kadence', 'neve',
        'hello-elementor', 'storefront', 'divi', 'avada',
    )

    def __init__(self, target_url: str, timeout: int = 8):
        self.target_url = target_url.rstrip('/')
        parsed = urlparse(self.target_url)
        self.base = f'{parsed.scheme}://{parsed.netloc}'
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        })
        self.is_wordpress: bool = False
        self.findings: list[dict] = []

    # ------------------------------------------------------------------
    def _get(self, path: str, **kw) -> requests.Response | None:
        try:
            return self.session.get(urljoin(self.base, path),
                                    timeout=self.timeout, **kw)
        except requests.RequestException:
            return None

    def detect(self) -> bool:
        """Heuristic WordPress detection. Returns True if confident."""
        # Quick wins
        for path in ('/wp-login.php', '/wp-admin/', '/readme.html',
                     '/wp-includes/css/dashicons.min.css'):
            r = self._get(path, allow_redirects=False)
            if r is not None and r.status_code in (200, 301, 302, 403):
                self.is_wordpress = True
                return True

        # Body of homepage often gives it away
        r = self._get('/')
        if r is not None and r.status_code < 500:
            body = r.text or ''
            if 'wp-content' in body or '/wp-json/' in body or 'WordPress' in body:
                self.is_wordpress = True
                return True

        # WP-JSON discovery header
        if r is not None and 'wp-json' in (r.headers.get('Link') or ''):
            self.is_wordpress = True
            return True

        return False

    # ------------------------------------------------------------------
    # Individual checks
    # ------------------------------------------------------------------
    def _check_rest_user_enum(self):
        """`/wp-json/wp/v2/users` lists usernames if anonymous read is open."""
        r = self._get('/wp-json/wp/v2/users')
        if r is None or r.status_code != 200:
            return
        try:
            data = r.json()
        except Exception:
            return
        if not isinstance(data, list) or not data:
            return
        users = []
        for entry in data[:20]:
            if isinstance(entry, dict):
                name = entry.get('slug') or entry.get('name')
                if name:
                    users.append(str(name))
        if not users:
            return
        self.findings.append({
            'type': 'WordPress User Enumeration via REST API',
            'severity': 'Medium',
            'url': urljoin(self.base, '/wp-json/wp/v2/users'),
            'description': (
                f'The `/wp-json/wp/v2/users` endpoint returned {len(users)} '
                f'user accounts to an unauthenticated request: '
                f'{", ".join(users[:5])}'
                f'{"..." if len(users) > 5 else ""}. Anonymous user '
                f'enumeration directly enables credential-stuffing and '
                f'targeted brute-force attacks against /wp-login.php.'
            ),
            'evidence': f'GET /wp-json/wp/v2/users -> 200 with {len(users)} entries',
            'remediation': [
                'Disable anonymous access to /wp-json/wp/v2/users (filter '
                '`rest_endpoints` or use a plugin like Disable REST API).',
                'Add basic-auth or app-passwords requirement on /wp-json/.',
                'At minimum, rename default `admin` account if exposed.',
            ],
            'methodology_tags': ['OWASP API Top 10 — Broken Authentication',
                                 'OWASP ASVS V2'],
            'category': 'vulnerability',
            'wp_users': users,
        })

    def _check_author_enum(self):
        """`/?author=N` redirects to `/author/<username>/` if exposed."""
        found = []
        for i in range(1, 6):
            r = self._get(f'/?author={i}', allow_redirects=False)
            if r is None:
                continue
            loc = r.headers.get('Location') or r.headers.get('location') or ''
            m = re.search(r'/author/([^/?#]+)', loc)
            if m:
                found.append(m.group(1))
        if not found:
            return
        self.findings.append({
            'type': 'WordPress Author Enumeration via ?author=N',
            'severity': 'Low',
            'url': urljoin(self.base, '/?author=1'),
            'description': (
                f'`?author=N` redirected to `/author/<username>/` for '
                f'{len(found)} sequential IDs, revealing usernames: '
                f'{", ".join(sorted(set(found)))}. Same impact class as '
                f'REST user enumeration: enables targeted brute force.'
            ),
            'evidence': 'Sequential /?author=N redirects exposed usernames',
            'remediation': [
                'Disable author-archive permalinks or rewrite /author/* to '
                'a generic page.',
                'Add a rewrite rule that 404s on `?author=N` queries.',
            ],
            'methodology_tags': ['OWASP API Top 10 — Broken Authentication'],
            'category': 'vulnerability',
        })

    def _check_xmlrpc(self):
        """`xmlrpc.php` enables pingback/brute-force amplification."""
        r = self._get('/xmlrpc.php', allow_redirects=False)
        if r is None or r.status_code not in (200, 405, 403):
            return
        if r.status_code in (403,):
            return  # access denied → safe
        # A live xmlrpc.php returns "XML-RPC server accepts POST requests only."
        body = (r.text or '').lower()
        if 'xml-rpc' not in body and 'xmlrpc' not in body:
            return
        # Confirm with a list-methods POST
        try:
            r2 = self.session.post(
                urljoin(self.base, '/xmlrpc.php'),
                data='<?xml version="1.0"?><methodCall>'
                     '<methodName>system.listMethods</methodName>'
                     '<params/></methodCall>',
                headers={'Content-Type': 'text/xml'},
                timeout=self.timeout,
            )
        except requests.RequestException:
            return
        if r2.status_code == 200 and 'methodResponse' in (r2.text or ''):
            methods = re.findall(r'<string>([^<]+)</string>', r2.text)
            has_pingback = any('pingback' in m.lower() for m in methods)
            has_multi = any('multicall' in m.lower() for m in methods)
            sev = 'High' if has_pingback or has_multi else 'Medium'
            self.findings.append({
                'type': 'WordPress xmlrpc.php Exposed',
                'severity': sev,
                'url': urljoin(self.base, '/xmlrpc.php'),
                'description': (
                    f'xmlrpc.php responds to `system.listMethods` with '
                    f'{len(methods)} methods. '
                    f'{"pingback.ping is reachable (enables SSRF + DDoS reflection); " if has_pingback else ""}'
                    f'{"system.multicall is reachable (enables 100x brute-force amplification against wp.getUsersBlogs); " if has_multi else ""}'
                    'Sites that do not actively use XML-RPC should disable it.'
                ),
                'evidence': 'POST /xmlrpc.php (system.listMethods) -> 200 '
                            f'returning {len(methods)} methods'
                            + (f' including: {", ".join(sorted(set(m for m in methods if "pingback" in m.lower() or "multicall" in m.lower())))}' if has_pingback or has_multi else ''),
                'remediation': [
                    'Block `/xmlrpc.php` at the web-server level if no '
                    'integrations require it.',
                    'If XML-RPC is required, disable `pingback.ping` and '
                    '`system.multicall` via `xmlrpc_methods` filter.',
                ],
                'methodology_tags': ['OWASP Top 10 A10 (SSRF)',
                                     'OWASP API Top 10 — Unrestricted Resource Consumption'],
                'category': 'vulnerability',
                'xmlrpc_methods': methods[:50],
            })

    def _check_debug_log(self):
        """`/wp-content/debug.log` often contains stack traces + paths."""
        r = self._get('/wp-content/debug.log')
        if r is None or r.status_code != 200:
            return
        body = r.text or ''
        if not body.strip():
            return
        # Strong evidence: PHP error tokens
        evidence_tokens = ('PHP Notice', 'PHP Warning', 'PHP Fatal',
                           'Stack trace', 'in /var/', 'in /home/')
        hits = [t for t in evidence_tokens if t in body]
        if not hits:
            return
        self.findings.append({
            'type': 'WordPress debug.log Exposed',
            'severity': 'High',
            'url': urljoin(self.base, '/wp-content/debug.log'),
            'description': (
                f'`/wp-content/debug.log` is publicly readable and contains '
                f'PHP error output ({len(body)} bytes, evidence tokens: '
                f'{", ".join(hits[:3])}). Debug logs routinely leak '
                f'absolute filesystem paths, database queries, and '
                f'occasionally credentials.'
            ),
            'evidence': f'GET /wp-content/debug.log -> 200 ({len(body)} bytes); '
                        f'matched tokens: {hits[:3]}',
            'remediation': [
                'Set `WP_DEBUG_LOG` to a non-public path, or block '
                '`*.log` files at the web-server level.',
                'Set `WP_DEBUG = false` on production.',
            ],
            'methodology_tags': ['OWASP Top 10 A09 (Logging Failures)',
                                 'OWASP Top 10 A05 (Misconfiguration)'],
            'category': 'vulnerability',
        })

    def _check_readme_html(self):
        """`/readme.html` reveals WP version."""
        r = self._get('/readme.html')
        if r is None or r.status_code != 200:
            return
        body = r.text or ''
        m = re.search(r'(?i)version\s+(\d+\.\d+(?:\.\d+)?)', body)
        if not m:
            return
        version = m.group(1)
        self.findings.append({
            'type': 'WordPress Version Disclosed via readme.html',
            'severity': 'Low',
            'url': urljoin(self.base, '/readme.html'),
            'description': (
                f'`/readme.html` is publicly accessible and discloses '
                f'WordPress version {version}. Version disclosure narrows '
                f'attacker reconnaissance time and enables targeted CVE '
                f'matching against the core, plugins, and themes.'
            ),
            'evidence': f'GET /readme.html -> 200 containing version {version}',
            'remediation': [
                'Delete or block `/readme.html` after every WP upgrade.',
                'Add a server-level rule to 404 `/readme.html`.',
            ],
            'methodology_tags': ['OWASP Top 10 A05 (Misconfiguration)'],
            'category': 'vulnerability',
            'wp_version': version,
        })

    def _enumerate_plugins(self):
        """Probe a curated plugin list. Each hit gets ONE finding;
        the plugin slugs are surfaced for the dependency scanner to
        match against OSV.dev for actual CVEs."""
        found = []
        for slug in self.COMMON_PLUGIN_SLUGS:
            r = self._get(f'/wp-content/plugins/{slug}/readme.txt')
            if r is None or r.status_code != 200:
                continue
            body = r.text or ''
            if len(body) < 30 or 'plugin' not in body.lower():
                continue
            m = re.search(r'(?im)^stable tag:\s*(\S+)', body)
            version = m.group(1) if m else 'unknown'
            found.append({'slug': slug, 'version': version})
        if not found:
            return
        slug_list = ', '.join(f'{p["slug"]}@{p["version"]}' for p in found[:10])
        self.findings.append({
            'type': 'WordPress Plugin Enumeration',
            'severity': 'Info',
            'url': urljoin(self.base, '/wp-content/plugins/'),
            'description': (
                f'Identified {len(found)} installed plugins via '
                f'`/wp-content/plugins/<slug>/readme.txt`. Enumeration '
                f'is not directly exploitable but provides an attacker '
                f'with a precise version-matched CVE target list. '
                f'Detected: {slug_list}{"..." if len(found) > 10 else ""}'
            ),
            'evidence': f'{len(found)} readme.txt files reachable',
            'remediation': [
                'Block direct access to `readme.txt`, `LICENSE`, and '
                '`changelog.txt` under `/wp-content/plugins/`.',
            ],
            'methodology_tags': ['OWASP Top 10 A05'],
            'category': 'observation',
            'wp_plugins': found,
        })

    def _enumerate_themes(self):
        found = []
        for slug in self.COMMON_THEME_SLUGS:
            r = self._get(f'/wp-content/themes/{slug}/style.css')
            if r is None or r.status_code != 200:
                continue
            body = r.text or ''
            if 'Theme Name' not in body:
                continue
            m = re.search(r'(?im)^version:\s*(\S+)', body)
            version = m.group(1) if m else 'unknown'
            found.append({'slug': slug, 'version': version})
        if not found:
            return
        _theme_list = ", ".join(f"{t['slug']}@{t['version']}" for t in found[:10])
        self.findings.append({
            'type': 'WordPress Theme Enumeration',
            'severity': 'Info',
            'url': urljoin(self.base, '/wp-content/themes/'),
            'description': (
                f'Identified {len(found)} installed themes via '
                f'`/wp-content/themes/<slug>/style.css`. '
                f'Detected: {_theme_list}'
            ),
            'evidence': f'{len(found)} style.css files reachable',
            'remediation': [
                'Block direct access to `style.css` if not required by the '
                'public site, or rename installed themes to non-default slugs.',
            ],
            'methodology_tags': ['OWASP Top 10 A05'],
            'category': 'observation',
            'wp_themes': found,
        })

    def _check_install_php(self):
        """`/wp-admin/install.php` reachable on a fresh install -> takeover."""
        r = self._get('/wp-admin/install.php', allow_redirects=False)
        if r is None or r.status_code != 200:
            return
        body = (r.text or '').lower()
        if 'wordpress installation' in body or 'database connection' in body:
            self.findings.append({
                'type': 'WordPress Installer Reachable',
                'severity': 'Critical',
                'url': urljoin(self.base, '/wp-admin/install.php'),
                'description': (
                    'The WordPress installer page is reachable without '
                    'authentication. On an un-finalised install, an attacker '
                    'can complete setup and take administrative control. '
                    'On a finished install this is usually a server '
                    'misconfiguration but still leaks setup state.'
                ),
                'evidence': 'GET /wp-admin/install.php -> 200 containing installer text',
                'remediation': [
                    'Delete `/wp-admin/install.php` after installation, or '
                    'block it at the web-server level.',
                ],
                'methodology_tags': ['OWASP Top 10 A05', 'OWASP Top 10 A01'],
                'category': 'vulnerability',
            })

    # ------------------------------------------------------------------
    def scan(self) -> list[dict]:
        if not self.detect():
            return []
        # The order matters: cheap detections first so a flaky target
        # produces partial useful output before we hit slower probes.
        self._check_readme_html()
        self._check_rest_user_enum()
        self._check_author_enum()
        self._check_xmlrpc()
        self._check_debug_log()
        self._check_install_php()
        self._enumerate_plugins()
        self._enumerate_themes()
        return self.findings
