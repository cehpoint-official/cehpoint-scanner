import requests, json, re, time
from urllib.parse import urljoin, urlparse, urlencode, parse_qs
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional
from utils.helpers import safe_tpe


class Fuzzer:
    def __init__(self, target_url: str, timeout: int = 15, workers: int = 20):
        self.target_url = target_url.rstrip('/')
        self.parsed = urlparse(target_url)
        self.domain = self.parsed.netloc
        self.timeout = timeout
        self.workers = workers
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': '*/*',
        })

    COMMON_PATHS = [
        'admin', 'login', 'api', 'backup', 'config', '.git', '.env',
        '.htaccess', 'wp-admin', 'wp-content', 'wp-json', 'administrator',
        'robots.txt', 'sitemap.xml', 'crossdomain.xml', 'phpinfo.php',
        'test.php', 'info.php', 'debug.php', 'setup.php', 'install.php',
        'db_backup', 'database', 'sql', 'dump', 'export', 'import',
        'uploads', 'files', 'assets', 'static', 'public', 'private',
        'includes', 'modules', 'components', 'plugins', 'themes',
        'vendor', 'node_modules', 'dist', 'build', 'src', 'lib',
        'api/v1', 'api/v2', 'graphql', 'swagger.json', 'openapi.json',
        '.well-known', 'favicon.ico', 'server-status', 'server-info',
        'cgi-bin', 'cgi-bin/status', 'cgi-bin/test.cgi',
        '.git/config', '.git/HEAD', '.env.example', '.env.prod',
        'config.php', 'config.php.bak', 'config.php.old', 'config.php.save',
        'db.php', 'database.yml', 'database.json', 'composer.json',
        'package.json', 'package-lock.json', 'yarn.lock', 'webpack.config.js',
        'Dockerfile', 'docker-compose.yml', '.dockerignore',
        'Makefile', 'README.md', 'CHANGELOG', 'LICENSE',
        'index.php', 'index.html', 'index.htm', 'default.aspx',
        'web.config', '.user.ini', 'wp-config.php', 'wp-config.php.bak',
        'xmlrpc.php', 'wp-login.php', 'wp-admin/admin-ajax.php',
        'actuator', 'actuator/health', 'actuator/info', 'actuator/env',
        'actuator/beans', 'actuator/mappings', 'actuator/heapdump',
        'console', 'manager/html', 'jmxrmi', 'invoker',
    ]

    COMMON_PARAMS = [
        'id', 'page', 'file', 'path', 'dir', 'action', 'cmd', 'debug',
        'exec', 'command', 'query', 'search', 'category', 'type', 'mode',
        'view', 'template', 'include', 'require', 'load', 'read',
        'download', 'upload', 'delete', 'edit', 'update', 'create',
        'user', 'username', 'email', 'password', 'token', 'key',
        'api_key', 'api_key', 'secret', 'pass', 'code', 'redirect',
        'url', 'next', 'return', 'callback', 'dest', 'go', 'target',
        'admin', 'role', 'perm', 'permission', 'access', 'auth',
        'config', 'setting', 'option', 'lang', 'language', 'theme',
        'format', 'output', 'callback', 'jsonp', 'rss', 'xml',
        'img', 'image', 'media', 'attachment', 'pid', 'post_id',
        'cat_id', 'section', 'chapter', 'module', 'controller',
        'method', 'func', 'function', 'do', 'op', 'route',
    ]

    FINDABLE_LOCALES = [
        'wp-content/plugins', 'wp-content/themes', 'wp-content/uploads',
        'sites/default', 'sites/all', 'administrator/components',
        'components/com_content', 'modules/mod_mainmenu',
        'templates/beez3', 'templates/protostar',
    ]

    CMS_PATHS = {
        'WordPress': [
            'wp-admin/', 'wp-content/', 'wp-includes/', 'wp-json/',
            'wp-login.php', 'wp-config.php', 'xmlrpc.php',
            'wp-content/plugins/', 'wp-content/themes/',
        ],
        'Drupal': [
            'sites/default/', 'sites/all/', 'core/', 'includes/',
            'misc/', 'modules/', 'profiles/', 'scripts/', 'themes/',
            'CHANGELOG.txt', 'README.txt',
        ],
        'Joomla': [
            'administrator/', 'components/', 'modules/', 'plugins/',
            'templates/', 'language/', 'cache/', 'tmp/',
            'includes/', 'libraries/', 'media/', 'cli/',
            'htaccess.txt', 'README.txt',
        ],
    }

    CMS_VULN_CHECKS = {
        'WordPress': [
            {
                'name': 'XML-RPC Without Authentication',
                'path': 'xmlrpc.php',
                'method': 'POST',
                'data': '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>',
                'check': lambda r: r.status_code == 200 and 'system.listMethods' in r.text,
                'severity': 'medium',
            },
            {
                'name': 'WP REST API User Enumeration',
                'path': 'wp-json/wp/v2/users',
                'check': lambda r: r.status_code == 200 and isinstance(r.json(), list) if r.text.startswith('[') else False,
                'severity': 'medium',
            },
            {
                'name': 'Debug Log Accessible',
                'path': 'wp-content/debug.log',
                'check': lambda r: r.status_code == 200 and len(r.text) > 0 and 'PHP' not in r.text[:100] if False else r.status_code == 200,
                'severity': 'high',
            },
            {
                'name': 'WP-Cron Without Auth',
                'path': 'wp-cron.php',
                'check': lambda r: r.status_code == 200,
                'severity': 'low',
            },
            {
                'name': 'Readme File Exposed',
                'path': 'readme.html',
                'check': lambda r: r.status_code == 200 and 'WordPress' in r.text,
                'severity': 'low',
            },
        ],
        'Drupal': [
            {
                'name': 'Drupal User Enumeration',
                'path': 'user/register',
                'check': lambda r: r.status_code == 200 and 'user_pass' in r.text,
                'severity': 'low',
            },
            {
                'name': 'Drupal Node Access',
                'path': 'node/1',
                'check': lambda r: r.status_code == 200 and 'node' in r.url,
                'severity': 'info',
            },
            {
                'name': 'Drupal CHANGELOG Exposed',
                'path': 'CHANGELOG.txt',
                'check': lambda r: r.status_code == 200 and 'Drupal' in r.text,
                'severity': 'medium',
            },
        ],
        'Joomla': [
            {
                'name': 'Joomla Admin Accessible',
                'path': 'administrator/',
                'check': lambda r: r.status_code == 200 and ('joomla' in r.text.lower() or 'admin' in r.text.lower()),
                'severity': 'medium',
            },
            {
                'name': 'Joomla htaccess.txt Exposed',
                'path': 'htaccess.txt',
                'check': lambda r: r.status_code == 200 and 'RewriteRule' in r.text,
                'severity': 'low',
            },
            {
                'name': 'Joomla README Exposed',
                'path': 'README.txt',
                'check': lambda r: r.status_code == 200 and 'Joomla' in r.text,
                'severity': 'low',
            },
        ],
    }

    def directory_fuzz(self, wordlist: Optional[list] = None) -> list:
        findings = []
        paths = wordlist if wordlist is not None else self.COMMON_PATHS

        def check_path(path):
            result = None
            url = urljoin(self.target_url + '/', path.lstrip('/'))
            try:
                resp = self.session.get(url, timeout=self.timeout, verify=False, allow_redirects=False)
                if resp.status_code not in [404, 410, 501, 502, 503]:
                    content_len = len(resp.content)
                    result = {
                        'type': 'Directory/Endpoint Discovery',
                        'severity': 'info',
                        'url': url,
                        'path': '/' + path.lstrip('/'),
                        'status': resp.status_code,
                        'content_length': content_len,
                        'evidence': f'HTTP {resp.status_code} ({content_len} bytes)',
                    }
                    if resp.status_code in [200, 201, 204]:
                        result['severity'] = 'medium'
                    elif resp.status_code in [301, 302, 307, 308]:
                        location = resp.headers.get('Location', '')
                        result['evidence'] = f'Redirect ({resp.status_code}) -> {location}'
                        result['redirect_to'] = location
                        result['severity'] = 'medium'
                    elif resp.status_code in [401, 403]:
                        result['evidence'] = f'HTTP {resp.status_code} - Access Forbidden'
                        result['severity'] = 'high'
                    elif resp.status_code == 405:
                        result['evidence'] = 'Method Not Allowed (endpoint exists)'
                    elif resp.status_code == 500:
                        result['severity'] = 'high'
                        result['evidence'] = f'HTTP 500 - Internal Server Error ({content_len} bytes)'
                    elif resp.status_code == 400:
                        result['evidence'] = 'Bad Request'
                        result['severity'] = 'low'

                    if resp.status_code == 200:
                        lowered = resp.text.lower()
                        sensitive_keywords = ['password', 'username', 'api_key', 'secret', 'token',
                                             'database', 'mysql', 'password_hash', 'db_password',
                                             'jdbc', 'connection string']
                        found_keywords = [kw for kw in sensitive_keywords if kw in lowered]
                        if found_keywords:
                            result['severity'] = 'critical'
                            result['evidence'] = f'Sensitive content leaked: {", ".join(found_keywords)}'
                        if path.rstrip('/').endswith(('.git', '.env', '.htaccess', '.sql', '.bak', '.old', '.save')):
                            result['severity'] = 'critical'
                            result['evidence'] = f'Critical file exposed: {path}'

            except requests.exceptions.Timeout:
                pass
            except requests.exceptions.ConnectionError:
                pass
            except Exception:
                pass
            return result

        with safe_tpe(max_workers=self.workers) as executor:
            futures = {executor.submit(check_path, p): p for p in paths}
            for future in as_completed(futures):
                result = future.result()
                if result is not None:
                    findings.append(result)

        return findings

    def discover_parameters(self, endpoint: Optional[str] = None, wordlist: Optional[list] = None) -> list:
        findings = []
        params = wordlist if wordlist is not None else self.COMMON_PARAMS
        base = urljoin(self.target_url + '/', (endpoint.lstrip('/') if endpoint else ''))

        baseline_resp = None
        try:
            baseline_resp = self.session.get(base, timeout=self.timeout, verify=False)
        except Exception:
            try:
                baseline_resp = self.session.get(self.target_url, timeout=self.timeout, verify=False)
            except Exception:
                return []

        baseline_len = len(baseline_resp.content) if baseline_resp else 0
        baseline_status = baseline_resp.status_code if baseline_resp else 0

        def check_param(param):
            result = None
            url = f'{base}?{param}=1'
            try:
                resp = self.session.get(url, timeout=self.timeout, verify=False)
                if resp.status_code != baseline_status:
                    result = {
                        'type': 'Parameter Discovery (Status Change)',
                        'severity': 'medium',
                        'url': url,
                        'parameter': param,
                        'status': resp.status_code,
                        'baseline_status': baseline_status,
                        'evidence': f'Status changed from {baseline_status} to {resp.status_code}',
                    }
                else:
                    content_len = len(resp.content)
                    diff = abs(content_len - baseline_len)
                    if diff > 200:
                        result = {
                            'type': 'Parameter Discovery (Content Change)',
                            'severity': 'low',
                            'url': url,
                            'parameter': param,
                            'content_length': content_len,
                            'baseline_length': baseline_len,
                            'difference': diff,
                            'evidence': f'Content length changed by {diff} bytes (baseline: {baseline_len})',
                        }

                if result is not None and resp.elapsed.total_seconds() > 5:
                    result['severity'] = 'high'
                    result['type'] = 'Parameter Discovery (Timeout/Blind Injection)'
                    result['evidence'] = f'Response time {resp.elapsed.total_seconds():.1f}s suggests potential injection point'

            except requests.exceptions.Timeout:
                result = {
                    'type': 'Parameter Discovery (Timeout)',
                    'severity': 'high',
                    'url': url,
                    'parameter': param,
                    'evidence': 'Request timed out - possible injection point',
                }
            except Exception:
                pass
            return result

        with safe_tpe(max_workers=self.workers) as executor:
            futures = {executor.submit(check_param, p): p for p in params}
            for future in as_completed(futures):
                result = future.result()
                if result is not None:
                    findings.append(result)

        return findings

    def detect_cms(self) -> list:
        findings = []
        detected = {}

        def check_cms_sig(cms_name):
            sig_findings = []
            for path in self.CMS_PATHS.get(cms_name, []):
                url = urljoin(self.target_url + '/', path)
                try:
                    resp = self.session.get(url, timeout=self.timeout, verify=False, allow_redirects=True)
                    if resp.status_code == 200:
                        sig_findings.append({
                            'type': f'{cms_name} Signature Detected',
                            'severity': 'info',
                            'url': url,
                            'evidence': f'{path} returned HTTP 200',
                            'cms': cms_name,
                        })
                except Exception:
                    continue
            return sig_findings

        with safe_tpe(max_workers=8) as executor:
            futures = {executor.submit(check_cms_sig, name): name for name in self.CMS_PATHS}
            for future in as_completed(futures):
                results = future.result()
                findings.extend(results)
                for r in results:
                    detected.setdefault(r['cms'], 0)
                    detected[r['cms']] += 1

        for cms_name, count in detected.items():
            if count >= 2:
                findings.append({
                    'type': f'{cms_name} CMS Detected',
                    'severity': 'medium',
                    'url': self.target_url,
                    'evidence': f'{count} signatures matched for {cms_name}',
                    'cms': cms_name,
                })

                vuln_paths = self.CMS_VULN_CHECKS.get(cms_name, [])
                for vuln in vuln_paths:
                    url = urljoin(self.target_url + '/', vuln['path'])
                    try:
                        if vuln.get('method') == 'POST':
                            data = vuln.get('data', '')
                            ct = 'application/x-www-form-urlencoded'
                            if data.strip().startswith('<'):
                                ct = 'text/xml'
                            resp = self.session.post(url, data=data,
                                                      headers={'Content-Type': ct},
                                                      timeout=self.timeout, verify=False)
                        else:
                            resp = self.session.get(url, timeout=self.timeout, verify=False)

                        if vuln['check'](resp):
                            findings.append({
                                'type': f'{cms_name} Vulnerability: {vuln["name"]}',
                                'severity': vuln['severity'],
                                'url': url,
                                'evidence': f'{vuln["name"]} - HTTP {resp.status_code}',
                                'cms': cms_name,
                            })
                    except Exception:
                        continue

        return findings

    def fuzz_post_body(self, endpoint: str = '/', wordlist: Optional[list] = None) -> list:
        findings = []
        params = wordlist if wordlist is not None else self.COMMON_PARAMS
        url = urljoin(self.target_url + '/', endpoint.lstrip('/'))

        try:
            baseline = self.session.post(url, timeout=self.timeout, verify=False)
        except Exception:
            return []

        baseline_len = len(baseline.content)
        baseline_status = baseline.status_code

        def check_post_param(param):
            result = None
            data = {param: 'test'}
            try:
                resp = self.session.post(url, data=data, timeout=self.timeout, verify=False)
                if resp.status_code != baseline_status:
                    result = {
                        'type': 'POST Parameter Discovery (Status Change)',
                        'severity': 'medium',
                        'url': url,
                        'parameter': param,
                        'status': resp.status_code,
                        'evidence': f'POST with {param} changed status {baseline_status} -> {resp.status_code}',
                    }
                else:
                    diff = abs(len(resp.content) - baseline_len)
                    if diff > 200:
                        result = {
                            'type': 'POST Parameter Discovery (Content Change)',
                            'severity': 'low',
                            'url': url,
                            'parameter': param,
                            'evidence': f'POST with {param} changed content by {diff} bytes',
                        }
            except Exception:
                pass
            return result

        with safe_tpe(max_workers=self.workers) as executor:
            futures = {executor.submit(check_post_param, p): p for p in params}
            for future in as_completed(futures):
                result = future.result()
                if result is not None:
                    findings.append(result)

        return findings

    def extension_fuzz(self, base_path: str = '', extensions: Optional[list] = None) -> list:
        findings = []
        exts = extensions if extensions is not None else [
            '.php', '.asp', '.aspx', '.jsp', '.jspx', '.do', '.action',
            '.cfm', '.shtml', '.pl', '.py', '.cgi', '.rb',
            '.json', '.xml', '.yaml', '.yml', '.csv', '.txt',
            '.html', '.htm', '.phtml', '.php3', '.php4', '.php5',
            '.bak', '.old', '.orig', '.save', '.swp', '.tmp',
        ]
        base = urljoin(self.target_url + '/', base_path.lstrip('/') if base_path else '')

        def check_ext(ext):
            result = None
            url = base.rstrip('/') + ext
            try:
                resp = self.session.get(url, timeout=self.timeout, verify=False, allow_redirects=False)
                if resp.status_code not in [404, 410, 501]:
                    result = {
                        'type': 'Extension Discovery',
                        'severity': 'medium',
                        'url': url,
                        'extension': ext,
                        'status': resp.status_code,
                        'content_length': len(resp.content),
                        'evidence': f'{ext} extension returned HTTP {resp.status_code}',
                    }
                    if ext in ('.bak', '.old', '.orig', '.save', '.swp', '.tmp'):
                        result['severity'] = 'high'
                        result['evidence'] = f'Backup/source file exposed: {ext}'
            except Exception:
                pass
            return result

        with safe_tpe(max_workers=self.workers) as executor:
            futures = {executor.submit(check_ext, e): e for e in exts}
            for future in as_completed(futures):
                result = future.result()
                if result is not None:
                    findings.append(result)

        return findings

    def full_fuzz(self, wordlist: Optional[list] = None) -> dict:
        results = {
            'directory_fuzz': [],
            'parameter_discovery': [],
            'cms_scan': [],
            'extension_fuzz': [],
            'post_body_fuzz': [],
        }

        tasks = {
            'directory_fuzz': lambda: self.directory_fuzz(wordlist=wordlist),
            'parameter_discovery': lambda: self.discover_parameters(),
            'cms_scan': lambda: self.detect_cms(),
            'extension_fuzz': lambda: self.extension_fuzz(),
        }

        with safe_tpe(max_workers=4) as executor:
            futures = {executor.submit(func): key for key, func in tasks.items()}
            for future in as_completed(futures):
                key = futures[future]
                try:
                    results[key] = future.result()
                except Exception:
                    pass

        if any(f.get('type') == 'WordPress CMS Detected' for f in results['cms_scan']):
            wp_endpoint = '/'
            results['post_body_fuzz'] = self.fuzz_post_body(endpoint=wp_endpoint)

        return results
