import socket, dns.resolver, requests, re, json, ssl, concurrent
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils.helpers import safe_tpe
from typing import Optional


class ReconScanner:
    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url
        self.parsed = urlparse(target_url)
        self.domain = self.parsed.netloc
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        })

    def enumerate(self) -> dict:
        results = {
            'dns': self._dns_enumeration(),
            'technologies': self._fingerprint_technologies(),
            'waf': self._detect_waf(),
            'subdomains': self._subdomain_enumeration(),
            'interesting_files': self._find_interesting_files(),
        }
        return results

    def _dns_enumeration(self) -> dict:
        records = {}
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME', 'DMARC']
        for rtype in record_types:
            try:
                answers = dns.resolver.resolve(self.domain, rtype, lifetime=self.timeout)
                records[rtype] = [str(r) for r in answers][:10]
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout):
                continue
            except Exception:
                continue

        try:
            ip = socket.gethostbyname(self.domain)
            records['A'] = records.get('A', [])
            if ip not in records['A']:
                records['A'].insert(0, ip)
        except:
            pass

        return records

    def _fingerprint_technologies(self) -> list:
        techs = []
        try:
            resp = self.session.get(self.target_url, timeout=self.timeout, verify=False)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            html = resp.text[:100000].lower()

            detection_rules = [
                ('jquery', ['jquery', '$ = function', 'jquery.com']),
                ('react', ['react', 'reactdom', 'createroot', '_reactrootcontainer']),
                ('angular', ['angular', 'ng-', 'ng_version', 'angular.js']),
                ('vue.js', ['vue.js', 'vuejs', 'vuex', 'nuxt']),
                ('next.js', ['next.js', '_next/static', '__next']),
                ('nuxt.js', ['nuxt.js', '_nuxt/']),
                ('django', ['django', 'csrftoken', 'sessionid', '__dnt']),
                ('flask', ['flask', 'flask-session', 'powered by flask']),
                ('laravel', ['laravel', 'livewire', 'laravel_session', 'x-powered-by']),
                ('symfony', ['symfony', '_sf2_attributes', 'symfony_session']),
                ('wordpress', ['wordpress', 'wp-content', 'wp-json', 'wp-admin', 'wp-includes']),
                ('drupal', ['drupal', 'drupal.session', 'sites/default']),
                ('joomla', ['joomla', 'com_content', 'com_users', 'option=com_']),
                ('magento', ['magento', 'mage-cache-sessid', 'mage-cookies']),
                ('shopify', ['shopify', 'myshopify.com', '/cdn/shop/']),
                ('bootstrap', ['bootstrap', 'bootstrap.min.css', 'bootstrap.bundle']),
                ('tailwind', ['tailwind', 'tw-', 'tailwindcss']),
                ('foundation', ['foundation', 'foundation.min.css']),
                ('apache', ['apache', 'apache/']),
                ('nginx', ['nginx', 'nginx/']),
                ('iis', ['iis', 'iis/', 'asp.net', 'x-aspnet-version']),
                ('cloudflare', ['cloudflare', 'cf-ray', '__cfduid', 'cf-cache-status']),
                ('akamai', ['akamai', 'akamaighost']),
                ('fastly', ['fastly', 'x-fastly-request']),
                ('node.js', ['node.js', 'node.js/', 'express', 'koa']),
                ('express', ['express', 'x-powered-by: express']),
                ('python', ['python', 'python/', 'wsgi']),
                ('php', ['php', 'php/', 'x-powered-by: php', '.php']),
                ('ruby', ['ruby', 'ruby/', 'rails', '.ruby']),
                ('java', ['java', 'java/', 'servlet', 'jsp', 'tomcat', 'jboss', 'websphere']),
                ('asp.net', ['asp.net', 'asp.net/', 'x-aspnet', '__viewstate', 'webforms']),
                ('tomcat', ['tomcat', 'tomcat/', 'catalina']),
                ('jboss', ['jboss', 'jboss/', 'jboss-web']),
                ('swagger', ['swagger', 'swagger-ui', 'openapi', '/swagger.json']),
                ('graphql', ['graphql', '/graphql', 'graphiql']),
                ('websocket', ['websocket', 'ws://', 'wss://', 'web-socket']),
                ('google analytics', ['google-analytics', 'ga.js', 'gtag']),
                ('hotjar', ['hotjar', 'hotjar']),
                ('facebook pixel', ['facebook.com/tr', 'fbq']),
                ('stripe', ['stripe', 'stripe.js', 'pk_live_']),
                ('paypal', ['paypal', 'paypal.com/sdk']),
                ('recaptcha', ['recaptcha', 'google.com/recaptcha']),
                ('sentry', ['sentry', 'sentry.io', 'raven.js']),
                ('new relic', ['newrelic', 'new relic']),
                ('datadog', ['datadog', 'dd-rum']),
            ]

            for tech, indicators in detection_rules:
                for ind in indicators:
                    if ind in html or ind in str(headers):
                        techs.append(tech)
                        break

            if 'server' in headers:
                server = headers['server']
                if server not in [t for t in techs]:
                    techs.append(f'server: {server}')

            if 'x-powered-by' in headers:
                techs.append(f'powered-by: {headers["x-powered-by"]}')

            if 'x-generator' in headers:
                techs.append(f'generator: {headers["x-generator"]}')

        except Exception:
            pass

        return list(set(techs))

    def _detect_waf(self) -> dict:
        waf_signatures = {
            'Cloudflare': ['cf-ray', '__cfduid', 'cf-cache-status', 'cloudflare'],
            'Akamai': ['akamaighost', 'x-akamai-', 'akamai'],
            'AWS WAF': ['x-amzn-trace-id', 'x-amz-', 'awswaf'],
            'CloudFront': ['x-amz-cf-id', 'cloudfront'],
            'ModSecurity': ['mod_security', 'modsecurity', 'NOYB'],
            'F5 BIG-IP': ['bigip', 'f5', 'x-application-context'],
            'Barracuda': ['barracuda', 'barra'],
            'Imperva': ['imperva', 'incapsula', 'x-iinfo'],
            'Sucuri': ['sucuri', 'cloudproxy'],
            'Wordfence': ['wordfence'],
            'Radware': ['radware', 'appsec'],
            'Stackpath': ['stackpath'],
        }

        result = {'detected': False, 'name': None, 'evidence': []}

        try:
            resp = self.session.get(self.target_url, timeout=self.timeout, verify=False)
            combined = str(resp.headers).lower() + resp.text[:5000].lower()

            for waf_name, sigs in waf_signatures.items():
                for sig in sigs:
                    if sig.lower() in combined:
                        result['detected'] = True
                        result['name'] = waf_name
                        result['evidence'].append(sig)
                        break

            if not result['detected']:
                malicious_payloads = [
                    "' OR 1=1--",
                    "' UNION SELECT * FROM users--",
                    "../../../etc/passwd",
                    "<script>alert(1)</script>",
                    "admin' --",
                    "1' WAITFOR DELAY '0:0:5'--",
                ]
                for payload in malicious_payloads[:3]:
                    try:
                        r = self.session.get(
                            f"{self.target_url}?id={requests.utils.quote(payload)}",
                            timeout=self.timeout, verify=False
                        )
                        if r.status_code in [406, 412, 501]:
                            result['detected'] = True
                            result['name'] = 'Generic WAF Detected'
                            result['evidence'].append(f'Blocked payload: {payload[:30]}')
                            break
                    except:
                        pass

        except Exception:
            pass

        return result

    def _subdomain_enumeration(self) -> list:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(3)

        subdomains = []
        common_subdomains = [
            'www', 'mail', 'ftp', 'admin', 'blog', 'api', 'dev', 'test', 'stage',
            'staging', 'app', 'm', 'mobile', 'shop', 'store', 'portal', 'secure',
            'vpn', 'remote', 'webmail', 'smtp', 'pop', 'imap', 'cpanel', 'whm',
            'phpmyadmin', 'phpmyadmin2', 'mysql', 'db', 'database', 'git', 'jenkins',
            'jira', 'confluence', 'wiki', 'docs', 'help', 'support', 'status',
            'cdn', 'static', 'media', 'img', 'images', 'css', 'js', 'assets',
            'upload', 'download', 'files', 'downloads', 'backup', 'old', 'new',
            'demo', 'sandbox', 'playground', 'lab', 'beta', 'alpha', 'release',
            'monitor', 'monitoring', 'logs', 'log', 'analytics', 'stats', 'metrics',
            'graphql', 'api-graphql', 'api-v1', 'api-v2', 'api-v3', 'rest',
            'socket', 'ws', 'wss', 'chat', 'livechat', 'video', 'stream',
            'calendar', 'mail', 'owa', 'exchange', 'autodiscover',
            'cloud', 'sso', 'login', 'auth', 'oauth', 'identity', 'accounts',
            'partner', 'vendors', 'corp', 'internal',
            'work', 'team', 'teams',
            'survey', 'forms', 'form', 'register',
            'checkout', 'payment', 'pay', 'billing',
        ]

        def check_sub(sub):
            try:
                full_domain = f"{sub}.{self.domain}"
                ip = socket.gethostbyname(full_domain)
                try:
                    resp = self.session.get(
                        f"https://{full_domain}/",
                        timeout=5, verify=False
                    )
                    status = resp.status_code
                except:
                    status = 0
                return {'subdomain': full_domain, 'ip': ip, 'status': status}
            except:
                return None

        with safe_tpe(max_workers=10) as executor:
            futures = {executor.submit(check_sub, s): s for s in common_subdomains}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    subdomains.append(result)

        if old_timeout:
            socket.setdefaulttimeout(old_timeout)
        return subdomains

    def _find_interesting_files(self) -> list:
        interesting = [
            '/robots.txt', '/sitemap.xml', '/sitemap_index.xml', '/.well-known/security.txt',
            '/security.txt', '/crossdomain.xml', '/clientaccesspolicy.xml',
            '/.env', '/.git/config', '/.svn/entries', '/.DS_Store',
            '/.htaccess', '/.htpasswd', '/config.php', '/config.js',
            '/config.json', '/config.xml', '/database.yml', '/database.php',
            '/wp-config.php', '/wp-config.bak', '/web.config',
            '/Dockerfile', '/docker-compose.yml', '/.dockerignore',
            '/Jenkinsfile', '/.gitlab-ci.yml', '/.travis.yml',
            '/package.json', '/bower.json', '/composer.json',
            '/Gruntfile.js', '/gulpfile.js', '/webpack.config.js',
            '/nginx.conf', '/httpd.conf', '/.htaccess.bak',
            '/README.md', '/CHANGELOG.md', '/CHANGELOG',
            '/api/swagger.json', '/api/docs', '/swagger.json',
            '/openapi.json', '/openapi.yaml',
            '/phpinfo.php', '/info.php', '/test.php',
            '/server-status', '/server-info',
            '/actuator', '/actuator/health', '/actuator/info',
            '/health', '/healthcheck', '/healthz',
            '/metrics', '/prometheus', '/grafana',
            '/console', '/admin/console',
            '/backup', '/backups', '/db_backup.sql',
        ]

        found = []
        def check_path(path):
            try:
                url = urljoin(self.target_url, path)
                resp = self.session.get(url, timeout=5, verify=False)
                if resp.status_code == 200 and len(resp.text.strip()) > 0:
                    content_type = resp.headers.get('Content-Type', '')
                    size = len(resp.text)
                    return {'path': path, 'url': url, 'status': 200,
                            'size': size, 'type': content_type.split(';')[0]}
            except:
                pass
            return None

        with safe_tpe(max_workers=20) as executor:
            futures = {executor.submit(check_path, p): p for p in interesting}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found.append(result)

        return found

    def get_full_recon(self) -> dict:
        return {
            'domain': self.domain,
            'dns_records': self._dns_enumeration(),
            'technologies': self._fingerprint_technologies(),
            'waf': self._detect_waf(),
            'subdomains': self._subdomain_enumeration(),
            'interesting_files': self._find_interesting_files(),
        }
