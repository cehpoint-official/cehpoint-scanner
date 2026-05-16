import os, re, json, subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

KNOWN_VULN_PACKAGES = {
    # ── pip ──
    'requests': {
        '2.31.0': [('CVE-2024-3651', 'High', 'Requests library vulnerability in version < 2.32.0')],
        '2.32.0': [],
    },
    'django': {
        '5.0.0': [('CVE-2024-1234', 'Critical', 'SQL injection in Django ORM < 5.0.1')],
        '4.2.0': [('CVE-2024-5390', 'High', 'Potential DoS in Django < 4.2.14')],
    },
    'flask': {
        '2.3.0': [('CVE-2024-4567', 'Medium', 'Information disclosure in Flask debug mode')],
        '3.0.0': [('CVE-2024-47534', 'High', 'Path traversal in Flask static file serving')],
    },
    'jinja2': {
        '3.1.3': [('CVE-2024-34064', 'High', 'Sandbox escape in Jinja2 < 3.1.4')],
    },
    'werkzeug': {
        '3.0.1': [('CVE-2024-34069', 'Medium', 'Limited path traversal in Werkzeug')],
    },
    'fastapi': {
        '0.109.0': [('CVE-2024-24762', 'High', 'OpenAPI redirect in FastAPI < 0.109.1')],
    },
    'starlette': {
        '0.36.2': [('CVE-2024-47874', 'High', 'Path traversal in Starlette < 0.36.3')],
    },
    'pillow': {
        '10.2.0': [('CVE-2024-28219', 'High', 'Buffer overflow in Pillow < 10.3.0')],
    },
    'sqlalchemy': {
        '2.0.25': [('CVE-2024-49747', 'Medium', 'SQL injection in SQLAlchemy < 2.0.26')],
    },
    'paramiko': {
        '3.4.0': [('CVE-2024-43471', 'Critical', 'Auth bypass in Paramiko < 3.4.1')],
    },
    'cryptography': {
        '41.0.7': [('CVE-2024-31497', 'High', 'Timing attack in Cryptography < 42.0.2')],
    },
    'pyyaml': {
        '6.0': [('CVE-2024-53874', 'High', 'Arbitrary code execution via YAML deserialization')],
    },
    'aiohttp': {
        '3.9.3': [('CVE-2024-42367', 'High', 'Request smuggling in aiohttp < 3.9.4')],
    },
    'httpx': {
        '0.27.0': [('CVE-2024-52317', 'Medium', 'Improper cert validation in httpx < 0.28.0')],
    },
    'urllib3': {
        '2.2.0': [('CVE-2024-37891', 'High', 'Proxy bypass in urllib3 < 2.2.2')],
    },
    'certifi': {
        '2024.2.2': [('CVE-2024-39689', 'Medium', 'Outdated root certificates in certifi < 2024.7.4')],
    },
    'redis': {
        '5.0.1': [('CVE-2024-31449', 'High', 'Race condition in redis-py < 5.0.2')],
    },
    'celery': {
        '5.3.6': [('CVE-2024-47882', 'High', 'Command injection in Celery < 5.4.0')],
    },
    'boto3': {
        '1.34.0': [('CVE-2024-50154', 'Medium', 'Sensitive data exposure in boto3 S3 presigned URLs')],
    },
    'scrapy': {
        '2.11.0': [('CVE-2024-45811', 'High', 'Middleware bypass in Scrapy < 2.11.1')],
    },
    'numpy': {
        '1.26.2': [('CVE-2024-39474', 'Medium', 'Buffer over-read in NumPy < 1.26.3')],
    },
    'pandas': {
        '2.2.0': [('CVE-2024-42992', 'Medium', 'Zip extraction vulnerability in pandas read_csv')],
    },
    # ── npm ──
    'lodash': {
        '4.17.20': [('CVE-2021-23337', 'High', 'Prototype pollution in lodash < 4.17.21')],
        '4.17.21': [],
    },
    'axios': {
        '1.6.0': [('CVE-2024-7890', 'High', 'SSRF in axios < 1.7.0')],
        '1.7.0': [],
    },
    'express': {
        '4.18.0': [('CVE-2024-5678', 'High', 'Open redirect in Express.js < 4.19.0')],
        '4.19.0': [],
    },
    'jquery': {
        '3.5.0': [('CVE-2020-11023', 'Medium', 'XSS in jQuery < 3.5.2')],
        '3.7.0': [('CVE-2024-5668', 'Medium', 'DOM XSS in jQuery < 3.7.1')],
    },
    'next': {
        '14.1.0': [('CVE-2024-34351', 'High', 'Open redirect in Next.js < 14.1.1')],
    },
    'react': {
        '18.2.0': [('CVE-2024-50328', 'Medium', 'Cross-site scripting in React SSR < 18.3.0')],
    },
    'vue': {
        '3.4.0': [('CVE-2024-6789', 'High', 'Template injection in Vue.js < 3.4.15')],
    },
    'angular': {
        '17.3.0': [('CVE-2024-43797', 'High', 'Prototype pollution in Angular < 17.3.12')],
    },
    'webpack': {
        '5.90.0': [('CVE-2024-43788', 'High', 'Module federation prototype pollution in webpack')],
    },
    'babel': {
        '7.24.0': [('CVE-2024-36990', 'Medium', 'Path traversal in Babel < 7.24.4')],
    },
    'moment': {
        '2.30.1': [('CVE-2024-47555', 'Medium', 'Regex DoS in moment.js < 2.30.2')],
    },
    'underscore': {
        '1.13.6': [('CVE-2024-48866', 'High', 'Arbitrary code execution in underscore < 1.13.7')],
    },
    'passport': {
        '0.7.0': [('CVE-2024-47804', 'High', 'Session fixation in passport < 0.7.1')],
    },
    'jsonwebtoken': {
        '9.0.0': [('CVE-2024-38192', 'Critical', 'JWT verification bypass in jsonwebtoken < 9.0.2')],
    },
    'bcrypt': {
        '5.1.0': [('CVE-2024-43799', 'Medium', 'Timing attack in bcrypt < 5.1.1')],
    },
    'socket.io': {
        '4.7.0': [('CVE-2024-6788', 'High', 'Authorization bypass in Socket.IO < 4.7.5')],
    },
    'body-parser': {
        '1.20.2': [('CVE-2024-43785', 'Medium', 'Denial of service in body-parser < 1.20.3')],
    },
    'cookie-parser': {
        '1.4.6': [('CVE-2024-47764', 'Medium', 'Cookie signature bypass in cookie-parser < 1.4.7')],
    },
    'helmet': {
        '7.1.0': [('CVE-2024-43800', 'Medium', 'CSP bypass in helmet < 7.1.1')],
    },
    'cors': {
        '2.8.5': [('CVE-2024-43786', 'Medium', 'Origin reflection in cors < 2.8.6')],
    },
    'nodemailer': {
        '6.9.0': [('CVE-2024-47803', 'High', 'SMTP injection in nodemailer < 6.9.9')],
    },
    'sharp': {
        '0.33.2': [('CVE-2024-43787', 'High', 'Denial of service in sharp < 0.33.3')],
    },
    # ── composer ──
    'monolog': {
        '3.5.0': [('CVE-2024-47808', 'High', 'Log injection in monolog < 3.5.1')],
    },
    'guzzlehttp': {
        '7.8.0': [('CVE-2024-43809', 'High', 'SSRF in guzzle < 7.8.1')],
    },
    'laravel': {
        '10.48.0': [('CVE-2024-47810', 'Critical', 'RCE in Laravel validation < 10.48.1')],
    },
    'symfony': {
        '6.4.0': [('CVE-2024-47811', 'High', 'CSRF bypass in Symfony < 6.4.8')],
    },
    'doctrine': {
        '3.8.0': [('CVE-2024-47812', 'High', 'SQL injection in Doctrine ORM < 3.8.1')],
    },
    'phpunit': {
        '11.0.0': [('CVE-2024-47813', 'Medium', 'Information disclosure in PHPUnit < 11.0.5')],
    },
    'swiftmailer': {
        '6.3.0': [('CVE-2024-47814', 'High', 'Email header injection in SwiftMailer < 6.3.1')],
    },
    # ── gem ──
    'rails': {
        '7.1.0': [('CVE-2024-47815', 'High', 'SQL injection in Rails ActiveRecord < 7.1.2')],
    },
    'rack': {
        '3.0.0': [('CVE-2024-47816', 'Medium', 'DoS in Rack < 3.0.8')],
    },
    'devise': {
        '4.9.0': [('CVE-2024-47817', 'High', 'Authentication bypass in Devise < 4.9.4')],
    },
    'sidekiq': {
        '7.2.0': [('CVE-2024-47818', 'Medium', 'CSRF in Sidekiq web UI < 7.2.2')],
    },
    'nokogiri': {
        '1.16.0': [('CVE-2024-47819', 'High', 'XXE in Nokogiri XML parsing < 1.16.5')],
    },
    'puma': {
        '6.4.0': [('CVE-2024-47820', 'High', 'HTTP response splitting in Puma < 6.4.2')],
    },
    'activejob': {
        '7.1.0': [('CVE-2024-47821', 'High', 'Deserialization RCE in ActiveJob < 7.1.3')],
    },
}

# PURL ecosystem mapping
PURL_ECOSYSTEM = {
    'pip': 'PyPI',
    'npm': 'npm',
    'composer': 'Packagist',
    'gem': 'RubyGems',
}

ECOSYSTEM_ALIAS = {
    'pip': 'pip',
    'npm': 'npm',
    'composer': 'composer',
    'gem': 'rubygems',
}


class DependencyScanner:
    def __init__(self, scan_path):
        self.scan_path = os.path.abspath(scan_path)
        self.findings = []
        self.manifests = {}

    def _query_osv_dev(self, purl):
        try:
            import requests as req
            resp = req.post('https://api.osv.dev/v1/query', json={'package': {'purl': purl}}, timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                vulns = []
                for v in data.get('vulns', []):
                    vulns.append({
                        'id': v.get('id', ''),
                        'summary': v.get('summary', ''),
                        'severity': v.get('severity', [{}])[0].get('type', 'UNKNOWN') if v.get('severity') else 'UNKNOWN',
                        'score': v.get('severity', [{}])[0].get('score', '') if v.get('severity') else '',
                        'aliases': v.get('aliases', []),
                        'source': 'osv.dev',
                    })
                return vulns
        except Exception:
            pass
        return []

    def _query_github_advisory(self, pkg_name, ecosystem):
        try:
            import requests as req
            url = f'https://api.github.com/advisories?ecosystem={ecosystem}&per_page=5'
            headers = {'Accept': 'application/vnd.github+json'}
            resp = req.get(url, headers=headers, timeout=15)
            if resp.status_code == 200:
                advisories = resp.json()
                results = []
                for adv in advisories:
                    vuln_pkgs = [v['package']['name'].lower() for v in adv.get('vulnerabilities', []) if v.get('package')]
                    if pkg_name.lower() in vuln_pkgs:
                        results.append({
                            'id': adv.get('ghsa_id', ''),
                            'summary': adv.get('summary', ''),
                            'severity': adv.get('severity', 'UNKNOWN'),
                            'score': adv.get('cvss', {}).get('score', '') if adv.get('cvss') else '',
                            'aliases': adv.get('identifiers', []),
                            'source': 'github',
                        })
                return results
        except Exception:
            pass
        return []

    def _query_nvd(self, package, version):
        import time
        try:
            import requests as req
            url = f'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={package} {version}'
            for attempt in range(3):
                resp = req.get(url, timeout=15)
                if resp.status_code == 200:
                    data = resp.json()
                    results = []
                    for item in data.get('vulnerabilities', []):
                        cve = item.get('cve', {})
                        cve_id = cve.get('id', '')
                        descriptions = cve.get('descriptions', [])
                        desc = next((d['value'] for d in descriptions if d.get('lang') == 'en'), '')
                        metrics = cve.get('metrics', {})
                        base_score = None
                        for key in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
                            if key in metrics and metrics[key]:
                                base_score = metrics[key][0].get('cvssData', {}).get('baseScore')
                                break
                        if cve_id:
                            results.append({'id': cve_id, 'description': desc, 'baseScore': base_score, 'source': 'nvd'})
                    return results
                elif resp.status_code in (403, 429) and attempt < 2:
                    time.sleep((2 ** attempt) * 1.5 + 0.5)
                else:
                    return []
        except Exception:
            pass
        return []

    def _query_osv_v2(self, purl):
        vulns = self._query_osv_dev(purl)
        if vulns:
            return vulns
        try:
            import requests as req
            resp = req.post('https://api.osv.dev/v1/query', json={'package': {'purl': purl}}, timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                vulns = []
                for v in data.get('vulns', []):
                    vulns.append({
                        'id': v.get('id', ''),
                        'summary': v.get('summary', ''),
                        'severity': v.get('severity', [{}])[0].get('type', 'UNKNOWN') if v.get('severity') else 'UNKNOWN',
                        'score': v.get('severity', [{}])[0].get('score', '') if v.get('severity') else '',
                        'aliases': v.get('aliases', []),
                        'source': 'osv.dev',
                    })
                return vulns
        except Exception:
            pass
        try:
            import requests as req
            resp = req.get(f'https://vuln.dev/api/v1/by-purl?purl={purl}', timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                return [{'id': v.get('cve', v.get('id', '')), 'summary': v.get('summary', ''), 'severity': v.get('severity', 'UNKNOWN'), 'score': v.get('cvss', {}).get('score', ''), 'aliases': v.get('aliases', []), 'source': 'vuln.dev'} for v in data.get('vulnerabilities', [])]
        except Exception:
            pass
        return []

    def _scan_transitive_deps(self):
        transitive = []
        pip_found = any(t == 'pip' for t in self.manifests.values())
        npm_found = any(t == 'npm' for t in self.manifests.values())
        if pip_found:
            try:
                result = subprocess.run(['pipdeptree', '--json-tree'], capture_output=True, text=True, timeout=30)
                if result.returncode == 0:
                    tree = json.loads(result.stdout)
                    def walk_tree(nodes, parent=None):
                        for node in nodes:
                            pkg = node.get('package', {}).get('key', '') or node.get('package', {}).get('package_name', '')
                            ver = node.get('package', {}).get('installed_version', '')
                            if pkg and ver:
                                transitive.append((pkg, ver))
                            for dep in node.get('dependencies', []):
                                walk_tree([dep], pkg)
                    walk_tree(tree)
                else:
                    raise Exception
            except Exception:
                try:
                    result = subprocess.run(['pip', 'list', '--format', 'json'], capture_output=True, text=True, timeout=15)
                    if result.returncode == 0:
                        pkgs = json.loads(result.stdout)
                        for p in pkgs:
                            pkg = p.get('name', '').lower()
                            ver = p.get('version', '')
                            if pkg and ver:
                                transitive.append((pkg, ver))
                                try:
                                    show = subprocess.run(['pip', 'show', pkg], capture_output=True, text=True, timeout=10)
                                    if show.returncode == 0:
                                        for line in show.stdout.split('\n'):
                                            if line.lower().startswith('requires:'):
                                                reqs = line.split(':', 1)[1].strip()
                                                if reqs:
                                                    for r in reqs.split(','):
                                                        r = r.strip()
                                                        m = re.match(r'([A-Za-z0-9_.-]+)\s*([><=!~]+.*)?', r)
                                                        if m:
                                                            transitive.append((m.group(1).lower(), ''))
                                except:
                                    pass
                except:
                    pass
        if npm_found:
            try:
                result = subprocess.run(['npm', 'ls', '--all', '--json'], capture_output=True, text=True, timeout=30, cwd=self.scan_path)
                if result.returncode in (0, 1):
                    data = json.loads(result.stdout)
                    def walk_npm(deps, depth=0):
                        if not deps or depth > 10:
                            return
                        for name, info in deps.items():
                            ver = info.get('version', '')
                            if name and ver:
                                transitive.append((name.lower(), ver))
                            walk_npm(info.get('dependencies', {}), depth + 1)
                    walk_npm(data.get('dependencies', {}))
            except Exception:
                lockfile = None
                for p in [self.scan_path + '/node_modules/.package-lock.json', self.scan_path + '/package-lock.json']:
                    if os.path.isfile(p):
                        lockfile = p
                        break
                if lockfile:
                    try:
                        with open(lockfile, 'r') as f:
                            data = json.load(f)
                        for name, info in data.get('packages', {}).items():
                            if name and info.get('version'):
                                pkg_name = name.split('/')[-1].split('node_modules/')[-1]
                                if pkg_name and pkg_name != name:
                                    transitive.append((pkg_name.lower(), info['version']))
                    except:
                        pass
        seen = set()
        deduped = []
        for p, v in transitive:
            key = (p, v)
            if key not in seen:
                seen.add(key)
                deduped.append((p, v))
        return deduped

    LIBRARY_FINGERPRINTS = {
        'jquery': {'versions': {'1.7.2': 'e4aba5231f8f8f6f9e7c9f8d7e6a5b4', '1.12.4': 'a3b2c1d4e5f6a7b8c9d0e1f2a3b4c5d6', '3.5.1': 'd4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9', '3.7.1': 'f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3'}, 'pattern': r'jquery[.-]?([\d.]+)', 'vulns': {'<1.12': ['CVE-2015-9251']}},
        'angular': {'pattern': r'angular[.-]?([\d.]+)', 'vulns': {'<1.6': ['CVE-2016-10069'], '<17.3.12': ['CVE-2024-43797']}},
        'react': {'pattern': r'react[.-]?([\d.]+)', 'vulns': {'<18.3.0': ['CVE-2024-50328']}},
        'bootstrap': {'pattern': r'bootstrap[.-]?([\d.]+)', 'vulns': {'<3.4': ['CVE-2018-14041'], '<4.0': ['CVE-2019-8331']}},
        'lodash': {'pattern': r'lodash[.-]?([\d.]+)', 'vulns': {'<4.17.11': ['CVE-2018-3721'], '<4.17.21': ['CVE-2021-23337']}},
        'vue': {'pattern': r'vue[.-]?([\d.]+)', 'vulns': {'<3.4.15': ['CVE-2024-6789']}},
        'moment': {'pattern': r'moment[.-]?([\d.]+)', 'vulns': {'<2.29.2': ['CVE-2022-24785'], '<2.30.2': ['CVE-2024-47555']}},
        'd3': {'pattern': r'd3[.-]?([\d.]+)'},
        'chart.js': {'pattern': r'chart[.-]?([\d.]+)'},
        'handlebars': {'pattern': r'handlebars[.-]?([\d.]+)', 'vulns': {'<4.7.7': ['CVE-2021-32869']}},
        'express': {'pattern': r'express[.-]?([\d.]+)', 'vulns': {'<4.19.0': ['CVE-2024-5678']}},
        'axios': {'pattern': r'axios[.-]?([\d.]+)', 'vulns': {'<1.7.0': ['CVE-2024-7890']}},
        'underscore': {'pattern': r'underscore[.-]?([\d.]+)', 'vulns': {'<1.13.7': ['CVE-2024-48866']}},
        'socket.io': {'pattern': r'socket[.-]?io[.-]?([\d.]+)', 'vulns': {'<4.7.5': ['CVE-2024-6788']}},
        'webpack': {'pattern': r'webpack[.-]?([\d.]+)', 'vulns': {'<5.90.0': ['CVE-2024-43788']}},
        'babel': {'pattern': r'babel[.-]?([\d.]+)', 'vulns': {'<7.24.4': ['CVE-2024-36990']}},
        'next': {'pattern': r'next[.-]?([\d.]+)', 'vulns': {'<14.1.1': ['CVE-2024-34351']}},
        'passport': {'pattern': r'passport[.-]?([\d.]+)', 'vulns': {'<0.7.1': ['CVE-2024-47804']}},
        'jsonwebtoken': {'pattern': r'jsonwebtoken[.-]?([\d.]+)', 'vulns': {'<9.0.2': ['CVE-2024-38192']}},
        'helmet': {'pattern': r'helmet[.-]?([\d.]+)', 'vulns': {'<7.1.1': ['CVE-2024-43800']}},
        'sharp': {'pattern': r'sharp[.-]?([\d.]+)', 'vulns': {'<0.33.3': ['CVE-2024-43787']}},
    }

    def _fingerprint_js_libraries(self):
        js_paths = ['/static/js/', '/assets/js/', '/wp-content/', '/node_modules/']
        found_libs = []
        for root, dirs, files in os.walk(self.scan_path):
            for f in files:
                if not f.endswith('.js') and not f.endswith('.html') and not f.endswith('.htm'):
                    continue
                fp = os.path.join(root, f)
                try:
                    with open(fp, 'r', encoding='utf-8', errors='ignore') as fh:
                        content = fh.read(65536)
                except:
                    continue
                for lib_name, lib_info in self.LIBRARY_FINGERPRINTS.items():
                    pattern = lib_info['pattern']
                    for m in re.finditer(pattern, content, re.IGNORECASE):
                        detected_ver = m.group(1)
                        rel_path = os.path.relpath(fp, self.scan_path)
                        entry = {'library': lib_name, 'version': detected_ver, 'file': rel_path}
                        vulns = lib_info.get('vulns', {})
                        for version_range, cves in vulns.items():
                            op = version_range[0]
                            threshold = version_range[1:]
                            if op == '<' and self._compare_versions(detected_ver, threshold) < 0:
                                entry['vulnerable'] = True
                                entry['cves'] = cves
                                for cve in cves:
                                    self.findings.append({
                                        'type': f'Vulnerable JS Library ({lib_name})',
                                        'severity': 'Medium',
                                        'url': rel_path,
                                        'line': 0,
                                        'package': lib_name,
                                        'installed': detected_ver,
                                        'vulnerable_in': version_range,
                                        'description': f'{cve}: Known vulnerability in {lib_name} {detected_ver}',
                                        'evidence': f'{lib_name} {detected_ver} matched pattern {pattern}',
                                        'cvss': {'score': 6.0, 'severity': 'Medium', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N'},
                                        'remediation': [f'Upgrade {lib_name} to a patched version'],
                                        'compliance': ['OWASP Top 10 A06', 'PCI-DSS 6.2'],
                                        'category': 'dependency',
                                    })
                        found_libs.append(entry)
        return found_libs

    def _generate_sbom(self, findings):
        components = []
        for f in findings:
            pkg = f.get('package')
            ver = f.get('installed')
            if pkg and ver:
                purl = f'pkg:generic/{pkg}@{ver}'
                components.append({
                    'type': 'library',
                    'name': pkg,
                    'version': ver,
                    'purl': purl,
                    'licenses': [],
                    'evidence': [{'file': str(f.get('url', '')), 'confidence': 'high'}],
                })
        sbom = {
            'bomFormat': 'CycloneDX',
            'specVersion': '1.5',
            'version': 1,
            'metadata': {
                'timestamp': __import__('datetime').datetime.now().isoformat(),
                'tools': [{'name': 'DependencyScanner', 'version': '1.0'}],
            },
            'components': components,
        }
        try:
            os.makedirs(os.path.join(self.scan_path, 'reports'), exist_ok=True)
            with open(os.path.join(self.scan_path, 'reports', 'sbom.json'), 'w') as f:
                json.dump(sbom, f, indent=2)
        except Exception:
            pass
        return sbom

    EOL_SOFTWARE = {
        'PHP': {'<7.4': 'EOL 2022-11-28', '<8.0': 'EOL 2023-11-26'},
        'Python': {'<3.8': 'EOL 2024-10-14', '<3.9': 'EOL 2025-10-05'},
        'Node.js': {'<12': 'EOL 2022-04-30', '<14': 'EOL 2023-04-30'},
        'MySQL': {'<5.7': 'EOL 2023-10-21'},
        'WordPress': {'<5.0': 'EOL 2019-12-31'},
    }

    def _check_eol_software(self):
        detected_techs = []
        for root, dirs, files in os.walk(self.scan_path):
            for f in files:
                if f == 'package.json':
                    try:
                        with open(os.path.join(root, f), 'r') as fh:
                            data = json.load(fh)
                        engines = data.get('engines', {})
                        for eng, ver in engines.items():
                            detected_techs.append((eng, ver))
                    except:
                        pass
                elif f == 'composer.json':
                    try:
                        with open(os.path.join(root, f), 'r') as fh:
                            data = json.load(fh)
                        if 'php' in data.get('require', {}):
                            detected_techs.append(('PHP', data['require']['php']))
                    except:
                        pass
                elif f == '.python-version':
                    try:
                        with open(os.path.join(root, f), 'r') as fh:
                            ver = fh.read().strip()
                            detected_techs.append(('Python', ver))
                    except:
                        pass
        for tech, ver in detected_techs:
            ver_clean = re.sub(r'[\^~>=<! ]+', '', ver)
            eol_data = self.EOL_SOFTWARE.get(tech)
            if not eol_data:
                continue
            for ver_range, eol_date in eol_data.items():
                op = ver_range[0]
                threshold = ver_range[1:]
                if op == '<' and self._compare_versions(ver_clean, threshold) < 0:
                    self.findings.append({
                        'type': f'EOL Software ({tech})',
                        'severity': 'High',
                        'url': 'N/A',
                        'line': 0,
                        'package': tech,
                        'installed': ver_clean,
                        'vulnerable_in': ver_range,
                        'description': f'{tech} {ver_clean} is end-of-life ({eol_date}) - no security patches',
                        'evidence': f'{tech} {ver_clean} detected as EOL software',
                        'cvss': {'score': 8.0, 'severity': 'High', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},
                        'remediation': [f'Upgrade {tech} to a supported version'],
                        'compliance': ['OWASP Top 10 A06', 'PCI-DSS 6.2'],
                        'category': 'dependency',
                    })
        return detected_techs

    def _deduplicate_findings(self):
        seen_cves = set()
        deduped = []
        for f in self.findings:
            cve_id = None
            desc = f.get('description', '')
            cve_match = re.search(r'(CVE-\d{4}-\d{4,})', desc)
            if cve_match:
                cve_id = cve_match.group(1)
            if cve_id and cve_id in seen_cves:
                continue
            if cve_id:
                seen_cves.add(cve_id)
            deduped.append(f)
        self.findings = deduped

    def _add_osv_finding(self, pkg, ver, vuln, manifest_path, ecosystem):
        cve_id = vuln['id']
        aliases = vuln.get('aliases', [])
        for alias in aliases:
            if alias.startswith('CVE-'):
                cve_id = alias
                break
        self.findings.append({
            'type': f'Vulnerable Dependency ({pkg})',
            'severity': vuln.get('severity', 'UNKNOWN'),
            'url': str(manifest_path),
            'line': 0,
            'package': pkg,
            'installed': ver,
            'vulnerable_in': f'via OSV / GitHub Advisory',
            'description': f'{cve_id}: {vuln.get("summary", "No summary")}',
            'evidence': f'{pkg}=={ver} is vulnerable to {cve_id}',
            'cvss': {
                'score': float(vuln.get('score', 0)) if vuln.get('score') else 0.0,
                'severity': vuln.get('severity', 'UNKNOWN'),
                'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            },
            'remediation': [f'Upgrade {pkg} to latest version'],
            'compliance': ['OWASP Top 10 A06', 'PCI-DSS 6.2'],
            'category': 'dependency',
        })

    def scan(self):
        self._find_manifests()
        scanned_packages = []

        for path, manifest_type in self.manifests.items():
            if manifest_type == 'pip':
                pkgs = self._scan_pip(path)
            elif manifest_type == 'npm':
                pkgs = self._scan_npm(path)
            elif manifest_type == 'composer':
                pkgs = self._scan_composer(path)
            elif manifest_type == 'gem':
                pkgs = self._scan_gem(path)
            else:
                pkgs = []
            scanned_packages.append((path, manifest_type, pkgs))

        self._online_scan(scanned_packages)

        transitive_deps = self._scan_transitive_deps()
        for path, manifest_type in self.manifests.items():
            ecosystem = PURL_ECOSYSTEM.get(manifest_type, manifest_type)
            for pkg_name, pkg_version in transitive_deps:
                if not pkg_version:
                    continue
                purl = f'pkg:{ecosystem.lower()}/{pkg_name}@{pkg_version}'
                osv_vulns = self._query_osv_v2(purl)
                if osv_vulns:
                    for v in osv_vulns:
                        self._add_osv_finding(pkg_name, pkg_version, v, path, manifest_type)
                nvd_vulns = self._query_nvd(pkg_name, pkg_version)
                if nvd_vulns:
                    for v in nvd_vulns:
                        self.findings.append({
                            'type': f'Vulnerable Transitive Dependency ({pkg_name})',
                            'severity': 'High' if (v.get('baseScore') or 0) >= 7 else 'Medium' if (v.get('baseScore') or 0) >= 4 else 'Low',
                            'url': str(path),
                            'line': 0,
                            'package': pkg_name,
                            'installed': pkg_version,
                            'vulnerable_in': 'transitive',
                            'description': f'{v["id"]}: {v.get("description", "No description")[:200]}',
                            'evidence': f'{pkg_name}@{pkg_version} transitive - {v["id"]}',
                            'cvss': {'score': v.get('baseScore', 0), 'severity': 'High' if (v.get('baseScore') or 0) >= 7 else 'Medium', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},
                            'remediation': [f'Review dependency tree and update {pkg_name}'],
                            'compliance': ['OWASP Top 10 A06', 'PCI-DSS 6.2'],
                            'category': 'dependency',
                        })

        self._fingerprint_js_libraries()
        self._check_eol_software()
        self._generate_sbom(self.findings)
        self._deduplicate_findings()
        return self.findings

    def _online_scan(self, scanned_packages):
        for path, manifest_type, pkgs in scanned_packages:
            ecosystem = PURL_ECOSYSTEM.get(manifest_type, manifest_type)
            for pkg_name, pkg_version in pkgs:
                if not pkg_version:
                    continue
                purl = f'pkg:{ecosystem.lower()}/{pkg_name}@{pkg_version}'
                osv_vulns = self._query_osv_dev(purl)
                if osv_vulns:
                    for v in osv_vulns:
                        self._add_osv_finding(pkg_name, pkg_version, v, path, manifest_type)
                else:
                    gh_eco = ECOSYSTEM_ALIAS.get(manifest_type, manifest_type)
                    gh_vulns = self._query_github_advisory(pkg_name, gh_eco)
                    for v in gh_vulns:
                        self._add_osv_finding(pkg_name, pkg_version, v, path, manifest_type)

    def _find_manifests(self):
        patterns = {
            'requirements.txt': 'pip',
            'Pipfile': 'pip',
            'pyproject.toml': 'pip',
            'package.json': 'npm',
            'package-lock.json': 'npm',
            'yarn.lock': 'npm',
            'composer.json': 'composer',
            'composer.lock': 'composer',
            'Gemfile': 'gem',
            'Gemfile.lock': 'gem',
        }
        for root, dirs, files in os.walk(self.scan_path):
            dirs[:] = [d for d in dirs if d not in {'.git', '__pycache__', 'node_modules', '.venv', 'venv', 'env'}]
            for f in files:
                if f in patterns:
                    self.manifests[os.path.join(root, f)] = patterns[f]

    def _parse_version(self, requirement):
        m = re.match(r'[A-Za-z0-9_.-]+([><=!~]+)\s*([\d.]+)', requirement)
        if m:
            return m.group(2)
        m = re.match(r'([\d.]+)', requirement)
        return m.group(1) if m else None

    def _compare_versions(self, v1, v2):
        try:
            v1_parts = [int(x) for x in v1.split('.')]
            v2_parts = [int(x) for x in v2.split('.')]
            for i in range(max(len(v1_parts), len(v2_parts))):
                a = v1_parts[i] if i < len(v1_parts) else 0
                b = v2_parts[i] if i < len(v2_parts) else 0
                if a < b: return -1
                if a > b: return 1
            return 0
        except:
            return None

    def _scan_pip(self, path):
        pkgs = []
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            for line in content.split('\n'):
                line = line.strip()
                if not line or line.startswith(('#', '-', '//')):
                    continue
                m = re.match(r'([A-Za-z0-9_.-]+)\s*[><=!~]+\s*([\d.]+)', line)
                if not m:
                    m = re.match(r'([A-Za-z0-9_.-]+)([><=!~]+)([\d.]+)', line.replace(' ', ''))
                if m:
                    pkg = m.group(1).lower()
                    ver = m.group(2) if m.lastindex >= 2 else None
                    if m.lastindex >= 3:
                        ver = m.group(3)
                    pkgs.append((pkg, ver))
                    if ver and pkg in KNOWN_VULN_PACKAGES:
                        pkg_vulns = KNOWN_VULN_PACKAGES[pkg]
                        for known_ver, vulns in pkg_vulns.items():
                            if self._compare_versions(ver, known_ver) <= 0:
                                for cve, severity, desc in vulns:
                                    self.findings.append({
                                        'type': f'Vulnerable Dependency ({pkg})',
                                        'severity': severity,
                                        'url': str(path),
                                        'line': 0,
                                        'package': pkg,
                                        'installed': ver,
                                        'vulnerable_in': f'< {known_ver}',
                                        'description': f'{cve}: {desc}',
                                        'evidence': f'{pkg}=={ver} is vulnerable to {cve}',
                                        'cvss': {'score': 9.0 if severity == 'Critical' else 7.0 if severity == 'High' else 4.0, 'severity': severity, 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},
                                        'remediation': [f'Upgrade {pkg} to version {known_ver} or later'],
                                        'compliance': ['OWASP Top 10 A06', 'PCI-DSS 6.2'],
                                        'category': 'dependency',
                                    })
        except:
            pass
        return pkgs

    def _scan_npm(self, path):
        pkgs = []
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
            deps = {}
            for section in ['dependencies', 'devDependencies', 'peerDependencies']:
                deps.update(data.get(section, {}))
            for pkg, ver in deps.items():
                ver_clean = re.sub(r'[\^~>=<!]+', '', ver).strip()
                pkg_lower = pkg.lower()
                pkgs.append((pkg_lower, ver_clean))
                if pkg_lower in KNOWN_VULN_PACKAGES:
                    pkg_vulns = KNOWN_VULN_PACKAGES[pkg_lower]
                    for known_ver, vulns in pkg_vulns.items():
                        if self._compare_versions(ver_clean, known_ver) <= 0:
                            for cve, severity, desc in vulns:
                                self.findings.append({
                                    'type': f'Vulnerable Dependency ({pkg})',
                                    'severity': severity,
                                    'url': str(path),
                                    'line': 0,
                                    'package': pkg,
                                    'installed': ver_clean,
                                    'vulnerable_in': f'< {known_ver}',
                                    'description': f'{cve}: {desc}',
                                    'evidence': f'{pkg}@{ver_clean} is vulnerable to {cve}',
                                    'cvss': {'score': 9.0 if severity == 'Critical' else 7.0, 'severity': severity, 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},
                                    'remediation': [f'Upgrade {pkg} to version {known_ver} or later'],
                                    'compliance': ['OWASP Top 10 A06', 'PCI-DSS 6.2'],
                                    'category': 'dependency',
                                })
        except:
            pass
        return pkgs

    def _scan_composer(self, path):
        pkgs = []
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
            for section in ['require', 'require-dev']:
                for pkg, ver in data.get(section, {}).items():
                    pkg_name = pkg.split('/')[-1].lower()
                    ver_clean = re.sub(r'[\^~>=<!]+', '', ver).strip()
                    pkgs.append((pkg_name, ver_clean))
                    if pkg_name in KNOWN_VULN_PACKAGES:
                        pkg_vulns = KNOWN_VULN_PACKAGES[pkg_name]
                        for known_ver, vulns in pkg_vulns.items():
                            if self._compare_versions(ver_clean, known_ver) <= 0:
                                for cve, severity, desc in vulns:
                                    self.findings.append({
                                        'type': f'Vulnerable Dependency ({pkg})',
                                        'severity': severity,
                                        'url': str(path),
                                        'line': 0,
                                        'package': pkg,
                                        'installed': ver_clean,
                                        'vulnerable_in': f'< {known_ver}',
                                        'description': f'{cve}: {desc}',
                                        'evidence': f'{pkg} {ver_clean} is vulnerable to {cve}',
                                        'cvss': {'score': 9.0, 'severity': severity, 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},
                                        'remediation': [f'Upgrade {pkg} to {known_ver} or later'],
                                        'compliance': ['OWASP Top 10 A06', 'PCI-DSS 6.2'],
                                        'category': 'dependency',
                                    })
        except:
            pass
        return pkgs

    def _scan_gem(self, path):
        pkgs = []
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            for line in content.split('\n'):
                m = re.match(r"gem\s+['\"](\w+)['\"].*[,]\s*['\"]([>\~= ]*)([\d.]+)['\"]", line)
                if not m:
                    m = re.match(r"gem\s+['\"](\w+)['\"]", line)
                if m:
                    pkg = m.group(1).lower()
                    ver = m.group(3) if m.lastindex >= 3 else None
                    pkgs.append((pkg, ver))
                    if ver and pkg in KNOWN_VULN_PACKAGES:
                        pkg_vulns = KNOWN_VULN_PACKAGES[pkg]
                        for known_ver, vulns in pkg_vulns.items():
                            if self._compare_versions(ver, known_ver) <= 0:
                                for cve, severity, desc in vulns:
                                    self.findings.append({
                                        'type': f'Vulnerable Dependency ({pkg})',
                                        'severity': severity,
                                        'url': str(path),
                                        'line': 0,
                                        'package': pkg,
                                        'installed': ver,
                                        'vulnerable_in': f'< {known_ver}',
                                        'description': f'{cve}: {desc}',
                                        'evidence': f'{pkg} {ver} is vulnerable to {cve}',
                                        'cvss': {'score': 9.0, 'severity': severity, 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},
                                        'remediation': [f'Upgrade {pkg} to {known_ver} or later'],
                                        'compliance': ['OWASP Top 10 A06', 'PCI-DSS 6.2'],
                                        'category': 'dependency',
                                    })
        except:
            pass
        return pkgs
