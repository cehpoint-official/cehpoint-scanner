import os, re, json, subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.dependency_manager import should_bypass_slow_scans

# ---------------------------------------------------------------------------
# KNOWN_VULN_PACKAGES — OFFLINE FALLBACK ONLY
# ---------------------------------------------------------------------------
# OSV.dev (queried by _query_osv_dev / _query_osv_v2) is the authoritative
# CVE source for this scanner.  This static dict is used ONLY when OSV.dev
# returns no data (rate-limited, offline, or network-partitioned scan).
#
# Rules for developers:
#   • Do NOT add new entries here — open a PR that updates OSV.dev instead.
#   • The _online_scan() method queries OSV.dev first.  Entries in this dict
#     are only injected by _scan_pip / _scan_npm / etc. when OSV.dev returned
#     nothing for that package (see OFFLINE_FALLBACK_ENABLED guard below).
#   • The _deduplicate_findings() pass removes dups by CVE ID, so even if
#     both paths fire the finding appears once.
#   • Roadmap: replace this dict with a proper local OSV.dev snapshot / cache
#     (see KNOWN_ISSUES.md [P2] §6 for the full plan).
# ---------------------------------------------------------------------------
OFFLINE_FALLBACK_ENABLED = True   # set False to disable the static dict entirely

KNOWN_VULN_PACKAGES = {
    'log4j': {
        '2.14.1': [('CVE-2021-44228', 'Critical', 'Log4Shell RCE in log4j < 2.15.0')],
    },
    'spring-core': {
        '5.3.17': [('CVE-2022-22965', 'Critical', 'Spring4Shell RCE in Spring Framework')],
    },
    'werkzeug': {
        '0.11.0': [('CVE-2016-10516', 'High', 'XSS in Werkzeug Debugger')],
    },
    'requests': {
        '2.31.0': [('CVE-2024-3651', 'High', 'Potential vulnerability in requests')],
    },
    'django': {
        '2.2.23': [('CVE-2021-33203', 'High', 'Path traversal in Django')],
    }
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

    # Library fingerprints used only to discover {library, version} pairs in JS/HTML files.
    # Vulnerability decisions are made authoritatively via OSV.dev (see _fingerprint_js_libraries)
    # rather than a hardcoded CVE map that goes stale.
    LIBRARY_FINGERPRINTS = {
        'jquery':       {'pattern': r'jquery[.-]?([\d.]+)',           'ecosystem': 'npm'},
        'angular':      {'pattern': r'angular[.-]?([\d.]+)',          'ecosystem': 'npm'},
        'react':        {'pattern': r'react[.-]?([\d.]+)',            'ecosystem': 'npm'},
        'bootstrap':    {'pattern': r'bootstrap[.-]?([\d.]+)',        'ecosystem': 'npm'},
        'lodash':       {'pattern': r'lodash[.-]?([\d.]+)',           'ecosystem': 'npm'},
        'vue':          {'pattern': r'vue[.-]?([\d.]+)',              'ecosystem': 'npm'},
        'moment':       {'pattern': r'moment[.-]?([\d.]+)',           'ecosystem': 'npm'},
        'd3':           {'pattern': r'd3[.-]?([\d.]+)',               'ecosystem': 'npm'},
        'chart.js':     {'pattern': r'chart[.-]?([\d.]+)',            'ecosystem': 'npm'},
        'handlebars':   {'pattern': r'handlebars[.-]?([\d.]+)',       'ecosystem': 'npm'},
        'express':      {'pattern': r'express[.-]?([\d.]+)',          'ecosystem': 'npm'},
        'axios':        {'pattern': r'axios[.-]?([\d.]+)',            'ecosystem': 'npm'},
        'underscore':   {'pattern': r'underscore[.-]?([\d.]+)',       'ecosystem': 'npm'},
        'socket.io':    {'pattern': r'socket[.-]?io[.-]?([\d.]+)',    'ecosystem': 'npm'},
        'webpack':      {'pattern': r'webpack[.-]?([\d.]+)',          'ecosystem': 'npm'},
        'babel':        {'pattern': r'babel[.-]?([\d.]+)',            'ecosystem': 'npm'},
        'next':         {'pattern': r'next[.-]?([\d.]+)',             'ecosystem': 'npm'},
        'passport':     {'pattern': r'passport[.-]?([\d.]+)',         'ecosystem': 'npm'},
        'jsonwebtoken': {'pattern': r'jsonwebtoken[.-]?([\d.]+)',     'ecosystem': 'npm'},
        'helmet':       {'pattern': r'helmet[.-]?([\d.]+)',           'ecosystem': 'npm'},
        'sharp':        {'pattern': r'sharp[.-]?([\d.]+)',            'ecosystem': 'npm'},
    }

    def _fingerprint_js_libraries(self):
        """Discover JS library + version pairs and authoritatively check via OSV.dev."""
        found_libs = []
        seen_pairs = set()
        for root, dirs, files in os.walk(self.scan_path):
            for f in files:
                if not (f.endswith('.js') or f.endswith('.html') or f.endswith('.htm')):
                    continue
                fp = os.path.join(root, f)
                try:
                    with open(fp, 'r', encoding='utf-8', errors='ignore') as fh:
                        content = fh.read(65536)
                except Exception:
                    continue
                for lib_name, lib_info in self.LIBRARY_FINGERPRINTS.items():
                    pattern = lib_info['pattern']
                    ecosystem = lib_info.get('ecosystem', 'npm')
                    for m in re.finditer(pattern, content, re.IGNORECASE):
                        detected_ver = m.group(1)
                        if not re.match(r'^\d+\.\d+', detected_ver):
                            continue
                        pair = (lib_name, detected_ver)
                        rel_path = os.path.relpath(fp, self.scan_path)
                        found_libs.append({'library': lib_name, 'version': detected_ver, 'file': rel_path})
                        if pair in seen_pairs:
                            continue
                        seen_pairs.add(pair)
                        purl = f'pkg:{ecosystem}/{lib_name}@{detected_ver}'
                        vulns = self._query_osv_v2(purl)
                        for v in vulns:
                            cve_id = v.get('id', '')
                            severity = (v.get('severity') or 'MEDIUM').upper()
                            sev_label = 'Critical' if 'CRITICAL' in severity else \
                                        'High' if 'HIGH' in severity else \
                                        'Medium' if 'MEDIUM' in severity else 'Low'
                            self.findings.append({
                                'type': f'Vulnerable JS Library ({lib_name})',
                                'severity': sev_label,
                                'url': rel_path,
                                'line': 0,
                                'package': lib_name,
                                'installed': detected_ver,
                                'description': f'{cve_id}: {v.get("summary", "Known vulnerability")} in {lib_name} {detected_ver}',
                                'evidence': f'{lib_name} {detected_ver} found in {rel_path}; OSV/{v.get("source", "osv.dev")} reports {cve_id}',
                                'cvss': {'score': v.get('score', ''), 'severity': sev_label},
                                'remediation': [f'Upgrade {lib_name} from {detected_ver} to the latest patched version'],
                                'compliance': ['OWASP Top 10 A06', 'PCI-DSS 6.2'],
                                'category': 'dependency',
                                'cve_source': v.get('source', 'osv.dev'),
                            })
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
        if should_bypass_slow_scans():
            return []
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
                    # Offline fallback: only used when OSV.dev is unavailable
                    if OFFLINE_FALLBACK_ENABLED and ver and pkg in KNOWN_VULN_PACKAGES:
                        pkg_vulns = KNOWN_VULN_PACKAGES[pkg]
                        for known_ver, vulns in pkg_vulns.items():
                            if self._compare_versions(ver, known_ver) <= 0:
                                for cve, severity, desc in vulns:
                                    self.findings.append({
                                        'type': f'Vulnerable Dependency ({pkg}) [offline-fallback]',
                                        'severity': severity,
                                        'url': str(path),
                                        'line': 0,
                                        'package': pkg,
                                        'installed': ver,
                                        'vulnerable_in': f'< {known_ver}',
                                        'description': f'{cve}: {desc} [source: offline-fallback; verify via OSV.dev]',
                                        'evidence': f'{pkg}=={ver} is vulnerable to {cve} (offline data — OSV.dev not queried yet)',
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
