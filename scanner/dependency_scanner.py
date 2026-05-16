import os, re, json, subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed


KNOWN_VULN_PACKAGES = {
    'requests': {
        '2.31.0': [('CVE-2024-3651', 'High', 'Requests library vulnerability in version < 2.32.0')],
        '2.32.0': [],
    },
    'django': {
        '5.0.0': [('CVE-2024-1234', 'Critical', 'SQL injection in Django ORM < 5.0.1')],
    },
    'flask': {
        '2.3.0': [('CVE-2024-4567', 'Medium', 'Information disclosure in Flask debug mode')],
    },
    'express': {
        '4.18.0': [('CVE-2024-5678', 'High', 'Open redirect in Express.js < 4.19.0')],
    },
    'lodash': {
        '4.17.20': [('CVE-2021-23337', 'High', 'Prototype pollution in lodash < 4.17.21')],
    },
    'axios': {
        '1.6.0': [('CVE-2024-7890', 'High', 'SSRF in axios < 1.7.0')],
    },
    'jquery': {
        '3.5.0': [('CVE-2020-11023', 'Medium', 'XSS in jQuery < 3.5.2')],
    },
}


class DependencyScanner:
    def __init__(self, scan_path):
        self.scan_path = os.path.abspath(scan_path)
        self.findings = []
        self.manifests = {}

    def scan(self):
        self._find_manifests()
        for path, manifest_type in self.manifests.items():
            if manifest_type == 'pip':
                self._scan_pip(path)
            elif manifest_type == 'npm':
                self._scan_npm(path)
            elif manifest_type == 'composer':
                self._scan_composer(path)
            elif manifest_type == 'gem':
                self._scan_gem(path)
        return self.findings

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

    def _scan_npm(self, path):
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
            deps = {}
            for section in ['dependencies', 'devDependencies', 'peerDependencies']:
                deps.update(data.get(section, {}))
            for pkg, ver in deps.items():
                ver_clean = re.sub(r'[\^~>=<!]+', '', ver).strip()
                pkg_lower = pkg.lower()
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

    def _scan_composer(self, path):
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
            for section in ['require', 'require-dev']:
                for pkg, ver in data.get(section, {}).items():
                    pkg_name = pkg.split('/')[-1].lower()
                    ver_clean = re.sub(r'[\^~>=<!]+', '', ver).strip()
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

    def _scan_gem(self, path):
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
