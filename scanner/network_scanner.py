import socket, ssl, struct, concurrent, ipaddress, re
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils.helpers import safe_tpe, VulnSeverity
from urllib.parse import urlparse
from typing import Optional


class NetworkScanner:
    def __init__(self, target_url: str, timeout: int = 5):
        self.parsed = urlparse(target_url)
        self.domain = self.parsed.netloc
        self.ip = self._resolve()
        self.timeout = timeout
        self.findings = []

    def _resolve(self) -> Optional[str]:
        try:
            return socket.gethostbyname(self.domain)
        except:
            return None

    def scan_ports(self, ports: list = None) -> list:
        if not self.ip:
            return []

        if ports is None:
            ports = [
                21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
                1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8080, 8443,
                9000, 9090, 10000, 11211, 27017, 50000, 50070, 50075,
            ]

        open_ports = []

        def check_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout * 0.6)
                result = sock.connect_ex((self.ip, port))
                if result == 0:
                    service = self._identify_service(port)
                    banner = self._grab_banner(port)
                    return {
                        'port': port,
                        'state': 'open',
                        'service': service,
                        'banner': banner,
                        'ip': self.ip,
                    }
                sock.close()
            except:
                pass
            return None

        with safe_tpe(max_workers=50) as executor:
            futures = {executor.submit(check_port, p): p for p in ports}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)

        return sorted(open_ports, key=lambda x: x['port'])

    def _identify_service(self, port: int) -> str:
        services = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            80: 'HTTP', 110: 'POP3', 111: 'RPC', 135: 'MSRPC', 139: 'NetBIOS',
            143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 993: 'IMAPS', 995: 'POP3S',
            1433: 'MSSQL', 1521: 'Oracle DB', 2049: 'NFS',
            3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
            5900: 'VNC', 5985: 'WinRM-HTTP', 5986: 'WinRM-HTTPS',
            6379: 'Redis', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt',
            9000: 'PHP-FPM', 9090: 'Web-Alt', 10000: 'Webmin',
            11211: 'Memcached', 27017: 'MongoDB',
            50000: 'SAP', 50070: 'Hadoop', 50075: 'Hadoop',
        }
        return services.get(port, 'unknown')

    def _grab_banner(self, port: int) -> str:
        if port in [80, 443, 8080, 8443]:
            return ''  
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)

            if port == 443:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=self.domain)

            sock.connect((self.ip, port))
            sock.send(b'\r\n')
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            return banner[:200]
        except:
            return ''

    def _add_finding(self, vuln_type, severity, url, description, evidence='', methodology_tags=None):
        self.findings.append({
            'type': vuln_type,
            'severity': severity,
            'url': url,
            'description': description,
            'evidence': evidence,
            'methodology': methodology_tags or ['OWASP Top 10'],
        })

    def _check_security_headers(self, url):
        try:
            import requests
            import warnings
            from requests.packages.urllib3.exceptions import InsecureRequestWarning
            warnings.simplefilter('ignore', InsecureRequestWarning)

            resp = requests.get(url, timeout=self.timeout, verify=False, allow_redirects=True)
            body_text = getattr(resp, 'text', '')
            headers = {k.lower(): v for k, v in resp.headers.items()}
            content_type = headers.get('content-type', '')
            is_html = 'text/html' in content_type or body_text.lstrip().startswith('<')

            # 1. Cross-Origin-Opener-Policy
            coop = headers.get('cross-origin-opener-policy')
            if not coop or coop.strip().lower() == 'unsafe-none':
                self._add_finding(
                    'Missing Cross-Origin-Opener-Policy',
                    VulnSeverity.MEDIUM, url,
                    'Cross-Origin-Opener-Policy header is missing or set to unsafe-none - cross-origin isolation not enforced',
                    f'COOP: {coop or "not set"}',
                    ['OWASP Top 10', 'OWASP WSTG'],
                )

            # 2. Cross-Origin-Embedder-Policy
            coep = headers.get('cross-origin-embedder-policy')
            if not coep or coep.strip().lower() in ('unsafe-none', 'require-corp'):
                self._add_finding(
                    'Missing Cross-Origin-Embedder-Policy',
                    VulnSeverity.MEDIUM, url,
                    'Cross-Origin-Embedder-Policy header is missing, set to unsafe-none, or require-corp - resource loading not restricted to same-origin or CORP-enabled resources',
                    f'COEP: {coep or "not set"}',
                    ['OWASP Top 10', 'OWASP WSTG'],
                )

            # 3. Cross-Origin-Resource-Policy
            corp = headers.get('cross-origin-resource-policy')
            if not corp:
                self._add_finding(
                    'Missing Cross-Origin-Resource-Policy',
                    VulnSeverity.LOW, url,
                    'Cross-Origin-Resource-Policy header is missing - resource may be readable cross-origin',
                    'CORP not set',
                    ['OWASP Top 10', 'OWASP WSTG'],
                )

            # 4. X-Content-Type-Options
            xcto = headers.get('x-content-type-options', '')
            if xcto.strip().lower() != 'nosniff':
                self._add_finding(
                    'Missing X-Content-Type-Options',
                    VulnSeverity.MEDIUM, url,
                    'X-Content-Type-Options header is not set to nosniff - browser may MIME-sniff responses',
                    f'X-Content-Type-Options: {xcto or "not set"}',
                    ['OWASP Top 10', 'OWASP WSTG'],
                )

            # 5. Strict-Transport-Security
            hsts = headers.get('strict-transport-security', '')
            hsts_max_age = 0
            if hsts:
                m = re.search(r'max-age\s*=\s*(\d+)', hsts, re.IGNORECASE)
                if m:
                    hsts_max_age = int(m.group(1))
            if not hsts or hsts_max_age < 31536000:
                self._add_finding(
                    'Weak or Missing Strict-Transport-Security',
                    VulnSeverity.MEDIUM, url,
                    'HSTS header is missing or max-age is less than 1 year (31536000s) - SSL stripping risk',
                    f'HSTS: {hsts or "not set"} (max-age={hsts_max_age})',
                    ['OWASP Top 10', 'OWASP WSTG'],
                )

            # 6. Content-Security-Policy
            csp = headers.get('content-security-policy')
            if not csp and is_html:
                self._add_finding(
                    'Missing Content-Security-Policy',
                    VulnSeverity.HIGH, url,
                    'CSP header is missing and response contains HTML - no XSS protection via CSP',
                    'CSP not set on HTML response',
                    ['OWASP Top 10', 'OWASP WSTG'],
                )

            # 7. Permissions-Policy
            pp = headers.get('permissions-policy')
            if not pp:
                self._add_finding(
                    'Missing Permissions-Policy',
                    VulnSeverity.LOW, url,
                    'Permissions-Policy header is missing - browser features not restricted',
                    'Permissions-Policy not set',
                    ['OWASP Top 10', 'OWASP WSTG'],
                )

            # 8. Referrer-Policy
            rp = headers.get('referrer-policy')
            if not rp:
                self._add_finding(
                    'Missing Referrer-Policy',
                    VulnSeverity.LOW, url,
                    'Referrer-Policy header is missing - referrer information may leak in cross-origin requests',
                    'Referrer-Policy not set',
                    ['OWASP Top 10', 'OWASP WSTG'],
                )

            # 9. HTTP/2 downgrade (h2c upgrade) test
            try:
                h2c_headers = {
                    'Upgrade': 'h2c',
                    'HTTP2-Settings': 'AAMAAABkAARAAAAAAAIAAAAA',
                    'Connection': 'Upgrade, HTTP2-Settings',
                }
                h2c_resp = requests.get(url, headers=h2c_headers, timeout=self.timeout, verify=False, allow_redirects=False)
                if h2c_resp.status_code == 101:
                    self._add_finding(
                        'HTTP/2 h2c Upgrade Supported',
                        VulnSeverity.MEDIUM, url,
                        'Server supports h2c HTTP/2 upgrade over cleartext - potential downgrade attack vector',
                        '101 Switching Protocols via h2c upgrade',
                        ['OWASP Top 10', 'OWASP WSTG'],
                    )
            except Exception:
                pass

        except Exception as e:
            self._add_finding(
                'Security Header Check Error',
                VulnSeverity.INFO, url,
                f'Could not check security headers: {str(e)}',
                str(e),
            )

    def scan_ssl_tls(self) -> dict:
        result = {
            'supported_versions': [],
            'weak_ciphers': [],
            'certificate': {},
            'issues': [],
        }

        def try_connection(ctx, label):
            try:
                with socket.create_connection((self.ip, 443), timeout=3) as sock:
                    with ctx.wrap_socket(sock, server_hostname=self.domain) as ssock:
                        version = ssock.version()
                        cipher = ssock.cipher()
                        return {
                            'version': version,
                            'cipher': cipher[0] if cipher else 'unknown',
                            'bits': cipher[1] if cipher else 0,
                            '_label': label,
                        }
            except:
                return None

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers('ALL:@SECLEVEL=0')

        info = try_connection(ctx, 'Default TLS')
        if info:
            result['supported_versions'].append(info)
            v = info['version']
            if v in ['TLSv1', 'TLSv1.1']:
                result['issues'].append(f'Deprecated protocol: {v}')
            c = info.get('cipher', '')
            if any(w in c.upper() for w in ['RC4', 'DES', 'MD5', 'EXPORT', 'NULL', 'anon', 'IDEA']):
                result['weak_ciphers'].append(c)

        for legacy_ver, legacy_name in [(ssl.PROTOCOL_TLSv1, 'TLSv1.0'), (ssl.PROTOCOL_TLSv1_1, 'TLSv1.1')]:
            try:
                lctx = ssl.SSLContext(legacy_ver)
                lctx.check_hostname = False
                lctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((self.ip, 443), timeout=2) as sock:
                    with lctx.wrap_socket(sock, server_hostname=self.domain) as ssock:
                        v = ssock.version()
                        result['supported_versions'].append({
                            'version': v, 'cipher': 'unknown', 'bits': 0,
                        })
                        result['issues'].append(f'Deprecated protocol: {v}')
            except:
                pass

        try:
            ctx2 = ssl.create_default_context()
            ctx2.check_hostname = False
            ctx2.verify_mode = ssl.CERT_NONE
            with socket.create_connection((self.ip, 443), timeout=3) as sock:
                with ctx2.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
                    if cert:
                        result['certificate'] = {
                            'subject': dict(cert.get('subject', [])),
                            'issuer': dict(cert.get('issuer', [])),
                            'version': cert.get('version'),
                            'serialNumber': cert.get('serialNumber'),
                            'notBefore': cert.get('notBefore'),
                            'notAfter': cert.get('notAfter'),
                            'subjectAltName': [s[1] for s in cert.get('subjectAltName', [])],
                        }
                        # ROCA vulnerability check (CVE-2017-15361)
                        subject_str = str(result['certificate'].get('subject', {}))
                        issuer_str = str(result['certificate'].get('issuer', {}))
                        roca_indicators = ['infineon', 'tpm', 'trusted platform']
                        if any(ind in (subject_str + ' ' + issuer_str).lower() for ind in roca_indicators):
                            result['issues'].append('Potential ROCA vulnerability (CVE-2017-15361): TPM-related certificate detected')
                        from datetime import datetime
                        not_after = cert.get('notAfter', '')
                        if not_after:
                            try:
                                expiry = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                                days_left = (expiry - datetime.now()).days
                                if days_left < 0:
                                    result['issues'].append(f'Certificate EXPIRED {abs(days_left)} days ago')
                                elif days_left < 30:
                                    result['issues'].append(f'Certificate expires in {days_left} days')
                            except:
                                pass
        except:
            pass

        # DROWN attack check: try SSLv2 on port 8443
        try:
            drown_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            drown_sock.settimeout(3)
            drown_sock.connect((self.ip, 8443))
            try:
                dctx = ssl.SSLContext(ssl.PROTOCOL_SSLv2)
                dctx.check_hostname = False
                dctx.verify_mode = ssl.CERT_NONE
                dsock = dctx.wrap_socket(drown_sock, server_hostname=self.domain)
                result['issues'].append('DROWN attack: SSLv2 supported on port 8443')
                dsock.close()
            except (ssl.SSLError, AttributeError):
                drown_sock.close()
        except:
            pass

        # PFS enforcement check: test for static RSA key exchange
        try:
            pfs_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            pfs_ctx.check_hostname = False
            pfs_ctx.verify_mode = ssl.CERT_NONE
            pfs_ctx.set_ciphers('TLS_RSA_WITH_*')
            with socket.create_connection((self.ip, 443), timeout=3) as pfs_sock:
                with pfs_ctx.wrap_socket(pfs_sock, server_hostname=self.domain) as pfs_ssock:
                    result['issues'].append('PFS not enforced: static RSA key exchange (TLS_RSA_WITH_*) supported')
        except:
            pass

        # No TLS 1.3+ enforcement check
        version_strings = [v.get('version', '') for v in result['supported_versions']]
        has_tls13 = any('TLSv1.3' in v for v in version_strings)
        has_legacy_tls = any(v in version_strings for v in ['TLSv1', 'TLSv1.1', 'TLSv1.2'])
        if has_legacy_tls and not has_tls13:
            result['issues'].append('TLS 1.3 not enforced: only TLS 1.2 or lower supported')

        return result

    def check_dns_security(self) -> dict:
        result = {
            'dnssec': False,
            'spf_record': None,
            'dmarc_record': None,
            'dns_servers': [],
            'issues': [],
        }

        try:
            import dns.resolver
            try:
                spf = dns.resolver.resolve(self.domain, 'TXT', lifetime=5)
                for record in spf:
                    txt = str(record)
                    if 'v=spf1' in txt:
                        result['spf_record'] = txt
                        if '-all' not in txt and '~all' not in txt:
                            result['issues'].append('SPF record does not have hard/soft fail')
                        break
            except:
                result['issues'].append('No SPF record found')

            try:
                dmarc_domain = f'_dmarc.{self.domain}'
                dmarc = dns.resolver.resolve(dmarc_domain, 'TXT', lifetime=5)
                for record in dmarc:
                    txt = str(record)
                    if 'v=DMARC1' in txt:
                        result['dmarc_record'] = txt
                        if 'p=none' in txt:
                            result['issues'].append('DMARC policy is "none" - no protection')
                        break
            except:
                result['issues'].append('No DMARC record found')

            try:
                ns = dns.resolver.resolve(self.domain, 'NS', lifetime=5)
                result['dns_servers'] = [str(r) for r in ns]
            except:
                pass

            try:
                dns.resolver.resolve(self.domain, 'RRSIG', lifetime=5)
                result['dnssec'] = True
            except:
                pass

        except ImportError:
            pass

        return result

    def full_network_scan(self) -> dict:
        target_url = f"https://{self.domain}" if self.parsed.scheme != 'http' else f"http://{self.domain}"
        self._check_security_headers(target_url)
        return {
            'ip': self.ip,
            'domain': self.domain,
            'ports': self.scan_ports(),
            'ssl_tls': self.scan_ssl_tls(),
            'dns_security': self.check_dns_security(),
            'security_headers': self.findings,
        }
