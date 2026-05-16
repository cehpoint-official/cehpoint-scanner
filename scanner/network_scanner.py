import socket, ssl, struct, concurrent, ipaddress, re
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils.helpers import safe_tpe
from urllib.parse import urlparse
from typing import Optional


class NetworkScanner:
    def __init__(self, target_url: str, timeout: int = 5):
        self.parsed = urlparse(target_url)
        self.domain = self.parsed.netloc
        self.ip = self._resolve()
        self.timeout = timeout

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
        return {
            'ip': self.ip,
            'domain': self.domain,
            'ports': self.scan_ports(),
            'ssl_tls': self.scan_ssl_tls(),
            'dns_security': self.check_dns_security(),
        }
