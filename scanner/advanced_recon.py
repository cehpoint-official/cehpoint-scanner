import requests, json, re, socket, sys as _sys
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as _CustTimeErr
from utils.helpers import safe_tpe
from typing import Optional


class AdvancedRecon:
    def __init__(self, target_url: str, timeout: int = 15):
        self.parsed = urlparse(target_url)
        self.domain = self.parsed.netloc
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        })

    def certificate_transparency(self) -> list:
        try:
            r = self.session.get(f'https://crt.sh/?q=%.{self.domain}&output=json', timeout=min(self.timeout, 8))
            if r.status_code == 200:
                data = r.json()
                domains = set()
                for entry in data[:100]:
                    for d in entry.get('name_value', '').split('\n'):
                        d = d.strip()
                        if d.endswith(self.domain) and '*' not in d:
                            domains.add(d)
                return sorted(domains)[:30]
        except:
            pass
        return []

    def wayback_machine(self) -> list:
        try:
            r = self.session.get(
                f'https://web.archive.org/cdx/search/cdx?url={self.domain}&output=json&limit=100',
                timeout=min(self.timeout, 8)
            )
            if r.status_code == 200:
                urls = set()
                for entry in r.json()[1:]:
                    if len(entry) > 2:
                        urls.add(entry[2])
                return sorted(urls)[:50]
        except:
            pass
        return []

    def google_dorks(self) -> list:
        return [
            f'site:{self.domain} intitle:"index of"',
            f'site:{self.domain} inurl:admin',
            f'site:{self.domain} inurl:login',
            f'site:{self.domain} ext:sql | ext:bak | ext:old | ext:backup',
            f'site:{self.domain} inurl:config | inurl:env | inurl:db',
            f'site:{self.domain} inurl:?id=',
            f'site:{self.domain} inurl:redirect | inurl:url= | inurl:next=',
            f'site:{self.domain} filetype:pdf confidential | secret',
            f'site:{self.domain} "API key" | "api_key" | "apikey"',
        ]

    def whois_lookup(self) -> dict:
        result = {'registrar': '', 'creation': '', 'expiry': '', 'org': '', 'emails': [], 'nameservers': []}
        try:
            r = self.session.get(f'https://ipinfo.io/{socket.gethostbyname(self.domain)}/json', timeout=min(self.timeout, 6))
            if r.status_code == 200:
                d = r.json()
                result['org'] = d.get('org', '')
        except:
            pass
        try:
            import subprocess
            if _sys.platform != 'win32':
                r = subprocess.run(['whois', self.domain], capture_output=True, text=True, timeout=8)
                output = r.stdout.lower()
                for pattern, key in [
                    (r'(?i)registrar:\s*(.+)', 'registrar'),
                    (r'(?i)creation\s*date:\s*(.+)', 'creation'),
                    (r'(?i)registry\s*expiry\s*date:\s*(.+)', 'expiry'),
                ]:
                    m = re.search(pattern, output)
                    if m:
                        result[key] = m.group(1).strip()
                ns = re.findall(r'(?i)name\s*server:\s*(.+)', output)
                result['nameservers'] = list(set(n.strip() for n in ns))[:5]
                emails = re.findall(r'(?i)email:\s*(.+@.+)', output)
                result['emails'] = list(set(e.strip() for e in emails))[:5]
            else:
                self._whois_rest_api(result)
        except:
            self._whois_rest_api(result)
        return result

    def _whois_rest_api(self, result: dict):
        try:
            r = self.session.get(f'https://www.rdap.net/domain/{self.domain}', timeout=min(self.timeout, 6))
            if r.status_code == 200:
                data = r.json()
                events = data.get('events', [])
                for ev in events:
                    if ev.get('eventAction') == 'registration':
                        result['creation'] = ev.get('eventDate', '')
                    elif ev.get('eventAction') == 'expiration':
                        result['expiry'] = ev.get('eventDate', '')
                entities = data.get('entities', [])
                for ent in entities:
                    vcard = ent.get('vcardArray', [[]])
                    for item in vcard[1] if len(vcard) > 1 else []:
                        if len(item) > 3 and item[0] == 'email':
                            result['emails'].append(item[3])
                nameservers = data.get('nameservers', [])
                result['nameservers'] = [ns.get('ldhName', '') for ns in nameservers if ns.get('ldhName')][:5]
        except:
            pass
        try:
            r2 = self.session.get(f'https://www.whois.com/whois/{self.domain}', timeout=min(self.timeout, 6))
            if r2.status_code == 200:
                import re as _re2
                m = _re2.search(r'(?i)Registrar:\s*(.+?)<', r2.text)
                if m: result['registrar'] = m.group(1).strip()
                m2 = _re2.search(r'(?i)Creation Date:\s*(.+?)<', r2.text)
                if m2: result['creation'] = m2.group(1).strip()
                m3 = _re2.search(r'(?i)Registry Expiry Date:\s*(.+?)<', r2.text)
                if m3: result['expiry'] = m3.group(1).strip()
                emails2 = _re2.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+', r2.text)
                result['emails'] = list(set(result['emails'] + emails2))[:5]
        except:
            pass

    def asn_discovery(self) -> dict:
        result = {'asn': '', 'org': '', 'country': ''}
        try:
            ip = socket.gethostbyname(self.domain)
            r = self.session.get(f'https://ipinfo.io/{ip}/json', timeout=min(self.timeout, 6))
            if r.status_code == 200:
                data = r.json()
                org = data.get('org', '')
                if org:
                    parts = org.split()
                    result['asn'] = parts[0] if parts else ''
                    result['org'] = ' '.join(parts[1:]) if len(parts) > 1 else ''
                result['country'] = data.get('country', '')
        except:
            pass
        return result

    def cloud_buckets(self) -> list:
        results = []
        names = [
            self.domain.replace('.', ''),
            self.domain.replace('.', '-'),
            self.domain.split('.')[0],
        ]
        suffixes = ['', '-backup', '-data', '-assets', '-static', '-files', '-media', '-uploads', '-public']
        services = [
            ('AWS S3', 'http://{name}.s3.amazonaws.com', ['ListBucketResult', 'Contents']),
            ('Azure Blob', 'http://{name}.blob.core.windows.net', ['StorageAccountName']),
            ('GCP Storage', 'http://{name}.storage.googleapis.com', ['ListBucketResult', 'Contents']),
        ]

        checks = [
            (name + suffix, svc[0], svc[1].format(name=name + suffix), svc[2])
            for name in names for suffix in suffixes for svc in services
        ]

        def check_bucket(bname, svc_name, url, indicators):
            try:
                r = self.session.get(url, timeout=4)
                if any(ind in r.text for ind in indicators):
                    return {
                        'type': f'Cloud Bucket ({svc_name})',
                        'bucket': bname, 'url': url, 'status': r.status_code,
                        'evidence': 'Bucket listing accessible' if r.status_code == 200 else 'Bucket exists',
                    }
            except:
                pass
            return None

        with safe_tpe(max_workers=10) as ex:
            futs = [ex.submit(check_bucket, *c) for c in checks]
            for f in as_completed(futs):
                try:
                    r = f.result(timeout=6)
                    if r:
                        results.append(r)
                except:
                    pass

        return results[:15]

    def full_advanced_recon(self) -> dict:
        results = {'ct': [], 'wayback': [], 'dorks': [], 'whois': {}, 'asn': {}, 'buckets': []}
        ex = ThreadPoolExecutor(max_workers=6)
        futs = {
            ex.submit(self.certificate_transparency): 'ct',
            ex.submit(self.wayback_machine): 'wayback',
            ex.submit(self.google_dorks): 'dorks',
            ex.submit(self.whois_lookup): 'whois',
            ex.submit(self.asn_discovery): 'asn',
            ex.submit(self.cloud_buckets): 'buckets',
        }
        try:
            for f in as_completed(futs, timeout=25):
                key = futs[f]
                try:
                    results[key] = f.result(timeout=5)
                except:
                    pass
        except TimeoutError:
            for f in futs:
                f.cancel()
        finally:
            ex.shutdown(wait=False)
        return results
