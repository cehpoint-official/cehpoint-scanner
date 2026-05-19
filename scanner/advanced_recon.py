import requests, json, re, socket, sys as _sys, dns.resolver
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as _CustTimeErr
from utils.helpers import safe_tpe
from typing import Optional
from scanner.infrastructure import build_hardened_session


class AdvancedRecon:
    def __init__(self, target_url: str, timeout: int = 15):
        self.parsed = urlparse(target_url)
        self.domain = self.parsed.netloc
        self.timeout = timeout
        self.session = build_hardened_session(timeout=timeout)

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
                # Strict email regex: TLD must be 2+ alphabetic characters.
                # The old regex `[\w-]+\.[\w.-]+` matched package version
                # strings like `altcha@2.2.4` as if they were email addresses.
                raw_emails = _re2.findall(
                    r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b',
                    r2.text,
                )
                result['emails'] = list(set((result.get('emails') or []) + raw_emails))
        except:
            pass

        # Always sanitise emails before returning — covers both the RDAP
        # path (which raw-appends from vCard) and the whois.com path.
        result['emails'] = self._filter_registrar_emails(result.get('emails') or [])[:5]

    # Registrar / registry / privacy-service boilerplate addresses. These
    # belong to the *registrar*, not the customer, so reporting them as
    # "the target's emails" was always wrong.
    _REGISTRAR_EMAIL_PATTERNS = (
        'abuse@godaddy.com', 'reg_admin@godaddy.com',
        'abuse@namecheap.com', 'support@namecheap.com',
        'abuse@enom.com', 'abuse@networksolutions.com',
        'abuse@registrar-servers.com', 'abuse@publicdomainregistry.com',
        'support@dynadot.com', 'abuse@dynadot.com',
        'compliance@cloudflare.com', 'registrar-abuse@cloudflare.com',
        'abuse-contact@', 'abusecomplaints@',
        'whoisprivacy@', 'privacy@whoisguard.com',
        'whois-protect@', 'protect@whoisprotect.org',
        'dns-admin@google.com', 'abuse@amazon.com',
    )

    @classmethod
    def _filter_registrar_emails(cls, emails):
        cleaned = []
        for e in emails:
            el = e.lower()
            if any(p in el for p in cls._REGISTRAR_EMAIL_PATTERNS):
                continue
            # Defensive: domain part must look like a real TLD-bearing host
            try:
                _, domain = el.split('@', 1)
            except ValueError:
                continue
            tld = domain.rsplit('.', 1)[-1]
            if not tld.isalpha() or len(tld) < 2:
                continue
            cleaned.append(e)
        return cleaned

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

    def subdomain_takeover_check(self) -> list:
        takeover_fingerprints = {
            'AWS S3': ['NoSuchBucket', 'The specified bucket does not exist'],
            'AWS CloudFront': ['ERROR: The request could not be satisfied', 'BadRequest'],
            'Azure': ['404 Not Found', 'The web site you are trying to access does not exist'],
            'GitHub Pages': ['There isn\'t a GitHub Pages site here'],
            'Heroku': ['No such app', 'Heroku | No such app'],
            'Vercel': ['The page could not be found', 'NOT_FOUND'],
            'Tumblr': ['There\'s nothing here'],
            'Unbounce': ['The page you were looking for doesn\'t exist'],
            'Surge': ['project not found'],
            'Bitbucket': ['This page is not found'],
            'Fastly': ['Fastly error: unknown domain'],
            'Shopify': ['Sorry, this shop is currently unavailable'],
            'Cargo': ['404 Not Found'],
            'Pantheon': ['The gods are wise'],
            'WordPress': ['Do you want to register'],
            'Ghost': ['The thing you were looking for is no longer here'],
        }
        # CNAME suffixes that indicate the subdomain *points at* a known
        # third-party service. A 404/NXDOMAIN response from such a target
        # is high-signal evidence of a dangling takeover candidate.
        service_cname_suffixes = {
            'AWS S3':         ['amazonaws.com', 's3-website', '.s3.'],
            'AWS CloudFront': ['cloudfront.net'],
            'Azure':          ['azurewebsites.net', 'cloudapp.net', 'trafficmanager.net'],
            'GitHub Pages':   ['github.io'],
            'Heroku':         ['herokuapp.com', 'herokussl.com'],
            'Vercel':         ['vercel.app', 'now.sh'],
            'Netlify':        ['netlify.app', 'netlify.com'],
            'Shopify':        ['myshopify.com'],
            'Fastly':         ['fastly.net'],
            'Pantheon':       ['pantheonsite.io'],
            'Ghost':          ['ghost.io'],
            'Bitbucket':      ['bitbucket.io'],
            'Surge':          ['surge.sh'],
            'Tumblr':         ['tumblr.com'],
            'Unbounce':       ['unbouncepages.com'],
        }

        subdomains = self.certificate_transparency()
        findings = []

        def _check(sub):
            """Fetch the subdomain ONCE, then check every fingerprint
            against the single response. Previously this function made
            15 HTTP requests per subdomain and returned None after the
            first service iteration — both bugs are fixed here."""
            try:
                r = self.session.get(f'http://{sub}', timeout=5, allow_redirects=True)
                body_lower = r.text.lower()
            except Exception:
                # If HTTP failed we can still try DNS-only takeover detection
                r = None
                body_lower = ''

            # 1. Fingerprint-based detection — most reliable.
            if r is not None:
                for service, indicators in takeover_fingerprints.items():
                    for ind in indicators:
                        if ind.lower() in body_lower:
                            return {
                                'type': 'Subdomain Takeover',
                                'subdomain': sub,
                                'service': service,
                                'severity': 'Critical',
                                'verified': True,
                                'url': f'http://{sub}',
                                'evidence': (f'{service} takeover fingerprint matched: '
                                             f'"{ind}" detected in HTTP {r.status_code} body'),
                                'remediation': [
                                    'Remove the dangling DNS CNAME record',
                                    'Claim the external service resource so it cannot be hijacked',
                                    'Add regular health checks for external dependencies',
                                ],
                            }

            # 2. CNAME-pointing-to-known-service + 404/NXDOMAIN = high-signal
            #    even when the body doesn't match a fingerprint.
            try:
                answers = dns.resolver.resolve(sub, 'CNAME')
            except Exception:
                answers = []
            for ans in answers:
                cname = str(ans.target).rstrip('.').lower()
                for service, suffixes in service_cname_suffixes.items():
                    if any(s in cname for s in suffixes):
                        if r is None or r.status_code in (404, 410):
                            return {
                                'type': 'Subdomain Takeover (Dangling CNAME)',
                                'subdomain': sub,
                                'service': service,
                                'severity': 'High',
                                'verified': True,
                                'url': f'http://{sub}',
                                'evidence': (f'CNAME -> {cname} ({service}) '
                                             f'and HTTP {(r.status_code if r else "no response")} — '
                                             'service appears unclaimed.'),
                                'remediation': [
                                    'Reclaim the external resource immediately or remove the CNAME',
                                    'If the CNAME is intentional, ensure the upstream resource is owned by you',
                                ],
                            }
                        # CNAME points at a service but HTTP is healthy — still
                        # worth recording at Low severity so a future drift gets
                        # picked up.
                        return {
                            'type': 'Subdomain Takeover (Potential Dangling CNAME)',
                            'subdomain': sub,
                            'service': service,
                            'severity': 'Low',
                            'verified': False,
                            'url': f'http://{sub}',
                            'evidence': f'CNAME -> {cname} ({service}); response healthy ({r.status_code}). Monitor for drift.',
                            'remediation': [
                                'Document ownership of the external resource',
                                'Add monitoring to alert on takeover-fingerprint responses',
                            ],
                        }
            return None

        with safe_tpe(max_workers=10) as ex:
            futs = [ex.submit(_check, s) for s in subdomains]
            for f in as_completed(futs):
                try:
                    r = f.result(timeout=8)
                    if r:
                        findings.append(r)
                except:
                    pass
        return findings

    def full_advanced_recon(self) -> dict:
        results = {'ct': [], 'wayback': [], 'dorks': [], 'whois': {}, 'asn': {}, 'buckets': [], 'takeovers': []}
        ex = ThreadPoolExecutor(max_workers=7)
        futs = {
            ex.submit(self.certificate_transparency): 'ct',
            ex.submit(self.wayback_machine): 'wayback',
            ex.submit(self.google_dorks): 'dorks',
            ex.submit(self.whois_lookup): 'whois',
            ex.submit(self.asn_discovery): 'asn',
            ex.submit(self.cloud_buckets): 'buckets',
            ex.submit(self.subdomain_takeover_check): 'takeovers',
        }
        try:
            for f in as_completed(futs, timeout=30):
                key = futs[f]
                try:
                    results[key] = f.result(timeout=8)
                except:
                    pass
        except TimeoutError:
            for f in futs:
                f.cancel()
        finally:
            ex.shutdown(wait=False)
        return results
