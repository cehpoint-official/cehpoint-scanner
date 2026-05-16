import requests, json, re, time, base64
from urllib.parse import urljoin, urlparse, quote
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils.helpers import safe_tpe
from typing import Optional


class APIScanner:
    def __init__(self, target_url: str, timeout: int = 15):
        self.target_url = target_url
        self.parsed = urlparse(target_url)
        self.domain = self.parsed.netloc
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'application/json, text/plain, */*',
        })

    def scan_rest_api(self, base_path: str = '/api') -> list:
        findings = []

        api_endpoints = [
            f'{base_path}', f'{base_path}/v1', f'{base_path}/v2', f'{base_path}/v3',
            f'{base_path}/users', f'{base_path}/admin', f'{base_path}/auth',
            f'{base_path}/login', f'{base_path}/token', f'{base_path}/refresh',
            f'{base_path}/health', f'{base_path}/status', f'{base_path}/metrics',
            f'{base_path}/config', f'{base_path}/settings', f'{base_path}/info',
            f'{base_path}/docs', f'{base_path}/swagger.json', f'{base_path}/openapi.json',
            f'{base_path}/graphql', f'{base_path}/search', f'{base_path}/upload',
            f'{base_path}/download', f'{base_path}/files', f'{base_path}/images',
        ]

        def check_endpoint(path):
            ep_findings = []
            url = urljoin(self.target_url, path)

            for method in ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']:
                try:
                    resp = self.session.request(method, url, timeout=self.timeout, verify=False)
                    if resp.status_code not in [404, 405, 501]:
                        ct = resp.headers.get('Content-Type', '')
                        data = {}
                        try:
                            data = resp.json()
                        except:
                            pass

                        if resp.status_code == 200:
                            ep_findings.append({
                                'type': 'REST API Endpoint Discovery',
                                'method': method,
                                'path': path,
                                'url': url,
                                'status': resp.status_code,
                                'auth_required': resp.status_code == 401,
                                'returns_json': bool(data),
                            })
                        elif resp.status_code in [401, 403]:
                            ep_findings.append({
                                'type': 'REST API Authentication Required',
                                'method': method,
                                'path': path,
                                'url': url,
                                'status': resp.status_code,
                                'auth_required': True,
                            })
                        elif resp.status_code == 500:
                            ep_findings.append({
                                'type': 'API Internal Server Error',
                                'method': method,
                                'path': path,
                                'url': url,
                                'status': resp.status_code,
                                'evidence': resp.text[:200],
                            })

                        break
                except:
                    continue
            return ep_findings

        with safe_tpe(max_workers=10) as executor:
            futures = {executor.submit(check_endpoint, p): p for p in api_endpoints}
            for future in as_completed(futures):
                for result in future.result():
                    findings.append(result)

        return findings

    def scan_graphql(self) -> list:
        findings = []
        graphql_paths = ['/graphql', '/api/graphql', '/graphiql', '/gql', '/query', '/api']

        introspection_query = {
            'query': '''
                query {
                    __schema {
                        types { name kind description
                            fields { name type { name kind } }
                        }
                    }
                }
            '''
        }

        for path in graphql_paths:
            try:
                url = urljoin(self.target_url, path)
                resp = self.session.post(url, json=introspection_query, timeout=self.timeout, verify=False)
                if resp.status_code == 200 and '__schema' in resp.text:
                    data = resp.json()
                    types = data.get('data', {}).get('__schema', {}).get('types', [])
                    sensitive_types = ['User', 'Admin', 'Password', 'Secret', 'Token', 'Credential',
                                       'Payment', 'CreditCard', 'SSN', 'Email', 'Phone']

                    exposed = [t['name'] for t in types if t.get('name') in sensitive_types]

                    findings.append({
                        'type': 'GraphQL Introspection Enabled',
                        'path': path,
                        'url': url,
                        'types_exposed': len(types),
                        'sensitive_types': exposed,
                        'evidence': f'GraphQL schema exposed with {len(types)} types',
                        'confidence': 'high',
                    })

                    try:
                        mutation_check = {
                            'query': '''
                                mutation { __typename }
                            '''
                        }
                        r = self.session.post(url, json=mutation_check, timeout=self.timeout, verify=False)
                        if r.status_code == 200:
                            findings.append({
                                'type': 'GraphQL Mutations Enabled',
                                'path': path,
                                'url': url,
                                'evidence': 'Mutations are accepted by the endpoint',
                            })
                    except:
                        pass

                resp2 = self.session.get(url, timeout=self.timeout, verify=False)
                if 'graphiql' in resp2.text.lower() or 'graphql' in resp2.text.lower():
                    if not any(f['type'] == 'GraphQL IDE Accessible' for f in findings):
                        findings.append({
                            'type': 'GraphQL IDE Accessible',
                            'path': path,
                            'url': url,
                            'evidence': 'GraphiQL or similar IDE is accessible via browser',
                        })

            except:
                continue
            break

        return findings

    def test_authorization_bypass(self, findings: list) -> list:
        bypass_findings = []
        auth_bypass_headers = [
            {'X-Forwarded-For': '127.0.0.1'},
            {'X-Forwarded-Host': 'localhost'},
            {'X-Real-IP': '127.0.0.1'},
            {'X-Originating-IP': '127.0.0.1'},
            {'X-Remote-IP': '127.0.0.1'},
            {'X-Remote-Addr': '127.0.0.1'},
            {'X-Client-IP': '127.0.0.1'},
            {'X-ProxyUser-Ip': '127.0.0.1'},
            {'X-Admin': 'true'},
            {'X-Is-Admin': 'true'},
            {'X-Role': 'admin'},
            {'X-User-Role': 'admin'},
            {'X-User': 'admin'},
            {'X-Auth-Type': 'Disabled'},
            {'X-Debug': 'true'},
        ]

        for f in findings:
            url = f.get('url', '')
            if not url or f.get('status') not in [401, 403]:
                continue

            for headers in auth_bypass_headers:
                try:
                    method = f.get('method', 'GET')
                    resp = self.session.request(method, url, headers={**self.session.headers, **headers},
                                                timeout=self.timeout, verify=False)
                    if resp.status_code in [200, 204]:
                        bypass_findings.append({
                            'type': 'API Auth Bypass via Header Injection',
                            'url': url,
                            'method': method,
                            'evidence': f'Bypassed with header: {list(headers.keys())[0]}={list(headers.values())[0]}',
                            'confidence': 'high',
                        })
                        break
                except:
                    continue

        return bypass_findings

    def test_rate_limiting(self, base_path: str = '/api') -> list:
        findings = []

        try:
            url = urljoin(self.target_url, f'{base_path}/login')
            start = time.time()
            responses = []
            for i in range(20):
                try:
                    resp = self.session.post(url, json={'username': f'test{i}', 'password': 'wrong'},
                                            timeout=5, verify=False)
                    responses.append(resp.status_code)
                except:
                    responses.append(0)

            elapsed = time.time() - start
            if 429 not in responses:
                findings.append({
                    'type': 'Missing API Rate Limiting',
                    'url': url,
                    'evidence': f'20 requests in {elapsed:.1f}s without rate limiting (no 429 response)',
                    'confidence': 'high',
                })
            else:
                rate_limit_count = responses.count(429)
                findings.append({
                    'type': 'API Rate Limiting Detected',
                    'url': url,
                    'evidence': f'Rate limit triggered after {20 - rate_limit_count} requests',
                    'confidence': 'info',
                })

        except:
            pass

        return findings

    def test_json_injection(self, base_path: str = '/api') -> list:
        findings = []
        json_payloads = [
            ('Mass Assignment', '{"admin": true, "role": "admin", "is_admin": true}'),
            ('NoSQL Injection', '{"$ne": null, "$gt": ""}'),
            ('Prototype Pollution', '{"__proto__": {"admin": true}}'),
            ('Content Type Confusion', 'application/xml'),
            ('Duplicate Keys', '{"user": "admin", "user": "attacker"}'),
        ]

        try:
            url = urljoin(self.target_url, f'{base_path}/users')
            for name, payload in json_payloads[:2]:
                try:
                    resp = self.session.post(url, data=payload,
                                            headers={'Content-Type': 'application/json'},
                                            timeout=self.timeout, verify=False)
                    if resp.status_code == 200 or resp.status_code == 201:
                        findings.append({
                            'type': f'API JSON Injection ({name})',
                            'url': url,
                            'payload': payload[:80],
                            'evidence': f'Status: {resp.status_code}',
                            'confidence': 'medium',
                        })
                except:
                    continue
        except:
            pass

        return findings

    def full_api_scan(self) -> dict:
        rest_findings = self.scan_rest_api()
        graphql_findings = self.scan_graphql()
        auth_bypass = self.test_authorization_bypass(rest_findings)
        rate_limiting = self.test_rate_limiting()

        return {
            'rest_api': rest_findings,
            'graphql': graphql_findings,
            'auth_bypass': auth_bypass,
            'rate_limiting': rate_limiting,
        }
