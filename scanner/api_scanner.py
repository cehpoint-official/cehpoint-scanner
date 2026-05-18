import requests, json, re, time, base64
from urllib.parse import urljoin, urlparse, quote
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils.helpers import safe_tpe, VulnSeverity
from typing import Optional
from scanner.infrastructure import build_hardened_session


class APIScanner:
    def __init__(self, target_url: str, timeout: int = 15):
        self.target_url = target_url
        self.parsed = urlparse(target_url)
        self.domain = self.parsed.netloc
        self.timeout = timeout
        self.session = build_hardened_session(timeout=timeout)
        # Keep JSON Accept header for API scanning
        self.session.headers['Accept'] = 'application/json, text/plain, */*'
        self.findings = []

    def _add_finding(self, vuln_type, severity, url, description, evidence='', methodology_tags=None, param=None):
        finding = {
            'type': vuln_type,
            'severity': severity,
            'url': url,
            'description': description,
            'evidence': evidence[:500] if evidence else '',
            'methodology': methodology_tags or ['OWASP Top 10'],
            'param': param or '',
        }
        if finding not in self.findings:
            self.findings.append(finding)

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

    def _check_bola_blvd(self):
        bola_tests = [
            '/api/users/2', '/api/users/3', '/api/orders/124',
        ]
        for path in bola_tests:
            try:
                url = urljoin(self.target_url, path)
                resp = self.session.get(url, timeout=self.timeout, verify=False)
                if resp.status_code == 200:
                    self._add_finding(
                        'BOLA - Broken Object Level Authorization',
                        VulnSeverity.CRITICAL, url,
                        f'Different user data accessible at {path} - IDOR vulnerability',
                        f'Status: {resp.status_code}, Body length: {len(resp.text)}',
                        ['OWASP Top 10', 'API Security']
                    )
            except:
                pass

        uuid_paths = [
            '/api/users/550e8400-e29b-41d4-a716-446655440001',
            '/api/orders/550e8400-e29b-41d4-a716-446655440002',
        ]
        for path in uuid_paths:
            try:
                base = path[:-1]
                for suffix in ['2', '3', 'a', 'b', 'f']:
                    mod_url = urljoin(self.target_url, base + suffix)
                    resp = self.session.get(mod_url, timeout=self.timeout, verify=False)
                    if resp.status_code == 200:
                        self._add_finding(
                            'BOLA - UUID IDOR',
                            VulnSeverity.CRITICAL, mod_url,
                            f'UUID-based resource accessible after character modification',
                            f'Status: {resp.status_code}',
                            ['OWASP Top 10', 'API Security']
                        )
                        break
            except:
                continue

        blvd_paths = ['/api/admin', '/api/admin/users', '/admin/api/users', '/api/v1/admin']
        for path in blvd_paths:
            try:
                url = urljoin(self.target_url, path)
                resp = self.session.get(url, timeout=self.timeout, verify=False)
                if resp.status_code == 200:
                    self._add_finding(
                        'BLVD - Broken Function Level Authorization',
                        VulnSeverity.CRITICAL, url,
                        f'Admin function accessible at {path} without elevated role',
                        f'Status: {resp.status_code}, Body length: {len(resp.text)}',
                        ['OWASP Top 10', 'API Security']
                    )
            except:
                continue

        method_tests = [
            ('GET', '/api/admin/users'),
            ('GET', '/api/users'),
            ('POST', '/api/users/create'),
        ]
        for method, path in method_tests:
            try:
                url = urljoin(self.target_url, path)
                resp = self.session.request(method, url, timeout=self.timeout, verify=False)
                if resp.status_code == 200:
                    self._add_finding(
                        'BLVD - HTTP Method Privilege Escalation',
                        VulnSeverity.CRITICAL, url,
                        f'{method} {path} returned 200 - possible privilege escalation via method',
                        f'Method: {method}, Status: {resp.status_code}',
                        ['OWASP Top 10', 'API Security']
                    )
            except:
                continue

    def _check_mass_assignment_api(self):
        mass_endpoints = ['/api/users', '/api/admin/users', '/api/profile', '/api/settings']
        mass_json = {
            'role': 'admin',
            'is_admin': True,
            'isActive': True,
            'permissions': '*',
            'isSuperuser': True,
            'admin': True,
        }
        mass_form = 'role=admin&is_admin=true&permissions=*'

        for path in mass_endpoints:
            for method in ['POST', 'PUT', 'PATCH']:
                try:
                    url = urljoin(self.target_url, path)
                    resp = self.session.request(method, url, json=mass_json,
                                                timeout=self.timeout, verify=False)
                    body = resp.text.lower()
                    if resp.status_code in [200, 201]:
                        injected_reflected = [k for k in mass_json if k.lower() in body]
                        if injected_reflected:
                            sev = VulnSeverity.CRITICAL if '"role":"admin"' in resp.text.lower() or '"is_admin":true' in resp.text.lower() else VulnSeverity.HIGH
                            self._add_finding(
                                'Mass Assignment API',
                                sev, url,
                                f'Extra fields reflected in {method} response at {path}: {injected_reflected}',
                                f'Method: {method}, Status: {resp.status_code}, Reflected: {injected_reflected}',
                                ['OWASP Top 10', 'API Security']
                            )
                except:
                    continue

                try:
                    url = urljoin(self.target_url, path)
                    resp = self.session.request(method, url, data=mass_form,
                                                headers={'Content-Type': 'application/x-www-form-urlencoded'},
                                                timeout=self.timeout, verify=False)
                    body = resp.text.lower()
                    if resp.status_code in [200, 201] and ('role' in body or 'is_admin' in body):
                        self._add_finding(
                            'Mass Assignment API (URL-Encoded)',
                            VulnSeverity.HIGH, url,
                            f'URL-encoded mass assignment payload reflected at {path}',
                            f'Method: {method}, Status: {resp.status_code}',
                            ['OWASP Top 10', 'API Security']
                        )
                except:
                    continue

    def _check_graphql_dos(self):
        graphql_paths = ['/graphql', '/api/graphql', '/gql', '/query', '/api']
        deep_query = {
            'query': 'query { user { posts { comments { user { posts { comments { user { posts { comments { id } } } } } } } } } }'
        }
        alias_abuse = {
            'query': 'query { ' + ' '.join([f'a{i}: __typename ' for i in range(50)]) + ' }'
        }
        introspection_recursion = {
            'query': 'query { __schema { types { fields { type { fields { type { name } } } } } } }'
        }

        for path in graphql_paths:
            for name, payload in [('Deep Query', deep_query), ('Alias Abuse', alias_abuse),
                                  ('Introspection Recursion', introspection_recursion)]:
                try:
                    url = urljoin(self.target_url, path)
                    resp = self.session.post(url, json=payload, timeout=self.timeout, verify=False)
                    if resp.status_code == 500 or resp.elapsed.total_seconds() > (self.timeout - 2):
                        self._add_finding(
                            f'GraphQL DoS ({name})',
                            VulnSeverity.HIGH, url,
                            f'GraphQL endpoint vulnerable to {name} - server returned {resp.status_code} or timed out',
                            f'Status: {resp.status_code}, Time: {resp.elapsed.total_seconds():.2f}s',
                            ['OWASP Top 10', 'API Security']
                        )
                except requests.exceptions.Timeout:
                    self._add_finding(
                        f'GraphQL DoS ({name})',
                        VulnSeverity.HIGH, urljoin(self.target_url, path),
                        f'GraphQL endpoint timed out on {name} - potential denial of service',
                        'Request timed out',
                        ['OWASP Top 10', 'API Security']
                    )
                except:
                    continue

    def _check_openapi_import(self):
        spec_paths = [
            '/openapi.json', '/api/docs', '/swagger.json', '/api/swagger.json',
            '/v2/api-docs', '/swagger/v1/swagger.json', '/api/v1/openapi.json',
        ]
        for path in spec_paths:
            try:
                url = urljoin(self.target_url, path)
                resp = self.session.get(url, timeout=self.timeout, verify=False)
                if resp.status_code == 200:
                    try:
                        spec = resp.json()
                        endpoints = []
                        if 'paths' in spec:
                            for ep, methods in spec['paths'].items():
                                for m in methods:
                                    endpoints.append(f'{m.upper()} {ep}')
                        sensitive_keywords = ['admin', 'internal', 'private', 'secret', 'config', 'debug']
                        has_sensitive = any(k in ' '.join(endpoints).lower() for k in sensitive_keywords)
                        sev = VulnSeverity.HIGH if has_sensitive else VulnSeverity.INFO
                        self._add_finding(
                            'OpenAPI Specification Exposed',
                            sev, url,
                            f'OpenAPI spec found at {path} with {len(endpoints)} endpoints' +
                            (' including sensitive/admin endpoints' if has_sensitive else ''),
                            f'Endpoints: {endpoints[:20]}',
                            ['OWASP Top 10', 'API Security']
                        )
                    except:
                        self._add_finding(
                            'OpenAPI Specification Exposed',
                            VulnSeverity.INFO, url,
                            f'Potential OpenAPI spec at {path}',
                            f'Status: {resp.status_code}',
                            ['OWASP Top 10', 'API Security']
                        )
            except:
                continue

    def _check_grpc_reflection(self):
        grpc_ports = [50051, 50052, 8080, 9090, 9000, 5005]
        grpc_host = self.parsed.hostname or 'localhost'
        for port in grpc_ports:
            try:
                url = f'http://{grpc_host}:{port}/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo'
                resp = self.session.post(url, json={"target": "", "list_services": "*"},
                                         timeout=5, verify=False)
                if resp.status_code in [200, 501, 405]:
                    self._add_finding(
                        'gRPC Reflection Enabled',
                        VulnSeverity.HIGH, url,
                        f'gRPC reflection accessible on port {port} - services can be enumerated',
                        f'Port: {port}, Status: {resp.status_code}',
                        ['API Security', 'gRPC Security']
                    )
            except:
                continue

    def full_api_scan(self) -> dict:
        rest_findings = self.scan_rest_api()
        graphql_findings = self.scan_graphql()
        auth_bypass = self.test_authorization_bypass(rest_findings)
        rate_limiting = self.test_rate_limiting()
        self._check_bola_blvd()
        self._check_mass_assignment_api()
        self._check_graphql_dos()
        self._check_openapi_import()
        self._check_grpc_reflection()

        return {
            'rest_api': rest_findings,
            'graphql': graphql_findings,
            'auth_bypass': auth_bypass,
            'rate_limiting': rate_limiting,
            'bola_blvd': [f for f in self.findings if 'BOLA' in f['type'] or 'BLVD' in f['type']],
            'mass_assignment': [f for f in self.findings if 'Mass Assignment' in f['type']],
            'graphql_dos': [f for f in self.findings if 'GraphQL DoS' in f['type']],
            'openapi_specs': [f for f in self.findings if 'OpenAPI' in f['type']],
            'grpc_reflection': [f for f in self.findings if 'gRPC' in f['type']],
            'all_findings': self.findings,
        }
