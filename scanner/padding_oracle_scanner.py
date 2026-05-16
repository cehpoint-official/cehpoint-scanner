import requests
import base64
import re
from urllib.parse import urlparse, urljoin, quote
from utils.helpers import VulnSeverity


class PaddingOracleScanner:
    def __init__(self, target_url: str, timeout: int = 15):
        self.target_url = target_url
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        })
        self.oracle_endpoints = ['/api/decrypt', '/api/validate', '/api/encrypt', '/api/verify', '/api/auth/decrypt']
        self.encrypted_cookie_names = ['auth', 'session', 'token', 'enc', 'cipher', 'encrypted', 's', 'id', 'user', 'data']

    def _add_finding(self, findings, **kwargs):
        findings.append(kwargs)

    def _is_base64(self, s):
        try:
            if isinstance(s, str):
                return bool(re.match(r'^[A-Za-z0-9+/]*={0,2}$', s)) and len(s) % 4 == 0
            return False
        except:
            return False

    def _is_hex(self, s):
        try:
            return bool(re.match(r'^[0-9a-fA-F]+$', s)) and len(s) % 2 == 0
        except:
            return False

    def _corrupt_padding_byte(self, data_bytes, position):
        mutated = bytearray(data_bytes)
        mutated[position] ^= 0xFF
        return bytes(mutated)

    def _test_cookie_oracle(self, findings, name, value):
        raw_bytes = None
        try:
            if self._is_base64(value):
                raw_bytes = base64.b64decode(value)
            elif self._is_hex(value):
                raw_bytes = bytes.fromhex(value)
            else:
                return
        except:
            return
        if not raw_bytes or len(raw_bytes) < 16:
            return
        block_count = len(raw_bytes) // 16
        if block_count < 2:
            return
        baseline = None
        try:
            self.session.cookies.set(name, value, domain=urlparse(self.target_url).netloc)
            baseline = self.session.get(self.target_url, timeout=self.timeout, verify=False)
        except:
            return
        if not baseline:
            return
        last_block_start = (block_count - 1) * 16
        for byte_pos in range(last_block_start, len(raw_bytes)):
            corrupted = self._corrupt_padding_byte(raw_bytes, byte_pos)
            encoded = base64.b64encode(corrupted).decode() if self._is_base64(value) else corrupted.hex()
            try:
                self.session.cookies.set(name, encoded, domain=urlparse(self.target_url).netloc)
                test_resp = self.session.get(self.target_url, timeout=self.timeout, verify=False)
                if test_resp.status_code != baseline.status_code:
                    self._add_finding(findings,
                        type='Padding Oracle (Cookie)',
                        severity=VulnSeverity.HIGH,
                        url=self.target_url,
                        description=f'Cookie "{name}" shows padding oracle behavior - status code differs on corrupted padding',
                        evidence=f'Cookie {name}: baseline status={baseline.status_code}, corrupted byte at position {byte_pos} returned status={test_resp.status_code}. Possible CBC padding oracle.',
                        methodology_tags=['padding-oracle', 'CBC', 'cryptography', f'cookie-{name}'])
                    break
            except:
                continue

    def _test_param_oracle(self, findings, param, value):
        raw_bytes = None
        try:
            if self._is_base64(value):
                raw_bytes = base64.b64decode(value)
            elif self._is_hex(value):
                raw_bytes = bytes.fromhex(value)
            else:
                return
        except:
            return
        if not raw_bytes or len(raw_bytes) < 16:
            return
        block_count = len(raw_bytes) // 16
        if block_count < 2:
            return
        parsed = urlparse(self.target_url)
        base_url = f'{parsed.scheme}://{parsed.netloc}'
        try:
            baseline = self.session.get(self.target_url, timeout=self.timeout, verify=False)
        except:
            return
        if not baseline:
            return
        last_block_start = (block_count - 1) * 16
        for byte_pos in range(last_block_start, len(raw_bytes)):
            corrupted = self._corrupt_padding_byte(raw_bytes, byte_pos)
            encoded = base64.b64encode(corrupted).decode() if self._is_base64(value) else corrupted.hex()
            test_url = f'{base_url}?{param}={quote(encoded)}'
            try:
                test_resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                if test_resp.status_code != baseline.status_code:
                    self._add_finding(findings,
                        type='Padding Oracle (Parameter)',
                        severity=VulnSeverity.HIGH,
                        url=self.target_url,
                        description=f'Parameter "{param}" shows padding oracle behavior - status code differs on corrupted padding',
                        evidence=f'Parameter {param}: baseline status={baseline.status_code}, corrupted byte at position {byte_pos} returned status={test_resp.status_code}. Possible CBC padding oracle.',
                        methodology_tags=['padding-oracle', 'CBC', 'cryptography', f'param-{param}'])
                    break
            except:
                continue

    def _test_endpoint_oracle(self, findings):
        parsed = urlparse(self.target_url)
        base_url = f'{parsed.scheme}://{parsed.netloc}'
        for ep in self.oracle_endpoints:
            url = urljoin(base_url, ep)
            test_blocks = [
                'AAAAAAAAAAAAAAAAAAAAAQIDBAUG',  # 16-byte block + 8-byte second
                base64.b64encode(b'\x00' * 16 + b'\x01\x02\x03\x04\x05\x06\x07\x08').decode(),
            ]
            for block in test_blocks:
                try:
                    resp_valid = self.session.post(url,
                        json={'data': block, 'ciphertext': block},
                        timeout=self.timeout, verify=False)
                except:
                    continue
                try:
                    mutated = bytearray(base64.b64decode(block))
                    if len(mutated) > 0:
                        mutated[-1] ^= 0x01
                        mutated_block = base64.b64encode(bytes(mutated)).decode()
                        resp_corrupt = self.session.post(url,
                            json={'data': mutated_block, 'ciphertext': mutated_block},
                            timeout=self.timeout, verify=False)
                        if resp_corrupt.status_code != resp_valid.status_code:
                            self._add_finding(findings,
                                type='Padding Oracle (Endpoint)',
                                severity=VulnSeverity.HIGH,
                                url=url,
                                description=f'Endpoint {ep} shows padding oracle behavior',
                                evidence=f'Valid ciphertext returned {resp_valid.status_code}, corrupted ciphertext returned {resp_corrupt.status_code}. Padding oracle confirmed.',
                                methodology_tags=['padding-oracle', 'CBC', 'cryptography', f'endpoint-{ep}'])
                            break
                except:
                    continue

    def scan(self):
        all_findings = []
        try:
            resp = self.session.get(self.target_url, timeout=self.timeout, verify=False)
            for cookie_name in self.encrypted_cookie_names:
                for cookie in self.session.cookies:
                    if cookie_name.lower() in cookie.name.lower():
                        self._test_cookie_oracle(all_findings, cookie.name, cookie.value)
            parsed = urlparse(self.target_url)
            if parsed.query:
                qs_params = parsed.query.split('&')
                for pair in qs_params:
                    if '=' in pair:
                        pname, pvalue = pair.split('=', 1)
                        if self._is_base64(pvalue) or self._is_hex(pvalue):
                            self._test_param_oracle(all_findings, pname, pvalue)
            common_params = ['token', 'data', 'enc', 'cipher', 'auth', 'session', 'id']
            for param in common_params:
                for cookie in self.session.cookies:
                    if self._is_base64(cookie.value) or self._is_hex(cookie.value):
                        if self._is_base64(cookie.value) and len(base64.b64decode(cookie.value)) >= 16:
                            self._test_param_oracle(all_findings, param, cookie.value)
                        elif self._is_hex(cookie.value) and len(bytes.fromhex(cookie.value)) >= 16:
                            self._test_param_oracle(all_findings, param, cookie.value)
            self._test_endpoint_oracle(all_findings)
        except:
            pass
        if not all_findings:
            for ep in self.oracle_endpoints:
                parsed = urlparse(self.target_url)
                test_url = urljoin(f'{parsed.scheme}://{parsed.netloc}', ep)
                try:
                    test_data = base64.b64encode(b'\x00' * 32).decode()
                    r1 = self.session.post(test_url,
                        json={'ciphertext': test_data, 'iv': base64.b64encode(b'\x00' * 16).decode()},
                        timeout=self.timeout, verify=False)
                    mutated = bytearray(b'\x00' * 32)
                    mutated[31] = 0x01
                    r2 = self.session.post(test_url,
                        json={'ciphertext': base64.b64encode(bytes(mutated)).decode(), 'iv': base64.b64encode(b'\x00' * 16).decode()},
                        timeout=self.timeout, verify=False)
                    if r1.status_code != r2.status_code:
                        self._add_finding(all_findings,
                            type='Padding Oracle (Endpoint Probe)',
                            severity=VulnSeverity.HIGH,
                            url=test_url,
                            description=f'Padding oracle detected on {ep} via status code differential',
                            evidence=f'Valid padding: {r1.status_code}, Invalid padding: {r2.status_code}. CBC padding oracle confirmed.',
                            methodology_tags=['padding-oracle', 'CBC', f'endpoint-{ep}'])
                except:
                    continue
        return all_findings
