import re
import json
import socket
import logging
import sys
from urllib.parse import urlparse, urljoin
from datetime import datetime
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor


def validate_url(url):
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError(f"Invalid URL: {url}")
    return url.rstrip('/')


def extract_forms(soup, base_url):
    forms = []
    for form in soup.find_all('form'):
        action = form.get('action', '')
        method = form.get('method', 'get').upper()
        inputs = []
        for inp in form.find_all(['input', 'textarea', 'select']):
            inp_type = inp.get('type', 'text')
            inp_name = inp.get('name', '')
            if inp_name:
                inputs.append({'name': inp_name, 'type': inp_type})
        form_url = urljoin(base_url, action) if action else base_url
        forms.append({'url': form_url, 'method': method, 'inputs': inputs})
    return forms


def extract_js_endpoints(soup, base_url):
    endpoints = set()
    scripts = soup.find_all('script', src=True)
    for script in scripts:
        src = script['src']
        full_url = urljoin(base_url, src)
        endpoints.add(full_url)
    for link in soup.find_all('link', href=True):
        href = link['href']
        if any(ext in href for ext in ['.js', '.json', '.xml', '.php', '.asp', '.aspx', '.jsp']):
            full_url = urljoin(base_url, href)
            endpoints.add(full_url)
    return list(endpoints)


def extract_comments(soup):
    comments = []
    for comment in soup.find_all(string=lambda text: isinstance(text, str)):
        stripped = comment.strip()
        if '<!--' in stripped:
            comments.append(stripped)
    return comments


def get_ip_address(domain):
    try:
        return socket.gethostbyname(domain)
    except:
        return None


def is_internal_ip(ip):
    if not ip:
        return False
    patterns = [
        r'^127\.',
        r'^10\.',
        r'^172\.(1[6-9]|2[0-9]|3[0-1])\.',
        r'^192\.168\.',
        r'^::1$',
        r'^fc',
        r'^fd',
    ]
    return any(re.match(p, ip) for p in patterns)


def chunk_text(text, max_chars=3000):
    if len(text) <= max_chars:
        return [text]
    chunks = []
    current = ""
    for line in text.split('\n'):
        if len(current) + len(line) + 1 > max_chars:
            chunks.append(current)
            current = line
        else:
            current += '\n' + line if current else line
    if current:
        chunks.append(current)
    return chunks


def sanitize_filename(name):
    return re.sub(r'[^\w\-_.]', '_', name)


def html_escape(text):
    if not text:
        return ''
    return (str(text).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;').replace("'", '&#39;'))


class VulnSeverity:
    CRITICAL = 'Critical'
    HIGH = 'High'
    MEDIUM = 'Medium'
    LOW = 'Low'
    INFO = 'Info'

    @staticmethod
    def color(severity):
        colors = {
            VulnSeverity.CRITICAL: 'red',
            VulnSeverity.HIGH: 'orange',
            VulnSeverity.MEDIUM: 'yellow',
            VulnSeverity.LOW: 'blue',
            VulnSeverity.INFO: 'white',
        }
        return colors.get(severity, 'white')


@contextmanager
def safe_tpe(max_workers=10):
    executor = ThreadPoolExecutor(max_workers=max_workers)
    try:
        yield executor
    finally:
        executor.shutdown(wait=False)


class StructuredLogger:
    def __init__(self, name='cehpoint', level=logging.INFO):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(level)
        if not self.logger.handlers:
            handler = logging.StreamHandler(sys.stdout)
            handler.setFormatter(logging.Formatter('%(message)s'))
            self.logger.addHandler(handler)

    def _log(self, level, event, **kwargs):
        record = {'event': event, 'level': level, 'module': kwargs.pop('module', 'unknown')}
        if kwargs:
            record['data'] = {k: str(v)[:200] for k, v in kwargs.items()}
        self.logger.log(getattr(logging, level.upper(), logging.INFO), json.dumps(record))

    def info(self, event, **kwargs): self._log('info', event, **kwargs)
    def warn(self, event, **kwargs): self._log('warning', event, **kwargs)
    def error(self, event, **kwargs): self._log('error', event, **kwargs)
    def debug(self, event, **kwargs): self._log('debug', event, **kwargs)
