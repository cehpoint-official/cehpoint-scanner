import pytest, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

@pytest.fixture
def sample_findings():
    return [
        {'type': 'SQL Injection', 'severity': 'Critical', 'url': 'https://example.com/page?id=1',
         'description': 'SQL injection detected via error-based technique',
         'evidence': "You have an error in your SQL syntax", 'methodology_tags': ['OWASP Top 10']},
        {'type': 'XSS', 'severity': 'High', 'url': 'https://example.com/search?q=test',
         'description': 'Reflected XSS detected', 'evidence': '<script>alert(1)</script>',
         'methodology_tags': ['OWASP Top 10', 'OWASP WSTG']},
        {'type': 'Weak TLS', 'severity': 'Medium', 'url': 'https://example.com',
         'description': 'TLS 1.0 supported', 'evidence': 'TLSv1.0 handshake succeeded',
         'methodology_tags': ['NIST SP 800-115']},
    ]

@pytest.fixture
def sample_target():
    return 'https://example.com'

@pytest.fixture
def mock_response():
    class MockResponse:
        def __init__(self, status_code=200, text='', headers=None, content=b''):
            self.status_code = status_code
            self.text = text
            self.headers = headers or {}
            self.content = content
        def json(self):
            return json.loads(self.text)
        def raise_for_status(self):
            if self.status_code >= 400:
                raise Exception(f'HTTP {self.status_code}')
    return MockResponse
