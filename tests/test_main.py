import pytest, sys, os, argparse
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cli.parser import build_parser

class TestParser:
    def setup_method(self):
        self.parser = build_parser()
    
    def test_url_positional(self):
        args = self.parser.parse_args(['https://example.com'])
        assert args.url == 'https://example.com'
    
    def test_deep_default_on(self):
        args = self.parser.parse_args(['https://example.com'])
        assert args.deep == True
    
    def test_no_deep(self):
        args = self.parser.parse_args(['https://example.com', '--no-deep'])
        assert args.deep == False
    
    def test_source(self):
        args = self.parser.parse_args(['--source', './src'])
        assert args.source == './src'
    
    def test_methodology(self):
        args = self.parser.parse_args(['https://example.com', '-m', 'owasp'])
        assert args.methodology == 'owasp'
    
    def test_output_dir(self):
        args = self.parser.parse_args(['https://example.com', '-o', './reports'])
        assert args.output == './reports'
    
    def test_cookie(self):
        args = self.parser.parse_args(['https://example.com', '--cookie', 'session=abc123'])
        assert args.cookie == 'session=abc123'
    
    def test_sarif(self):
        args = self.parser.parse_args(['https://example.com', '--sarif'])
        assert args.sarif == True
    
    def test_pdf(self):
        args = self.parser.parse_args(['https://example.com', '--pdf'])
        assert args.pdf == True
