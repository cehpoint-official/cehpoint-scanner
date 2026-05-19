import os, sys, json, argparse

from core.branding import BRAND


def build_parser():
    parser = argparse.ArgumentParser(
        description=f'{BRAND["tool"]} v{BRAND["version"]} - {BRAND["tagline"]}',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
═══════════════════════════════════════════════════════════════
  {BRAND['tool']} v{BRAND['version']}  —  by {BRAND['author']} / {BRAND['github']}
  {BRAND['tagline']}
═══════════════════════════════════════════════════════════════

QUICK EXAMPLES:
  python main.py https://target.com                        Full scan
  python main.py https://target.com --no-deep              Skip advanced recon
  python main.py https://target.com --no-validate          Skip validation
  python main.py https://target.com --no-headless          Skip JS rendering
  python main.py https://target.com --cookie "session=id"  Authenticated
  python main.py https://target.com -m owasp               OWASP only
  python main.py --source ./project                        SAST audit
  python main.py https://target.com --source ./project --combined
  python main.py https://target.com --proxy http://127.0.0.1:8080
  python main.py https://target.com --pdf
  python main.py --interactive
  python main.py --guide

FLAG CATEGORIES:
  [Scan Control]
    url              Target URL (positional)
    --deep           Advanced recon, fuzzing (default: on)
    --no-deep        Disable advanced recon & fuzzing
    --source, -s     Source code directory for SAST
    --combined       Web + source code audit together
    --methodology,-m Testing methodology: all/owasp/asvs/wstg/nist/ptes/osstmm

  [Auth & Session]
    --cookie         Session cookie
    --auth-header    Custom auth header
    --username       Form login username
    --password       Form login password

  [Active Validation]
    --validate       Active exploit validation (default: on)
    --no-validate    Disable validation
    --headless       Headless browser (default: on)
    --no-headless    Disable headless

  [AI & Analysis]
    --no-ai          Disable AI analysis
    --list-models    List available AI models

  [Output]
    --output, -o     Output directory (default: ./reports)
    --pdf            Generate PDF report
    --proxy          Proxy URL
    --sarif          Generate SARIF for CI/CD

  [Information]
    --guide, -g      User guide
    --interactive,-i Interactive menu
    --list-methodologies  List methodologies
    --version        Version

DEPENDENCIES:
  All dependencies auto-install on first run.
  Playwright + Chromium auto-installs on first headless use.

REPO:  {BRAND['repo']}
        """
    )
    parser.add_argument('url', nargs='?', help='Target URL for security audit')
    parser.add_argument('--source', '-s', help='Source code directory for SAST audit')
    parser.add_argument('--deep', action=argparse.BooleanOptionalAction, default=True,
                        help='Deep scan (use --no-deep to disable)')
    parser.add_argument('--no-ai', action='store_true', help='Disable AI-powered analysis')
    parser.add_argument('--proxy', help='Proxy URL (e.g. http://127.0.0.1:8080)')
    parser.add_argument('--output', '-o', help='Output directory for reports')
    parser.add_argument('--interactive', '-i', action='store_true', help='Interactive menu mode')
    parser.add_argument('--guide', '-g', action='store_true', help='Show user guide')
    parser.add_argument('--cookie', help='Session cookie (e.g. "session=abc123")')
    parser.add_argument('--auth-header', help='Custom auth header')
    parser.add_argument('--username', help='Username for form-based login')
    parser.add_argument('--password', help='Password for form-based login')
    parser.add_argument('--methodology', '-m', default='all',
                        choices=['all', 'owasp', 'asvs', 'wstg', 'nist', 'ptes', 'osstmm'],
                        help='Testing methodology to apply')
    parser.add_argument('--list-methodologies', action='store_true',
                        help='List supported testing methodologies')
    parser.add_argument('--list-models', action='store_true',
                        help='List available AI models')
    parser.add_argument('--sarif', action='store_true',
                        help='Generate SARIF output for CI/CD')
    parser.add_argument('--pdf', nargs='?', const=True, default=False,
                        help='Generate PDF report. Optionally pass a filename: --pdf report.pdf')
    parser.add_argument('--combined', action='store_true',
                        help='Web + source code audit together')
    parser.add_argument('--validate', action=argparse.BooleanOptionalAction, default=True,
                        help='Active exploit validation (use --no-validate to disable)')
    parser.add_argument('--headless', action=argparse.BooleanOptionalAction, default=True,
                        help='Headless browser (use --no-headless to disable)')
    parser.add_argument('--scope', action='append', default=[],
                        help='Restrict scanning to these hosts (repeat flag for multiple). '
                             'Default: only the target host.')
    parser.add_argument('--exclude', action='append', default=[],
                        help='Skip URLs matching this substring/regex (repeat flag for multiple)')
    parser.add_argument('--rate-limit', type=float, default=0.0,
                        help='Max requests per second per host (0 = no limit). '
                             'Use this for production scans to avoid DoS-ing clients.')
    parser.add_argument('--scan-id', help='Unique ID for this scan run (used in report filenames)')
    parser.add_argument('--wordlist', '-w',
                        help='Path to a custom wordlist for fuzzer / hidden-path discovery '
                             '(e.g. SecLists/Discovery/Web-Content/big.txt). Overrides the '
                             'built-in 500-entry list.')
    parser.add_argument('--oast-server',
                        help='OAST collaborator base URL (default: public oast.fun). '
                             'Used to confirm blind SSRF and blind RCE via out-of-band callbacks.')
    parser.add_argument('--screenshots', action='store_true',
                        help='Capture Playwright screenshots for the top findings (requires Chromium)')
    parser.add_argument('--version', action='version', version=f'v{BRAND["version"]}')
    return parser
