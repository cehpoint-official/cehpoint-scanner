BRAND = {
    'company': 'Cehpoint',
    'author': 'Jit Banerjee',
    'github': 'colourfulhacker',
    'tool': 'Cehpoint Enterprise Security Scanner',
    'version': '5.0',
    'tagline': 'Enterprise-Grade Autonomous Penetration Testing Platform',
    'subtag': 'OWASP Top 10 | ASVS | WSTG | NIST SP 800-115 | PTES | OSSTMM | PCI DSS | GDPR | HIPAA | SOC2',
    'email': 'jit@cehpoint.co.in',
    'website': 'https://cehpoint.co.in',
    'repo': 'https://github.com/colourfulhacker/cehpoint-scanner',
}

HEADER_LOGO = r"""
  8888888888888888888888888888888888888888888888888888888888888
  88.                      88.                        .88
  88  ,adPPYba, 88     88 88  88,dPYba,,adPYba,    . 88
  88  I8[    "" 88     88 88  88P'   '88'    '8a    8888
  88   `"Y8ba,  88     88 88  88      88      88     88
  88  aa    ]8I 88     88 88  88      88      88     88
  88  `"YbbdP"' 88888888 88  88      88      88    .8888.
  88                                                    88
  8888888888888888888888888888888888888888888888888888888888888
"""

BANNER = f"""
{HEADER_LOGO}
  [bold bright_cyan]{BRAND['tool']} v{BRAND['version']}[/]
  [dim]by {BRAND['author']} - {BRAND['company']}[/]
  [italic]{BRAND['tagline']}[/]

  [dim]{BRAND['subtag']}[/]
"""

COLORS = {
    'critical': 'bold red',
    'high': 'bold orange1',
    'medium': 'yellow',
    'low': 'blue',
    'info': 'bright_black',
    'accent': 'bright_cyan',
    'secondary': 'dim white',
    'success': 'bold green',
    'warning': 'bold yellow',
}

PHASE_ICONS = {
    'reconnaissance': '[*]',
    'crawling': '[~]',
    'network_scan': '[+]',
    'web_scan': '[!]',
    'api_scan': '[%]',
    'auth_scan': '[#]',
    'injection': '[>]',
    'ai_analysis': '[&]',
    'fuzzing': '[?]',
    'advanced_recon': '[@]',
    'exploit_validation': '[V]',
    'reporting': '[R]',
}

PHASE_DESCRIPTIONS = {
    'reconnaissance': 'Reconnaissance & OSINT',
    'crawling': 'Web Crawling & Asset Discovery',
    'network_scan': 'Network & Infrastructure Scan',
    'web_scan': 'Web Vulnerability Assessment',
    'api_scan': 'API Security Testing',
    'auth_scan': 'Authentication & Authorization Audit',
    'injection': 'Advanced Injection Testing',
    'ai_analysis': 'AI-Powered Analysis',
    'fuzzing': 'Fuzzing & Parameter Discovery',
    'advanced_recon': 'Advanced Reconnaissance (crt.sh, Dorking, Buckets)',
    'exploit_validation': 'Active Exploit Validation',
    'reporting': 'Report Generation',
}

SEVERITY_SYMBOLS = {
    'Critical': '!!!',
    'High': '!! ',
    'Medium': '!  ',
    'Low': '-  ',
    'Info': 'i  ',
}
