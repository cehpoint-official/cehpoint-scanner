BRAND = {
    'company': 'Cehpoint',
    'author': 'Jit Banerjee',
    'github': 'colourfulhacker',
    'tool': 'Cehpoint Enterprise Security Scanner',
    'version': '5.3.1',
    'tagline': 'Enterprise-Grade Autonomous Penetration Testing Platform',
    'subtag': 'OWASP Top 10 | ASVS | WSTG | NIST SP 800-115 | PTES | OSSTMM | PCI DSS | GDPR | HIPAA | SOC2',
    'email': 'jit@cehpoint.co.in',
    'website': 'https://cehpoint.co.in',
    'repo': 'https://github.com/colourfulhacker/cehpoint-scanner',
}

BANNER = f"""[bold bright_cyan]                      C E H P O I N T[/]
[dim]   ================================================[/]
[white]              Enterprise Security Scanner[/]
[cyan]           Autonomous Penetration Testing Platform[/]
[dim]                         v{BRAND['version']}[/]

[bold green]+[/] [white]OWASP Top 10[/]  [bold green]+[/] [white]API Security[/]  [bold green]+[/] [white]Network[/]
[bold green]+[/] [white]SAST[/]  [bold green]+[/] [white]Auth Audit[/]  [bold green]+[/] [white]AI Analysis[/]  [bold green]+[/] [white]35+ Types[/]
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
