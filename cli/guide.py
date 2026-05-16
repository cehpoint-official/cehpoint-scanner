from cli import RICH_AVAIL, console, Table, Panel, Rule, box
from core.branding import BRAND, COLORS


def show_guide():
    if not RICH_AVAIL:
        print(f'{BRAND["tool"]} v{BRAND["version"]} - User Guide')
        print()
        print('Modes:')
        print('  1. Web Audit - Full scan (deep, validate, headless)')
        print('  2. Quick Scan - Lightweight scan')
        print('  3. Source Audit - SAST scan')
        print('  4. Combined - Web + source')
        print('  5. Interactive - Menu-driven')
        print()
        print('All features on by default:')
        print('  --no-deep / --no-validate / --no-headless to disable')
        print()
        print('Basic usage:')
        print('  python main.py https://target.com')
        print('  python main.py --source ./project')
        print('  python main.py --interactive')
        print()
        print('Dependencies auto-install.')
        print('For full help: python main.py -h')
        return

    console.print(Panel(
        f'[bold {COLORS["accent"]}]{BRAND["tool"]} v{BRAND["version"]} - User Guide[/]',
        border_style='bright_cyan', box=box.SQUARE
    ))
    console.print()

    sections = [
        ('Getting Started', [
            'Dependencies [green]auto-install[/]. No manual setup.',
            '[bold cyan]python main.py --interactive[/] for menu mode',
            '[bold cyan]python main.py https://target.com[/] for full audit',
            '[bold cyan]python main.py --source ./code[/] for SAST',
        ]),
        ('Scan Modes', [
            '[bold]Web Audit[/] — 12-phase pipeline. All features ON by default (--no-* to disable)',
            '[bold]Quick Scan[/] — Basic recon, headers, crawl, injection (no deep/validate/headless)',
            '[bold]Source Audit (--source)[/] — SAST: 10+ vuln patterns, 21+ secret patterns, SARIF',
            '[bold]Combined (--combined)[/] — Web + source in one run',
        ]),
        ('Active Validation (--validate / --headless, both ON by default)', [
            '[bold]--validate[/] — Confirms findings with safe payloads:',
            '  SQLi, XSS, CMDi, SSTI, LFI, SSRF, Open Redirect, CRLF, JWT decode, GraphQL',
            '[bold]--headless[/] — Playwright Chromium for JS render, DOM XSS, SPA crawl',
            '  [dim]Auto-installs Chromium on first use.[/]',
        ]),
        ('Key Features', [
            '13+ injection types: SQLi, XSS, CMDi, SSTI, LFI, SSRF, XXE, NoSQLi, LDAP, XPath, CRLF, Prototype Pollution, Race Condition, HTTP Smuggling, Open Redirect',
            'Blind XXE/SSRF via OAST (interact.sh callbacks)',
            'GraphQL introspection + schema dumping',
            'Cache poisoning (unkeyed headers: X-Forwarded-Host, X-Original-URL)',
            'DOM XSS detection via JS sink regex scanning',
            'WebSocket discovery + active fuzzing',
            'Dependency scanning with OSV.dev live API',
            'JWT none-alg + HS256 confusion testing',
            'Host header injection testing',
            'Adaptive rate limiting (exponential 429 backoff)',
            'AI analysis: OpenRouter (free tier available)',
            'PoC generation: exploit code, curl, reproduction steps',
            'CVSS 3.1 scoring with business impact + compliance mapping',
        ]),
        ('Reports', [
            'HTML — interactive, embedded Chart.js, sortable table, compliance matrix',
            'DOCX — professional with cover page, executive summary, remediation roadmap',
            'JSON + JSONL — raw findings for pipeline integration',
            'SARIF v2.1.0 — GitHub Advanced Security / DefectDojo',
            'CSV — spreadsheet-ready with CVSS, verification status',
            'PDF — A4-format via Playwright',
        ]),
        ('All CLI Flags', [
            '  [cyan]url[/]              Target URL (positional)',
            '  [cyan]--source, -s[/]     Source code directory',
            '  [cyan]--deep[/]           Deep scan (default: on)',
            '  [cyan]--no-deep[/]        Disable deep scan',
            '  [cyan]--validate[/]       Active validation (default: on)',
            '  [cyan]--no-validate[/]    Disable validation',
            '  [cyan]--headless[/]       Headless browser (default: on)',
            '  [cyan]--no-headless[/]    Disable headless',
            '  [cyan]--no-ai[/]          Disable AI analysis',
            '  [cyan]--output, -o[/]     Output directory',
            '  [cyan]--cookie[/]         Session cookie',
            '  [cyan]--auth-header[/]    Custom auth header',
            '  [cyan]--username[/]       Form login username',
            '  [cyan]--password[/]       Form login password',
            '  [cyan]--methodology, -m[/] Filter (all/owasp/asvs/wstg/nist/ptes/osstmm)',
            '  [cyan]--sarif[/]          SARIF output',
            '  [cyan]--pdf[/]            PDF report',
            '  [cyan]--proxy[/]          Proxy URL',
            '  [cyan]--combined[/]       Combined audit',
            '  [cyan]--interactive, -i[/] Menu mode',
            '  [cyan]--guide, -g[/]      This guide',
            '  [cyan]--version[/]        Version',
        ]),
        ('Tips', [
            'Deep scan, validation, headless are all [bold]ON by default[/]',
            'Use [bold]--no-deep[/], [bold]--no-validate[/], [bold]--no-headless[/] to disable',
            'Set OpenRouter key in [bold].env[/] for AI analysis',
            'Reports saved to [bold]reports/[/] folder',
            'For CI/CD: [bold]--sarif --output ./reports[/]',
        ]),
    ]

    for title, items in sections:
        t = Table.grid(padding=(0, 2))
        t.add_column()
        t.add_row(f'[bold {COLORS["accent"]}]{title}[/]')
        t.add_row(Rule(style='dim'))
        for item in items:
            t.add_row(f'  {item}')
        t.add_row('')
        console.print(Panel(t, border_style='blue', box=box.SQUARE, padding=(1, 2)))

    console.print(f'[dim]{BRAND["company"]} — {BRAND["author"]} — {BRAND["website"]} — github.com/{BRAND["github"]}[/]')
