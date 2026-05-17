import os, sys

from cli import RICH_AVAIL, console, Table, Panel, Prompt, Confirm, box
from cli.ui import console_print
from core.branding import BRAND, COLORS
from cli.guide import show_guide
from cli.display import show_results_summary, show_finding_details
from scanner.launcher import scan_target_rich
from reporter import generate_reports


def interactive_menu(proxy=None):
    console.print(Panel(
        f'[bold {COLORS["accent"]}]Welcome to {BRAND["tool"]}[/]\n'
        f'[dim]Choose your audit mode below[/]',
        border_style='bright_cyan', box=box.ROUNDED
    ))
    console.print()

    modes = [
        ('1', 'Full Web Audit', 'Complete scan with deep recon, validation & headless browser', 'bright_cyan'),
        ('2', 'Quick Web Scan', 'Fast scan (no deep/validate/headless)', 'green'),
        ('3', 'Source Code Audit', 'SAST scan for vulnerabilities and secrets', 'blue'),
        ('4', 'Combined Audit', 'Web + source code together', 'magenta'),
        ('5', 'Deep Audit', 'Same as Full with all features enabled', 'red'),
        ('6', 'User Guide & Help', 'Learn how to use the tool effectively', 'bright_yellow'),
        ('7', 'View Methodology Coverage', 'List supported security standards', 'yellow'),
        ('8', 'Exit', 'Quit the tool', 'white'),
    ]

    for num, name, desc, color in modes:
        console.print(f'  [bold {color}]{num}[/]  [bold]{name}[/]')
        console.print(f'       [dim]{desc}[/]')
    console.print()

    choice = Prompt.ask('[bold cyan]Select mode', default='1')

    if choice == '8':
        console.print('[yellow]Exiting. Stay secure![/]')
        sys.exit(0)
    elif choice == '6':
        show_guide()
        console.print()
        return interactive_menu()
    elif choice == '7':
        from scanner.vulnerability_scanner import METHODOLOGIES
        t = Table(title='Supported Testing Methodologies', box=box.ROUNDED)
        t.add_column('Methodology', style='cyan')
        t.add_column('Coverage', style='white')
        for name, desc in METHODOLOGIES.items():
            t.add_row(f'[bold]{name}[/]', desc)
        console.print(t)
        console.print()
        return interactive_menu()

    target = Prompt.ask('[bold cyan]Target URL')
    if not target.startswith(('http://', 'https://')):
        target = 'https://' + target

    full = choice in ('1', '4', '5')
    use_ai = Confirm.ask('[bold cyan]Enable AI analysis?', default=full)
    methodology = 'all'

    if choice in ('3',):
        source = Prompt.ask('[bold cyan]Source code directory')
        from scanner.source_code_scanner import SourceCodeScanner
        from datetime import datetime
        out = os.path.join(os.getcwd(), 'reports')
        os.makedirs(out, exist_ok=True)
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        scanner = SourceCodeScanner(source)
        findings = scanner.scan()
        json_path = os.path.join(out, f'source_scan_{ts}.json')
        with open(json_path, 'w') as f:
            import json
            json.dump(findings, f, indent=2, default=str)
        sarif_path = os.path.join(out, f'source_scan_{ts}.sarif')
        with open(sarif_path, 'w') as f:
            f.write(scanner.generate_sarif_output())
        t = Table(box=box.ROUNDED)
        t.add_column('Metric', style='cyan')
        t.add_column('Value', style='green')
        t.add_row('Files Scanned', str(scanner.files_scanned))
        t.add_row('Lines Scanned', str(scanner.lines_scanned))
        t.add_row('Issues Found', str(len(findings)))
        console.print()
        console.print(Panel(t, title='[bold]Source Code Analysis[/]', border_style='bright_cyan'))
        console.print()
        return

    results, status = scan_target_rich(target, use_ai, full, '', methodology,
                                       validate=full, headless=full,
                                       proxy=proxy)
    show_results_summary(results, status)

    if Confirm.ask('[bold cyan]Generate reports?', default=True):
        generate_pdf = Confirm.ask('[bold cyan]Generate PDF?', default=False)
        generate_reports(results, pdf=generate_pdf)
    else:
        console.print('[dim]Skipping report generation[/]')

    if findings := results.get('findings', []):
        if Confirm.ask('[bold cyan]View finding details?', default=False):
            sev = Prompt.ask('[bold cyan]Filter by severity',
                            choices=['All', 'Critical', 'High', 'Medium', 'Low', 'Info'],
                            default='Medium')
            show_finding_details(findings, None if sev == 'All' else sev)

    console.print(f'\n[bold green]Audit complete in {status.get("elapsed", 0):.1f}s[/]')
    console.print(f'[dim]Thank you for using {BRAND["tool"]} by {BRAND["author"]} - {BRAND["company"]}[/]')
