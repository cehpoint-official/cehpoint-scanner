#!/usr/bin/env python3
import os, sys, json, argparse, warnings, socket, time
from datetime import datetime

from core.dependency_manager import ensure_dependencies, ensure_playwright
from dotenv import load_dotenv, set_key
load_dotenv()
warnings.filterwarnings('ignore')
import urllib3; urllib3.disable_warnings()

from scanner.orchestrator import ScanOrchestrator
from scanner.source_code_scanner import SourceCodeScanner
from reporter.report_generator import ReportGenerator
from reporter.docx_reporter import DocxReportGenerator
from reporter.sarif_exporter import SARIFExporter
from core.ai_engine import SuperpowerAI
from core.branding import BRAND, BANNER, COLORS, PHASE_ICONS, PHASE_DESCRIPTIONS, SEVERITY_SYMBOLS

try:
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich.syntax import Syntax
    from rich.layout import Layout
    from rich.live import Live
    from rich.text import Text
    from rich import box
    from rich.markdown import Markdown
    from rich.columns import Columns
    from rich.tree import Tree
    from rich.prompt import Prompt, Confirm
    from rich.align import Align
    from rich.rule import Rule
    from rich.spinner import Spinner
    RICH_AVAIL = True
except ImportError:
    RICH_AVAIL = False

console = Console() if RICH_AVAIL else None

def show_banner():
    if RICH_AVAIL:
        console.print()
        console.print(Align.center(Panel(BANNER, border_style='bright_cyan', box=box.DOUBLE_EDGE, padding=(1, 4))))
        console.print(Align.center(f'[dim]by [bold]{BRAND["author"]}[/] - {BRAND["company"]}[/]'))
        console.print(Align.center(f'[dim italic]{BRAND["subtag"]}[/]'))
        console.print()
    else:
        print(f'{BRAND["tool"]} v{BRAND["version"]}')
        print(f'by {BRAND["author"]} - {BRAND["company"]}')
        print()

def phase_desc_by_key(key):
    return PHASE_DESCRIPTIONS.get(key, key.replace('_', ' ').title())

def phase_icon_by_key(key):
    return PHASE_ICONS.get(key, '•')

def scan_target_rich(target_url, use_ai, deep_scan, output_dir, methodology,
                     cookie=None, auth_header=None, validate=False, headless=False,
                     proxy=None, username=None, password=None):
    import threading as _th
    load_dotenv()

    status = {
        'target': target_url,
        'findings_count': 0,
        'phases': {},
        'start_time': time.time(),
    }

    orchestrator = ScanOrchestrator(target_url, deep_scan=deep_scan,
                                     methodology=methodology, use_ai=use_ai,
                                     cookie=cookie, auth_header=auth_header,
                                     validate=validate, headless=headless,
                                     proxy=proxy)


    phases = [
        ('reconnaissance', 'cyan'),
        ('advanced_recon', 'bright_blue'),
        ('crawling', 'green'),
        ('fuzzing', 'bright_green'),
        ('network_scan', 'blue'),
        ('web_scan', 'yellow'),
        ('owasp_scan', 'bright_magenta'),
        ('api_scan', 'magenta'),
        ('auth_scan', 'red'),
        ('injection', 'bright_red'),
        ('ai_analysis', 'bright_green'),
    ]

    phase_bars = []
    base_bars = []
    for pk, pc in phases:
        icon = PHASE_ICONS.get(pk, '>')
        p = Progress(SpinnerColumn(spinner_name='dots', style=pc),
                     TextColumn(f'[{pc}]{icon} {phase_desc_by_key(pk)}' + ' {task.fields[status]}'),
                     BarColumn(complete_style=pc, finished_style='green'),
                     TextColumn('{task.percentage:>3.0f}%'),
                     TimeElapsedColumn(),
                     console=console, expand=True, transient=False)
        t = p.add_task('', total=100, status='[dim]waiting[/]')
        phase_bars.append((pk, pc, p, t))

    def render_live():
        elapsed = time.time() - status['start_time']
        elapsed_str = f'{int(elapsed//60):02d}:{int(elapsed%60):02d}'
        detail = orchestrator.live_detail or 'Processing...'

        status_t = Table.grid(padding=(0, 2))
        status_t.add_column()
        status_t.add_row(f'[bold {COLORS["accent"]}]CEHPOINT Enterprise Scan[/]')
        status_t.add_row(f'[dim]Target:[/] [white]{target_url}[/]')
        status_t.add_row(f'[dim]Elapsed:[/] [cyan]{elapsed_str}[/]  '
                        f'[dim]Findings:[/] [bold yellow]{orchestrator.live_findings_count}[/]')
        status_t.add_row(f'[dim]Action:[/] [italic]{detail}[/]')

        if orchestrator.live_last_finding:
            status_t.add_row(f'[dim]Last Finding:[/] [white]{orchestrator.live_last_finding[:70]}[/]')

        bars = Table.grid(padding=(0, 0))
        bars.add_column()
        for pk, pc, p, t in phase_bars:
            pct = 100 if orchestrator.live_phase_progress.get(pk) == 'done' else \
                  50 if orchestrator.live_phase_progress.get(pk) == 'running' else 0
            p.update(t, completed=pct)
            st = orchestrator.live_phase_progress.get(pk, '')
            if st == 'running':
                p.update(t, status=f'[cyan]...[/]')
            elif st == 'done':
                p.update(t, status=f'[green]ok[/]')
            elif st == 'error':
                p.update(t, status=f'[red]err[/]')
            else:
                p.update(t, status=f'[dim]wait[/]')
            bars.add_row(p)

        return Group(
            Panel(status_t, border_style='bright_cyan', box=box.ROUNDED, padding=(1, 2)),
            Panel(bars, border_style='blue', box=box.ROUNDED, padding=(0, 1)),
        )

    scan_results = [None]

    def _run_scan():
        try:
            scan_results[0] = orchestrator.run_all(
                progress_callback=lambda n, s, *a: status['phases'].update({n: s}) if s != 'detail' else None
            )
        except Exception as e:
            scan_results[0] = e

    scan_thread = _th.Thread(target=_run_scan, daemon=True)
    scan_thread.start()

    try:
        with Live(render_live(), refresh_per_second=4, console=console, screen=False) as live:
            start = time.time()
            while scan_thread.is_alive():
                live.update(render_live())
                if time.time() - start > 600:
                    console.print('\n[red]Scan watchdog timeout (10 min)[/]')
                    break
                time.sleep(0.25)
            # check if scan is done or errored
            if isinstance(scan_results[0], Exception):
                console.print(f'\n[red]Scan thread error: {scan_results[0]}[/]')
                return results_from_error(orchestrator, target_url, status)
            scan_thread.join(timeout=5)
            live.update(render_live())
            live.refresh()
    except KeyboardInterrupt:
        console.print('\n[yellow]Scan interrupted by user[/]')
        sys.exit(0)

    if not isinstance(scan_results[0], dict):
        scan_results[0] = results_from_error(orchestrator, target_url, status)
    results = scan_results[0]

    status['elapsed'] = time.time() - status['start_time']
    return results, status

def results_from_error(orchestrator, target_url, status):
    return {
        'findings': orchestrator.all_findings or [],
        'crawl_results': orchestrator.crawl_results or {'pages': [], 'forms': [], 'endpoints': set(), 'js_files': []},
        'recon': orchestrator.recon_data or {},
        'network': orchestrator.network_data or {},
        'ai_analysis': orchestrator.ai_analysis,
        'advanced_recon': orchestrator.advanced_recon_data or {},
        'fuzzer': orchestrator.fuzzer_data or {},
        'duration': time.time() - status['start_time'],
        'target': target_url,
        'exploit_validation': getattr(orchestrator, 'exploit_validation_stats', {'attempted': 0, 'confirmed': 0, 'failed': 0}),
        'headless_used': False,
    }

def scan_target(target_url, use_ai=True, deep_scan=False, output_dir=None, methodology='all',
                cookie=None, auth_header=None, validate=False, headless=False,
                proxy=None, username=None, password=None):
    if username and password:
        from scanner.form_authenticator import FormAuthenticator
        auth = FormAuthenticator(target_url, username, password)
        result = auth.authenticate()
        if result:
            cookie = '; '.join(f'{k}={v}' for k, v in result.get('cookies', {}).items())
            print(f'[+] Form login successful — session cookie acquired')
        else:
            print(f'[-] Form login failed — continuing without authentication')

    if RICH_AVAIL:
        return scan_target_rich(target_url, use_ai, deep_scan, output_dir, methodology,
                                cookie=cookie, auth_header=auth_header, validate=validate,
                                headless=headless)
    load_dotenv()
    print(f'Target: {target_url}  Methodology: {methodology.upper()}')
    orchestrator = ScanOrchestrator(target_url, deep_scan=deep_scan,
                                     methodology=methodology, use_ai=use_ai,
                                     cookie=cookie, auth_header=auth_header,
                                     validate=validate, headless=headless,
                                     proxy=proxy)
    results = orchestrator.run_all()
    return results, {'elapsed': 0}

def show_results_summary(results, status):
    findings = results['findings']
    stats = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
    for f in findings:
        sev = f.get('severity', 'Info')
        if sev in stats: stats[sev] += 1

    duration = results.get('duration', 0)
    if RICH_AVAIL:
        t = Table(box=box.SIMPLE_HEAVY, show_header=False, title=None, padding=(0, 2))
        t.add_column(style='bold', width=14)
        t.add_column(style='bold', justify='right')

        sev_order = [('Critical', 'red'), ('High', 'orange1'), ('Medium', 'yellow'),
                     ('Low', 'blue'), ('Info', 'white')]
        for sev, color in sev_order:
            count = stats.get(sev, 0)
            symbol = SEVERITY_SYMBOLS.get(sev, '')
            t.add_row(f'[{color}]{symbol} {sev}[/]', str(count))

        t.add_row('', '')
        t.add_row('[bold]Total Findings[/]', f'[bold]{len(findings)}[/]')
        t.add_row('[dim]Duration[/]', f'[dim]{duration:.1f}s[/]')

        summary_panel = Panel(
            Align.center(t),
            title=f'[{COLORS["accent"]}]Vulnerability Summary[/]',
            border_style='bright_cyan',
            box=box.ROUNDED,
            padding=(1, 4),
        )
        console.print()
        console.print(summary_panel)
        console.print()

        if stats.get('Critical', 0) or stats.get('High', 0):
            console.print(f'[bold red]{"!"*60}[/]')
            console.print(f'[bold red]  ⚠  CRITICAL / HIGH severity findings detected! Immediate remediation required.[/]')
            console.print(f'[bold red]{"!"*60}[/]')
        else:
            console.print(f'[bold green]{"✓"*60}[/]')
            console.print(f'[bold green]  ✓ No Critical or High severity findings detected.[/]')
            console.print(f'[bold green]{"✓"*60}[/]')
        console.print()

        recon = results.get('recon', {})
        network = results.get('network', {})
        adv = results.get('advanced_recon', {})

        details = Table.grid(padding=(0, 4))
        details.add_column(style='bold cyan')
        details.add_column(style='white')

        techs = recon.get('technologies', [])
        if techs:
            details.add_row('Technologies:', f'[dim]{", ".join(techs[:10])}[/]')

        ports = network.get('ports', [])
        if ports:
            details.add_row('Open Ports:', f'[dim]{", ".join(str(p["port"]) for p in ports[:8])}[/]')

        ip = network.get('ip', '')
        if ip:
            details.add_row('Target IP:', f'[dim]{ip}[/]')

        ct = adv.get('ct', [])
        if ct:
            details.add_row('Subdomains:', f'[dim]{len(ct)} found via crt.sh[/]')

        buckets = adv.get('buckets', [])
        if buckets:
            details.add_row('Cloud Buckets:', f'[dim]{len(buckets)} found[/]')

        ev = results.get('exploit_validation', {})
        if ev.get('attempted', 0) > 0:
            ev_color = 'green' if ev.get('confirmed', 0) > 0 else 'yellow'
            details.add_row('Exploit Validation:', f'[{ev_color}]{ev.get("confirmed", 0)} confirmed / {ev.get("attempted", 0)} attempted[/]')
        if results.get('headless_used'):
            details.add_row('Headless Browser:', '[green]Active (JS rendering + DOM XSS)[/]')

        if details.row_count:
            console.print(Panel(details, title='[bold]Discovery Details[/]',
                              border_style='blue', box=box.ROUNDED))
            console.print()

        console.print(Rule(style='dim'))
        console.print()

    else:
        print(f'\nCritical: {stats.get("Critical",0)} | High: {stats.get("High",0)} | '
              f'Medium: {stats.get("Medium",0)} | Low: {stats.get("Low",0)} | '
              f'Info: {stats.get("Info",0)} | Total: {len(findings)}')
        print(f'Duration: {duration:.1f}s')

def _generate_pdf(html_path, output_path):
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(f'file://{os.path.abspath(html_path)}', wait_until='networkidle')
            page.pdf(path=output_path, format='A4', print_background=True,
                     margin={'top': '10mm', 'bottom': '10mm', 'left': '10mm', 'right': '10mm'})
            browser.close()
        return output_path
    except Exception as e:
        print(f'[!] PDF generation failed: {e}')
        return None


def _generate_csv(findings):
    import csv, io
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(['Type', 'Severity', 'URL', 'Description', 'Evidence', 'CVSS Score',
                     'Verified', 'Category', 'Methodology'])
    for f in findings:
        writer.writerow([
            f.get('type', ''),
            f.get('severity', ''),
            f.get('url', ''),
            f.get('description', ''),
            f.get('evidence', '')[:200],
            f.get('cvss', {}).get('score', ''),
            f.get('verified', ''),
            f.get('category', ''),
            '; '.join(f.get('methodology', [])),
        ])
    return buf.getvalue()


def generate_reports(results, output_dir=None, pdf=False):
    target_url = results['target']
    findings = results['findings']
    crawl_results = results['crawl_results']
    ai_analysis = results.get('ai_analysis')

    out = output_dir or os.path.join(os.getcwd(), 'reports')
    os.makedirs(out, exist_ok=True)
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')

    report_gen = ReportGenerator(target_url, findings, crawl_results, ai_analysis)
    docx_gen = DocxReportGenerator(target_url, findings, crawl_results, ai_analysis)

    if RICH_AVAIL:
        with Progress(SpinnerColumn(spinner_name='dots12', style='bright_cyan'),
                      TextColumn('[bold]{task.description}'),
                      transient=True,
                      console=console) as progress:
            progress.add_task('[cyan]Generating HTML report...', total=None)
            html_path = report_gen.save_report(os.path.join(out, f'security_report_{ts}.html'))
    else:
        html_path = report_gen.save_report(os.path.join(out, f'security_report_{ts}.html'))

    json_path = os.path.join(out, f'findings_{ts}.json')
    with open(json_path, 'w') as f:
        json.dump(json.loads(report_gen.generate_json_report()), f, indent=2)

    jsonl_path = os.path.join(out, f'findings_{ts}.jsonl')
    with open(jsonl_path, 'w') as f:
        for finding in findings:
            f.write(json.dumps(finding) + '\n')

    sarif_exporter = SARIFExporter()
    sarif_path = os.path.join(out, f'findings_{ts}.sarif')
    sarif_exporter.export_to_file(findings, target_url, sarif_path)

    docx_path = docx_gen.save(os.path.join(out, f'security_report_{ts}.docx'))

    csv_path = os.path.join(out, f'findings_{ts}.csv')
    with open(csv_path, 'w', newline='') as f:
        f.write(_generate_csv(findings))

    pdf_path = None
    if pdf:
        pdf_path = os.path.join(out, f'security_report_{ts}.pdf')
        pdf_path = _generate_pdf(html_path, pdf_path)

    if RICH_AVAIL:
        t = Table(title=f'[{COLORS["accent"]}]Generated Reports[/]', box=box.ROUNDED, title_style='bold')
        t.add_column('Format', style='cyan', width=8)
        t.add_column('Path', style='green')
        t.add_column('Size', style='dim', justify='right')
        items = [(html_path, 'HTML'), (json_path, 'JSON'), (jsonl_path, 'JSONL'), (sarif_path, 'SARIF'), (docx_path, 'DOCX'), (csv_path, 'CSV')]
        if pdf_path:
            items.append((pdf_path, 'PDF'))
        for path, label in items:
            try: size = f'{os.path.getsize(path) / 1024:.1f} KB'
            except: size = '-'
            t.add_row(f'📄 {label}', path, size)
        console.print()
        console.print(Panel(t, border_style='bright_cyan', box=box.ROUNDED))
        console.print()
    else:
        print(f'\nReports:\n  HTML: {html_path}\n  JSON: {json_path}\n  JSONL: {jsonl_path}\n  SARIF: {sarif_path}\n  DOCX: {docx_path}\n  CSV: {csv_path}')
        if pdf_path:
            print(f'  PDF: {pdf_path}')

    return {'html': html_path, 'json': json_path, 'jsonl': jsonl_path, 'sarif': sarif_path, 'docx': docx_path, 'csv': csv_path, 'pdf': pdf_path}

def show_finding_details(findings, sev_filter=None):
    if not RICH_AVAIL or not findings:
        return

    filtered = findings
    if sev_filter:
        filtered = [f for f in findings if f.get('severity', '').lower() == sev_filter.lower()]

    if not filtered:
        console.print(f'[yellow]No findings matching filter.[/]')
        return

    for i, f in enumerate(filtered[:10], 1):
        sev = f.get('severity', 'Info')
        sev_color = {'Critical': 'red', 'High': 'orange1', 'Medium': 'yellow',
                     'Low': 'blue', 'Info': 'dim'}.get(sev, 'white')
        vuln_type = f.get('type', 'Unknown')
        url = f.get('url', '')
        evidence = f.get('evidence', '')
        cvss_score = f.get('cvss', {}).get('score', 0)

        content = f'[white]{vuln_type}[/]\n'
        content += f'[dim]URL:[/] [cyan]{url}[/]\n'
        if evidence:
            content += f'[dim]Evidence:[/] [white]{evidence[:150]}[/]\n'
        content += f'[dim]CVSS:[/] [bold]{cvss_score}[/]'

        console.print(Panel(
            content,
            title=f'[{sev_color}]{"!" if sev in ["Critical","High"] else "i"} #{i} {sev}[/]',
            border_style=sev_color,
            box=box.ROUNDED,
            padding=(0, 1),
        ))

    if len(filtered) > 10:
        console.print(f'[dim]... and {len(filtered) - 10} more findings[/]')

def scan_source_code(scan_path, output_dir=None):
    if not os.path.isdir(scan_path):
        if RICH_AVAIL: console.print(f'[red]Invalid directory: {scan_path}[/]')
        else: print(f'Invalid: {scan_path}')
        return []

    out = output_dir or os.path.join(os.getcwd(), 'reports')
    os.makedirs(out, exist_ok=True)
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')

    if RICH_AVAIL:
        with Progress(SpinnerColumn(spinner_name='dots12', style='bright_cyan'),
                      TextColumn('[bold]{task.description}'),
                      transient=True,
                      console=console) as p:
            p.add_task(f'[cyan]Scanning: {scan_path}', total=None)
            scanner = SourceCodeScanner(scan_path)
            findings = scanner.scan()
    else:
        scanner = SourceCodeScanner(scan_path)
        findings = scanner.scan()

    json_path = os.path.join(out, f'source_scan_{ts}.json')
    with open(json_path, 'w') as f:
        json.dump(findings, f, indent=2, default=str)

    sarif_path = os.path.join(out, f'source_scan_{ts}.sarif')
    with open(sarif_path, 'w') as f:
        f.write(scanner.generate_sarif_output())

    if RICH_AVAIL:
        t = Table(box=box.ROUNDED)
        t.add_column('Metric', style='cyan')
        t.add_column('Value', style='green')
        t.add_row('Files Scanned', str(scanner.files_scanned))
        t.add_row('Lines Scanned', str(scanner.lines_scanned))
        t.add_row('Issues Found', str(len(findings)))
        t.add_row('Severity', f'[red]{sum(1 for f in findings if f.get("severity")=="HIGH")}[/] High, '
                  f'[yellow]{sum(1 for f in findings if f.get("severity")=="MEDIUM")}[/] Medium, '
                  f'[blue]{sum(1 for f in findings if f.get("severity")=="LOW")}[/] Low')
        console.print()
        console.print(Panel(t, title='[bold]Source Code Analysis[/]', border_style='bright_cyan'))
        console.print()

        rt = Table(box=box.SIMPLE)
        rt.add_column('Format', style='cyan', width=8)
        rt.add_column('Path', style='green')
        rt.add_row('📋 JSON', json_path)
        rt.add_row('🔍 SARIF', sarif_path)
        console.print(Panel(rt, title='[bold]Generated Reports[/]', border_style='blue'))
        console.print()
    else:
        print(f'Files: {scanner.files_scanned}, Lines: {scanner.lines_scanned}, Issues: {len(findings)}')
        print(f'JSON: {json_path}\nSARIF: {sarif_path}')

    return findings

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

    use_ai = Confirm.ask('[bold cyan]Enable AI analysis?', default=False)
    full = choice in ('1', '4', '5')
    methodology = 'all'

    if choice in ('3',):
        source = Prompt.ask('[bold cyan]Source code directory')
        scan_source_code(source)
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
                            default='All')
            show_finding_details(findings, None if sev == 'All' else sev)

    console.print(f'\n[bold green]Audit complete in {status.get("elapsed", 0):.1f}s[/]')
    console.print(f'[dim]Thank you for using {BRAND["tool"]} by {BRAND["author"]} - {BRAND["company"]}[/]')

def show_guide():
    if not RICH_AVAIL:
        print(f'{BRAND["tool"]} v{BRAND["version"]} - User Guide')
        print()
        print('Modes:')
        print('  1. Web Audit - Full scan (deep recon, validation, headless)')
        print('  2. Quick Scan - Lightweight scan (no deep/validate/headless)')
        print('  3. Source Audit - Scan source code for vulnerabilities/secrets')
        print('  4. Combined - Both web + source audit')
        print('  5. Interactive - Menu-driven mode')
        print()
        print('All features on by default (--no-deep / --no-validate / --no-headless to disable):')
        print('  --deep       Advanced recon (crt.sh, Wayback, dorking, buckets) + fuzzing')
        print('  --validate   Execute safe exploits to confirm findings')
        print('  --headless   Use Playwright for JS rendering + DOM XSS')
        print()
        print('Basic usage:')
        print('  python main.py https://target.com          (full scan)')
        print('  python main.py https://target.com --no-deep --no-validate')
        print('  python main.py --source ./project')
        print('  python main.py --interactive')
        print()
        print('Dependencies auto-install on first run.')
        print('For full help: python main.py -h')
        return

    console.print(Panel(
        f'[bold {COLORS["accent"]}]{BRAND["tool"]} v{BRAND["version"]} - User Guide[/]',
        border_style='bright_cyan', box=box.SQUARE
    ))
    console.print()

    sections = [
        ('Getting Started', [
            'Dependencies [green]auto-install[/] on first run. No manual setup needed.',
            'Run [bold cyan]python main.py --interactive[/] for the menu-driven mode',
            'Run [bold cyan]python main.py https://target.com[/] for a full security audit (deep, validate, headless all on by default)',
            'Run [bold cyan]python main.py --source ./code[/] for source code analysis',
        ]),
        ('Scan Modes', [
            '[bold]Web Audit[/] — 11-phase pipeline: recon, crawl, fuzz, network, OWASP, API, auth, injection, validation, AI. [green]All features on by default (--no-deep / --no-validate / --no-headless to disable)[/]',
            '[bold]Quick Scan[/] — Lightweight: basic recon, headers, crawl, injection (no deep/validate/headless)',
            '[bold]Source Audit (--source)[/] — SAST scan: 25+ vuln patterns and 20+ secret patterns, SARIF output',
            '[bold]Combined (--combined)[/] — Web + source audit in one run',
        ]),
        ('Active Validation (enabled by default, use --no-validate / --no-headless)', [
            '[bold]--validate[/] (default: on) — Actively executes [bold green]safe, non-destructive[/] exploit payloads to confirm findings:',
            '  • Time-based SQLi (SLEEP/WAITFOR timing measurement)',
            '  • XSS reflection + DOM execution (via headless browser)',
            '  • Command injection (echo-based output detection)',
            '  • SSTI (math evaluation: {{7*7}}, ${7*7}, etc.)',
            '  • LFI (read /etc/passwd, win.ini, PHP filter)',
            '  • SSRF (internal service probes: 127.0.0.1, cloud metadata)',
            '  • Open redirect, CRLF injection, JWT decode, GraphQL introspection',
            '  • Cloud bucket accessibility, rate limiting absence, NoSQLi',
            '[bold]--headless[/] (default: on) — Uses Playwright headless Chromium for:',
            '  • JavaScript rendering during crawling (SPA support)',
            '  • DOM-based XSS validation (detects actual JS execution)',
            '  • SPA route discovery (clicks links, monitors URL changes)',
            '  • Form submission with active JS event handlers',
            '  [dim]Auto-installs Playwright + Chromium on first use.[/]',
        ]),
        ('Key Features', [
            '15 injection types: SQLi, XSS, CMDi, SSTI, LFI, SSRF, XXE, NoSQLi, LDAP, XPath, CRLF, Prototype Pollution, Race Condition, HTTP Smuggling, Open Redirect',
            'Advanced recon: Certificate Transparency, Wayback Machine, Google dorking, WHOIS, ASN, cloud buckets',
            'API testing: REST, GraphQL introspection, auth bypass, rate limiting, JSON injection',
            'Auth testing: JWT cracking, session analysis, CORS misconfiguration, OAuth, brute force detection',
            'Network scanning: 30+ port scan, SSL/TLS analysis, DNS security (SPF, DMARC, DNSSEC)',
            'AI analysis: OpenRouter-powered via DeepSeek V4 Flash (attack chains, prioritization, remediation)',
            'PoC generation: Working exploit code, curl commands, sqlmap commands for every finding',
            'Cross-verification: Independent re-testing of findings, auto-downgrade of false positives',
            'SQLite storage: Scan history with comparison, tagging, and regression tracking',
            'CVSS 3.1 scoring: Auto-scored findings with business impact, remediation, and compliance mapping',
        ]),
        ('Reports', [
            'Interactive HTML report with search, filters, severity charts, compliance dashboard',
            'Editable DOCX report with executive summary, remediation roadmap',
            'JSON export for CI/CD integration',
            'SARIF v2.1.0 for GitHub Advanced Security / DefectDojo (source code only)',
        ]),
        ('All CLI Flags', [
            '[dim]python main.py [url] [options][/]',
            '  [cyan]url[/]              Target URL for scanning (positional)',
            '  [cyan]--source, -s[/]     Source code directory for SAST',
            '  [cyan]--deep[/]           Deep scan (advanced recon, fuzzing); [dim]default: on[/]',
            '  [cyan]--no-deep[/]        Disable advanced recon & fuzzing',
            '  [cyan]--validate[/]       Active exploit execution; [dim]default: on[/]',
            '  [cyan]--no-validate[/]    Disable active exploit validation',
            '  [cyan]--headless[/]       Headless browser (Playwright); [dim]default: on[/]',
            '  [cyan]--no-headless[/]    Disable headless browser',
            '  [cyan]--no-ai[/]          Disable AI-powered analysis',
            '  [cyan]--output, -o[/]     Output directory for reports',
            '  [cyan]--cookie[/]         Session cookie for authenticated scanning',
            '  [cyan]--auth-header[/]    Custom authorization header',
            '  [cyan]--username[/]       Username for form-based login authentication',
            '  [cyan]--password[/]       Password for form-based login authentication',
            '  [cyan]--methodology, -m[/] Testing methodology filter (all/owasp/asvs/wstg/nist/ptes/osstmm)',
            '  [cyan]--sarif[/]          Generate SARIF output for CI/CD',
            '  [cyan]--pdf[/]            Generate PDF report',
            '  [cyan]--proxy[/]          Proxy URL (e.g. http://127.0.0.1:8080)',
            '  [cyan]--combined[/]       Combined web + source code audit',
            '  [cyan]--list-methodologies[/]  List supported testing methodologies',
            '  [cyan]--list-models[/]    List available AI models',
            '  [cyan]--interactive, -i[/]     Interactive menu mode',
            '  [cyan]--guide, -g[/]      Show this guide',
            '  [cyan]--version[/]        Show tool version',
        ]),
        ('Command Examples', [
            '[dim]python main.py https://example.com[/]               [green]Full scan (deep+validate+headless)[/]',
            '[dim]python main.py https://example.com --no-deep[/]      [green]Skip advanced recon & fuzzing[/]',
            '[dim]python main.py https://example.com --no-validate[/]  [green]Skip active exploit validation[/]',
            '[dim]python main.py https://example.com --no-headless[/]  [green]Skip JS rendering[/]',
            '[dim]python main.py https://example.com -m owasp --no-ai[/]',
            '[dim]python main.py https://example.com --cookie "session=abc123"[/]',
            '[dim]python main.py --source ./myapp --sarif[/]',
            '[dim]python main.py https://example.com --source ./myapp --combined[/]',
            '[dim]python main.py --interactive[/]',
        ]),
        ('Tips', [
            'Deep scan, active validation, and headless browser are all [bold]ON by default[/] in full web scans',
            'Use [bold]--no-deep[/], [bold]--no-validate[/], [bold]--no-headless[/] to disable any feature',
            'Set your OpenRouter key in [bold].env[/] to enable AI analysis',
            'All dependencies auto-install — just run the tool',
            'Reports are saved as HTML, JSON, and DOCX in the [bold]reports/[/] folder',
            'For CI/CD: use [bold]--sarif[/] and [bold]--output ./reports[/]',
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

def setup_environment():
    if not RICH_AVAIL:
        return True

    env_path = '.env'
    if not os.path.exists(env_path):
        with open(env_path, 'w') as f:
            f.write('# Cehpoint Scanner Configuration\n')
            f.write('# Get your free API key at: https://openrouter.ai/keys\n')
            f.write('OPENROUTER_API_KEY=\n')
        console.print(f'[dim]Created .env configuration file[/]')

    api_key = os.getenv('OPENROUTER_API_KEY', '')
    if not api_key or api_key == 'your_api_key_here':
        from rich.prompt import Prompt
        ans = Prompt.ask(
            '[bold yellow]OpenRouter API key[/] (optional, press Enter to skip)\n'
            '[dim]Get one free at https://openrouter.ai/keys — enables AI analysis[/]',
            default=''
        )
        if ans.strip():
            set_key(env_path, 'OPENROUTER_API_KEY', ans.strip())
            os.environ['OPENROUTER_API_KEY'] = ans.strip()
            api_key = ans.strip()
            console.print('[green]  ✓ API key saved to .env[/]')

    with Progress(SpinnerColumn(spinner_name='dots12', style='bright_cyan'),
                  TextColumn('[bold]{task.description}'),
                  transient=True, console=console) as p:
        p.add_task('[cyan]Checking dependencies...', total=None)
        ensure_dependencies(quiet=True)
    console.print('[green]  ✓ Dependencies verified[/]')

    playwright_needed = '--pdf' in sys.argv or '--headless' in sys.argv or '-i' in sys.argv
    if playwright_needed or not playwright_needed:
        try:
            import playwright
        except ImportError:
            with Progress(SpinnerColumn(spinner_name='dots12', style='bright_cyan'),
                          TextColumn('[bold]{task.description}'),
                          transient=True, console=console) as p:
                p.add_task('[cyan]Installing Playwright browser engine (~150MB)...', total=None)
                ensure_playwright(quiet=True)
            console.print('[green]  ✓ Playwright Chromium installed[/]')

    t = Table.grid(padding=(0, 2))
    t.add_column(style='green', width=4)
    t.add_column(style='dim')
    t.add_row('', f'[bold]Setup Complete[/]')
    t.add_row('  ✓', f'API Key: [{"green" if api_key else "yellow"}]{"Configured" if api_key else "Not set (fallback mode)"}[/]')
    t.add_row('  ✓', f'Dependencies: [green]Installed[/]')
    t.add_row('  ✓', f'Reports: [dim]./reports/[/]')
    t.add_row('', '')

    from rich.prompt import Confirm
    ready = Confirm.ask('[bold bright_cyan]Ready to start scanning?[/]', default=True)
    if ready:
        console.print()
        return True
    console.print('[yellow]Exiting. Run again when ready.[/]')
    return False

def main():
    parser = argparse.ArgumentParser(
        description=f'{BRAND["tool"]} v{BRAND["version"]} - {BRAND["tagline"]}',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
═══════════════════════════════════════════════════════════════
  {BRAND['tool']} v{BRAND['version']}  —  by {BRAND['author']} / {BRAND['github']}
  {BRAND['tagline']}
═══════════════════════════════════════════════════════════════

QUICK EXAMPLES:
  python main.py https://target.com                        Full scan (deep + validate + headless)
  python main.py https://target.com --no-deep              Skip advanced recon / fuzzing
  python main.py https://target.com --no-validate          Skip active exploit validation
  python main.py https://target.com --no-headless          Skip JS rendering / SPA crawl
  python main.py https://target.com --cookie "session=id"  Authenticated scanning
  python main.py https://target.com -m owasp               OWASP Top 10 methodology only
  python main.py --source ./project                        SAST source code audit
  python main.py https://target.com --source ./project --combined
  python main.py https://target.com --proxy http://127.0.0.1:8080  Via proxy
  python main.py https://target.com --pdf                  With PDF report
  python main.py --interactive                             Interactive menu mode
  python main.py --guide                                   Full user guide

FLAG CATEGORIES:
  [Scan Control]
    url              Target URL (positional)
    --deep           Advanced recon, fuzzing, deeper crawling (default: on)
    --no-deep        Disable advanced recon & fuzzing
    --source, -s     Source code directory for SAST audit
    --combined       Web + source code audit together
    --methodology,-m Testing methodology: all, owasp, asvs, wstg, nist, ptes, osstmm

  [Auth & Session]
    --cookie         Session cookie for authenticated scanning
    --auth-header    Custom authorization header

  [Active Validation]
    --validate       Active exploit validation to confirm findings (default: on)
    --no-validate    Disable active exploit validation
    --headless       Headless browser for JS rendering, SPA crawl, DOM XSS (default: on)
    --no-headless    Disable headless browser

  [AI & Analysis]
    --no-ai          Disable AI-powered analysis
    --list-models    List available OpenRouter AI models

  [Output]
    --output, -o     Output directory for reports
    --pdf            Generate PDF report via headless browser
    --proxy          Proxy URL (e.g. http://127.0.0.1:8080)
    --sarif          Generate SARIF output for CI/CD integration

  [Information]
    --guide, -g      Show detailed user guide
    --interactive,-i Interactive menu mode
    --list-methodologies    List supported testing methodologies
    --version        Show version

DEPENDENCIES:
  All dependencies auto-install on first run. No manual pip install needed.
  Headless browser (Playwright + Chromium) auto-installs on first use (enabled by default).

REPO:  {BRAND['repo']}
        """
    )
    parser.add_argument('url', nargs='?', help='Target URL for security audit')
    parser.add_argument('--source', '-s', help='Source code directory for SAST audit')
    parser.add_argument('--deep', action=argparse.BooleanOptionalAction, default=True, help='Deep scan (use --no-deep to disable advanced recon/fuzzing)')
    parser.add_argument('--no-ai', action='store_true', help='Disable AI-powered analysis')
    parser.add_argument('--proxy', help='Proxy URL (e.g. http://127.0.0.1:8080)')
    parser.add_argument('--output', '-o', help='Output directory for reports')
    parser.add_argument('--interactive', '-i', action='store_true', help='Interactive configuration mode')
    parser.add_argument('--guide', '-g', action='store_true', help='Show user guide')
    parser.add_argument('--cookie', help='Session cookie for authenticated scanning (e.g. "session=abc123")')
    parser.add_argument('--auth-header', help='Custom auth header (e.g. "Authorization: Bearer xyz")')
    parser.add_argument('--username', help='Username for form-based login authentication')
    parser.add_argument('--password', help='Password for form-based login authentication')
    parser.add_argument('--methodology', '-m', default='all',
                       choices=['all', 'owasp', 'asvs', 'wstg', 'nist', 'ptes', 'osstmm'],
                       help='Testing methodology to apply')
    parser.add_argument('--list-methodologies', action='store_true',
                       help='List all supported testing methodologies')
    parser.add_argument('--list-models', action='store_true',
                       help='List available AI models')
    parser.add_argument('--sarif', action='store_true',
                       help='Generate SARIF output for CI/CD integration')
    parser.add_argument('--pdf', action='store_true',
                       help='Generate PDF report via headless browser')
    parser.add_argument('--combined', action='store_true',
                       help='Run combined web + source code audit')
    parser.add_argument('--validate', action=argparse.BooleanOptionalAction, default=True,
                        help='Active exploit validation (use --no-validate to disable)')
    parser.add_argument('--headless', action=argparse.BooleanOptionalAction, default=True,
                        help='Headless browser (use --no-headless to disable JS rendering)')
    parser.add_argument('--version', action='version', version=f'v{BRAND["version"]}')

    args = parser.parse_args()

    if args.guide:
        show_guide()
        return

    if args.interactive or not (args.url or args.source):
        if RICH_AVAIL:
            interactive_menu(proxy=args.proxy)
        else:
            print('Interactive mode requires rich library.')
        return

    if args.list_methodologies:
        from scanner.vulnerability_scanner import METHODOLOGIES
        if RICH_AVAIL:
            t = Table(title='Supported Testing Methodologies', box=box.ROUNDED)
            t.add_column('Methodology', style='cyan')
            t.add_column('Coverage', style='white')
            for name, desc in METHODOLOGIES.items():
                t.add_row(f'[bold]{name}[/]', desc)
            console.print(t)
        else:
            for name, desc in METHODOLOGIES.items():
                print(f'{name}: {desc}')
        return

    show_banner()

    if not setup_environment():
        return

    if args.list_models:
        models = SuperpowerAI().models
        if RICH_AVAIL:
            t = Table(title='Available AI Models (via OpenRouter)', box=box.ROUNDED)
            t.add_column('Model', style='green')
            for m in models:
                t.add_row(m)
            console.print(t)
        else:
            for m in models:
                print(f'  - {m}')
        return

    out = args.output or os.path.join(os.getcwd(), 'reports')

    if args.url and args.source and args.combined:
        results, status = scan_target(args.url, not args.no_ai, args.deep, out, args.methodology,
                                      cookie=args.cookie, auth_header=args.auth_header,
                                      validate=args.validate, headless=args.headless,
                                      proxy=args.proxy, username=args.username, password=args.password)
        show_results_summary(results, status)
        generate_reports(results, out, pdf=args.pdf)
        scan_source_code(args.source, out)
        console_print(f'\n[bold green]Combined audit complete in {status.get("elapsed", 0):.1f}s[/]')
        return

    if args.url:
        results, status = scan_target(args.url, not args.no_ai, args.deep, out, args.methodology,
                                      cookie=args.cookie, auth_header=args.auth_header,
                                      validate=args.validate, headless=args.headless,
                                      proxy=args.proxy, username=args.username, password=args.password)
        show_results_summary(results, status)
        generate_reports(results, out, pdf=args.pdf)

    if args.source:
        scan_source_code(args.source, out)

def console_print(*args, **kwargs):
    if RICH_AVAIL:
        console.print(*args, **kwargs)
    else:
        print(*args)

if __name__ == '__main__':
    try:
        import io
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
        main()
    except KeyboardInterrupt:
        if RICH_AVAIL: console.print(f'\n[yellow]Scan interrupted by user.[/]')
        else: print('\nInterrupted')
        sys.exit(0)
    except Exception as e:
        if RICH_AVAIL:
            console.print(f'\n[red]Fatal Error: {e}[/]')
            import traceback
            console.print(f'[dim]{traceback.format_exc()[:500]}[/]')
        else:
            print(f'Error: {e}')
            import traceback; traceback.print_exc()
        sys.exit(1)
