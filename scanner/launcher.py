import os, sys, time, threading

from cli import RICH_AVAIL, console, Table, Panel, Group, Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn, Live, box
from cli import Align
from cli.ui import phase_desc_by_key, console_print
from core.branding import COLORS, PHASE_ICONS, PHASE_DESCRIPTIONS
from scanner.orchestrator import ScanOrchestrator


def scan_target_rich(target_url, use_ai, deep_scan, output_dir, methodology,
                     cookie=None, auth_header=None, validate=True, headless=True,
                     proxy=None, username=None, password=None,
                     scope=None, exclude=None, rate_limit=0.0, scan_id=None,
                     wordlist_path=None):
    from dotenv import load_dotenv
    load_dotenv()

    status = {
        'target': target_url,
        'findings_count': 0,
        'phases': {},
        'start_time': time.time(),
    }

    if username and password:
        from scanner.form_authenticator import FormAuthenticator
        auth = FormAuthenticator(target_url, username, password)
        result = auth.authenticate()
        if result:
            cookie = '; '.join(f'{k}={v}' for k, v in result.get('cookies', {}).items())
            print(f'[+] Form login successful — session cookie acquired')
        else:
            print(f'[-] Form login failed — continuing without authentication')

    orchestrator = ScanOrchestrator(target_url, deep_scan=deep_scan,
                                     methodology=methodology, use_ai=use_ai,
                                     cookie=cookie, auth_header=auth_header,
                                     validate=validate, headless=headless,
                                     proxy=proxy, scope=scope, exclude=exclude,
                                     rate_limit=rate_limit, scan_id=scan_id,
                                     wordlist_path=wordlist_path)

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
            p.update(t, status=f'[cyan]...[/]' if st == 'running' else
                             f'[green]ok[/]' if st == 'done' else
                             f'[red]err[/]' if st == 'error' else '[dim]wait[/]')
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

    scan_thread = threading.Thread(target=_run_scan, daemon=True)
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
    import time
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


def scan_target(target_url, use_ai=True, deep_scan=True, output_dir=None, methodology='all',
                cookie=None, auth_header=None, validate=True, headless=True,
                proxy=None, username=None, password=None,
                scope=None, exclude=None, rate_limit=0.0, scan_id=None,
                wordlist_path=None):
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
                                headless=headless, proxy=proxy,
                                scope=scope, exclude=exclude,
                                rate_limit=rate_limit, scan_id=scan_id,
                                wordlist_path=wordlist_path)
    from dotenv import load_dotenv
    load_dotenv()
    print(f'Target: {target_url}  Methodology: {methodology.upper()}')
    orchestrator = ScanOrchestrator(target_url, deep_scan=deep_scan,
                                     methodology=methodology, use_ai=use_ai,
                                     cookie=cookie, auth_header=auth_header,
                                     validate=validate, headless=headless,
                                     proxy=proxy, scope=scope, exclude=exclude,
                                     rate_limit=rate_limit, scan_id=scan_id,
                                     wordlist_path=wordlist_path)
    results = orchestrator.run_all()
    return results, {'elapsed': 0}
