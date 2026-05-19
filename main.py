#!/usr/bin/env python3
import os, sys, json, warnings

warnings.filterwarnings('ignore')
import urllib3; urllib3.disable_warnings()

from cli import RICH_AVAIL, console
from cli.ui import show_banner, console_print
from cli.parser import build_parser
from cli.guide import show_guide
from cli.interactive import interactive_menu
from cli.display import show_results_summary
from cli import Table, Panel, box
from core.ai_engine import SuperpowerAI
from core.environment import setup_environment
from scanner.launcher import scan_target
from scanner.source_code_scanner import SourceCodeScanner
from scanner.dependency_scanner import DependencyScanner
from reporter import generate_reports
from core.branding import COLORS


def scan_source_code(scan_path, output_dir=None):
    if not os.path.isdir(scan_path):
        if RICH_AVAIL: console.print(f'[red]Invalid directory: {scan_path}[/]')
        else: print(f'Invalid: {scan_path}')
        return []

    out = output_dir or os.path.join(os.getcwd(), 'reports')
    os.makedirs(out, exist_ok=True)
    from datetime import datetime
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')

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
        rt.add_row('JSON', json_path)
        rt.add_row('SARIF', sarif_path)
        console.print(Panel(rt, title='[bold]Generated Reports[/]', border_style='blue'))
        console.print()
    else:
        print(f'Files: {scanner.files_scanned}, Lines: {scanner.lines_scanned}, Issues: {len(findings)}')
        print(f'JSON: {json_path}\nSARIF: {sarif_path}')
    return findings


def main():
    parser = build_parser()
    parser.add_argument('--profile', choices=['full', 'quick', 'compliance', 'api', 'network'], default='full', help='Scan profile')
    parser.add_argument('--authorized', action='store_true', help='Confirm written authorization to test target')
    parser.add_argument('--sbom', action='store_true', help='Generate CycloneDX SBOM for dependencies')
    args = parser.parse_args()

    # Forward --oast-server (if any) into the env so OASTClient picks it up.
    if getattr(args, 'oast_server', None):
        os.environ['OAST_SERVER'] = args.oast_server

    # --screenshots toggles screenshot capture in the orchestrator's
    # evidence_capture phase. The phase already auto-enables for deep
    # scans; this flag lets users force-enable on a quick scan too.
    if getattr(args, 'screenshots', False):
        os.environ['CEHPOINT_SCREENSHOTS'] = '1'

    # Output dir is needed by the evidence_capture phase to know where to
    # drop screenshot PNGs.
    if args.output:
        os.environ['CEHPOINT_OUTPUT_DIR'] = os.path.abspath(args.output)

    if args.guide:
        show_guide()
        return

    if args.sbom:
        out = args.output or os.path.join(os.getcwd(), 'reports')
        os.makedirs(out, exist_ok=True)
        scanner = DependencyScanner(os.getcwd())
        scanner.scan()
        sbom_path = os.path.join(out, 'sbom.json')
        if RICH_AVAIL:
            console_print(f'[green]SBOM generated: {sbom_path}[/]')
        else:
            print(f'SBOM generated: {sbom_path}')
        return

    show_banner()

    prompt_ready = not (args.list_models or args.list_methodologies)
    if not setup_environment(prompt_ready=prompt_ready):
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
                print(m)
        return

    if args.interactive or not (args.url or args.source):
        if RICH_AVAIL:
            interactive_menu(proxy=args.proxy)
        else:
            print('Interactive mode requires rich library.')
        return

    if not args.authorized:
        print()
        print('╔══════════════════════════════════════════════════════════════════════╗')
        print('║  LEGAL NOTICE: You must have written authorization to test the     ║')
        print('║  target system. Unauthorized scanning may violate laws.             ║')
        print('╚══════════════════════════════════════════════════════════════════════╝')
        response = input('Do you have written authorization to test this target? (y/N): ').strip().lower()
        if response not in ('y', 'yes'):
            print('Authorization not confirmed. Exiting.')
            sys.exit(1)
        print()

    out = args.output or os.path.join(os.getcwd(), 'reports')

    if args.url and args.source and args.combined:
        results, status = scan_target(args.url, not args.no_ai, args.deep, out, args.methodology,
                                      cookie=args.cookie, auth_header=args.auth_header,
                                      validate=args.validate, headless=args.headless,
                                      proxy=args.proxy, username=args.username, password=args.password,
                                      scope=args.scope, exclude=args.exclude,
                                      rate_limit=args.rate_limit, scan_id=args.scan_id,
                                      wordlist_path=getattr(args, 'wordlist', None))
        show_results_summary(results, status)
        generate_reports(results, out, pdf=args.pdf)
        scan_source_code(args.source, out)
        console_print(f'\n[bold green]Combined audit complete in {status.get("elapsed", 0):.1f}s[/]')
        return

    if args.url:
        results, status = scan_target(args.url, not args.no_ai, args.deep, out, args.methodology,
                                      cookie=args.cookie, auth_header=args.auth_header,
                                      validate=args.validate, headless=args.headless,
                                      proxy=args.proxy, username=args.username, password=args.password,
                                      scope=args.scope, exclude=args.exclude,
                                      rate_limit=args.rate_limit, scan_id=args.scan_id,
                                      wordlist_path=getattr(args, 'wordlist', None))
        show_results_summary(results, status)
        generate_reports(results, out, pdf=args.pdf)

    if args.source:
        scan_source_code(args.source, out)


if __name__ == '__main__':
    try:
        import io
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
        main()
        os._exit(0)
    except KeyboardInterrupt:
        if RICH_AVAIL: console.print(f'\n[yellow]Scan interrupted by user.[/]')
        else: print('\nInterrupted')
        os._exit(0)
    except Exception as e:
        if RICH_AVAIL:
            console.print(f'\n[red]Fatal Error: {e}[/]')
            import traceback
            console.print(f'[dim]{traceback.format_exc()[:500]}[/]')
        else:
            print(f'Error: {e}')
            import traceback; traceback.print_exc()
        os._exit(1)
