import os, json, csv, io
from datetime import datetime

from cli import RICH_AVAIL, console, Table, Panel, Progress, SpinnerColumn, TextColumn, box
from core.branding import COLORS
from reporter.report_generator import ReportGenerator
from reporter.docx_reporter import DocxReportGenerator
from reporter.sarif_exporter import SARIFExporter


def _generate_pdf(html_path, output_path):
    try:
        import sys, asyncio
        # On Windows, asyncio may use SelectorEventLoop (which cannot spawn subprocesses).
        # Playwright requires ProactorEventLoop to launch Chromium. Force it before import.
        if sys.platform == 'win32':
            asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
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
                      transient=True, console=console) as progress:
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
        # --pdf with no argument → pdf=True (use default timestamped name)
        # --pdf report.pdf       → pdf='report.pdf' (use custom path)
        if isinstance(pdf, str):
            # If user gave an absolute path, use it; otherwise place inside output dir
            pdf_path = pdf if os.path.isabs(pdf) else os.path.join(out, pdf)
        else:
            pdf_path = os.path.join(out, f'security_report_{ts}.pdf')
        pdf_path = _generate_pdf(html_path, pdf_path)

    if RICH_AVAIL:
        t = Table(title=f'[{COLORS["accent"]}]Generated Reports[/]', box=box.ROUNDED, title_style='bold')
        t.add_column('Format', style='cyan', width=8)
        t.add_column('Path', style='green')
        t.add_column('Size', style='dim', justify='right')
        items = [(html_path, 'HTML'), (json_path, 'JSON'), (jsonl_path, 'JSONL'),
                 (sarif_path, 'SARIF'), (docx_path, 'DOCX'), (csv_path, 'CSV')]
        if pdf_path:
            items.append((pdf_path, 'PDF'))
        for path, label in items:
            try:
                size = f'{os.path.getsize(path) / 1024:.1f} KB'
            except:
                size = '-'
            t.add_row(f'📄 {label}', path, size)
        console.print()
        console.print(Panel(t, border_style='bright_cyan', box=box.ROUNDED))
        console.print()
    else:
        print(f'\nReports:\n  HTML: {html_path}\n  JSON: {json_path}\n  JSONL: {jsonl_path}\n'
              f'  SARIF: {sarif_path}\n  DOCX: {docx_path}\n  CSV: {csv_path}')
        if pdf_path:
            print(f'  PDF: {pdf_path}')

    return {'html': html_path, 'json': json_path, 'jsonl': jsonl_path, 'sarif': sarif_path,
            'docx': docx_path, 'csv': csv_path, 'pdf': pdf_path}
