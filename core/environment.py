import os, sys
import socket

try:
    from dotenv import load_dotenv
    load_dotenv(override=True)
except ImportError:
    pass

from cli import RICH_AVAIL, console, Table, Progress, SpinnerColumn, TextColumn
from core.dependency_manager import ensure_dependencies, ensure_playwright


def health_check(target_url: str | None = None) -> dict:
    """Probe every subsystem before scanning and return a status report.

    Checks: Python imports, Playwright Chromium, AI API reachability,
    target reachability. Returns a dict the caller can render or log.
    The function never raises — every probe is wrapped so the scan
    can proceed even when a subsystem is down.
    """
    report = {
        'python': {'ok': True, 'detail': f'Python {sys.version.split()[0]}'},
        'imports': {'ok': True, 'detail': ''},
        'playwright': {'ok': False, 'detail': 'not checked'},
        'ai': {'ok': False, 'detail': 'no API key'},
        'target': {'ok': None, 'detail': 'no target'},
        'internet': {'ok': False, 'detail': ''},
    }

    # Critical imports
    try:
        import requests, bs4, lxml, rich, dns, dotenv  # noqa: F401
        report['imports']['detail'] = 'requests, bs4, lxml, rich, dns, dotenv OK'
    except ImportError as e:
        report['imports']['ok'] = False
        report['imports']['detail'] = f'missing: {e.name}'

    # Playwright
    try:
        import playwright  # noqa: F401
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            b = p.chromium.launch(headless=True, args=['--no-sandbox'])
            b.close()
        report['playwright'] = {'ok': True, 'detail': 'Chromium launches successfully'}
    except Exception as e:
        report['playwright'] = {'ok': False,
                                'detail': f'Playwright unavailable: {str(e)[:80]}'}

    # AI / OpenRouter
    api_key = os.getenv('OPENROUTER_API_KEY', '')
    if api_key and api_key != 'your_api_key_here':
        try:
            import requests as _req
            r = _req.get('https://openrouter.ai/api/v1/models',
                         headers={'Authorization': f'Bearer {api_key}'},
                         timeout=6)
            if r.status_code == 200:
                report['ai'] = {'ok': True, 'detail': 'OpenRouter authenticated'}
            elif r.status_code == 401:
                report['ai'] = {'ok': False, 'detail': 'OpenRouter rejected the API key (401)'}
            else:
                report['ai'] = {'ok': False, 'detail': f'OpenRouter HTTP {r.status_code}'}
        except Exception as e:
            report['ai'] = {'ok': False, 'detail': f'AI probe failed: {str(e)[:80]}'}
    else:
        report['ai'] = {'ok': False, 'detail': 'No OPENROUTER_API_KEY — fallback engine will be used'}

    # Internet
    try:
        sock = socket.create_connection(('8.8.8.8', 53), timeout=3)
        sock.close()
        report['internet'] = {'ok': True, 'detail': 'DNS port reachable'}
    except OSError as e:
        report['internet'] = {'ok': False, 'detail': f'No internet: {e}'}

    # Target
    if target_url:
        try:
            import requests as _req
            r = _req.get(target_url, timeout=8, verify=False, allow_redirects=True)
            report['target'] = {'ok': r.status_code < 500,
                                'detail': f'HTTP {r.status_code} from target'}
        except Exception as e:
            report['target'] = {'ok': False,
                                'detail': f'Target unreachable: {str(e)[:80]}'}

    return report


def render_health(report: dict) -> None:
    """Render the health report via Rich, if available; else fall back to text."""
    if not RICH_AVAIL:
        for k, v in report.items():
            mark = 'OK ' if v.get('ok') else ('-- ' if v.get('ok') is None else 'X  ')
            print(f'  {mark}{k}: {v.get("detail", "")}')
        return
    t = Table.grid(padding=(0, 2))
    t.add_column(width=3)
    t.add_column(style='bold', width=14)
    t.add_column(style='dim')
    for k, v in report.items():
        if v.get('ok') is True:
            icon = '[green]✓[/]'
        elif v.get('ok') is False:
            icon = '[yellow]![/]'
        else:
            icon = '[dim]-[/]'
        t.add_row(icon, k, v.get('detail', ''))
    from rich.panel import Panel
    console.print()
    console.print(Panel(t, title='[bold]Pre-flight Health Check[/]',
                        border_style='bright_cyan'))


def setup_environment(prompt_ready: bool = True):
    if not RICH_AVAIL:
        return True

    with Progress(SpinnerColumn(spinner_name='dots12', style='bright_cyan'),
                  TextColumn('[bold]{task.description}'),
                  transient=True, console=console) as p:
        p.add_task('[cyan]Checking dependencies...', total=None)
        ensure_dependencies(quiet=True)
    console.print('[green]  ✓ Dependencies verified[/]')

    from dotenv import load_dotenv, set_key
    load_dotenv(override=True)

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

    try:
        import playwright
    except ImportError:
        with Progress(SpinnerColumn(spinner_name='dots12', style='bright_cyan'),
                      TextColumn('[bold]{task.description}'),
                      transient=True, console=console) as p:
            p.add_task('[cyan]Installing Playwright browser engine (~150MB)...', total=None)
            ensure_playwright(quiet=True)
        console.print('[green]  ✓ Playwright Chromium installed[/]')

    # Run the pre-flight health check so the user sees a clear "all systems
    # ready" signal before authorising a scan against a live target.
    try:
        report = health_check(target_url=None)
        render_health(report)
    except Exception as e:
        if RICH_AVAIL:
            console.print(f'[yellow]Health check skipped: {e}[/]')

    if not prompt_ready:
        console.print()
        return True

    from rich.prompt import Confirm
    ready = Confirm.ask('[bold bright_cyan]Ready to start scanning?[/]', default=True)
    if ready:
        console.print()
        return True
    console.print('[yellow]Exiting. Run again when ready.[/]')
    return False
