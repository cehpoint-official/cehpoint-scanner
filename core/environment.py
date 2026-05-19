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



def verify_ai_connection(api_key: str | None = None, model: str | None = None) -> tuple[bool, str]:
    """Make a small, real chat-completion request to confirm the configured
    OpenRouter key actually works. We try several free models in order so
    that a single rate-limited upstream provider does not cause a false
    "AI offline" verdict. Also queries /models first so a clearly-invalid
    key is reported as "invalid key" rather than as a rate-limit.

    Returns (ok, detail). Detail is either the responding model's one-line
    reply (proof of life) or a labelled error string."""
    key = (api_key if api_key is not None else os.getenv('OPENROUTER_API_KEY', '')) or ''
    if not key or key == 'your_api_key_here':
        return False, 'No API key set'

    import requests as _req
    headers = {
        'Authorization': f'Bearer {key}',
        'HTTP-Referer': 'https://github.com/cehpoint-official/cehpoint-scanner',
        'X-Title': 'Cehpoint Enterprise Security Scanner',
    }

    # Quick auth probe — distinguishes "bad key" from "rate-limited model"
    try:
        models_resp = _req.get('https://openrouter.ai/api/v1/models', headers=headers, timeout=10)
        if models_resp.status_code == 401:
            return False, 'OpenRouter rejected the key (HTTP 401 — invalid or revoked)'
        if models_resp.status_code == 403:
            return False, 'OpenRouter rejected the key (HTTP 403 — insufficient credit / restricted)'
    except Exception as e:
        return False, f'AI probe failed at /models: {str(e)[:140]}'

    # Chat probe — try several free models so a single rate-limited upstream
    # doesn't kill the verdict. First match wins.
    candidates = [model] if model else [
        'openrouter/auto:free',
        'meta-llama/llama-3.3-70b-instruct:free',
        'google/gemini-2.0-flash-exp:free',
        'mistralai/mistral-7b-instruct:free',
        'z-ai/glm-4.5-air:free',
    ]
    last_err = 'unknown'
    for m in [c for c in candidates if c]:
        try:
            resp = _req.post(
                'https://openrouter.ai/api/v1/chat/completions',
                headers=headers,
                json={
                    'model': m,
                    'messages': [{'role': 'user', 'content': 'Reply with exactly OK'}],
                    'max_tokens': 5,
                    'temperature': 0,
                },
                timeout=20,
            )
            if resp.status_code == 200:
                body = resp.json()
                msg = (body.get('choices', [{}])[0]
                            .get('message', {}).get('content', '') or '').strip()
                return True, f'{m} -> {msg or "(empty)"}'
            if resp.status_code in (401, 403):
                return False, f'OpenRouter rejected key ({resp.status_code}): {resp.text[:120]}'
            # 429 / 500-ish → try next model
            last_err = f'HTTP {resp.status_code} on {m}: {resp.text[:120]}'
        except Exception as e:
            last_err = f'exception on {m}: {str(e)[:140]}'
            continue

    return False, last_err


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
        console.print()
        console.print('[bold bright_cyan]── AI Copilot Setup ─────────────────────────────────────[/]')
        console.print('[dim]An OpenRouter API key unlocks: business-logic test generation, '
                      'false-positive triage, attack-chain synthesis, payload synthesis, '
                      'and remediation summarisation.[/]')
        console.print('[dim]Free tier is sufficient. Get one at: https://openrouter.ai/keys[/]')
        ans = Prompt.ask(
            '[bold yellow]OpenRouter API key[/] (press Enter to scan without AI)',
            default=''
        )
        if ans.strip():
            set_key(env_path, 'OPENROUTER_API_KEY', ans.strip())
            os.environ['OPENROUTER_API_KEY'] = ans.strip()
            api_key = ans.strip()
            console.print('[green]  ✓ API key saved to .env[/]')


    # Live-verify the AI link if a key is present so the user finds out NOW
    # (before any scan starts) whether the key is wrong, expired, or rate-
    # limited. Done in two attempts so a single network blip doesn't poison
    # the experience.
    if api_key:
        with Progress(SpinnerColumn(spinner_name='dots12', style='bright_cyan'),
                      TextColumn('[bold]{task.description}'),
                      transient=True, console=console) as p:
            p.add_task('[cyan]Verifying AI link (real chat-completion call)...', total=None)
            ok, detail = verify_ai_connection(api_key)
            if not ok:
                ok, detail = verify_ai_connection(api_key)
        if ok:
            console.print(f'[green]  ✓ AI link verified[/] [dim]({detail[:80]})[/]')
        else:
            console.print(f'[yellow]  ! AI link unavailable:[/] [dim]{detail[:120]}[/]')
            console.print('[dim]    Scan will proceed using the deterministic fallback engine.[/]')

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
