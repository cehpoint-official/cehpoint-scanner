import os, sys

from cli import RICH_AVAIL, console, Table, Progress, SpinnerColumn, TextColumn
from core.dependency_manager import ensure_dependencies, ensure_playwright


def setup_environment():
    if not RICH_AVAIL:
        return True

    with Progress(SpinnerColumn(spinner_name='dots12', style='bright_cyan'),
                  TextColumn('[bold]{task.description}'),
                  transient=True, console=console) as p:
        p.add_task('[cyan]Checking dependencies...', total=None)
        ensure_dependencies(quiet=True)
    console.print('[green]  ✓ Dependencies verified[/]')

    from dotenv import load_dotenv, set_key
    load_dotenv()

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

    t = Table.grid(padding=(0, 2))
    t.add_column(style='green', width=4)
    t.add_column(style='dim')
    t.add_row('', '[bold]Setup Complete[/]')
    t.add_row('  ✓', f'API Key: [{"green" if api_key else "yellow"}]{"Configured" if api_key else "Not set (fallback mode)"}[/]')
    t.add_row('  ✓', 'Dependencies: [green]Installed[/]')
    t.add_row('  ✓', 'Reports: [dim]./reports/[/]')
    t.add_row('', '')

    from rich.prompt import Confirm
    ready = Confirm.ask('[bold bright_cyan]Ready to start scanning?[/]', default=True)
    if ready:
        console.print()
        return True
    console.print('[yellow]Exiting. Run again when ready.[/]')
    return False
