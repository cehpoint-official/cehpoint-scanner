from cli import RICH_AVAIL, console
from core.branding import BRAND, BANNER, COLORS, PHASE_ICONS, PHASE_DESCRIPTIONS, SEVERITY_SYMBOLS


def show_banner():
    if RICH_AVAIL:
        from cli import Align, Panel, box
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


def console_print(*args, **kwargs):
    if RICH_AVAIL:
        console.print(*args, **kwargs)
    else:
        print(*args)
