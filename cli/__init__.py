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
