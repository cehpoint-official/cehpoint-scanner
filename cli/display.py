from cli import RICH_AVAIL, console, Table, Panel, Rule, box
from core.branding import BRAND, COLORS, SEVERITY_SYMBOLS


def show_results_summary(results, status):
    findings = results.get('findings', [])
    observations = results.get('observations', [])
    vulnerabilities = results.get('vulnerabilities', [f for f in findings if f.get('category') != 'observation'])
    stats = {'Critical': 0, 'High': 0, 'Medium': 0}
    for f in vulnerabilities:
        sev = f.get('severity', 'Info')
        if sev in stats: stats[sev] += 1
    obs_count = len(observations)
    duration = results.get('duration', 0)

    if RICH_AVAIL:
        from cli import Align
        t = Table(box=box.SIMPLE_HEAVY, show_header=False, title=None, padding=(0, 2))
        t.add_column(style='bold', width=14)
        t.add_column(style='bold', justify='right')
        sev_order = [('Critical', 'red'), ('High', 'orange1'), ('Medium', 'yellow')]
        for sev, color in sev_order:
            count = stats.get(sev, 0)
            symbol = SEVERITY_SYMBOLS.get(sev, '')
            t.add_row(f'[{color}]{symbol} {sev}[/]', str(count))
        t.add_row('', '')
        t.add_row('[bold]Vulnerabilities[/]', f'[bold]{len(vulnerabilities)}[/]')
        if obs_count:
            t.add_row('[dim]Observations (not vulns)[/]', f'[dim]{obs_count}[/]')
        t.add_row('[dim]Duration[/]', f'[dim]{duration:.1f}s[/]')
        console.print()
        console.print(Panel(Align.center(t), title=f'[{COLORS["accent"]}]Vulnerability Summary[/]',
                            border_style='bright_cyan', box=box.ROUNDED, padding=(1, 4)))
        console.print()

        if stats.get('Critical', 0) or stats.get('High', 0):
            console.print(f'[bold red]{"!"*60}[/]')
            console.print(f'[bold red]  ⚠  CRITICAL / HIGH severity findings detected![/]')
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
        if techs: details.add_row('Technologies:', f'[dim]{", ".join(techs[:10])}[/]')
        ports = network.get('ports', [])
        if ports: details.add_row('Open Ports:', f'[dim]{", ".join(str(p["port"]) for p in ports[:8])}[/]')
        ip = network.get('ip', '')
        if ip: details.add_row('Target IP:', f'[dim]{ip}[/]')
        ct = adv.get('ct', [])
        if ct: details.add_row('Subdomains:', f'[dim]{len(ct)} found via crt.sh[/]')
        buckets = adv.get('buckets', [])
        if buckets: details.add_row('Cloud Buckets:', f'[dim]{len(buckets)} found[/]')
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
              f'Medium: {stats.get("Medium",0)}')
        if obs_count:
            print(f'Observations: {obs_count}')
        print(f'Duration: {duration:.1f}s')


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
        console.print(Panel(content, title=f'[{sev_color}]{"!" if sev in ["Critical","High"] else "i"} #{i} {sev}[/]',
                            border_style=sev_color, box=box.ROUNDED, padding=(0, 1)))
    if len(filtered) > 10:
        console.print(f'[dim]... and {len(filtered) - 10} more findings[/]')
