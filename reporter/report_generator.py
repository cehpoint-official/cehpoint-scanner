import json
import os
from datetime import datetime
from utils.helpers import html_escape


CSS = """
* { margin: 0; padding: 0; box-sizing: border-box; }
:root {
  --bg: #0b0f1a; --bg2: #111827; --bg3: #1a2332; --border: #1e293b;
  --text: #e2e8f0; --text2: #94a3b8; --text3: #64748b;
  --accent: #3b82f6; --accent2: #2563eb; --danger: #ef4444;
  --success: #22c55e; --warning: #f59e0b; --info: #06b6d4;
}
[data-theme="light"] {
  --bg: #f8fafc; --bg2: #ffffff; --bg3: #f1f5f9; --border: #e2e8f0;
  --text: #0f172a; --text2: #475569; --text3: #94a3b8;
}
body { font-family: 'Inter','Segoe UI',system-ui,sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }
.container { max-width: 1280px; margin: 0 auto; padding: 0 24px; }

/* Header */
.hero { background: linear-gradient(135deg,#0a0e1a 0%,#0f1a2e 50%,#0a0e1a 100%); padding: 50px 0 35px; border-bottom: 1px solid var(--border); position: relative; overflow: hidden; }
.hero::before { content: ''; position: absolute; top: -50%; left: -50%; width: 200%; height: 200%; background: radial-gradient(circle at 30% 50%,rgba(59,130,246,0.08) 0%,transparent 60%),radial-gradient(circle at 70% 50%,rgba(239,68,68,0.05) 0%,transparent 60%); }
.hero .logo-text { font-size: 1em; font-weight: 700; letter-spacing: .15em; color: var(--accent); margin-bottom: 4px; position: relative; }
.hero h1 { font-size: 2.2em; font-weight: 700; background: linear-gradient(135deg,#60a5fa,#a78bfa); -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin-bottom: 6px; position: relative; }
.hero .sub { color: var(--text2); font-size: 0.95em; margin-bottom: 16px; position: relative; }
.hero .byline { font-size: 0.78em; color: var(--text3); margin-bottom: 16px; position: relative; }
.hero .meta-bar { display: flex; flex-wrap: wrap; gap: 8px; position: relative; }
.hero .meta-bar span { background: rgba(255,255,255,0.05); border: 1px solid rgba(255,255,255,0.1); padding: 6px 14px; border-radius: 8px; font-size: 0.82em; color: var(--text2); }

/* Controls */
.controls { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; margin: 24px 0; padding: 16px 20px; background: var(--bg2); border: 1px solid var(--border); border-radius: 12px; }
.controls input, .controls select { background: var(--bg3); border: 1px solid var(--border); color: var(--text); padding: 8px 14px; border-radius: 8px; font-size: 0.9em; }
.controls input:focus, .controls select:focus { outline: none; border-color: var(--accent); }
.controls input { flex: 1; min-width: 200px; }
.theme-btn { margin-left: auto; padding: 8px 16px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg3); color: var(--text); cursor: pointer; font-size: 0.85em; transition: .2s; }
.theme-btn:hover { border-color: var(--accent); }
.count-badge { font-size: 0.85em; color: var(--text2); }

/* Dashboard */
.dashboard { display: grid; grid-template-columns: repeat(auto-fit,minmax(160px,1fr)); gap: 12px; margin-bottom: 28px; }
.kpi { background: var(--bg2); border: 1px solid var(--border); border-radius: 12px; padding: 18px; text-align: center; transition: .3s; }
.kpi:hover { transform: translateY(-2px); box-shadow: 0 8px 25px rgba(0,0,0,0.2); }
.kpi .num { font-size: 2em; font-weight: 700; }
.kpi .label { font-size: 0.78em; color: var(--text2); text-transform: uppercase; letter-spacing: .05em; margin-top: 4px; }

/* Score ring */
.score-section { display: flex; gap: 30px; align-items: center; flex-wrap: wrap; background: var(--bg2); border: 1px solid var(--border); border-radius: 16px; padding: 30px; margin-bottom: 28px; }
.ring { width: 130px; height: 130px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 2.4em; font-weight: 800; position: relative; flex-shrink: 0; }
.ring svg { position: absolute; top: 0; left: 0; transform: rotate(-90deg); }
.ring svg circle { fill: none; stroke-width: 6; cx: 65; cy: 65; r: 58; }
.ring .bg { stroke: var(--bg3); }
.ring.val { stroke: var(--accent); stroke-dasharray: 364.4; stroke-dashoffset: calc(364.4 - 364.4 * var(--pct) / 100); stroke-linecap: round; transition: stroke-dashoffset 1s ease; }
.score-details { flex: 1; }
.score-details p { margin: 4px 0; color: var(--text2); font-size: 0.92em; }
.score-details strong { color: var(--text); }

/* Severity chart */
.chart-section { background: var(--bg2); border: 1px solid var(--border); border-radius: 16px; padding: 24px; margin-bottom: 28px; }
.chart-section h3 { font-size: 1.1em; font-weight: 600; margin-bottom: 16px; color: var(--text); }
.chart-bars { display: flex; flex-direction: column; gap: 8px; }
.chart-row { display: flex; align-items: center; gap: 12px; }
.chart-row .lbl { width: 70px; font-size: 0.85em; color: var(--text2); }
.chart-row .track { flex: 1; height: 28px; background: var(--bg3); border-radius: 6px; overflow: hidden; }
.chart-row .fill { height: 100%; border-radius: 6px; display: flex; align-items: center; padding-left: 10px; color: #fff; font-size: 0.78em; font-weight: 600; transition: width 1s ease; min-width: 0; }
.chart-row .cnt { width: 30px; text-align: right; font-weight: 600; color: var(--text2); }

/* Findings list */
.findings { display: flex; flex-direction: column; gap: 12px; margin-bottom: 28px; }
.finding { background: var(--bg2); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; transition: .2s; display: none; }
.finding.show { display: block; }
.finding:hover { border-color: var(--accent2); }
.finding-header { display: flex; align-items: center; gap: 12px; padding: 14px 20px; cursor: pointer; user-select: none; }
.finding-header:hover { background: rgba(59,130,246,0.03); }
.finding-header .chev { color: var(--text3); transition: transform .2s; font-size: 0.8em; }
.finding-header .chev.open { transform: rotate(90deg); }
.finding-header .type { font-weight: 600; font-size: 0.92em; flex: 1; }
.badge { padding: 3px 10px; border-radius: 20px; font-size: 0.7em; font-weight: 700; text-transform: uppercase; letter-spacing: .03em; white-space: nowrap; }
.verified-badge { padding: 2px 8px; border-radius: 10px; font-size: 0.65em; font-weight: 600; white-space: nowrap; margin-left: 6px; }
.tag { display: inline-flex; padding: 2px 8px; border-radius: 4px; font-size: 0.72em; background: var(--bg3); color: var(--text2); border: 1px solid var(--border); margin: 1px; }

/* Finding body */
.finding-body { padding: 0 20px 20px; display: none; }
.finding-body.open { display: block; }
.section { margin-bottom: 14px; }
.section h4 { font-size: 0.78em; text-transform: uppercase; letter-spacing: .04em; color: var(--accent); margin-bottom: 6px; }
.section p, .section li { font-size: 0.9em; color: var(--text2); }
.section ul { list-style: none; }
.section li { padding: 3px 0 3px 16px; position: relative; }
.section li::before { content: '\\25B8'; position: absolute; left: 0; color: var(--accent); }
.code { background: var(--bg); padding: 12px; border-radius: 8px; font-family: 'JetBrains Mono','Consolas',monospace; font-size: 0.8em; color: #e2e8f0; overflow-x: auto; border: 1px solid var(--border); white-space: pre-wrap; word-break: break-all; }
.grid { display: grid; grid-template-columns: repeat(auto-fit,minmax(180px,1fr)); gap: 10px; }
.g-item { background: var(--bg); padding: 8px 12px; border-radius: 8px; border: 1px solid var(--border); }
.g-item .l { font-size: 0.7em; color: var(--text3); text-transform: uppercase; }
.g-item .v { font-weight: 600; font-size: 0.9em; color: var(--text); }

/* AI Box */
.ai-box { background: var(--bg2); border: 1px solid var(--accent); border-radius: 16px; padding: 24px; margin-bottom: 28px; }
.ai-box h3 { color: var(--accent); margin-bottom: 12px; }
.ai-box p, .ai-box li { color: var(--text2); font-size: 0.9em; }

/* Compliance */
.compliance { background: var(--bg2); border: 1px solid var(--border); border-radius: 16px; padding: 24px; margin-bottom: 28px; }
.compliance h3 { font-size: 1.1em; margin-bottom: 16px; }
.c-grid { display: grid; grid-template-columns: repeat(auto-fit,minmax(200px,1fr)); gap: 12px; }
.c-card { background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
.c-card h4 { font-size: 0.9em; margin-bottom: 6px; }
.c-stat { display: inline-block; padding: 2px 10px; border-radius: 4px; font-size: 0.8em; font-weight: 600; }

/* Footer */
.footer { text-align: center; padding: 30px 0; border-top: 1px solid var(--border); margin-top: 20px; color: var(--text3); font-size: 0.82em; }

/* Responsive */
@media (max-width: 768px) {
  .hero h1 { font-size: 1.6em; }
  .dashboard { grid-template-columns: repeat(3,1fr); }
  .controls { flex-direction: column; }
  .controls input { width: 100%; }
}
@media print {
  .theme-btn, .controls { display: none; }
  .finding-body { display: block !important; }
}
"""


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{TITLE}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.umd.min.js"></script>
<style>{CSS}</style>
</head>
<body>

<div class="hero">
<div class="container">
<div class="logo-text">CEHPOINT</div>
<h1>Enterprise Security Audit Report</h1>
<p class="sub">Automated Penetration Testing &bull; Source Analysis &bull; Compliance Assessment</p>
<p class="byline">Prepared by Jit Banerjee — Cehpoint Enterprise Security Scanner v4.0</p>
<div class="meta-bar">
<span>Target: {TARGET}</span>
<span>Date: {DATE}</span>
<span>Findings: {COUNT}</span>
<span class="risk-{RISK}">Risk: {RISK}</span>
</div>
</div>
</div>

<div class="container">

<div class="controls">
<input type="text" id="search" placeholder="Search findings..." oninput="filterFindings()">
<select id="sevFilter" onchange="filterFindings()">
<option value="all">All Severities</option>
<option value="Critical">Critical</option>
<option value="High">High</option>
<option value="Medium">Medium</option>
<option value="Low">Low</option>
<option value="Info">Info</option>
</select>
<select id="catFilter" onchange="filterFindings()">
<option value="all">All Categories</option>
<option value="web">Web</option>
<option value="source_code">Source Code</option>
</select>
<select id="verFilter" onchange="filterFindings()">
<option value="all">All Verifications</option>
<option value="verified">Verified</option>
<option value="unverified">Unverified</option>
</select>
<span class="count-badge" id="countBadge">Showing {COUNT} findings</span>
<button class="theme-btn" onclick="toggleTheme()">Toggle Theme</button>
</div>

<div class="dashboard">
{DASHBOARD}
</div>

<div class="score-section">
{RING}
<div class="score-details">
{SCORE_DETAILS}
</div>
</div>

<div class="chart-section" style="display:flex;flex-wrap:wrap;gap:20px;">
<div style="flex:1;min-width:280px;background:var(--bg2);border:1px solid var(--border);border-radius:16px;padding:20px;">
<h3 style="margin-bottom:12px;font-size:1em;">Severity Distribution</h3>
<canvas id="severityChart" height="200"></canvas>
</div>
<div style="flex:1;min-width:280px;background:var(--bg2);border:1px solid var(--border);border-radius:16px;padding:20px;">
<h3 style="margin-bottom:12px;font-size:1em;">Compliance Coverage</h3>
<canvas id="complianceChart" height="200"></canvas>
</div>
</div>

{COMPLIANCE}

{AI_ANALYSIS}

<h2 style="margin-bottom:16px;font-size:1.3em;">Detailed Findings</h2>
<div class="findings">
{FINDINGS}
</div>

{CRAWL}

<div class="footer">
<p><strong>Cehpoint Enterprise Security Scanner</strong> v4.0 &bull; by Jit Banerjee</p>
<p>Generated {DATE} &bull; Classification: <strong>CONFIDENTIAL</strong></p>
<p style="margin-top:6px;font-size:0.75em;color:var(--text3);">This report contains confidential security assessment results. Handle in accordance with your organization's security policies.</p>
</div>

</div>

<script>
const CHART_DATA = {CHART_DATA};

function toggleTheme() {{
  const html = document.documentElement;
  const current = html.getAttribute('data-theme');
  const next = current === 'dark' ? 'light' : 'dark';
  html.setAttribute('data-theme', next);
  localStorage.setItem('theme', next);
}}

(function() {{
  const saved = localStorage.getItem('theme');
  if (saved) document.documentElement.setAttribute('data-theme', saved);
}})();

function initCharts() {{
  const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
  const gridColor = isDark ? 'rgba(148,163,184,0.2)' : 'rgba(71,85,105,0.2)';
  const textColor = isDark ? '#94a3b8' : '#475569';

  const sevCtx = document.getElementById('severityChart');
  if (sevCtx) {{
    new Chart(sevCtx, {{
      type: 'bar',
      data: {{
        labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
        datasets: [{{
          label: 'Findings',
          data: CHART_DATA.severity,
          backgroundColor: ['#ef4444', '#f59e0b', '#eab308', '#06b6d4', '#64748b'],
          borderRadius: 6,
        }}]
      }},
      options: {{
        responsive: true,
        maintainAspectRatio: false,
        plugins: {{ legend: {{ display: false }} }},
        scales: {{
          y: {{ beginAtZero: true, ticks: {{ color: textColor, stepSize: 1 }}, grid: {{ color: gridColor }} }},
          x: {{ ticks: {{ color: textColor }}, grid: {{ display: false }} }}
        }}
      }}
    }});
  }}

  const compCtx = document.getElementById('complianceChart');
  if (compCtx) {{
    new Chart(compCtx, {{
      type: 'radar',
      data: {{
        labels: CHART_DATA.compliance_labels,
        datasets: [{{
          label: 'Compliance %',
          data: CHART_DATA.compliance_pcts,
          backgroundColor: 'rgba(59,130,246,0.2)',
          borderColor: '#3b82f6',
          pointBackgroundColor: '#3b82f6',
          pointRadius: 4,
        }}]
      }},
      options: {{
        responsive: true,
        maintainAspectRatio: false,
        scales: {{
          r: {{ min: 0, max: 100, ticks: {{ color: textColor, stepSize: 20 }}, grid: {{ color: gridColor }}, pointLabels: {{ color: textColor }} }}
        }},
        plugins: {{ legend: {{ display: false }} }}
      }}
    }});
  }}
}}

function filterFindings() {{
  const search = document.getElementById('search').value.toLowerCase();
  const sev = document.getElementById('sevFilter').value;
  const cat = document.getElementById('catFilter').value;
  const ver = document.getElementById('verFilter').value;
  const items = document.querySelectorAll('.finding');
  let count = 0;
  items.forEach(el => {{
    const text = el.textContent.toLowerCase();
    const sevMatch = sev === 'all' || el.dataset.severity === sev;
    const catMatch = cat === 'all' || el.dataset.category === cat;
    const verMatch = ver === 'all' || el.dataset.verified === ver;
    const searchMatch = !search || text.includes(search);
    const show = sevMatch && catMatch && verMatch && searchMatch;
    el.classList.toggle('show', show);
    if (show) count++;
  }});
  document.getElementById('countBadge').textContent = 'Showing ' + count + ' findings';
  const bars = document.querySelectorAll('.chart-row');
  bars.forEach(bar => {{
    const sevType = bar.dataset.severity;
    if (sev !== 'all' && sevType !== sev) {{
      bar.style.display = 'none';
    }} else {{
      bar.style.display = 'flex';
    }}
  }});
}}

document.querySelectorAll('.finding-header').forEach(h => {{
  h.addEventListener('click', () => {{
    const body = h.nextElementSibling;
    const ch = h.querySelector('.chev');
    body.classList.toggle('open');
    ch.classList.toggle('open');
  }});
}});

initCharts();
filterFindings();
</script>
</body>
</html>"""


class ReportGenerator:
    COLORS = {'Critical': '#ef4444', 'High': '#f59e0b', 'Medium': '#eab308', 'Low': '#06b6d4', 'Info': '#64748b'}

    def __init__(self, target_url, findings, crawl_results, ai_analysis=None, source_findings=None):
        self.target_url = target_url
        self.source_findings = source_findings or []
        self.crawl_results = crawl_results
        self.ai_analysis = ai_analysis
        self.timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        self.all_findings = self._deduplicate(
            sorted(findings + (self.source_findings or []),
                   key=lambda x: ({'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}.get(x.get('severity', 'Info'), 5),
                                   x.get('type', '')))
        )

    def _deduplicate(self, f_list):
        seen = set()
        u = []
        for f in f_list:
            k = (f.get('type', ''), f.get('url', ''), str(f.get('description', ''))[:80])
            if k not in seen:
                seen.add(k)
                u.append(f)
        return u

    def generate_html(self):
        summary = self._gen_summary()
        score = self._calc_score(summary)
        risk = 'CRITICAL' if score < 30 else 'HIGH' if score < 50 else 'MEDIUM' if score < 80 else 'LOW'

        return HTML_TEMPLATE.format(
            CSS=CSS,
            TITLE=f'Security Audit Report — {html_escape(self.target_url)}',
            TARGET=html_escape(self.target_url),
            DATE=self.timestamp,
            COUNT=len(self.all_findings),
            RISK=risk,
            DASHBOARD=self._render_kpis(summary, score, risk),
            RING=self._render_ring(score, risk),
            SCORE_DETAILS=self._render_score_details(summary, score),
            CHART_DATA=self._render_chart_data(summary),
            COMPLIANCE=self._render_compliance(summary),
            AI_ANALYSIS=self._render_ai(),
            FINDINGS=self._render_findings(),
            CRAWL=self._render_crawl(),
        )

    def _gen_summary(self):
        s = {k: 0 for k in self.COLORS}
        for f in self.all_findings:
            sev = f.get('severity', 'Info')
            if sev in s: s[sev] += 1
        return s

    def _calc_score(self, s):
        w = {'Critical': 25, 'High': 15, 'Medium': 10, 'Low': 5, 'Info': 1}
        total = sum(count * w.get(sev, 1) for sev, count in s.items())
        return max(0, min(100, 100 - total))

    def _render_kpis(self, s, score, risk):
        cards = ''
        for sev in ['Critical', 'High', 'Medium', 'Low', 'Info']:
            cards += f'<div class="kpi"><div class="num" style="color:{self.COLORS[sev]}">{s.get(sev,0)}</div><div class="label">{sev}</div></div>'
        cards += f'<div class="kpi"><div class="num" style="color:{self.COLORS.get(risk,"#3b82f6")}">{score}</div><div class="label">Score</div></div>'
        verified = sum(1 for f in self.all_findings if f.get('verified'))
        total = len(self.all_findings) or 1
        pct = round(verified / total * 100)
        cards += f'<div class="kpi"><div class="num" style="color:#22c55e">{pct}%</div><div class="label">Verified</div></div>'
        return cards

    def _render_ring(self, score, risk):
        color = {'CRITICAL': '#ef4444', 'HIGH': '#f59e0b', 'MEDIUM': '#eab308', 'LOW': '#22c55e'}.get(risk, '#3b82f6')
        return f'''<div class="ring" style="--pct:{score}"><svg viewBox="0 0 130 130"><circle class="bg" cx="65" cy="65" r="58"/><circle class="val" cx="65" cy="65" r="58" style="stroke:{color}"/></svg><span style="color:{color}">{score}</span></div>'''

    def _render_score_details(self, s, score):
        total = sum(s.values())
        web = len(self.all_findings) - len(self.source_findings)
        src = len(self.source_findings)
        cvss_scores = [f.get('cvss', {}).get('score', 0) for f in self.all_findings if f.get('cvss')]
        avg = round(sum(cvss_scores) / len(cvss_scores), 1) if cvss_scores else 0
        mx = max(cvss_scores) if cvss_scores else 0
        pages = len(self.crawl_results.get('pages', []))
        forms = len(self.crawl_results.get('forms', []))
        verified = sum(1 for f in self.all_findings if f.get('verified'))
        unverified = total - verified
        return f'''<p><strong>Overall Security Score:</strong> {score}/100</p>
<p><strong>{total}</strong> total findings - Critical: {s.get("Critical",0)} High: {s.get("High",0)} Medium: {s.get("Medium",0)}</p>
<p><strong>{web}</strong> web findings &bull; <strong>{src}</strong> source code findings</p>
<p>Avg CVSS: {avg} &bull; Max CVSS: {mx}</p>
<p>Cross-Verification: <strong style="color:#22c55e">{verified} verified</strong> &bull; <strong style="color:#ef4444">{unverified} unverified</strong></p>
<p><strong>{pages}</strong> pages crawled &bull; <strong>{forms}</strong> forms discovered</p>'''

    def _render_chart_data(self, s):
        sev_counts = [s.get(k, 0) for k in ['Critical', 'High', 'Medium', 'Low', 'Info']]
        fws = {'PCI DSS': 12, 'GDPR': 8, 'HIPAA': 10, 'ISO 27001': 14, 'SOC 2': 9}
        sw = {'Critical': 3, 'High': 2, 'Medium': 1, 'Low': 0.5, 'Info': 0}
        fail_score = sum(sw.get(sev, 0) * cnt for sev, cnt in s.items())
        labels = list(fws.keys())
        pcts = []
        for name, total_ctl in fws.items():
            failed = min(total_ctl, max(0, int(fail_score * 0.3)))
            pcts.append(round((total_ctl - failed) / total_ctl * 100))
        return _json.dumps({'severity': sev_counts, 'compliance_labels': labels, 'compliance_pcts': pcts})

    def _render_compliance(self, s):
        fws = {'PCI DSS': 12, 'GDPR': 8, 'HIPAA': 10, 'ISO 27001': 14, 'SOC 2': 9}
        sw = {'Critical': 3, 'High': 2, 'Medium': 1, 'Low': 0.5, 'Info': 0}
        fail_score = sum(sw.get(sev, 0) * cnt for sev, cnt in s.items())

        cards = ''
        for name, total_ctl in fws.items():
            failed = min(total_ctl, max(0, int(fail_score * 0.3)))
            pct = round((total_ctl - failed) / total_ctl * 100)
            color = '#22c55e' if pct >= 80 else '#eab308' if pct >= 50 else '#ef4444'
            cards += f'''<div class="c-card"><h4>{name}</h4><span class="c-stat" style="background:{color}20;color:{color};border:1px solid {color}">{pct}% Compliant</span>
<p style="color:var(--text3);font-size:0.8em;margin-top:6px;">{total_ctl - failed}/{total_ctl} controls</p></div>'''
        return f'<div class="compliance"><h3>Compliance Impact Assessment</h3><div class="c-grid">{cards}</div></div>'

    def _render_ai(self):
        if not self.ai_analysis: return ''
        a = self.ai_analysis if isinstance(self.ai_analysis, dict) else {}
        html = '<div class="ai-box"><h3>AI-Assisted Analysis</h3>'
        if 'error' in a:
            html += f'<p style="color:var(--danger)">{a["error"]}</p>'
        else:
            if a.get('analysis'): html += f'<p><strong>Summary:</strong> {a["analysis"]}</p>'
            if a.get('recommendations'):
                html += '<p><strong>Recommendations:</strong></p><ul>' + ''.join(f'<li>{r}</li>' for r in a['recommendations'][:5]) + '</ul>'
        return html + '</div>'

    def _render_findings(self):
        if not self.all_findings:
            return '<div style="background:var(--bg2);border:1px solid var(--border);border-radius:12px;padding:30px;text-align:center;"><p style="color:var(--success);font-size:1.1em;">No vulnerabilities identified.</p></div>'

        html = ''
        for i, f in enumerate(self.all_findings, 1):
            sev = f.get('severity', 'Info')
            cat = f.get('category', 'web')
            cvss = f.get('cvss', {})
            risk = f.get('risk_assessment', {})
            poc = f.get('poc', {})
            color = self.COLORS.get(sev, '#64748b')

            verified = f.get('verified', False)
            ver_badge = f'<span class="verified-badge" style="background:#22c55e20;color:#22c55e;border:1px solid #22c55e;">VERIFIED</span>' if verified else \
                        f'<span class="verified-badge" style="background:#ef444420;color:#ef4444;border:1px solid #ef4444;">UNVERIFIED</span>'
            ver_data = 'verified' if verified else 'unverified'

            html += f'''<div class="finding show" data-severity="{sev}" data-category="{cat}" data-verified="{ver_data}">
<div class="finding-header">
<span class="chev">&#9654;</span>
<span class="type">#{i} {html_escape(f.get("type","Unknown"))}</span>
{ver_badge}
<span class="badge" style="background:{color};color:#fff">{sev}</span>
<span class="tag">CVSS {cvss.get("score","N/A")}</span>
<span class="tag">{cat.replace("_"," ").title()}</span>
</div>
<div class="finding-body">
<div class="section"><h4>Location</h4><div class="grid">
<div class="g-item"><div class="l">URL / File</div><div class="v">{html_escape(f.get("url","N/A"))}</div></div>
{f'<div class="g-item"><div class="l">Line</div><div class="v">{f.get("line","")}</div></div>' if f.get("line") else ''}
<div class="g-item"><div class="l">Severity</div><div class="v" style="color:{color}">{sev}</div></div>
<div class="g-item"><div class="l">CVSS Vector</div><div class="v" style="font-size:0.8em">{cvss.get("vector","")}</div></div>
</div></div>'''

            html += f'''<div class="section"><h4>Description</h4><p>{html_escape(f.get("description",""))}</p></div>'''
            if f.get('business_impact'):
                html += f'<div class="section"><h4>Business Impact</h4><p>{html_escape(f["business_impact"])}</p></div>'

            html += f'''<div class="section"><h4>Risk Assessment</h4><div class="grid">
<div class="g-item"><div class="l">Likelihood</div><div class="v">{risk.get("likelihood","N/A")}</div></div>
<div class="g-item"><div class="l">Impact</div><div class="v">{risk.get("impact","N/A")}</div></div>
<div class="g-item"><div class="l">Overall Risk</div><div class="v" style="color:{color}">{risk.get("risk","N/A")}</div></div>
</div></div>'''

            ver = f.get('verification', {})
            if ver:
                vcolor = '#22c55e' if ver.get('verified') else '#ef4444'
                vstatus = 'VERIFIED' if ver.get('verified') else 'UNVERIFIED'
                html += f'''<div class="section"><h4>Cross-Verification</h4><div class="grid">
<div class="g-item"><div class="l">Status</div><div class="v" style="color:{vcolor}">{vstatus}</div></div>
<div class="g-item"><div class="l">Method</div><div class="v">{html_escape(ver.get("method",""))}</div></div>
<div class="g-item"><div class="l">Confidence</div><div class="v">{ver.get("confidence","").title()}</div></div>
</div><p style="color:var(--text2);font-size:0.85em;margin-top:6px;">{html_escape(ver.get("detail",""))}</p></div>'''

            if f.get('evidence'):
                html += f'<div class="section"><h4>Evidence</h4><div class="code">{html_escape(f["evidence"])}</div></div>'

            curl = poc.get('curl_command', '')
            if curl:
                html += f'<div class="section"><h4>Proof of Concept</h4><div class="code">{html_escape(curl)}</div></div>'
            if poc.get('poc'):
                html += f'<div class="section"><h4>Exploit PoC</h4><div class="code">{html_escape(poc["poc"][:600])}</div></div>'
            if f.get('reproduction_steps'):
                html += '<div class="section"><h4>Reproduction</h4><ul>' + ''.join(f'<li>{html_escape(s)}</li>' for s in f['reproduction_steps']) + '</ul></div>'
            if f.get('remediation'):
                html += '<div class="section"><h4>Remediation</h4><ul>' + ''.join(f'<li>{html_escape(r)}</li>' for r in f['remediation'][:5]) + '</ul></div>'
            if f.get('compliance'):
                html += '<div class="section"><h4>Compliance</h4><p>' + ' '.join(f'<span class="tag">{html_escape(c)}</span>' for c in f['compliance']) + '</p></div>'

            html += '</div></div>'
        return html

    def _render_crawl(self):
        pages = self.crawl_results.get('pages', [])
        if not pages: return ''
        forms = self.crawl_results.get('forms', [])
        endpoints = self.crawl_results.get('endpoints', set())
        js = self.crawl_results.get('js_files', [])
        ext = self.crawl_results.get('external_links', set())
        html = '<div class="chart-section"><h3>Crawl Results</h3><div class="grid">'
        html += f'<div class="g-item"><div class="l">Pages Crawled</div><div class="v">{len(pages)}</div></div>'
        html += f'<div class="g-item"><div class="l">Forms Found</div><div class="v">{len(forms)}</div></div>'
        html += f'<div class="g-item"><div class="l">Endpoints</div><div class="v">{len(endpoints)}</div></div>'
        html += f'<div class="g-item"><div class="l">JS Files</div><div class="v">{len(js)}</div></div>'
        html += f'<div class="g-item"><div class="l">External Links</div><div class="v">{len(ext)}</div></div>'
        html += '</div>'
        if forms:
            html += '<p style="color:var(--text2);margin-top:12px;font-size:0.85em;">Forms requiring review:</p><ul>'
            for form in forms[:8]:
                html += f'<li style="font-size:0.85em;color:var(--text2);">{form["method"]} {html_escape(form["url"])} ({len(form["inputs"])} params)</li>'
            html += '</ul>'
        return html + '</div>'

    def save_report(self, filepath=None):
        if not filepath:
            safe = self.target_url.replace('https://', '').replace('http://', '').replace('/', '_').replace(':', '_')
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')
            filepath = f'report_{safe}_{ts}.html'
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(self.generate_html())
        return filepath

    def generate_json_report(self):
        return json.dumps({
            'tool': 'Cehpoint Enterprise Security Scanner v4.0',
            'author': 'Jit Banerjee',
            'company': 'Cehpoint',
            'generated': self.timestamp,
            'target': self.target_url,
            'total_findings': len(self.all_findings),
            'findings': self.all_findings,
            'ai_analysis': self.ai_analysis
        }, indent=2)
