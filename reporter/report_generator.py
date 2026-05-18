import json
import os
import base64
from datetime import datetime
from utils.helpers import html_escape

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


CSS = """
* { margin: 0; padding: 0; box-sizing: border-box; }
:root {
  --bg: #f8fafc; --bg2: #ffffff; --bg3: #f1f5f9; --border: #e2e8f0;
  --text: #1a202c; --text2: #475569; --text3: #64748b;
  --accent: #2563eb; --accent2: #1d4ed8; --danger: #dc2626;
  --success: #16a34a; --warning: #d97706; --info: #0891b2; --purple: #9333ea;
}
[data-theme="dark"] {
  --bg: #0b0f1a; --bg2: #111827; --bg3: #1a2332; --border: #1e293b;
  --text: #e2e8f0; --text2: #94a3b8; --text3: #64748b;
}
body { font-family: 'Inter','Segoe UI',system-ui,sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }
.container { max-width: 1280px; margin: 0 auto; padding: 0 24px; }

/* ===== ANIMATIONS ===== */
@keyframes fadeIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
@keyframes slideIn { from { opacity: 0; transform: translateX(-10px); } to { opacity: 1; transform: translateX(0); } }
@keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.6; } }
@keyframes countUp { from { opacity: 0; transform: scale(0.5); } to { opacity: 1; transform: scale(1); } }
.anim-fade { animation: fadeIn 0.4s ease forwards; }
.anim-slide { animation: slideIn 0.3s ease forwards; }

/* ===== HERO ===== */
.hero { background: linear-gradient(135deg,#0a0e1a 0%,#0f1a2e 50%,#0a0e1a 100%); padding: 50px 0 35px; border-bottom: 1px solid var(--border); position: relative; overflow: hidden; }
.hero::before { content: ''; position: absolute; top: -50%; left: -50%; width: 200%; height: 200%; background: radial-gradient(circle at 30% 50%,rgba(59,130,246,0.08) 0%,transparent 60%),radial-gradient(circle at 70% 50%,rgba(239,68,68,0.05) 0%,transparent 60%); }
.hero .logo-text { font-size: 1em; font-weight: 700; letter-spacing: .15em; color: var(--accent); margin-bottom: 4px; position: relative; }
.hero h1 { font-size: 2.2em; font-weight: 700; background: linear-gradient(135deg,#60a5fa,#a78bfa); -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin-bottom: 6px; position: relative; }
.hero .sub { color: var(--text2); font-size: 0.95em; margin-bottom: 16px; position: relative; }
.hero .byline { font-size: 0.78em; color: var(--text3); margin-bottom: 16px; position: relative; }
.hero .meta-bar { display: flex; flex-wrap: wrap; gap: 8px; position: relative; }
.hero .meta-bar span { background: rgba(255,255,255,0.05); border: 1px solid rgba(255,255,255,0.1); padding: 6px 14px; border-radius: 8px; font-size: 0.82em; color: var(--text2); }

/* ===== EXECUTIVE SUMMARY ===== */
.exec-summary { background: var(--bg2); border: 1px solid var(--border); border-radius: 16px; padding: 28px; margin-bottom: 24px; animation: fadeIn 0.5s ease; }
.exec-summary h2 { font-size: 1.2em; font-weight: 700; margin-bottom: 18px; color: var(--text); display: flex; align-items: center; gap: 10px; }
.exec-summary h2::before { content: '\\26A0'; font-size: 1.2em; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 18px; }
.summary-card { background: var(--bg3); border: 1px solid var(--border); border-radius: 10px; padding: 16px; transition: transform 0.2s; }
.summary-card:hover { transform: translateY(-2px); }
.summary-card .s-label { font-size: 0.72em; text-transform: uppercase; letter-spacing: .05em; color: var(--text3); margin-bottom: 4px; }
.summary-card .s-value { font-size: 1.6em; font-weight: 700; color: var(--text); }
.summary-card .s-sub { font-size: 0.78em; color: var(--text2); margin-top: 2px; }
.summary-breakdown { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
.sev-dot { display: inline-flex; align-items: center; gap: 6px; padding: 4px 12px; border-radius: 20px; font-size: 0.82em; font-weight: 600; background: var(--bg3); border: 1px solid var(--border); }
.sev-dot .dot { width: 10px; height: 10px; border-radius: 50%; }
.top-findings { margin-top: 14px; }
.top-findings h4 { font-size: 0.82em; text-transform: uppercase; letter-spacing: .05em; color: var(--text3); margin-bottom: 8px; }
.top-finding-item { display: flex; align-items: center; gap: 10px; padding: 6px 0; border-bottom: 1px solid var(--border); font-size: 0.85em; }
.top-finding-item:last-child { border-bottom: none; }
.top-finding-item .tf-idx { width: 22px; height: 22px; border-radius: 50%; background: var(--bg3); display: flex; align-items: center; justify-content: center; font-size: 0.75em; font-weight: 700; color: var(--text2); flex-shrink: 0; }
.top-finding-item .tf-type { flex: 1; color: var(--text); }
.top-finding-item .tf-sev { font-size: 0.78em; font-weight: 600; padding: 2px 8px; border-radius: 10px; }

/* ===== CONTROLS ===== */
.controls { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; margin: 24px 0; padding: 16px 20px; background: var(--bg2); border: 1px solid var(--border); border-radius: 12px; }
.controls input, .controls select { background: var(--bg3); border: 1px solid var(--border); color: var(--text); padding: 8px 14px; border-radius: 8px; font-size: 0.9em; }
.controls input:focus, .controls select:focus { outline: none; border-color: var(--accent); }
.controls input { flex: 1; min-width: 200px; }
.theme-btn { margin-left: auto; padding: 8px 16px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg3); color: var(--text); cursor: pointer; font-size: 0.85em; transition: .2s; }
.theme-btn:hover { border-color: var(--accent); }
.count-badge { font-size: 0.85em; color: var(--text2); }

/* ===== DASHBOARD ===== */
.dashboard { display: grid; grid-template-columns: repeat(auto-fit,minmax(160px,1fr)); gap: 12px; margin-bottom: 28px; }
.kpi { background: var(--bg2); border: 1px solid var(--border); border-radius: 12px; padding: 18px; text-align: center; transition: .3s; animation: fadeIn 0.4s ease forwards; }
.kpi:hover { transform: translateY(-2px); box-shadow: 0 8px 25px rgba(0,0,0,0.2); }
.kpi .num { font-size: 2em; font-weight: 700; }
.kpi .label { font-size: 0.78em; color: var(--text2); text-transform: uppercase; letter-spacing: .05em; margin-top: 4px; }

/* ===== SCORE RING ===== */
.score-section { display: flex; gap: 30px; align-items: center; flex-wrap: wrap; background: var(--bg2); border: 1px solid var(--border); border-radius: 16px; padding: 30px; margin-bottom: 28px; }
.ring { width: 130px; height: 130px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 2.4em; font-weight: 800; position: relative; flex-shrink: 0; }
.ring svg { position: absolute; top: 0; left: 0; transform: rotate(-90deg); }
.ring svg circle { fill: none; stroke-width: 6; cx: 65; cy: 65; r: 58; }
.ring .bg { stroke: var(--bg3); }
.ring.val { stroke: var(--accent); stroke-dasharray: 364.4; stroke-dashoffset: calc(364.4 - 364.4 * var(--pct) / 100); stroke-linecap: round; transition: stroke-dashoffset 1s ease; }
.score-details { flex: 1; }
.score-details p { margin: 4px 0; color: var(--text2); font-size: 0.92em; }
.score-details strong { color: var(--text); }

/* ===== CHARTS ===== */
.chart-section { background: var(--bg2); border: 1px solid var(--border); border-radius: 16px; padding: 24px; margin-bottom: 28px; }
.chart-section h3 { font-size: 1.1em; font-weight: 600; margin-bottom: 16px; color: var(--text); }
.chart-fallback { display: none; }
.chart-fallback.active { display: block; }
.chart-canvas-wrap { position: relative; }
.chart-canvas-wrap.hidden { display: none; }
.chart-bars { display: flex; flex-direction: column; gap: 8px; }
.chart-row { display: flex; align-items: center; gap: 12px; }
.chart-row .lbl { width: 70px; font-size: 0.85em; color: var(--text2); }
.chart-row .track { flex: 1; height: 28px; background: var(--bg3); border-radius: 6px; overflow: hidden; }
.chart-row .fill { height: 100%; border-radius: 6px; display: flex; align-items: center; padding-left: 10px; color: #fff; font-size: 0.78em; font-weight: 600; transition: width 1s ease; min-width: 0; }
.chart-row .cnt { width: 30px; text-align: right; font-weight: 600; color: var(--text2); }

/* ===== FINDINGS TABLE ===== */
.findings-table-wrap { overflow-x: auto; margin-bottom: 28px; background: var(--bg2); border: 1px solid var(--border); border-radius: 16px; padding: 20px; animation: fadeIn 0.5s ease; }
.findings-table-wrap h3 { font-size: 1.1em; font-weight: 600; margin-bottom: 14px; color: var(--text); display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px; }
.table-controls { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.table-controls select { background: var(--bg3); border: 1px solid var(--border); color: var(--text); padding: 6px 12px; border-radius: 6px; font-size: 0.82em; }
.table-controls select:focus { outline: none; border-color: var(--accent); }
.findings-table { width: 100%; border-collapse: collapse; font-size: 0.85em; }
.findings-table th { text-align: left; padding: 10px 12px; background: var(--bg3); color: var(--text2); font-weight: 600; font-size: 0.78em; text-transform: uppercase; letter-spacing: .04em; border-bottom: 2px solid var(--border); cursor: pointer; user-select: none; white-space: nowrap; position: relative; }
.findings-table th:hover { color: var(--text); }
.findings-table th .sort-arrow { margin-left: 4px; opacity: 0.4; }
.findings-table th.sorted .sort-arrow { opacity: 1; color: var(--accent); }
.findings-table td { padding: 10px 12px; border-bottom: 1px solid var(--border); color: var(--text); vertical-align: middle; }
.findings-table tr:hover td { background: rgba(59,130,246,0.03); }
.findings-table .sev-badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 0.75em; font-weight: 700; text-transform: uppercase; color: #fff; }
.findings-table .url-cell { max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--text2); }
.findings-table .desc-cell { max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--text2); }
.findings-table .v-icon { font-size: 1em; }
.findings-table .findings-count { font-size: 0.82em; color: var(--text2); padding: 6px 0; }

/* ===== FINDINGS LIST ===== */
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

/* ===== TIMELINE / ATTACK CHAIN ===== */
.timeline-section { background: var(--bg2); border: 1px solid var(--border); border-radius: 16px; padding: 24px; margin-bottom: 28px; }
.timeline-section h3 { font-size: 1.1em; font-weight: 600; margin-bottom: 16px; color: var(--text); }
.timeline { position: relative; padding-left: 30px; }
.timeline::before { content: ''; position: absolute; left: 10px; top: 0; bottom: 0; width: 2px; background: var(--border); }
.timeline-item { position: relative; padding: 12px 0 12px 20px; animation: slideIn 0.3s ease forwards; }
.timeline-item::before { content: ''; position: absolute; left: -24px; top: 18px; width: 10px; height: 10px; border-radius: 50%; background: var(--accent); border: 2px solid var(--bg2); }
.timeline-item.critical::before { background: var(--danger); }
.timeline-item.high::before { background: var(--warning); }
.timeline-item.medium::before { background: #eab308; }
.timeline-item .tl-step { font-size: 0.72em; color: var(--text3); text-transform: uppercase; letter-spacing: .05em; }
.timeline-item .tl-title { font-size: 0.9em; font-weight: 600; color: var(--text); }
.timeline-item .tl-desc { font-size: 0.82em; color: var(--text2); margin-top: 2px; }

/* ===== AI BOX ===== */
.ai-box { background: var(--bg2); border: 1px solid var(--accent); border-radius: 16px; padding: 24px; margin-bottom: 28px; }
.ai-box h3 { color: var(--accent); margin-bottom: 12px; }
.ai-box p, .ai-box li { color: var(--text2); font-size: 0.9em; }

/* ===== COMPLIANCE ===== */
.compliance { background: var(--bg2); border: 1px solid var(--border); border-radius: 16px; padding: 24px; margin-bottom: 28px; }
.compliance h3 { font-size: 1.1em; margin-bottom: 16px; }
.c-grid { display: grid; grid-template-columns: repeat(auto-fit,minmax(200px,1fr)); gap: 12px; }
.c-card { background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
.c-card h4 { font-size: 0.9em; margin-bottom: 6px; }
.c-stat { display: inline-block; padding: 2px 10px; border-radius: 4px; font-size: 0.8em; font-weight: 600; }
.comp-table { width: 100%; border-collapse: collapse; font-size: 0.88em; margin-top: 10px; }
.comp-table th { text-align: left; padding: 8px 12px; background: var(--bg3); color: var(--text2); font-weight: 600; font-size: 0.78em; text-transform: uppercase; letter-spacing: .04em; border-bottom: 2px solid var(--border); }
.comp-table td { padding: 10px 12px; border-bottom: 1px solid var(--border); color: var(--text); }

/* ===== METHODOLOGY BADGES ===== */
.methodology-section { background: var(--bg2); border: 1px solid var(--border); border-radius: 16px; padding: 24px; margin-bottom: 28px; }
.methodology-section h3 { font-size: 1.1em; font-weight: 600; margin-bottom: 14px; color: var(--text); }
.meth-grid { display: flex; flex-wrap: wrap; gap: 10px; }
.meth-badge { display: inline-flex; align-items: center; gap: 6px; padding: 6px 14px; border-radius: 20px; font-size: 0.78em; font-weight: 600; border: 1px solid var(--border); background: var(--bg3); color: var(--text2); transition: all 0.2s; }
.meth-badge:hover { border-color: var(--accent); color: var(--text); transform: translateY(-1px); }
.meth-badge .meth-icon { font-size: 1em; }

/* ===== FOOTER ===== */
.footer { text-align: center; padding: 30px 0; border-top: 1px solid var(--border); margin-top: 20px; color: var(--text3); font-size: 0.82em; }

/* ===== RESPONSIVE ===== */
@media (max-width: 768px) {
  .hero h1 { font-size: 1.6em; }
  .dashboard { grid-template-columns: repeat(3,1fr); }
  .controls { flex-direction: column; }
  .controls input { width: 100%; }
  .summary-grid { grid-template-columns: repeat(2,1fr); }
  .findings-table td, .findings-table th { padding: 8px 6px; font-size: 0.78em; }
  .findings-table .desc-cell { max-width: 120px; }
  .findings-table .url-cell { max-width: 120px; }
}

@media print {
  .theme-btn, .controls { display: none !important; }
  .finding-body { display: block !important; }
  .hero { padding: 20px 0; }
  .exec-summary, .score-section, .chart-section, .findings-table-wrap,
  .timeline-section, .methodology-section, .compliance { break-inside: avoid; }
  .kpi { border: 1px solid #ccc !important; }
  body { background: #fff; color: #000; }
  :root { --bg: #fff; --bg2: #fff; --bg3: #f5f5f5; --border: #ddd; --text: #000; --text2: #333; --text3: #666; }
  .finding { border: 1px solid #ddd !important; }
  .findings-table th { background: #f5f5f5 !important; }
}
"""

# ============================================================
# COMPLIANCE MAPPING DEEP — multi-framework control mapping
# ============================================================
COMPLIANCE_MAPPING_DEEP = {
    'SQL Injection': {
        'PCI DSS': ['6.5.1'],
        'HIPAA': ['164.312(a)', '164.312(c)'],
        'SOC 2': ['CC6.1', 'CC7.1'],
        'GDPR': ['Art. 32', 'Art. 5(1)(f)'],
        'NIST SP 800-53': ['SI-10', 'SI-11'],
    },
    'XSS': {
        'PCI DSS': ['6.5.2'],
        'HIPAA': ['164.312(a)', '164.312(c)'],
        'SOC 2': ['CC6.1', 'CC7.2'],
        'GDPR': ['Art. 32', 'Art. 25'],
        'NIST SP 800-53': ['SI-10', 'SI-15'],
    },
    'SSRF': {
        'PCI DSS': ['6.5.5'],
        'HIPAA': ['164.312(a)'],
        'SOC 2': ['CC6.1', 'CC7.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SC-7', 'AC-4'],
    },
    'Weak TLS': {
        'PCI DSS': ['4.1'],
        'HIPAA': ['164.312(a)', '164.312(e)'],
        'SOC 2': ['CC6.7'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SC-8', 'SC-13'],
    },
    'Weak TLS/SSL': {
        'PCI DSS': ['4.1'],
        'HIPAA': ['164.312(a)', '164.312(e)'],
        'SOC 2': ['CC6.7'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SC-8', 'SC-13'],
    },
    'Default Credentials': {
        'PCI DSS': ['8.2'],
        'HIPAA': ['164.312(a)', '164.312(d)'],
        'SOC 2': ['CC6.2'],
        'GDPR': ['Art. 32', 'Art. 25'],
        'NIST SP 800-53': ['IA-5', 'AC-2'],
    },
    'Command Injection': {
        'PCI DSS': ['6.5.2'],
        'HIPAA': ['164.312(a)', '164.312(c)'],
        'SOC 2': ['CC6.1', 'CC7.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SI-10'],
    },
    'Broken Authentication': {
        'PCI DSS': ['8.2'],
        'HIPAA': ['164.312(a)', '164.312(d)'],
        'SOC 2': ['CC6.2'],
        'GDPR': ['Art. 32', 'Art. 25'],
        'NIST SP 800-53': ['IA-2', 'IA-5', 'AC-7'],
    },
    'Sensitive Data Exposure': {
        'PCI DSS': ['3.4', '4.1'],
        'HIPAA': ['164.312(a)', '164.312(e)'],
        'SOC 2': ['CC6.7'],
        'GDPR': ['Art. 32', 'Art. 34'],
        'NIST SP 800-53': ['SC-8', 'SC-13'],
    },
    'Security Misconfiguration': {
        'PCI DSS': ['2.2'],
        'HIPAA': ['164.312(a)', '164.312(b)'],
        'SOC 2': ['CC6.1', 'CC7.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['CM-6', 'CM-7'],
    },
    'LFI': {
        'PCI DSS': ['6.5.4'],
        'HIPAA': ['164.312(a)'],
        'SOC 2': ['CC6.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['AC-4', 'SI-10'],
    },
    'LFI/RFI': {
        'PCI DSS': ['6.5.4'],
        'HIPAA': ['164.312(a)'],
        'SOC 2': ['CC6.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['AC-4', 'SI-10'],
    },
    'CSRF': {
        'PCI DSS': ['6.5.9'],
        'HIPAA': ['164.312(a)', '164.312(c)'],
        'SOC 2': ['CC6.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['AC-3', 'SI-10'],
    },
    'IDOR': {
        'PCI DSS': ['7.1'],
        'HIPAA': ['164.312(a)'],
        'SOC 2': ['CC6.1'],
        'GDPR': ['Art. 32', 'Art. 25'],
        'NIST SP 800-53': ['AC-6', 'AC-3'],
    },
    'Insecure Session Management': {
        'PCI DSS': ['6.5.10'],
        'HIPAA': ['164.312(a)', '164.312(d)'],
        'SOC 2': ['CC6.2'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['AC-7', 'IA-5'],
    },
    'CORS': {
        'PCI DSS': ['6.5.7'],
        'SOC 2': ['CC6.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['AC-3', 'SI-10'],
    },
    'Hardcoded Secrets': {
        'PCI DSS': ['8.2'],
        'HIPAA': ['164.312(a)', '164.312(d)'],
        'SOC 2': ['CC6.2'],
        'GDPR': ['Art. 32', 'Art. 25'],
        'NIST SP 800-53': ['IA-5', 'IA-2'],
    },
    'XXE': {
        'PCI DSS': ['6.5.5'],
        'HIPAA': ['164.312(a)', '164.312(c)'],
        'SOC 2': ['CC6.1', 'CC7.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SI-10', 'SI-11'],
    },
    'Deserialization': {
        'PCI DSS': ['6.5.2'],
        'HIPAA': ['164.312(a)', '164.312(c)'],
        'SOC 2': ['CC6.1', 'CC7.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SI-10', 'AU-2'],
    },
    'SSTI': {
        'PCI DSS': ['6.5.2'],
        'HIPAA': ['164.312(a)', '164.312(c)'],
        'SOC 2': ['CC6.1', 'CC7.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SI-10'],
    },
    'NoSQL Injection': {
        'PCI DSS': ['6.5.1'],
        'HIPAA': ['164.312(a)', '164.312(c)'],
        'SOC 2': ['CC6.1', 'CC7.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SI-10'],
    },
    'Hardcoded Credentials': {
        'PCI DSS': ['8.2'],
        'HIPAA': ['164.312(a)', '164.312(d)'],
        'SOC 2': ['CC6.2'],
        'GDPR': ['Art. 32', 'Art. 25'],
        'NIST SP 800-53': ['IA-5', 'AC-2'],
    },
    'Open Redirect': {
        'PCI DSS': ['6.5.4'],
        'HIPAA': ['164.312(a)'],
        'SOC 2': ['CC6.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['AC-4'],
    },
    'CRLF Injection': {
        'PCI DSS': ['6.5.7'],
        'HIPAA': ['164.312(a)', '164.312(c)'],
        'SOC 2': ['CC6.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SI-10'],
    },
    'LDAP Injection': {
        'PCI DSS': ['6.5.1'],
        'HIPAA': ['164.312(a)', '164.312(c)'],
        'SOC 2': ['CC6.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SI-10'],
    },
    'Mass Assignment': {
        'PCI DSS': ['6.5.8'],
        'SOC 2': ['CC6.1'],
        'GDPR': ['Art. 32', 'Art. 25'],
        'NIST SP 800-53': ['AC-6'],
    },
    'HTTP Request Smuggling': {
        'PCI DSS': ['6.5.7'],
        'SOC 2': ['CC6.1', 'CC7.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SC-7', 'AC-4'],
    },
    'Clickjacking': {
        'PCI DSS': ['6.5.7'],
        'SOC 2': ['CC6.1'],
        'GDPR': ['Art. 32'],
        'NIST SP 800-53': ['SI-10', 'CM-6'],
    },
    'JWT Weakness': {
        'PCI DSS': ['8.2'],
        'HIPAA': ['164.312(a)', '164.312(d)'],
        'SOC 2': ['CC6.2'],
        'GDPR': ['Art. 32', 'Art. 25'],
        'NIST SP 800-53': ['IA-5', 'AC-3'],
    },
}

# ============================================================
# REMEDIATION ADVICE — steps + code examples per vuln type
# ============================================================
REMEDIATION_ADVICE = {
    'XSS': {
        'summary': 'Apply context-sensitive output encoding for all user-supplied data rendered in HTML, JavaScript, CSS, or URLs.',
        'code_examples': {
            'Java (OWASP Encoder)': "import org.owasp.encoder.Encode;\nString safeHtml = Encode.forHtml(userInput);\nString safeJs = Encode.forJavaScript(userInput);",
            'Python': "import html\nsafe = html.escape(user_input, quote=True)",
            'JavaScript': "const safe = document.createTextNode(userInput).textContent;",
        },
    },
    'SQL Injection': {
        'summary': 'Use parameterized queries and prepared statements to prevent SQL injection.',
        'code_examples': {
            'Java (PreparedStatement)': "PreparedStatement ps = conn.prepareStatement(\n    \"SELECT * FROM users WHERE id = ?\"\n);\nps.setString(1, userId);\nResultSet rs = ps.executeQuery();",
            'Python': "cursor.execute(\n    \"SELECT * FROM users WHERE id = %s\",\n    (user_id,)\n)",
            'Node.js': "db.query(\n    'SELECT * FROM users WHERE id = $1',\n    [userId]\n);",
        },
    },
    'SSRF': {
        'summary': 'Implement URL allowlist validation, disable dangerous URL schemes, and use network segmentation.',
        'code_examples': {
            'Python': "from urllib.parse import urlparse\n\nALLOWED_HOSTS = ['api.example.com']\nparsed = urlparse(user_url)\nif parsed.hostname not in ALLOWED_HOSTS:\n    raise ValueError('URL not allowed')\nif parsed.scheme not in ('https',):\n    raise ValueError('Scheme not allowed')",
            'Java': "URI uri = new URI(userInput);\nString host = uri.getHost();\nif (!allowedHosts.contains(host)) {\n    throw new SecurityException(\"Host not allowed\");\n}",
        },
    },
    'Weak TLS': {
        'summary': 'Upgrade to TLS 1.2 minimum, disable SSLv3/TLS 1.0, and use strong cipher suites.',
        'code_examples': {
            'Nginx': "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;\nssl_prefer_server_ciphers on;",
            'Apache': "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
            'Java': "SSLContext ctx = SSLContext.getInstance(\"TLSv1.2\");\nctx.init(null, null, null);",
        },
    },
    'Weak TLS/SSL': {
        'summary': 'Upgrade to TLS 1.2 minimum, disable SSLv3/TLS 1.0, and use strong cipher suites.',
        'code_examples': {
            'Nginx': "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;\nssl_prefer_server_ciphers on;",
            'Apache': "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
            'Java': "SSLContext ctx = SSLContext.getInstance(\"TLSv1.2\");\nctx.init(null, null, null);",
        },
    },
    'Default Credentials': {
        'summary': 'Immediately change all default credentials. Enforce strong password policy and consider MFA.',
        'code_examples': {
            'Python': "import re\ndef check_password_strength(pwd):\n    if len(pwd) < 12:\n        return False\n    if not re.search(r'[A-Z]', pwd):\n        return False\n    if not re.search(r'[a-z]', pwd):\n        return False\n    if not re.search(r'[0-9]', pwd):\n        return False\n    if not re.search(r'[^A-Za-z0-9]', pwd):\n        return False\n    return True",
        },
    },
    'Command Injection': {
        'summary': 'Never pass user input directly to system commands. Use language-specific safe APIs.',
        'code_examples': {
            'Python': "import subprocess\n# BAD: os.system(f\"ping {user_input}\")\n# GOOD:\nsubprocess.run(['ping', '-c', '4', allowed_host], check=True)",
            'Java': "// BAD: Runtime.exec(\"ping \" + userInput)\n// GOOD:\nProcessBuilder pb = new ProcessBuilder(\"ping\", allowedHost);\nProcess p = pb.start();",
        },
    },
    'Broken Authentication': {
        'summary': 'Implement account lockout, strong password policy, MFA, and secure session management.',
        'code_examples': {
            'Python (bcrypt)': "import bcrypt\nhashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())\nif bcrypt.checkpw(input_password.encode(), stored_hash):\n    # authenticated",
        },
    },
    'XXE': {
        'summary': 'Disable XML external entity processing in all XML parsers.',
        'code_examples': {
            'Python': "from defusedxml import ElementTree\nroot = ElementTree.parse(xml_file)\n\nfrom xml.etree.ElementTree import XMLParser\nparser = XMLParser(resolve_entities=False)",
            'Java': "DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\ndbf.setFeature(\"http://xml.org/sax/features/external-general-entities\", false);",
        },
    },
    'Deserialization': {
        'summary': 'Avoid deserializing untrusted data. Use safe serialization formats like JSON.',
        'code_examples': {
            'Java': "// BAD: ObjectInputStream ois = new ObjectInputStream(input);\n// GOOD:\nObjectMapper mapper = new ObjectMapper();\nSafeObject obj = mapper.readValue(input, SafeObject.class);",
            'Python': "import json\n# BAD: pickle.loads(untrusted_data)\n# GOOD:\ndata = json.loads(untrusted_data)",
        },
    },
    'Clickjacking': {
        'summary': 'Set X-Frame-Options header and implement CSP frame-ancestors directive.',
        'code_examples': {
            'Nginx': "add_header X-Frame-Options \"DENY\" always;\nadd_header Content-Security-Policy \"frame-ancestors 'none';\" always;",
            'Python (Flask)': "from flask import Flask\nfrom flask_talisman import Talisman\napp = Flask(__name__)\nTalisman(app, frame_options='DENY', frame_options_allow_from=None)",
        },
    },
    'JWT Weakness': {
        'summary': 'Use strong signing algorithms, validate all claims, set short expiration, and never trust the alg header.',
        'code_examples': {
            'Python (PyJWT)': "import jwt\npayload = jwt.decode(\n    token, public_key,\n    algorithms=['RS256'],\n    audience='https://api.example.com',\n    issuer='https://auth.example.com',\n    leeway=10\n)",
            'Node.js': "const jwt = require('jsonwebtoken');\njwt.verify(token, publicKey, {\n    algorithms: ['RS256'],\n    audience: 'https://api.example.com',\n    issuer: 'https://auth.example.com'\n});",
        },
    },
    'HTTP Request Smuggling': {
        'summary': 'Ensure consistent parsing between front-end and back-end servers. Disable keep-alive or use HTTP/2.',
        'code_examples': {
            'Nginx': "# Disable keepalive to backend\nproxy_set_header Connection \"close\";\n# Or use HTTP/2\nlisten 443 ssl http2;",
        },
    },
    'CSRF': {
        'summary': 'Implement anti-CSRF tokens, SameSite cookies, and validate Origin/Referer headers.',
        'code_examples': {
            'Python (Flask-WTF)': "from flask_wtf.csrf import CSRFProtect\ncsrf = CSRFProtect(app)\n# <input type=\"hidden\" name=\"csrf_token\" value=\"{{ csrf_token() }}\"/>",
            'Java (Spring)': "@Configuration\n@EnableWebSecurity\npublic class SecurityConfig {\n    // CSRF protection is active by default\n}",
        },
    },
    'IDOR': {
        'summary': 'Implement server-side authorization checks for every resource access. Use UUIDs over sequential IDs.',
        'code_examples': {
            'Python': "def get_user_profile(request, user_id):\n    if request.user.id != user_id and not request.user.is_admin:\n        raise PermissionError()\n    return User.objects.get(id=user_id)",
            'Java (Spring)': "@PreAuthorize(\"#id == authentication.principal.id or hasRole('ADMIN')\")\npublic User getUser(@PathVariable Long id) {\n    return userRepository.findById(id);\n}",
        },
    },
    'Insecure Crypto': {
        'summary': 'Use AES-256-GCM for encryption and bcrypt/argon2 for password hashing.',
        'code_examples': {
            'Python': "from cryptography.fernet import Fernet\nkey = Fernet.generate_key()\ncipher = Fernet(key)\nciphertext = cipher.encrypt(b\"sensitive data\")",
            'Java': "Cipher cipher = Cipher.getInstance(\"AES/GCM/NoPadding\");\nSecretKeySpec key = new SecretKeySpec(keyBytes, \"AES\");\ncipher.init(Cipher.ENCRYPT_MODE, key);\nbyte[] ciphertext = cipher.doFinal(plaintext);",
        },
    },
    'Security Misconfiguration': {
        'summary': 'Harden server configuration, disable unnecessary features, and apply principle of least privilege.',
        'code_examples': {
            'Nginx': "add_header X-Content-Type-Options \"nosniff\" always;\nadd_header X-Frame-Options \"DENY\" always;\nadd_header X-XSS-Protection \"0\" always;\nadd_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
        },
    },
    'Sensitive Data Exposure': {
        'summary': 'Encrypt sensitive data at rest and in transit. Minimize data collection and implement data classification.',
        'code_examples': {
            'Python': "from cryptography.fernet import Fernet\nkey = Fernet.generate_key()\nfernet = Fernet(key)\nencrypted = fernet.encrypt(sensitive_data.encode())",
        },
    },
    'Hardcoded Secrets': {
        'summary': 'Move secrets to environment variables or vault solutions. Scan repositories for exposed secrets.',
        'code_examples': {
            'Python': "import os\n# BAD: password = \"hardcoded-secret\"\n# GOOD:\npassword = os.environ.get('DB_PASSWORD')\nif not password:\n    raise ValueError('DB_PASSWORD not set')",
        },
    },
    'Hardcoded Credentials': {
        'summary': 'Remove credentials from source code immediately. Use environment variables or secret vaults.',
        'code_examples': {
            'Python': "import os\napi_key = os.environ.get('API_KEY')\nif not api_key:\n    raise ValueError('API_KEY not set')",
        },
    },
    'Open Redirect': {
        'summary': 'Use allowlist of valid redirect destinations. Avoid user input in redirect URLs.',
        'code_examples': {
            'Python': "ALLOWED_REDIRECTS = {'/dashboard', '/profile'}\nif user_redirect not in ALLOWED_REDIRECTS:\n    return redirect('/default')",
        },
    },
    'CRLF Injection': {
        'summary': 'Sanitize user input in HTTP headers. Use dedicated header-setting functions.',
        'code_examples': {
            'Python': "import re\nsanitized = re.sub(r'[\\r\\n]', '', user_input)\nresponse.headers['Custom-Header'] = sanitized",
        },
    },
    'NoSQL Injection': {
        'summary': 'Use parameterized NoSQL queries and validate all user inputs.',
        'code_examples': {
            'Python (MongoDB)': "from bson import regex\n# BAD: db.users.find({\"username\": user_input})\n# GOOD:\ndb.users.find({\"username\": {\"$eq\": user_input}})",
        },
    },
    'LFI': {
        'summary': 'Disable allow_url_include, use whitelist of allowed files, and validate file paths.',
        'code_examples': {
            'PHP': "// BAD: include($_GET['file']);\n// GOOD:\n$allowed = ['page1.php', 'page2.php'];\nif (in_array($_GET['file'], $allowed)) {\n    include($_GET['file']);\n}",
        },
    },
    'SSTI': {
        'summary': 'Use sandboxed template engines and avoid user input in template strings.',
        'code_examples': {
            'Python (Jinja2)': "from jinja2 import Environment, BaseLoader, TemplateNotFound\n# BAD: Template(user_input).render(...)\n# GOOD:\nenv = Environment(autoescape=True, loader=BaseLoader())\ntemplate = env.get_template('safe_template.html')",
        },
    },
    'LDAP Injection': {
        'summary': 'Use parameterized LDAP queries and validate/sanitize all user input.',
        'code_examples': {
            'Java': "// BAD: String filter = \"(uid=\" + userInput + \")\";\n// GOOD:\njavax.naming.ldap.LdapName dn = new javax.naming.ldap.LdapName(userInput);",
        },
    },
    'Mass Assignment': {
        'summary': 'Use allowlist of mass-assignable attributes. Implement DTOs/ViewModels.',
        'code_examples': {
            'Python (Django)': "class UserForm(forms.ModelForm):\n    class Meta:\n        model = User\n        fields = ['username', 'email']  # NOT fields = '__all__'",
            'Java (Spring)': "@InitBinder\npublic void initBinder(WebDataBinder binder) {\n    binder.setAllowedFields(\"username\", \"email\");\n}",
        },
    },
    'Insecure Session Management': {
        'summary': 'Set Secure, HttpOnly, and SameSite flags on cookies. Implement short session timeouts.',
        'code_examples': {
            'Python (Flask)': "app.config.update(\n    SESSION_COOKIE_SECURE=True,\n    SESSION_COOKIE_HTTPONLY=True,\n    SESSION_COOKIE_SAMESITE='Lax',\n    PERMANENT_SESSION_LIFETIME=3600  # 1 hour\n)",
        },
    },
}

HISTORY_FILE = os.path.join(os.path.dirname(__file__), '.scan_history.json')


def _load_scan_history():
    try:
        if os.path.exists(HISTORY_FILE):
            with open(HISTORY_FILE, 'r') as f:
                return json.load(f)
    except Exception:
        pass
    return []


def _save_scan_entry(entry):
    history = _load_scan_history()
    history.append(entry)
    history = history[-10:]
    try:
        with open(HISTORY_FILE, 'w') as f:
            json.dump(history, f, indent=2)
    except Exception:
        pass


# ============================================================
# MINIMAL CHART.JS FALLBACK (inline canvas drawing)
# ============================================================
MINIMAL_CHART_JS = """
(function(){
  if (typeof Chart !== 'undefined') { window.__CHARTJS_LOADED = true; return; }
  window.__CHARTJS_LOADED = false;
  window.__CHARTJS_FALLBACK = true;

  function drawBarChart(canvas, labels, data, colors) {
    if (!canvas || !canvas.getContext) return;
    var ctx = canvas.getContext('2d');
    var w = canvas.width, h = canvas.height;
    var pad = { top: 20, bottom: 30, left: 40, right: 20 };
    var chartW = w - pad.left - pad.right;
    var chartH = h - pad.top - pad.bottom;
    var maxVal = Math.max.apply(null, data) || 1;
    var barW = Math.min(40, chartW / data.length * 0.6);
    var gap = chartW / data.length;

    ctx.clearRect(0, 0, w, h);

    // grid lines
    ctx.strokeStyle = 'rgba(148,163,184,0.15)';
    ctx.lineWidth = 1;
    for (var i = 0; i <= 4; i++) {
      var y = pad.top + chartH - (chartH * i / 4);
      ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(w - pad.right, y); ctx.stroke();
      ctx.fillStyle = '#94a3b8'; ctx.font = '10px sans-serif'; ctx.textAlign = 'right';
      ctx.fillText(Math.round(maxVal * i / 4), pad.left - 5, y + 3);
    }

    // bars
    for (var j = 0; j < data.length; j++) {
      var x = pad.left + gap * j + (gap - barW) / 2;
      var barH = chartH * (data[j] / maxVal);
      var yBar = pad.top + chartH - barH;
      ctx.fillStyle = colors[j] || '#3b82f6';
      ctx.beginPath();
      var r = Math.min(4, barW / 4);
      ctx.moveTo(x + r, yBar);
      ctx.lineTo(x + barW - r, yBar);
      ctx.quadraticCurveTo(x + barW, yBar, x + barW, yBar + r);
      ctx.lineTo(x + barW, pad.top + chartH);
      ctx.lineTo(x, pad.top + chartH);
      ctx.lineTo(x, yBar + r);
      ctx.quadraticCurveTo(x, yBar, x + r, yBar);
      ctx.fill();

      ctx.fillStyle = '#94a3b8'; ctx.font = '10px sans-serif'; ctx.textAlign = 'center';
      ctx.fillText(labels[j], x + barW / 2, pad.top + chartH + 16);
    }
  }

  function drawRadarChart(canvas, labels, data) {
    if (!canvas || !canvas.getContext) return;
    var ctx = canvas.getContext('2d');
    var w = canvas.width, h = canvas.height;
    var cx = w / 2, cy = h / 2;
    var radius = Math.min(cx, cy) - 30;
    var maxVal = Math.max.apply(null, data) || 100;
    var n = labels.length;
    var angleStep = 2 * Math.PI / n;

    ctx.clearRect(0, 0, w, h);

    // grid circles
    for (var ring = 1; ring <= 4; ring++) {
      var r = radius * ring / 4;
      ctx.beginPath(); ctx.arc(cx, cy, r, 0, 2 * Math.PI); ctx.strokeStyle = 'rgba(148,163,184,0.15)'; ctx.stroke();
    }

    // axes
    for (var i = 0; i < n; i++) {
      var angle = -Math.PI / 2 + i * angleStep;
      ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx + radius * Math.cos(angle), cy + radius * Math.sin(angle));
      ctx.strokeStyle = 'rgba(148,163,184,0.15)'; ctx.stroke();
      ctx.fillStyle = '#94a3b8'; ctx.font = '11px sans-serif'; ctx.textAlign = 'center';
      var lx = cx + (radius + 18) * Math.cos(angle);
      var ly = cy + (radius + 18) * Math.sin(angle);
      ctx.fillText(labels[i], lx, ly + 4);
    }

    // data polygon
    ctx.beginPath();
    for (var j = 0; j < n; j++) {
      var a = -Math.PI / 2 + j * angleStep;
      var val = (data[j] / maxVal) * radius;
      var px = cx + val * Math.cos(a);
      var py = cy + val * Math.sin(a);
      if (j === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
    }
    ctx.closePath();
    ctx.fillStyle = 'rgba(59,130,246,0.2)'; ctx.fill();
    ctx.strokeStyle = '#3b82f6'; ctx.lineWidth = 2; ctx.stroke();

    // points
    for (var k = 0; k < n; k++) {
      var aa = -Math.PI / 2 + k * angleStep;
      var vv = (data[k] / maxVal) * radius;
      var ppx = cx + vv * Math.cos(aa);
      var ppy = cy + vv * Math.sin(aa);
      ctx.beginPath(); ctx.arc(ppx, ppy, 4, 0, 2 * Math.PI); ctx.fillStyle = '#3b82f6'; ctx.fill();
    }
  }

  window.__minimalCharts = { bar: drawBarChart, radar: drawRadarChart };
})();
"""


# ============================================================
# HTML TEMPLATE
# ============================================================
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{TITLE}</title>
{CHARTJS_SCRIPT}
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
<span>Duration: {DURATION}</span>
<span class="risk-{RISK}">Risk: {RISK}</span>
</div>
</div>
</div>

<div class="container">

<!-- EXECUTIVE SUMMARY -->
{EXEC_SUMMARY}

{COMPLIANT_BLOCK}

<div class="controls" style="{CONTROLS_STYLE}">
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

{COVERAGE}

{TREND_CHART}

<!-- CHARTS -->
<div class="chart-section" style="{CONTROLS_STYLE};display:flex;flex-wrap:wrap;gap:20px;">
<div style="flex:1;min-width:280px;background:var(--bg2);border:1px solid var(--border);border-radius:16px;padding:20px;">
<h3 style="margin-bottom:12px;font-size:1em;">Severity Distribution</h3>
<div class="chart-canvas-wrap" id="severityChartWrap">
<canvas id="severityChart" height="200"></canvas>
</div>
<div class="chart-fallback" id="severityFallback">
<div class="chart-bars">{SEV_BARS}</div>
</div>
</div>
<div style="flex:1;min-width:280px;background:var(--bg2);border:1px solid var(--border);border-radius:16px;padding:20px;">
<h3 style="margin-bottom:12px;font-size:1em;">Compliance Coverage</h3>
<div class="chart-canvas-wrap" id="complianceChartWrap">
<canvas id="complianceChart" height="200"></canvas>
</div>
<div class="chart-fallback" id="complianceFallback">
<div class="chart-bars">{COMP_BARS}</div>
</div>
</div>
</div>

<!-- INTERACTIVE FINDINGS TABLE -->
{FINDINGS_TABLE}

<!-- COMPLIANCE -->
{COMPLIANCE}

<!-- AI ANALYSIS -->
{AI_ANALYSIS}

<!-- TIMELINE / ATTACK CHAIN -->
{TIMELINE}

<!-- DETAILED FINDINGS -->
{FINDINGS_HEADER}
<div class="findings">
{FINDINGS}
</div>

<!-- CRAWL RESULTS -->
{CRAWL}

<!-- METHODOLOGY -->
{METHODOLOGY}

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

  function showFallback(chartId, fallbackId) {{
    var wrap = document.getElementById(chartId);
    var fb = document.getElementById(fallbackId);
    if (wrap) wrap.classList.add('hidden');
    if (fb) fb.classList.add('active');
  }}

  if (window.__CHARTJS_FALLBACK) {{
    // Use minimal canvas drawing
    var sevCanvas = document.getElementById('severityChart');
    if (sevCanvas && window.__minimalCharts) {{
      sevCanvas.width = sevCanvas.parentElement.clientWidth || 400;
      sevCanvas.height = 200;
      window.__minimalCharts.bar(sevCanvas,
        ['Critical','High','Medium','Low','Info'],
        CHART_DATA.severity,
        ['#ef4444','#f59e0b','#eab308','#06b6d4','#64748b']
      );
    }}
    var compCanvas = document.getElementById('complianceChart');
    if (compCanvas && window.__minimalCharts) {{
      compCanvas.width = compCanvas.parentElement.clientWidth || 400;
      compCanvas.height = 200;
      window.__minimalCharts.radar(compCanvas,
        CHART_DATA.compliance_labels,
        CHART_DATA.compliance_pcts
      );
    }}
    return;
  }}

  try {{
    var sevCtx = document.getElementById('severityChart');
    if (sevCtx && typeof Chart !== 'undefined') {{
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
    }} else {{
      showFallback('severityChartWrap', 'severityFallback');
    }}

    var compCtx = document.getElementById('complianceChart');
    var compCounts = CHART_DATA.compliance_counts || CHART_DATA.compliance_pcts || [];
    var hasCompData = compCounts.some(function(v) {{ return v > 0; }});
    if (compCtx && typeof Chart !== 'undefined' && hasCompData) {{
      var maxC = Math.max.apply(null, compCounts);
      new Chart(compCtx, {{
        type: 'bar',
        data: {{
          labels: CHART_DATA.compliance_labels,
          datasets: [{{
            label: 'Findings referencing framework',
            data: compCounts,
            backgroundColor: ['#ef4444','#f59e0b','#06b6d4','#a78bfa','#22c55e'],
            borderRadius: 6,
          }}]
        }},
        options: {{
          responsive: true,
          maintainAspectRatio: false,
          plugins: {{ legend: {{ display: false }}, tooltip: {{ callbacks: {{ label: function(ctx) {{ return ctx.parsed.y + ' findings'; }} }} }} }},
          scales: {{
            y: {{ beginAtZero: true, max: Math.max(maxC, 1), ticks: {{ color: textColor, stepSize: 1, precision: 0 }}, grid: {{ color: gridColor }} }},
            x: {{ ticks: {{ color: textColor }}, grid: {{ display: false }} }}
          }}
        }}
      }});
    }} else {{
      showFallback('complianceChartWrap', 'complianceFallback');
    }}
  }} catch(e) {{
    showFallback('severityChartWrap', 'severityFallback');
    showFallback('complianceChartWrap', 'complianceFallback');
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
}}

document.querySelectorAll('.finding-header').forEach(h => {{
  h.addEventListener('click', () => {{
    const body = h.nextElementSibling;
    const ch = h.querySelector('.chev');
    body.classList.toggle('open');
    ch.classList.toggle('open');
  }});
}});

// ===== TABLE SORT =====
function sortTable(col) {{
  const table = document.getElementById('findingsTable');
  const tbody = table.querySelector('tbody');
  const rows = Array.from(tbody.querySelectorAll('tr'));
  const headers = table.querySelectorAll('th');
  let dir = 'asc';

  headers.forEach((h, i) => {{
    h.classList.remove('sorted');
    if (i === col) {{
      h.classList.add('sorted');
      const arrow = h.querySelector('.sort-arrow');
      if (arrow) {{
        dir = h.dataset.dir === 'asc' ? 'desc' : 'asc';
        h.dataset.dir = dir;
        arrow.textContent = dir === 'asc' ? '\\25B2' : '\\25BC';
      }}
    }}
  }});

  rows.sort((a, b) => {{
    let va = a.cells[col]?.textContent.trim() || '';
    let vb = b.cells[col]?.textContent.trim() || '';

    // Severity sort
    if (col === 2) {{
      const order = {{'Critical':0,'High':1,'Medium':2,'Low':3,'Info':4}};
      va = order[va] ?? 99;
      vb = order[vb] ?? 99;
    }} else if (col === 4) {{
      va = parseFloat(va) || 0;
      vb = parseFloat(vb) || 0;
    }} else {{
      va = va.toLowerCase();
      vb = vb.toLowerCase();
    }}

    if (va < vb) return dir === 'asc' ? -1 : 1;
    if (va > vb) return dir === 'asc' ? 1 : -1;
    return 0;
  }});

  rows.forEach(r => tbody.appendChild(r));
}}

// ===== TABLE FILTER =====
function filterTable() {{
  const sev = document.getElementById('tableSevFilter').value;
  const search = document.getElementById('tableSearch')?.value.toLowerCase() || '';
  const rows = document.querySelectorAll('#findingsTable tbody tr');
  let count = 0;
  rows.forEach(r => {{
    const sevCell = r.cells[2]?.textContent.trim();
    const sevMatch = sev === 'all' || sevCell === sev;
    const text = r.textContent.toLowerCase();
    const searchMatch = !search || text.includes(search);
    const match = sevMatch && searchMatch;
    r.style.display = match ? '' : 'none';
    if (match) count++;
  }});
  document.getElementById('tableCount').textContent = 'Showing ' + count + ' findings';
}}

initCharts();
filterFindings();
</script>
</body>
</html>"""


# ============================================================
# REPORT GENERATOR (legacy - backward compatible)
# ============================================================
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

    def _get_chartjs(self):
        return _embed_chartjs()

    def generate_html(self, progress_callback=None):
        def _progress(step_idx, step_name):
            if progress_callback:
                progress_callback(step_idx, 8, step_name)

        _progress(1, 'Processing findings')

        self.all_findings = self._add_compliance_mapping(self.all_findings)
        self.all_findings = self._add_remediation_advice(self.all_findings)

        summary = self._gen_summary()
        score = self._calc_score(summary)
        risk = 'CRITICAL' if score < 30 else 'HIGH' if score < 50 else 'MEDIUM' if score < 80 else 'LOW'

        sev_bars = _render_fallback_bars(summary, self.COLORS)
        comp_bars = _render_fallback_compliance(summary, self.COLORS, self.all_findings)

        all_findings_with_idx = list(enumerate(self.all_findings, 1))

        _progress(2, 'Rendering sections')
        crawl_results = self.crawl_results or {}
        coverage_html = self._render_coverage(crawl_results)
        trend_html = self._render_trend_chart()

        _progress(3, 'Final assembly')

        _save_scan_entry({
            'target': self.target_url,
            'timestamp': self.timestamp,
            'score': score,
            'risk': risk,
            'total': len(self.all_findings),
            'critical': summary.get('Critical', 0),
            'high': summary.get('High', 0),
            'medium': summary.get('Medium', 0),
            'low': summary.get('Low', 0),
            'info': summary.get('Info', 0),
        })

        return HTML_TEMPLATE.format(
            CSS=CSS,
            CHARTJS_SCRIPT=self._get_chartjs(),
            TITLE=f'Security Audit Report — {html_escape(self.target_url)}',
            TARGET=html_escape(self.target_url),
            DATE=self.timestamp,
            COUNT=len(self.all_findings),
            DURATION='N/A',
            RISK=risk,
            EXEC_SUMMARY=self._render_exec_summary(summary, score, risk, all_findings_with_idx),
            COMPLIANT_BLOCK='',
            CONTROLS_STYLE='',
            FINDINGS_HEADER='<h2 style="margin-bottom:16px;font-size:1.3em;">Detailed Findings</h2>',
            DASHBOARD=self._render_kpis(summary, score, risk),
            RING=self._render_ring(score, risk),
            SCORE_DETAILS=self._render_score_details(summary, score),
            CHART_DATA=self._render_chart_data(summary, self.all_findings),
            SEV_BARS=sev_bars,
            COMP_BARS=comp_bars,
            FINDINGS_TABLE=self._render_findings_table(all_findings_with_idx),
            COMPLIANCE=self._render_compliance(summary, self.all_findings),
            AI_ANALYSIS=self._render_ai(),
            TIMELINE=self._render_timeline(),
            FINDINGS=self._render_findings(),
            CRAWL=self._render_crawl(),
            METHODOLOGY=self._render_methodology(),
            COVERAGE=coverage_html,
            TREND_CHART=trend_html,
        )

    def _add_compliance_mapping(self, findings):
        for f in findings:
            ftype = f.get('type', '')
            existing = f.get('compliance', [])
            if not isinstance(existing, list):
                existing = []
            tags = set(existing)
            for vuln_key, mapping in COMPLIANCE_MAPPING_DEEP.items():
                if vuln_key.lower() in ftype.lower() or ftype.lower() in vuln_key.lower():
                    for framework, controls in mapping.items():
                        for c in controls:
                            tags.add(f'{framework} {c}')
            f['compliance'] = sorted(tags)
        return findings

    def _add_remediation_advice(self, findings):
        for f in findings:
            ftype = f.get('type', '')
            existing_rem = f.get('remediation', [])
            if not isinstance(existing_rem, list):
                existing_rem = []
            existing_set = set(existing_rem)
            for vuln_key, advice in REMEDIATION_ADVICE.items():
                if vuln_key.lower() in ftype.lower() or ftype.lower() in vuln_key.lower():
                    existing_set.add(advice['summary'])
                    for lang, code in advice.get('code_examples', {}).items():
                        existing_set.add(f'{lang}: {code}')
                    break
            if existing_set:
                f['remediation'] = list(existing_set)
        return findings

    def _render_coverage(self, crawl_results):
        if not crawl_results:
            return ''
        pages = crawl_results.get('pages', [])
        forms = crawl_results.get('forms', [])
        endpoints = crawl_results.get('endpoints', set())
        js_files = crawl_results.get('js_files', [])
        params = sum(len(f.get('inputs', [])) for f in forms)
        return f'''<div class="chart-section" style="margin-bottom:24px;">
<h3>Coverage Metrics</h3>
<div class="dashboard" style="margin-bottom:0;">
<div class="kpi"><div class="num" style="color:var(--accent)">{len(pages)}</div><div class="label">Pages Scanned</div></div>
<div class="kpi"><div class="num" style="color:var(--accent)">{len(endpoints)}</div><div class="label">Endpoints</div></div>
<div class="kpi"><div class="num" style="color:var(--accent)">{len(forms)}</div><div class="label">Forms</div></div>
<div class="kpi"><div class="num" style="color:var(--accent)">{params}</div><div class="label">Parameters</div></div>
<div class="kpi"><div class="num" style="color:var(--accent)">{len(js_files)}</div><div class="label">JS Files</div></div>
</div></div>'''

    def _render_trend_chart(self):
        history = _load_scan_history()
        if len(history) < 2:
            return ''
        recent = history[-5:]
        short_labels = [h.get('timestamp', '')[-8:] for h in recent]
        scores = [h.get('score', 0) for h in recent]
        bars_html = ''
        max_s = max(scores) or 100
        for lb, sc in zip(short_labels, scores):
            pct = round(sc / max_s * 100) if max_s else 0
            color = '#22c55e' if sc >= 70 else '#eab308' if sc >= 40 else '#ef4444'
            bars_html += f'''<div class="chart-row">
<span class="lbl" style="width:auto;min-width:60px;">{lb}</span>
<div class="track"><div class="fill" style="width:{pct}%;background:{color}">{sc}</div></div>
</div>'''
        return f'''<div class="chart-section">
<h3>Security Score Trend (Last {len(recent)} Scans)</h3>
<div class="chart-bars">{bars_html}</div>
</div>'''

    def _gen_summary(self):
        s = {k: 0 for k in self.COLORS}
        for f in self.vulnerabilities:
            sev = f.get('severity', 'Info')
            if sev in s: s[sev] += 1
        return s

    @property
    def vulnerabilities(self):
        return [f for f in self.all_findings if f.get('category') != 'observation']

    @property
    def observations(self):
        return [f for f in self.all_findings if f.get('category') == 'observation']

    def _calc_score(self, s):
        w = {'Critical': 25, 'High': 15, 'Medium': 10, 'Low': 5}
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

    def _render_chart_data(self, s, all_findings=None):
        sev_counts = [s.get(k, 0) for k in ['Critical', 'High', 'Medium', 'Low', 'Info']]
        framework_keys = ['PCI DSS', 'GDPR', 'HIPAA', 'ISO 27001', 'SOC 2']
        counts = {fw: 0 for fw in framework_keys}
        for f in (all_findings or []):
            if f.get('category') == 'observation':
                continue
            for tag in (f.get('compliance', []) or []):
                tl = str(tag).lower()
                for fw in framework_keys:
                    if fw.lower() in tl:
                        counts[fw] += 1
        return json.dumps({
            'severity': sev_counts,
            'compliance_labels': framework_keys,
            'compliance_counts': [counts[fw] for fw in framework_keys],
            'compliance_pcts': [counts[fw] for fw in framework_keys],
        })

    def _render_exec_summary(self, summary, score, risk, findings_with_idx=None):
        if findings_with_idx is None:
            findings_with_idx = list(enumerate(self.all_findings, 1))
        total = sum(summary.values())
        obs_count = len(self.observations)
        sev_order = ['Critical', 'High', 'Medium', 'Low', 'Info']
        sev_colors = self.COLORS

        breakdown = ''.join(
            f'<span class="sev-dot"><span class="dot" style="background:{sev_colors[s]}"></span>{s}: {summary.get(s,0)}</span>'
            for s in sev_order
        )
        if obs_count:
            breakdown += f'<span class="sev-dot" style="opacity:0.6;"><span class="dot" style="background:var(--text3)"></span>Observations: {obs_count}</span>'

        top5 = ''
        critical_high = [f for f in self.vulnerabilities if f.get('severity') in ('Critical', 'High')]
        for idx, f in enumerate(critical_high[:5], 1):
            sev = f.get('severity', 'Info')
            color = sev_colors.get(sev, '#64748b')
            top5 += f'''<div class="top-finding-item">
<span class="tf-idx">{idx}</span>
<span class="tf-type">{html_escape(f.get("type","Unknown"))}</span>
<span class="tf-sev" style="background:{color}20;color:{color}">{sev}</span>
</div>'''
        if not top5:
            top5 = '<p style="color:var(--text3);font-size:0.85em;">No critical or high severity findings.</p>'

        cvss_scores = [f.get('cvss', {}).get('score', 0) for f in self.all_findings if f.get('cvss')]
        risk_score_val = round(sum(cvss_scores) / len(cvss_scores), 2) if cvss_scores else 0

        return f'''<div class="exec-summary">
<h2>Executive Summary</h2>
<div class="summary-grid">
<div class="summary-card">
<div class="s-label">Total Findings</div>
<div class="s-value" style="color:{sev_colors.get('Critical','#ef4444')}">{total}</div>
<div class="s-sub">across all severity levels</div>
</div>
<div class="summary-card">
<div class="s-label">Risk Score (CVSS Avg)</div>
<div class="s-value" style="color:{sev_colors.get('High','#f59e0b')}">{risk_score_val}</div>
<div class="s-sub">{'CRITICAL' if risk_score_val >= 9 else 'HIGH' if risk_score_val >= 7 else 'MEDIUM' if risk_score_val >= 4 else 'LOW'}</div>
</div>
<div class="summary-card">
<div class="s-label">Security Score</div>
<div class="s-value" style="color:{'#22c55e' if score >= 70 else '#eab308' if score >= 40 else '#ef4444'}">{score}/100</div>
<div class="s-sub">{risk} risk level</div>
</div>
<div class="summary-card">
<div class="s-label">Scan Duration</div>
<div class="s-value" style="color:var(--accent)">{'{DURATION}'}</div>
<div class="s-sub">{'{METHODOLOGY_COUNT}'} methodologies applied</div>
</div>
</div>
<div class="summary-breakdown">{breakdown}</div>
<div class="top-findings">
<h4>Top Critical Findings</h4>
{top5}
</div>
</div>'''.replace('{DURATION}', 'N/A').replace('{METHODOLOGY_COUNT}', '3')

    def _render_findings_table(self, findings_with_idx=None):
        if findings_with_idx is None:
            findings_with_idx = list(enumerate(self.all_findings, 1))
        if not self.all_findings:
            return ''
        rows = ''
        for i, f in findings_with_idx:
            sev = f.get('severity', 'Info')
            color = self.COLORS.get(sev, '#64748b')
            cvss = f.get('cvss', {})
            cvss_score = cvss.get('score', 'N/A') if isinstance(cvss, dict) else 'N/A'
            verified = f.get('verified', False)
            vicon = '&#10003;' if verified else '&#10007;'
            vcolor = '#22c55e' if verified else '#ef4444'
            url = html_escape(f.get('url', 'N/A'))
            desc = html_escape(f.get('description', ''))[:120]
            ftype = html_escape(f.get('type', 'Unknown'))
            rows += f'''<tr>
<td>{i}</td>
<td>{ftype}</td>
<td><span class="sev-badge" style="background:{color}">{sev}</span></td>
<td class="url-cell" title="{url}">{url}</td>
<td>{cvss_score}</td>
<td style="color:{vcolor};text-align:center;" class="v-icon">{vicon}</td>
<td class="desc-cell" title="{desc}">{desc}</td>
</tr>'''
        sels = '<option value="all">All</option>'
        for s in ['Critical', 'High', 'Medium', 'Low', 'Info']:
            sels += f'<option value="{s}">{s}</option>'
        return f'''<div class="findings-table-wrap">
<h3>
<span>All Findings Summary</span>
<div class="table-controls">
<select id="tableSevFilter" onchange="filterTable()">{sels}</select>
<span class="findings-count" id="tableCount">Showing {len(self.all_findings)} findings</span>
</div>
</h3>
<table class="findings-table" id="findingsTable">
<thead>
<tr>
<th onclick="sortTable(0)"># <span class="sort-arrow">&#9650;</span></th>
<th onclick="sortTable(1)">Type <span class="sort-arrow">&#9650;</span></th>
<th onclick="sortTable(2)">Severity <span class="sort-arrow">&#9650;</span></th>
<th onclick="sortTable(3)">URL <span class="sort-arrow">&#9650;</span></th>
<th onclick="sortTable(4)">CVSS <span class="sort-arrow">&#9650;</span></th>
<th>Verified</th>
<th onclick="sortTable(6)">Description <span class="sort-arrow">&#9650;</span></th>
</tr>
</thead>
<tbody>
{rows}
</tbody>
</table>
</div>'''

    def _render_timeline(self):
        if self.ai_analysis and isinstance(self.ai_analysis, dict) and self.ai_analysis.get('attack_chain'):
            chain = self.ai_analysis['attack_chain']
            items = ''
            for step in chain:
                cls = step.get('severity', '').lower() if step.get('severity') else ''
                items += f'''<div class="timeline-item {cls}">
<div class="tl-step">Step {step.get('step', '?')}</div>
<div class="tl-title">{html_escape(step.get('title', ''))}</div>
<div class="tl-desc">{html_escape(step.get('description', ''))}</div>
</div>'''
            return f'<div class="timeline-section"><h3>Attack Chain &bull; AI Analysis</h3><div class="timeline">{items}</div></div>'

        # Generic mitigation priority
        items = [
            ('Critical', 'Immediate Remediation', 'Address all Critical severity vulnerabilities within 24 hours. Prioritize remote code execution, SQL injection, and authentication bypass issues.'),
            ('High', 'Short-term Remediation', 'Resolve High severity findings within 72 hours. Focus on XSS, CSRF, and sensitive data exposure.'),
            ('Medium', 'Medium-term Remediation', 'Plan remediation within 1 week. Address information disclosure, misconfigurations, and missing security headers.'),
            ('Low', 'Long-term Remediation', 'Schedule fixes within 30 days. Address missing best practices, logging gaps, and non-critical issues.'),
            ('Info', 'Continuous Improvement', 'Review informational findings for security hardening opportunities. Update security policies and developer training.'),
        ]
        items_html = ''
        for sev, title, desc in items:
            cls = sev.lower()
            items_html += f'''<div class="timeline-item {cls}">
<div class="tl-step">{sev} Priority</div>
<div class="tl-title">{title}</div>
<div class="tl-desc">{desc}</div>
</div>'''
        return f'<div class="timeline-section"><h3>Remediation Priority Timeline</h3><div class="timeline">{items_html}</div></div>'

    def _render_methodology(self):
        meths = [
            ('Web App Security Testing', '&#127760;', 'OWASP WSTG'),
            ('Source Code Analysis', '&#128187;', 'SAST'),
            ('Vulnerability Scanning', '&#128269;', 'Automated'),
            ('Compliance Auditing', '&#128203;', 'Multi-framework'),
        ]
        badges = ''.join(
            f'<span class="meth-badge"><span class="meth-icon">{icon}</span>{name} <span style="color:var(--text3);font-weight:400;">&mdash; {std}</span></span>'
            for name, icon, std in meths
        )
        return f'<div class="methodology-section"><h3>Assessment Methodology</h3><div class="meth-grid">{badges}</div></div>'

    def _render_compliance(self, summary, all_findings=None):
        """Render the compliance section based on REAL findings, not a
        fabricated formula. See _render_compliance on SecurityReportGenerator
        for the full rationale. Returns '' when no finding maps to any
        tracked framework."""
        if all_findings is None:
            all_findings = self.all_findings
        framework_keys = ['PCI DSS', 'GDPR', 'HIPAA', 'ISO 27001', 'SOC 2',
                          'NIST', 'OWASP']
        counts = {fw: {'count': 0, 'tags': set()} for fw in framework_keys}
        for f in (all_findings or []):
            if f.get('category') == 'observation':
                continue
            for tag in (f.get('compliance', []) or []):
                tl = str(tag).lower()
                for fw in framework_keys:
                    if fw.lower() in tl:
                        counts[fw]['count'] += 1
                        counts[fw]['tags'].add(str(tag))
        active = [(fw, d) for fw, d in counts.items() if d['count'] > 0]
        if not active:
            return ''
        rows = ''
        for fw, d in active:
            n = d['count']
            tags = sorted(d['tags'])[:6]
            tag_html = ' '.join(f'<span class="tag">{t}</span>' for t in tags)
            rows += f'<tr><td>{fw}</td><td>{n}</td><td>{tag_html}</td></tr>'
        return (
            '<div class="compliance"><h3>Compliance Impact</h3>'
            '<p style="color:var(--text2);font-size:0.88em;margin-bottom:14px;">'
            'Findings tagged with explicit compliance references. '
            'This is a <em>mapping</em>, not a compliance score.'
            '</p>'
            '<table class="comp-table">'
            '<thead><tr><th>Framework</th><th>Findings</th>'
            '<th>Requirements referenced</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div>'
        )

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
<span class="tag">CVSS {cvss.get("score","N/A") if isinstance(cvss, dict) else "N/A"}</span>
<span class="tag">{cat.replace("_"," ").title()}</span>
</div>
<div class="finding-body">
<div class="section"><h4>Location</h4><div class="grid">
<div class="g-item"><div class="l">URL / File</div><div class="v">{html_escape(f.get("url","N/A"))}</div></div>
{f'<div class="g-item"><div class="l">Line</div><div class="v">{f.get("line","")}</div></div>' if f.get("line") else ''}
<div class="g-item"><div class="l">Severity</div><div class="v" style="color:{color}">{sev}</div></div>
<div class="g-item"><div class="l">CVSS Vector</div><div class="v" style="font-size:0.8em">{cvss.get("vector","") if isinstance(cvss, dict) else ""}</div></div>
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


# ============================================================
# HELPER FUNCTIONS (shared between ReportGenerator and SecurityReportGenerator)
# ============================================================
_SEVERITY_COLORS = {'Critical': '#ef4444', 'High': '#f59e0b', 'Medium': '#eab308', 'Low': '#06b6d4', 'Info': '#64748b'}


def _embed_chartjs():
    """Fetch Chart.js from CDN and base64-embed it. Falls back to minimal inline charting."""
    if HAS_REQUESTS:
        try:
            resp = requests.get(
                'https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.umd.min.js',
                timeout=15
            )
            if resp.status_code == 200:
                b64 = base64.b64encode(resp.content).decode()
                return f'<script src="data:application/javascript;base64,{b64}" onerror="window.__CHARTJS_FALLBACK=true"></script>'
        except Exception:
            pass
    # Fallback: use minimal inline charting
    return f'<script>{MINIMAL_CHART_JS}</script>'


def _render_fallback_bars(summary, colors):
    sev_order = ['Critical', 'High', 'Medium', 'Low', 'Info']
    total = sum(summary.values()) or 1
    bars = ''
    for sev in sev_order:
        cnt = summary.get(sev, 0)
        pct = round(cnt / total * 100) if total else 0
        bars += f'''<div class="chart-row" data-severity="{sev}">
<span class="lbl">{sev}</span>
<div class="track"><div class="fill" style="width:{pct}%;background:{colors.get(sev,'#64748b')}">{cnt}</div></div>
<span class="cnt">{cnt}</span>
</div>'''
    return bars


def _render_fallback_compliance(summary, colors, all_findings=None):
    """Fallback compliance bar chart (rendered when Chart.js is unavailable).

    Replaces the fabricated `total-failed*0.3 / total * 100%` formula with
    a real count: how many actual findings carry an explicit reference to
    each framework? Frameworks with zero matching findings are omitted so
    the chart doesn't claim coverage that wasn't measured.
    """
    framework_keys = ['PCI DSS', 'GDPR', 'HIPAA', 'ISO 27001', 'SOC 2']
    counts = {fw: 0 for fw in framework_keys}
    for f in (all_findings or []):
        if f.get('category') == 'observation':
            continue
        for tag in (f.get('compliance', []) or []):
            tl = str(tag).lower()
            for fw in framework_keys:
                if fw.lower() in tl:
                    counts[fw] += 1
    max_count = max(counts.values()) or 1
    bars = ''
    rendered = False
    for name in framework_keys:
        cnt = counts[name]
        if cnt == 0:
            continue
        rendered = True
        pct = round(cnt / max_count * 100)
        color = '#ef4444' if cnt >= 5 else '#f59e0b' if cnt >= 2 else '#eab308'
        bars += (
            '<div class="chart-row">'
            f'<span class="lbl" style="width:auto;min-width:70px;">{name}</span>'
            f'<div class="track"><div class="fill" style="width:{pct}%;background:{color}">'
            f'{cnt} finding{"s" if cnt != 1 else ""}</div></div>'
            f'<span class="cnt">{cnt}</span>'
            '</div>'
        )
    if not rendered:
        bars = (
            '<p style="color:var(--text2);font-size:0.85em;padding:8px 0;">'
            'No findings reference a tracked compliance framework. '
            '(Compliance coverage is a function of the findings, not a '
            'standalone score.)'
            '</p>'
        )
    return bars


# ============================================================
# SECURITY REPORT GENERATOR (new interface)
# ============================================================
class SecurityReportGenerator:
    """Enhanced report generator with embedded Chart.js, executive summary, interactive table,
    compliance mapping, attack chain visualization, and methodology badges."""

    COLORS = _SEVERITY_COLORS

    def generate_html_report(self, findings, scan_result, progress_callback=None):
        """Generate a complete HTML security report.

        Args:
            findings: List of finding dicts with keys like type, severity, url, cvss, description, etc.
            scan_result: Dict with keys:
                - target_url (str)
                - crawl_results (dict, optional)
                - ai_analysis (dict, optional)
                - source_findings (list, optional)
                - duration (str, optional)
                - methodologies (list, optional)
            progress_callback: Optional callable(current_step, total_steps, step_name)

        Returns:
            str: Complete HTML report
        """
        steps = [
            {'name': 'Processing and deduplicating findings'},
            {'name': 'Generating executive summary'},
            {'name': 'Calculating scores and risk levels'},
            {'name': 'Mapping compliance frameworks'},
            {'name': 'Generating remediation advice'},
            {'name': 'Rendering charts and data'},
            {'name': 'Building report sections'},
            {'name': 'Final assembly'},
        ]
        total_steps = len(steps)

        def _progress(step_idx, step_name):
            if progress_callback:
                progress_callback(step_idx, total_steps, step_name)

        _progress(1, steps[0]['name'])

        target_url = scan_result.get('target_url', 'N/A')
        crawl_results = scan_result.get('crawl_results', {})
        ai_analysis = scan_result.get('ai_analysis')
        source_findings = scan_result.get('source_findings', [])
        duration = scan_result.get('duration', 'N/A')
        methodologies = scan_result.get('methodologies', [])

        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        all_findings = self._deduplicate(
            sorted(findings + (source_findings or []),
                   key=lambda x: ({'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}.get(x.get('severity', 'Info'), 5),
                                   x.get('type', '')))
        )
        all_findings = self._add_compliance_mapping(all_findings)
        all_findings = self._add_remediation_advice(all_findings)

        _progress(2, steps[1]['name'])

        summary = self._gen_summary(all_findings)
        score = self._calc_score(summary)
        risk = 'CRITICAL' if score < 30 else 'HIGH' if score < 50 else 'MEDIUM' if score < 80 else 'LOW'

        _progress(3, steps[2]['name'])

        chartjs_script = _embed_chartjs()
        sev_bars = _render_fallback_bars(summary, self.COLORS)
        comp_bars = _render_fallback_compliance(summary, self.COLORS, all_findings)
        findings_with_idx = list(enumerate(all_findings, 1))

        _progress(4, steps[3]['name'])

        exec_summary = self._render_exec_summary(
            summary, score, risk, findings_with_idx, all_findings,
            target_url, duration, methodologies, timestamp
        )

        _progress(5, steps[4]['name'])
        _progress(6, steps[5]['name'])

        coverage_html = self._render_coverage(crawl_results)
        trend_html = self._render_trend_chart()

        _progress(7, steps[6]['name'])

        _save_scan_entry({
            'target': target_url,
            'timestamp': timestamp,
            'score': score,
            'risk': risk,
            'total': len(all_findings),
            'critical': summary.get('Critical', 0),
            'high': summary.get('High', 0),
            'medium': summary.get('Medium', 0),
            'low': summary.get('Low', 0),
            'info': summary.get('Info', 0),
        })

        _progress(8, steps[7]['name'])

        has_findings = len(all_findings) > 0
        compliant_block = ''
        controls_style = ''
        findings_header = '<h2 style="margin-bottom:16px;font-size:1.3em;">Detailed Findings</h2>'
        
        if not has_findings:
            compliant_block = '''<div style="background:var(--bg2);border:1px solid var(--success);border-radius:12px;padding:30px;text-align:center;margin-bottom:28px;">
<h3 style="color:var(--success);font-size:1.4em;margin-bottom:8px;">[+] Status: Compliant</h3>
<p style="color:var(--text);font-size:1.05em;">No vulnerabilities or exposure vectors identified during this assessment lifecycle.</p>
</div>'''
            controls_style = 'display: none;'
            findings_header = ''

        return HTML_TEMPLATE.format(
            CSS=CSS,
            CHARTJS_SCRIPT=chartjs_script,
            TITLE=f'Security Audit Report — {html_escape(target_url)}',
            TARGET=html_escape(target_url),
            DATE=timestamp,
            COUNT=len(all_findings),
            DURATION=duration,
            RISK=risk,
            EXEC_SUMMARY=exec_summary,
            COMPLIANT_BLOCK=compliant_block,
            CONTROLS_STYLE=controls_style,
            FINDINGS_HEADER=findings_header,
            DASHBOARD=self._render_kpis(summary, score, risk, all_findings),
            RING=self._render_ring(score, risk),
            SCORE_DETAILS=self._render_score_details(summary, score, all_findings, crawl_results),
            CHART_DATA=self._render_chart_data(summary, all_findings),
            SEV_BARS=sev_bars,
            COMP_BARS=comp_bars,
            FINDINGS_TABLE=self._render_findings_table(all_findings, findings_with_idx) if has_findings else '',
            COMPLIANCE=self._render_compliance(summary, all_findings) if has_findings else '',
            AI_ANALYSIS=self._render_ai(ai_analysis) if has_findings else '',
            TIMELINE=self._render_timeline(ai_analysis) if has_findings else '',
            FINDINGS=self._render_findings(all_findings) if has_findings else '',
            CRAWL=self._render_crawl(crawl_results),
            METHODOLOGY=self._render_methodology(methodologies),
            COVERAGE=coverage_html if has_findings else '',
            TREND_CHART=trend_html if has_findings else '',
        )

    def _add_compliance_mapping(self, findings):
        """Attach deep compliance mapping to each finding based on its type."""
        for f in findings:
            ftype = f.get('type', '')
            existing = f.get('compliance', [])
            if not isinstance(existing, list):
                existing = []
            tags = set(existing)
            for vuln_key, mapping in COMPLIANCE_MAPPING_DEEP.items():
                if vuln_key.lower() in ftype.lower() or ftype.lower() in vuln_key.lower():
                    for framework, controls in mapping.items():
                        for c in controls:
                            tags.add(f'{framework} {c}')
            f['compliance'] = sorted(tags)
        return findings

    def _add_remediation_advice(self, findings):
        """Attach remediation steps with code examples to each finding."""
        for f in findings:
            ftype = f.get('type', '')
            existing_rem = f.get('remediation', [])
            if not isinstance(existing_rem, list):
                existing_rem = []
            existing_set = set(existing_rem)

            for vuln_key, advice in REMEDIATION_ADVICE.items():
                if vuln_key.lower() in ftype.lower() or ftype.lower() in vuln_key.lower():
                    existing_set.add(advice['summary'])
                    for lang, code in advice.get('code_examples', {}).items():
                        existing_set.add(f'{lang}: {code}')
                    break

            if existing_set:
                f['remediation'] = list(existing_set)

        return findings

    def _deduplicate(self, f_list):
        seen = set()
        u = []
        for f in f_list:
            k = (f.get('type', ''), f.get('url', ''), str(f.get('description', ''))[:80])
            if k not in seen:
                seen.add(k)
                u.append(f)
        return u

    def _gen_summary(self, all_findings):
        s = {k: 0 for k in self.COLORS}
        for f in all_findings:
            sev = f.get('severity', 'Info')
            if sev in s: s[sev] += 1
        return s

    def _calc_score(self, s):
        w = {'Critical': 25, 'High': 15, 'Medium': 10, 'Low': 5}
        total = sum(count * w.get(sev, 1) for sev, count in s.items())
        return max(0, min(100, 100 - total))

    def _render_kpis(self, s, score, risk, all_findings):
        cards = ''
        for sev in ['Critical', 'High', 'Medium', 'Low', 'Info']:
            cards += f'<div class="kpi"><div class="num" style="color:{self.COLORS[sev]}">{s.get(sev,0)}</div><div class="label">{sev}</div></div>'
        cards += f'<div class="kpi"><div class="num" style="color:{self.COLORS.get(risk,"#3b82f6")}">{score}</div><div class="label">Score</div></div>'
        verified = sum(1 for f in all_findings if f.get('verified'))
        total = len(all_findings) or 1
        pct = round(verified / total * 100)
        cards += f'<div class="kpi"><div class="num" style="color:#22c55e">{pct}%</div><div class="label">Verified</div></div>'
        return cards

    def _render_ring(self, score, risk):
        color = {'CRITICAL': '#ef4444', 'HIGH': '#f59e0b', 'MEDIUM': '#eab308', 'LOW': '#22c55e'}.get(risk, '#3b82f6')
        return f'''<div class="ring" style="--pct:{score}"><svg viewBox="0 0 130 130"><circle class="bg" cx="65" cy="65" r="58"/><circle class="val" cx="65" cy="65" r="58" style="stroke:{color}"/></svg><span style="color:{color}">{score}</span></div>'''

    def _render_score_details(self, s, score, all_findings, crawl_results):
        total = sum(s.values())
        cvss_scores = [f.get('cvss', {}).get('score', 0) for f in all_findings if f.get('cvss')]
        avg = round(sum(cvss_scores) / len(cvss_scores), 1) if cvss_scores else 0
        mx = max(cvss_scores) if cvss_scores else 0
        pages = len(crawl_results.get('pages', [])) if crawl_results else 0
        forms = len(crawl_results.get('forms', [])) if crawl_results else 0
        verified = sum(1 for f in all_findings if f.get('verified'))
        unverified = total - verified
        web = sum(1 for f in all_findings if f.get('category') == 'web')
        src = sum(1 for f in all_findings if f.get('category') == 'source_code')
        return f'''<p><strong>Overall Security Score:</strong> {score}/100</p>
<p><strong>{total}</strong> total findings - Critical: {s.get("Critical",0)} High: {s.get("High",0)} Medium: {s.get("Medium",0)}</p>
<p><strong>{web}</strong> web findings &bull; <strong>{src}</strong> source code findings</p>
<p>Avg CVSS: {avg} &bull; Max CVSS: {mx}</p>
<p>Cross-Verification: <strong style="color:#22c55e">{verified} verified</strong> &bull; <strong style="color:#ef4444">{unverified} unverified</strong></p>
<p><strong>{pages}</strong> pages crawled &bull; <strong>{forms}</strong> forms discovered</p>'''

    def _render_chart_data(self, s, all_findings=None):
        sev_counts = [s.get(k, 0) for k in ['Critical', 'High', 'Medium', 'Low', 'Info']]

        # Compliance counts come from actual finding `compliance` tags, not
        # a fabricated percentage. compliance_pcts is preserved as a key so
        # the existing radar chart in the template still renders, but its
        # values are integer FINDING counts capped at 10 for display, not
        # synthesised percentages.
        framework_keys = ['PCI DSS', 'GDPR', 'HIPAA', 'ISO 27001', 'SOC 2']
        counts = {fw: 0 for fw in framework_keys}
        for f in (all_findings or []):
            if f.get('category') == 'observation':
                continue
            for tag in (f.get('compliance', []) or []):
                tl = str(tag).lower()
                for fw in framework_keys:
                    if fw.lower() in tl:
                        counts[fw] += 1

        history = _load_scan_history()
        trend_labels = [h.get('timestamp', '')[-8:] for h in history[-5:]]
        trend_data = [h.get('score', 0) for h in history[-5:]]
        return json.dumps({
            'severity': sev_counts,
            'compliance_labels': framework_keys,
            'compliance_counts': [counts[fw] for fw in framework_keys],
            # Keep the old key for back-compat with any template using it,
            # but populate it with counts (no longer percentages).
            'compliance_pcts': [counts[fw] for fw in framework_keys],
            'trend_labels': trend_labels,
            'trend_data': trend_data,
        })

    def _render_coverage(self, crawl_results):
        if not crawl_results:
            return ''
        pages = crawl_results.get('pages', [])
        forms = crawl_results.get('forms', [])
        endpoints = crawl_results.get('endpoints', set())
        js_files = crawl_results.get('js_files', [])
        params = sum(len(f.get('inputs', [])) for f in forms)
        return f'''<div class="chart-section" style="margin-bottom:24px;">
<h3>Coverage Metrics</h3>
<div class="dashboard" style="margin-bottom:0;">
<div class="kpi"><div class="num" style="color:var(--accent)">{len(pages)}</div><div class="label">Pages Scanned</div></div>
<div class="kpi"><div class="num" style="color:var(--accent)">{len(endpoints)}</div><div class="label">Endpoints</div></div>
<div class="kpi"><div class="num" style="color:var(--accent)">{len(forms)}</div><div class="label">Forms</div></div>
<div class="kpi"><div class="num" style="color:var(--accent)">{params}</div><div class="label">Parameters</div></div>
<div class="kpi"><div class="num" style="color:var(--accent)">{len(js_files)}</div><div class="label">JS Files</div></div>
</div></div>'''

    def _render_trend_chart(self):
        history = _load_scan_history()
        if len(history) < 2:
            return ''
        recent = history[-5:]
        labels = [h.get('timestamp', '') for h in recent]
        short_labels = [l[-8:] if len(l) >= 8 else l for l in labels]
        scores = [h.get('score', 0) for h in recent]
        bars_html = ''
        max_s = max(scores) or 100
        for i, (lb, sc) in enumerate(zip(short_labels, scores)):
            pct = round(sc / max_s * 100) if max_s else 0
            color = '#22c55e' if sc >= 70 else '#eab308' if sc >= 40 else '#ef4444'
            bars_html += f'''<div class="chart-row">
<span class="lbl" style="width:auto;min-width:60px;">{lb}</span>
<div class="track"><div class="fill" style="width:{pct}%;background:{color}">{sc}</div></div>
</div>'''
        return f'''<div class="chart-section">
<h3>Security Score Trend (Last {len(recent)} Scans)</h3>
<div class="chart-bars">{bars_html}</div>
</div>'''

    def _render_exec_summary(self, summary, score, risk, findings_with_idx, all_findings,
                             target_url, duration, methodologies, timestamp):
        total = sum(summary.values())
        sev_order = ['Critical', 'High', 'Medium', 'Low', 'Info']

        breakdown = ''.join(
            f'<span class="sev-dot"><span class="dot" style="background:{self.COLORS[s]}"></span>{s}: {summary.get(s,0)}</span>'
            for s in sev_order
        )

        critical_high = [f for f in all_findings if f.get('severity') in ('Critical', 'High')]
        top5 = ''
        for idx, f in enumerate(critical_high[:5], 1):
            sev = f.get('severity', 'Info')
            color = self.COLORS.get(sev, '#64748b')
            top5 += f'''<div class="top-finding-item">
<span class="tf-idx">{idx}</span>
<span class="tf-type">{html_escape(f.get("type","Unknown"))}</span>
<span class="tf-sev" style="background:{color}20;color:{color}">{sev}</span>
</div>'''
        if not top5:
            top5 = '<p style="color:var(--text3);font-size:0.85em;">No critical or high severity findings.</p>'

        cvss_scores = [f.get('cvss', {}).get('score', 0) for f in all_findings if f.get('cvss')]
        risk_score_val = round(sum(cvss_scores) / len(cvss_scores), 2) if cvss_scores else 0
        risk_label = 'CRITICAL' if risk_score_val >= 9 else 'HIGH' if risk_score_val >= 7 else 'MEDIUM' if risk_score_val >= 4 else 'LOW'

        return f'''<div class="exec-summary">
<h2>Executive Summary</h2>
<div class="summary-grid">
<div class="summary-card">
<div class="s-label">Total Findings</div>
<div class="s-value" style="color:{self.COLORS.get('Critical','#ef4444')}">{total}</div>
<div class="s-sub">across all severity levels</div>
</div>
<div class="summary-card">
<div class="s-label">Risk Score (Avg CVSS)</div>
<div class="s-value" style="color:{self.COLORS.get('High','#f59e0b')}">{risk_score_val}</div>
<div class="s-sub">{risk_label}</div>
</div>
<div class="summary-card">
<div class="s-label">Security Score</div>
<div class="s-value" style="color:{'#22c55e' if score >= 70 else '#eab308' if score >= 40 else '#ef4444'}">{score}/100</div>
<div class="s-sub">{risk} risk level</div>
</div>
<div class="summary-card">
<div class="s-label">Scan Duration</div>
<div class="s-value" style="color:var(--accent)">{duration}</div>
<div class="s-sub">{len(methodologies) or 3} methodologies applied</div>
</div>
</div>
<div class="summary-breakdown">{breakdown}</div>
<div class="top-findings">
<h4>Top Critical / High Severity Findings</h4>
{top5}
</div>
</div>'''

    def _render_findings_table(self, all_findings, findings_with_idx):
        vulns = [p for p in findings_with_idx if p[1].get('category') != 'observation']
        if not vulns:
            return ''
        rows = ''
        for i, f in vulns:
            sev = f.get('severity', 'Info')
            color = self.COLORS.get(sev, '#64748b')
            cvss = f.get('cvss', {})
            cvss_score = cvss.get('score', 'N/A') if isinstance(cvss, dict) else 'N/A'
            verified = f.get('verified', False)
            vicon = '&#10003;' if verified else '&#10007;'
            vcolor = '#22c55e' if verified else '#ef4444'
            url = html_escape(f.get('url', 'N/A'))
            desc = html_escape(f.get('description', ''))[:120]
            ftype = html_escape(f.get('type', 'Unknown'))
            rows += f'''<tr>
<td>{i}</td>
<td>{ftype}</td>
<td><span class="sev-badge" style="background:{color}">{sev}</span></td>
<td class="url-cell" title="{url}">{url}</td>
<td>{cvss_score}</td>
<td style="color:{vcolor};text-align:center;" class="v-icon">{vicon}</td>
<td class="desc-cell" title="{desc}">{desc}</td>
</tr>'''
        sels = '<option value="all">All</option>'
        for s in ['Critical', 'High', 'Medium', 'Low']:
            sels += f'<option value="{s}">{s}</option>'
        return f'''<div class="findings-table-wrap">
<h3>
<span>Vulnerabilities Summary</span>
<div class="table-controls">
<input type="text" id="tableSearch" placeholder="Search table..." oninput="filterTable()" style="background:var(--bg3);border:1px solid var(--border);color:var(--text);padding:6px 12px;border-radius:6px;font-size:0.82em;">
<select id="tableSevFilter" onchange="filterTable()">{sels}</select>
<span class="findings-count" id="tableCount">Showing {len(vulns)} findings</span>
</div>
</h3>
<table class="findings-table" id="findingsTable">
<thead>
<tr>
<th onclick="sortTable(0)"># <span class="sort-arrow">&#9650;</span></th>
<th onclick="sortTable(1)">Type <span class="sort-arrow">&#9650;</span></th>
<th onclick="sortTable(2)">Severity <span class="sort-arrow">&#9650;</span></th>
<th onclick="sortTable(3)">URL <span class="sort-arrow">&#9650;</span></th>
<th onclick="sortTable(4)">CVSS <span class="sort-arrow">&#9650;</span></th>
<th>Verified</th>
<th onclick="sortTable(6)">Description <span class="sort-arrow">&#9650;</span></th>
</tr>
</thead>
<tbody>
{rows}
</tbody>
</table>
</div>'''

    def _render_timeline(self, ai_analysis):
        if ai_analysis and isinstance(ai_analysis, dict) and ai_analysis.get('attack_chain'):
            chain = ai_analysis['attack_chain']
            items = ''
            for step in chain:
                cls = step.get('severity', '').lower() if step.get('severity') else ''
                items += f'''<div class="timeline-item {cls}">
<div class="tl-step">Step {step.get('step', '?')}</div>
<div class="tl-title">{html_escape(step.get('title', ''))}</div>
<div class="tl-desc">{html_escape(step.get('description', ''))}</div>
</div>'''
            return f'<div class="timeline-section"><h3>Attack Chain &bull; AI Analysis</h3><div class="timeline">{items}</div></div>'

        items = [
            ('Critical', 'Immediate Remediation', 'Address all Critical severity vulnerabilities within 24 hours. Prioritize remote code execution, SQL injection, and authentication bypass issues.'),
            ('High', 'Short-term Remediation', 'Resolve High severity findings within 72 hours. Focus on XSS, CSRF, and sensitive data exposure.'),
            ('Medium', 'Medium-term Remediation', 'Plan remediation within 1 week. Address information disclosure, misconfigurations, and missing security headers.'),
            ('Low', 'Long-term Remediation', 'Schedule fixes within 30 days. Address missing best practices, logging gaps, and non-critical issues.'),
            ('Info', 'Continuous Improvement', 'Review informational findings for security hardening opportunities. Update security policies and developer training.'),
        ]
        items_html = ''
        for sev, title, desc in items:
            cls = sev.lower()
            items_html += f'''<div class="timeline-item {cls}">
<div class="tl-step">{sev} Priority</div>
<div class="tl-title">{title}</div>
<div class="tl-desc">{desc}</div>
</div>'''
        return f'<div class="timeline-section"><h3>Remediation Priority Timeline</h3><div class="timeline">{items_html}</div></div>'

    def _render_methodology(self, methodologies):
        default_meths = [
            ('Web Application Security Testing', '&#127760;', 'OWASP WSTG'),
            ('Source Code Analysis', '&#128187;', 'SAST'),
            ('Vulnerability Scanning', '&#128269;', 'Automated'),
        ]

        if methodologies:
            badges = ''.join(
                f'<span class="meth-badge"><span class="meth-icon">&#9881;</span>{html_escape(m)} <span style="color:var(--text3);font-weight:400;">&mdash; Applied</span></span>'
                for m in methodologies
            )
        else:
            badges = ''.join(
                f'<span class="meth-badge"><span class="meth-icon">{icon}</span>{name} <span style="color:var(--text3);font-weight:400;">&mdash; {std}</span></span>'
                for name, icon, std in default_meths
            )

        # Add NIST and OWASP if not already present
        extra = ''
        for mname in ['NIST SP 800-115', 'OWASP Top 10']:
            if not methodologies or mname not in methodologies:
                extra += f'<span class="meth-badge"><span class="meth-icon">&#128220;</span>{mname} <span style="color:var(--text3);font-weight:400;">&mdash; Referenced</span></span>'
        badges += extra

        return f'<div class="methodology-section"><h3>Assessment Methodology &amp; Standards</h3><div class="meth-grid">{badges}</div></div>'

    def _render_compliance(self, summary, all_findings):
        """Render an honest compliance-impact section.

        Old behaviour: invented a fictional "controls" count per framework
        (PCI DSS=12, GDPR=8, etc.) and synthesised a percentage from a
        severity-weighted formula. The result was a fabricated 90-something
        percent that looked rigorous but had no basis in the actual
        framework. Removed.

        New behaviour: count the actual findings whose `compliance` tag
        names each framework. If zero findings reference a framework, that
        framework simply doesn't appear. No percentages. No fictional
        controls. Just: "N findings reference these PCI-DSS / GDPR /
        HIPAA / ISO 27001 / SOC 2 / NIST / OWASP requirements."
        """
        framework_keys = ['PCI DSS', 'GDPR', 'HIPAA', 'ISO 27001', 'SOC 2',
                          'NIST', 'OWASP']
        counts = {fw: {'count': 0, 'tags': set()} for fw in framework_keys}

        for f in all_findings:
            if f.get('category') == 'observation':
                continue
            comps = f.get('compliance', []) or []
            if not isinstance(comps, list):
                continue
            for tag in comps:
                tag_l = str(tag).lower()
                for fw in framework_keys:
                    if fw.lower() in tag_l:
                        counts[fw]['count'] += 1
                        counts[fw]['tags'].add(str(tag))

        # Suppress the whole section when no finding ties to any framework
        active = [(fw, d) for fw, d in counts.items() if d['count'] > 0]
        if not active:
            return ''

        rows = ''
        cards = ''
        for fw, d in active:
            n = d['count']
            tags = sorted(d['tags'])[:6]
            tag_html = ' '.join(f'<span class="tag">{t}</span>' for t in tags)
            sev_color = '#ef4444' if n >= 5 else '#f59e0b' if n >= 2 else '#eab308'
            rows += (
                f'<tr><td>{fw}</td><td>{n}</td><td>{tag_html}</td></tr>'
            )
            cards += (
                f'<div class="c-card"><h4>{fw}</h4>'
                f'<span class="c-stat" style="background:{sev_color}20;color:{sev_color};'
                f'border:1px solid {sev_color}">{n} finding{"s" if n != 1 else ""}</span>'
                f'<p style="color:var(--text3);font-size:0.8em;margin-top:6px;">'
                f'Requirements referenced: {", ".join(tags) if tags else "&mdash;"}'
                f'</p></div>'
            )

        return (
            '<div class="compliance"><h3>Compliance Impact</h3>'
            '<p style="color:var(--text2);font-size:0.88em;margin-bottom:14px;">'
            'Findings with explicit references to compliance frameworks. '
            'This is a <em>mapping</em>, not a compliance score &mdash; a '
            'full audit requires the framework\'s control catalogue and '
            'evidence collection, neither of which an automated scanner '
            'can produce.'
            '</p>'
            f'<div class="c-grid">{cards}</div>'
            '<table class="comp-table" style="margin-top:16px;">'
            '<thead><tr><th>Framework</th><th>Findings</th>'
            '<th>Requirements referenced</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div>'
        )

    def _render_ai(self, ai_analysis):
        if not ai_analysis: return ''
        a = ai_analysis if isinstance(ai_analysis, dict) else {}
        html = '<div class="ai-box"><h3>AI-Assisted Analysis</h3>'
        if 'error' in a:
            html += f'<p style="color:var(--danger)">{a["error"]}</p>'
        else:
            if a.get('analysis'): html += f'<p><strong>Summary:</strong> {a["analysis"]}</p>'
            if a.get('recommendations'):
                html += '<p><strong>Recommendations:</strong></p><ul>' + ''.join(f'<li>{r}</li>' for r in a['recommendations'][:5]) + '</ul>'
        return html + '</div>'

    def _render_findings(self, all_findings):
        vulnerabilities = [f for f in all_findings if f.get('category') != 'observation']
        observations = [f for f in all_findings if f.get('category') == 'observation']

        html = ''
        if not vulnerabilities and not observations:
            return '<div style="background:var(--bg2);border:1px solid var(--border);border-radius:12px;padding:30px;text-align:center;"><p style="color:var(--success);font-size:1.1em;">No vulnerabilities identified.</p></div>'

        if not vulnerabilities:
            html += '<div style="background:var(--bg2);border:1px solid var(--border);border-radius:12px;padding:30px;text-align:center;"><p style="color:var(--success);font-size:1.1em;">No vulnerabilities identified.</p></div>'

        for i, f in enumerate(vulnerabilities, 1):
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
<span class="tag">CVSS {cvss.get("score","N/A") if isinstance(cvss, dict) else "N/A"}</span>
<span class="tag">{cat.replace("_"," ").title()}</span>
</div>
<div class="finding-body">
<div class="section"><h4>Location</h4><div class="grid">
<div class="g-item"><div class="l">URL / File</div><div class="v">{html_escape(f.get("url","N/A"))}</div></div>
{f'<div class="g-item"><div class="l">Line</div><div class="v">{f.get("line","")}</div></div>' if f.get("line") else ''}
<div class="g-item"><div class="l">Severity</div><div class="v" style="color:{color}">{sev}</div></div>
<div class="g-item"><div class="l">CVSS Vector</div><div class="v" style="font-size:0.8em">{cvss.get("vector","") if isinstance(cvss, dict) else ""}</div></div>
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

        observations = [f for f in all_findings if f.get('category') == 'observation']
        if observations:
            html += '<div class="chart-section"><h3 style="color:var(--text2);">\u2139\ufe0f Observations &mdash; Informational, not vulnerabilities</h3>'
            html += '<p style="color:var(--text2);font-size:0.85em;margin-bottom:12px;">These items are informational findings detected during the scan. They are not security vulnerabilities but are recorded for awareness.</p>'
            for i, f in enumerate(observations, 1):
                sev = f.get('severity', 'Info')
                color = self.COLORS.get(sev, '#64748b')
                html += f'''<div class="finding show" data-severity="{sev}" data-category="observation">
<div class="finding-header" style="opacity:0.7;">
<span class="type">#{i} {html_escape(f.get("type","Unknown"))}</span>
<span class="badge" style="background:{color};color:#fff">{sev}</span>
<span class="tag">Observation</span>
</div>
<div class="finding-body">
<div class="section"><h4>Description</h4><p>{html_escape(f.get("description",""))}</p></div>
{f'<div class="section"><h4>Evidence</h4><div class="code">{html_escape(f["evidence"])}</div></div>' if f.get('evidence') else ''}
</div></div>'''
            html += '</div>'

        return html

    def _render_crawl(self, crawl_results):
        if not crawl_results:
            return ''
        pages = crawl_results.get('pages', [])
        if not pages:
            return ''
        forms = crawl_results.get('forms', [])
        endpoints = crawl_results.get('endpoints', set())
        js = crawl_results.get('js_files', [])
        ext = crawl_results.get('external_links', set())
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

    def save_report(self, html_content, filepath=None):
        if not filepath:
            filepath = f'report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.html'
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        return filepath
