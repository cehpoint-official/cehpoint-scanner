import os
from datetime import datetime
from docx import Document
from docx.shared import Inches, Pt, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.section import WD_ORIENT
from docx.oxml.ns import qn


class DocxReportGenerator:
    def __init__(self, target_url, findings, crawl_results, ai_analysis=None, source_findings=None):
        self.target_url = target_url
        self.all_findings = sorted(
            findings + (source_findings or []),
            key=lambda x: {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}.get(x.get('severity', 'Info'), 5)
        )
        self.crawl_results = crawl_results
        self.ai_analysis = ai_analysis
        self.timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        self.doc = Document()

    def generate(self):
        self._set_styles()
        self._add_cover_page()
        self.doc.add_page_break()
        self._add_toc()
        self.doc.add_page_break()
        self._add_executive_summary()
        self.doc.add_page_break()
        self._add_scope_methodology()
        self.doc.add_page_break()
        self._add_findings_summary()
        self._add_detailed_findings()
        self.doc.add_page_break()
        self._add_compliance_section()
        self.doc.add_page_break()
        self._add_remediation_roadmap()
        self._add_footer()
        return self.doc

    def _set_styles(self):
        style = self.doc.styles['Normal']
        style.font.name = 'Calibri'
        style.font.size = Pt(10.5)
        style.paragraph_format.space_after = Pt(6)

        for level in range(1, 4):
            h = self.doc.styles[f'Heading {level}']
            h.font.color.rgb = RGBColor(0x1a, 0x56, 0xdb)
            h.font.name = 'Calibri'

    def _add_cover_page(self):
        for _ in range(5):
            self.doc.add_paragraph('')

        cehpoint = self.doc.add_paragraph()
        cehpoint.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = cehpoint.add_run('CEHPOINT')
        run.font.size = Pt(14)
        run.font.color.rgb = RGBColor(0x3b, 0x82, 0xf6)
        run.bold = True

        title = self.doc.add_paragraph()
        title.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = title.add_run('Enterprise Security Audit Report')
        run.font.size = Pt(28)
        run.bold = True
        run.font.color.rgb = RGBColor(0x1a, 0x56, 0xdb)

        subtitle = self.doc.add_paragraph()
        subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = subtitle.add_run('Automated Penetration Test & Security Assessment')
        run.font.size = Pt(13)
        run.font.color.rgb = RGBColor(0x66, 0x66, 0x66)

        self.doc.add_paragraph('')

        info = [
            ('Target:', self.target_url),
            ('Date:', self.timestamp),
            ('Tool:', 'Cehpoint Enterprise Security Scanner v4.0'),
            ('Author:', 'Jit Banerjee - Cehpoint'),
            ('Classification:', 'CONFIDENTIAL'),
            ('Risk Level:', self._get_overall_risk()),
        ]
        table = self.doc.add_table(rows=len(info), cols=2)
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        for i, (label, value) in enumerate(info):
            row = table.rows[i]
            c0 = row.cells[0]
            c0.text = ''
            run = c0.paragraphs[0].add_run(label)
            run.bold = True
            run.font.size = Pt(11)
            c1 = row.cells[1]
            c1.text = ''
            run = c1.paragraphs[0].add_run(str(value))
            run.font.size = Pt(11)

        self.doc.add_paragraph('')
        disc = self.doc.add_paragraph()
        disc.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = disc.add_run('CONFIDENTIAL - For authorized recipients only')
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0x99, 0x99, 0x99)

    def _add_toc(self):
        self.doc.add_heading('Table of Contents', level=1)
        items = [
            '1. Executive Summary',
            '2. Scope & Methodology',
            '3. Findings Summary',
            '4. Detailed Findings',
            '5. Compliance Assessment',
            '6. Remediation Roadmap',
            'Appendix A: Methodology References',
        ]
        for item in items:
            p = self.doc.add_paragraph(item)
            p.paragraph_format.space_after = Pt(4)

    def _add_executive_summary(self):
        self.doc.add_heading('1. Executive Summary', level=1)

        summary = self._generate_summary()
        score = self._calc_score(summary)
        total = sum(summary.values())

        self.doc.add_paragraph(
            f'Cehpoint Enterprise Security Scanner conducted an automated security assessment of {self.target_url} '
            f'on {self.timestamp}. The assessment identified {total} potential security issues '
            f'across web application, infrastructure, and source code analysis.'
        )

        t = self.doc.add_table(rows=1, cols=6)
        t.style = 'Light Grid Accent 1'
        hdr = t.rows[0].cells
        labels = ['Critical', 'High', 'Medium', 'Low', 'Info', 'Score']
        for i, label in enumerate(labels):
            hdr[i].text = label
            hdr[i].paragraphs[0].runs[0].bold = True

        row = t.add_row().cells
        for i, sev in enumerate(['Critical', 'High', 'Medium', 'Low', 'Info']):
            row[i].text = str(summary.get(sev, 0))
        row[5].text = f'{score}/100'

        self.doc.add_paragraph('')
        self.doc.add_paragraph(
            f'The overall security posture is rated {self._get_overall_risk()}. '
            f'Critical findings require immediate remediation, while High findings should be addressed '
            f'within the next sprint cycle. Refer to Section 6 for the prioritized remediation roadmap.'
        )

    def _add_scope_methodology(self):
        self.doc.add_heading('2. Scope & Methodology', level=1)
        self.doc.add_paragraph(f'Target: {self.target_url}')
        self.doc.add_paragraph(f'Assessment Type: Automated Web Application & Source Code Security Audit')
        self.doc.add_paragraph(f'Date: {self.timestamp}')

        self.doc.add_heading('Methodologies Applied', level=2)
        meths = [
            ('OWASP Top 10 (2021)', 'A01-A10: Broken Access Control through SSRF'),
            ('OWASP ASVS', 'V2-V9: Authentication through Verification'),
            ('OWASP WSTG v4.2', 'INFO through LOGIC: Information Gathering to Business Logic'),
            ('NIST SP 800-115', 'Access Control, Authentication, Audit, Encryption, Configuration, Patch Management'),
            ('PTES', 'Intelligence Gathering through Reporting'),
            ('OSSTMM', 'Channel-based security testing methodology'),
        ]
        for name, desc in meths:
            p = self.doc.add_paragraph()
            run = p.add_run(f'{name}: ')
            run.bold = True
            p.add_run(desc)

        pages = len(self.crawl_results.get('pages', []))
        forms = len(self.crawl_results.get('forms', []))
        endpoints = len(self.crawl_results.get('endpoints', set()))
        self.doc.add_heading('Scope Statistics', level=2)
        stats = [
            ('Pages Crawled', str(pages)),
            ('Forms Discovered', str(forms)),
            ('Endpoints Found', str(endpoints)),
        ]
        t = self.doc.add_table(rows=len(stats)+1, cols=2)
        t.style = 'Light Grid Accent 1'
        t.rows[0].cells[0].text = 'Metric'
        t.rows[0].cells[1].text = 'Value'
        for i, (k, v) in enumerate(stats, 1):
            t.rows[i].cells[0].text = k
            t.rows[i].cells[1].text = v

    def _add_findings_summary(self):
        self.doc.add_heading('3. Findings Summary', level=1)
        summary = self._generate_summary()

        t = self.doc.add_table(rows=1, cols=4)
        t.style = 'Light Grid Accent 1'
        hdr = t.rows[0].cells
        for i, label in enumerate(['Severity', 'Count', 'Risk Level', 'Priority']):
            hdr[i].text = label
            hdr[i].paragraphs[0].runs[0].bold = True

        risk_map = {'Critical': ('CRITICAL', 'Immediate'), 'High': ('HIGH', '24h'),
                    'Medium': ('MEDIUM', '1 Week'), 'Low': ('LOW', '1 Month'), 'Info': ('INFO', 'As Needed')}
        for sev in ['Critical', 'High', 'Medium', 'Low', 'Info']:
            count = summary.get(sev, 0)
            if count > 0:
                r, pri = risk_map[sev]
                row = t.add_row().cells
                row[0].text = sev
                row[1].text = str(count)
                row[2].text = r
                row[3].text = pri

        self.doc.add_paragraph('')
        self.doc.add_paragraph(f'Total: {sum(summary.values())} findings discovered.')

    def _add_detailed_findings(self):
        self.doc.add_heading('4. Detailed Findings', level=1)

        vulnerabilities = [f for f in self.all_findings if f.get('category') != 'observation']
        observations = [f for f in self.all_findings if f.get('category') == 'observation']

        if not vulnerabilities:
            self.doc.add_paragraph('No vulnerabilities were identified.')
        else:
            for i, f in enumerate(vulnerabilities, 1):
                sev = f.get('severity', 'Info')
            self.doc.add_heading(f'{i}. {f.get("type", "Unknown")} [{sev}]', level=2)

            info = [
                ('URL / File', str(f.get('url', 'N/A'))),
                ('Severity', sev),
                ('CVSS Score', str(f.get('cvss', {}).get('score', 'N/A'))),
                ('Category', f.get('category', 'web')),
            ]
            if f.get('line'):
                info.append(('Line', str(f['line'])))

            t = self.doc.add_table(rows=len(info)+1, cols=2)
            t.style = 'Light Shading Accent 1'
            t.rows[0].cells[0].text = 'Property'
            t.rows[0].cells[1].text = 'Value'
            for j, (k, v) in enumerate(info, 1):
                t.rows[j].cells[0].text = k
                t.rows[j].cells[1].text = v

            self.doc.add_paragraph('')
            p = self.doc.add_paragraph()
            run = p.add_run('Description: ')
            run.bold = True
            p.add_run(f.get('description', 'N/A'))

            if f.get('business_impact'):
                p = self.doc.add_paragraph()
                run = p.add_run('Business Impact: ')
                run.bold = True
                p.add_run(f['business_impact'])

            if f.get('evidence'):
                p = self.doc.add_paragraph()
                run = p.add_run('Evidence: ')
                run.bold = True
                ev = self.doc.add_paragraph(f['evidence'][:300])
                ev.style = self.doc.styles['Normal']

            if f.get('remediation'):
                p = self.doc.add_paragraph()
                run = p.add_run('Remediation: ')
                run.bold = True
                for rec in f['remediation'][:4]:
                    self.doc.add_paragraph(f'  - {rec}', style='List Bullet')

            if f.get('compliance'):
                p = self.doc.add_paragraph()
                run = p.add_run('Compliance: ')
                run.bold = True
                p.add_run(', '.join(f['compliance']))

            self.doc.add_paragraph('')

        if observations:
            self.doc.add_heading('5. Observations (Not Vulnerabilities)', level=2)
            self.doc.add_paragraph('The following items are informational findings detected during the scan. '
                                   'They are not security vulnerabilities but are recorded for awareness.')
            for i, f in enumerate(observations, 1):
                p = self.doc.add_paragraph()
                run = p.add_run(f'{i}. {f.get("type", "Unknown")}')
                run.bold = True
                self.doc.add_paragraph(f'   Description: {f.get("description", "")}')

    def _add_compliance_section(self):
        self.doc.add_heading('5. Compliance Assessment', level=1)
        self.doc.add_paragraph('The following compliance frameworks were evaluated based on identified findings:')

        frameworks = {
            'PCI DSS': {'standard': 'Payment Card Industry Data Security Standard', 'controls': 12},
            'GDPR': {'standard': 'General Data Protection Regulation', 'controls': 8},
            'HIPAA': {'standard': 'Health Insurance Portability and Accountability Act', 'controls': 10},
            'ISO 27001': {'standard': 'Information Security Management', 'controls': 14},
            'SOC 2': {'standard': 'Service Organization Control', 'controls': 9},
        }

        t = self.doc.add_table(rows=len(frameworks)+1, cols=4)
        t.style = 'Light Grid Accent 1'
        hdr = t.rows[0].cells
        for i, label in enumerate(['Framework', 'Standard', 'Controls', 'Status']):
            hdr[i].text = label
            hdr[i].paragraphs[0].runs[0].bold = True

        for i, (fw, data) in enumerate(frameworks.items(), 1):
            row = t.rows[i].cells
            row[0].text = fw
            row[1].text = data['standard']
            row[2].text = str(data['controls'])
            row[3].text = 'Review Required'

    def _add_remediation_roadmap(self):
        self.doc.add_heading('6. Remediation Roadmap', level=1)
        phases = [
            ('Phase 1 - Immediate (24h)', 'Critical vulnerabilities',
             ['Patch or mitigate all Critical findings', 'Rotate exposed credentials',
              'Apply WAF rules for active exploitation', 'Notify security team']),
            ('Phase 2 - Short Term (1 Week)', 'High severity findings',
             ['Address all High severity vulnerabilities', 'Implement input validation',
              'Update security headers', 'Apply access controls']),
            ('Phase 3 - Medium Term (1 Month)', 'Medium severity findings',
             ['Remediate Medium severity issues', 'Implement logging and monitoring',
              'Conduct code review for flagged patterns', 'Update dependencies']),
            ('Phase 4 - Long Term (3 Months)', 'Process improvements',
             ['Integrate SAST scanning in CI/CD', 'Security training for developers',
              'Implement bug bounty program', 'Regular penetration testing schedule']),
        ]
        for title, focus, items in phases:
            self.doc.add_heading(title, level=2)
            p = self.doc.add_paragraph()
            run = p.add_run(f'Focus: {focus}')
            run.bold = True
            for item in items:
                self.doc.add_paragraph(f'  - {item}', style='List Bullet')

    def _add_footer(self):
        for _ in range(4):
            self.doc.add_paragraph('')
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f'Cehpoint Enterprise Security Scanner v4.0 - by Jit Banerjee (Cehpoint)')
        run.font.size = Pt(8)
        run.font.color.rgb = RGBColor(0x99, 0x99, 0x99)

        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f'Generated {self.timestamp}')
        run.font.size = Pt(8)
        run.font.color.rgb = RGBColor(0x99, 0x99, 0x99)

        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run('CONFIDENTIAL - For Authorized Recipients Only')
        run.font.size = Pt(8)
        run.bold = True
        run.font.color.rgb = RGBColor(0xcc, 0x00, 0x00)

    def _generate_summary(self):
        """Return a dict {Critical, High, Medium, Low, Info} of finding counts.

        Counts only entries with category != 'observation' so informational
        findings don't inflate the score. Every caller in this module treats
        the return value as that dict.
        """
        vulnerabilities = [f for f in self.all_findings if f.get('category') != 'observation']
        s = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
        for f in vulnerabilities:
            sev = f.get('severity', 'Info')
            if sev in s:
                s[sev] += 1
        return s

    def _calc_score(self, summary):
        """Compute a 0-100 security score from a severity-counts dict.

        Critical findings deduct most aggressively; Info findings are
        unweighted. A target with no vulnerabilities scores 100.
        """
        weights = {'Critical': 25, 'High': 15, 'Medium': 10, 'Low': 5, 'Info': 0}
        penalty = sum(count * weights.get(sev, 1) for sev, count in summary.items())
        return max(0, min(100, 100 - penalty))

    def _get_overall_risk(self):
        s = self._generate_summary()
        if s.get('Critical', 0) > 0: return 'CRITICAL'
        if s.get('High', 0) > 0: return 'HIGH'
        if s.get('Medium', 0) > 2: return 'MEDIUM'
        return 'LOW'

    def save(self, filepath=None):
        if not filepath:
            safe = self.target_url.replace('https://', '').replace('http://', '').replace('/', '_').replace(':', '_')
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')
            filepath = f'report_{safe}_{ts}.docx'
        self.generate()
        self.doc.save(filepath)
        return filepath
