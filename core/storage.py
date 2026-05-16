import sqlite3, json, os, time
from datetime import datetime


class ScanStorage:
    def __init__(self, db_path=None):
        if db_path is None:
            db_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
            os.makedirs(db_dir, exist_ok=True)
            db_path = os.path.join(db_dir, 'scans.db')
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    duration REAL,
                    total_findings INTEGER,
                    critical INTEGER DEFAULT 0,
                    high INTEGER DEFAULT 0,
                    medium INTEGER DEFAULT 0,
                    low INTEGER DEFAULT 0,
                    info INTEGER DEFAULT 0,
                    security_score REAL,
                    ai_enabled INTEGER DEFAULT 0,
                    methodology TEXT DEFAULT 'all',
                    findings_json TEXT,
                    summary TEXT
                )
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS scan_tags (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    tag TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                )
            ''')
            conn.commit()

    def save_scan(self, results: dict) -> int:
        findings = results.get('findings', [])
        stats = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
        for f in findings:
            s = f.get('severity', 'Info')
            if s in stats:
                stats[s] += 1
        total = len(findings)
        score = max(0, 100 - (stats['Critical'] * 15 + stats['High'] * 8 + stats['Medium'] * 3 + stats['Low'] * 1))
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute('''
                INSERT INTO scans (target, timestamp, duration, total_findings,
                    critical, high, medium, low, info, security_score, findings_json, summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                results.get('target', ''),
                datetime.now().isoformat(),
                results.get('duration', 0),
                total,
                stats['Critical'], stats['High'], stats['Medium'], stats['Low'], stats['Info'],
                score,
                json.dumps(findings, default=str),
                results.get('ai_analysis', {}).get('summary', '')[:500] if results.get('ai_analysis') else '',
            ))
            scan_id = cur.lastrowid
            conn.commit()
            return scan_id

    def get_scan(self, scan_id: int) -> dict:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute('SELECT * FROM scans WHERE id = ?', (scan_id,)).fetchone()
            if row:
                d = dict(row)
                if d.get('findings_json'):
                    d['findings'] = json.loads(d['findings_json'])
                return d
            return {}

    def list_scans(self, limit=20, offset=0) -> list:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute('''
                SELECT id, target, timestamp, duration, total_findings,
                       critical, high, medium, low, info, security_score
                FROM scans ORDER BY id DESC LIMIT ? OFFSET ?
            ''', (limit, offset)).fetchall()
            return [dict(r) for r in rows]

    def compare_scans(self, scan_id_1: int, scan_id_2: int) -> dict:
        s1 = self.get_scan(scan_id_1)
        s2 = self.get_scan(scan_id_2)
        if not s1 or not s2:
            return {'error': 'One or both scans not found'}
        return {
            'scan_1': {'id': scan_id_1, 'date': s1.get('timestamp'), 'total': s1.get('total_findings'),
                       'critical': s1.get('critical'), 'high': s1.get('high'), 'score': s1.get('security_score')},
            'scan_2': {'id': scan_id_2, 'date': s2.get('timestamp'), 'total': s2.get('total_findings'),
                       'critical': s2.get('critical'), 'high': s2.get('high'), 'score': s2.get('security_score')},
            'diff': {
                'total': s2.get('total_findings', 0) - s1.get('total_findings', 0),
                'critical': s2.get('critical', 0) - s1.get('critical', 0),
                'high': s2.get('high', 0) - s1.get('high', 0),
                'score': (s2.get('security_score', 0) or 100) - (s1.get('security_score', 0) or 100),
            }
        }

    def delete_scan(self, scan_id: int) -> bool:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('DELETE FROM scans WHERE id = ?', (scan_id,))
            conn.execute('DELETE FROM scan_tags WHERE scan_id = ?', (scan_id,))
            conn.commit()
            return conn.total_changes > 0

    def tag_scan(self, scan_id: int, tag: str):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('INSERT INTO scan_tags (scan_id, tag) VALUES (?, ?)', (scan_id, tag))
            conn.commit()

    def get_scans_by_tag(self, tag: str) -> list:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute('''
                SELECT s.id, s.target, s.timestamp, s.total_findings, s.security_score
                FROM scans s JOIN scan_tags t ON s.id = t.scan_id
                WHERE t.tag = ? ORDER BY s.id DESC
            ''', (tag,)).fetchall()
            return [dict(r) for r in rows]
