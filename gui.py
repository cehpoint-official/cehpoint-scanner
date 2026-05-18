#!/usr/bin/env python3
"""
Cehpoint Enterprise Security Scanner - Desktop GUI

Premium dark-cyber PySide6 desktop client that exposes the full CLI scanner
(web audit + SAST + AI triage + reports) through a 6-tab workspace.
Frozen-safe: writes config + reports to %USERPROFILE%/Documents/CehpointScanner
when running as a PyInstaller EXE.
"""

import os
import sys
import json
import time
import traceback
import threading
import subprocess
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# Frozen-EXE-safe paths. When running as a PyInstaller EXE the cwd is wherever
# the user launched the .exe from (often Program Files / Desktop / a temp
# dir from a double-click) and is rarely writable. Resolve a stable, writable
# user-data directory ONCE here and use it for .env, reports/, scans.db, etc.
# ---------------------------------------------------------------------------
def _safe_home() -> Path:
    """Return a usable user home dir. Tries USERPROFILE, then HOME,
    then expanduser, then falls back to the temp dir. Never raises."""
    import tempfile
    candidates = [
        os.environ.get('USERPROFILE'),
        os.environ.get('HOME'),
    ]
    for c in candidates:
        if c and os.path.isdir(c):
            return Path(c)
    try:
        h = Path(os.path.expanduser('~'))
        if h.is_dir():
            return h
    except Exception:
        pass
    return Path(tempfile.gettempdir())


def _resolve_user_data_dir() -> Path:
    if getattr(sys, 'frozen', False):
        # PyInstaller EXE: store under Documents\CehpointScanner with a
        # cascading set of fallbacks so we never crash on the first launch.
        home = _safe_home()
        for candidate in (home / 'Documents' / 'CehpointScanner',
                          home / 'CehpointScanner'):
            try:
                candidate.mkdir(parents=True, exist_ok=True)
                # Verify writable
                probe = candidate / '.write_probe'
                probe.write_text('ok', encoding='utf-8')
                probe.unlink(missing_ok=True)
                return candidate
            except Exception:
                continue
        # Final fallback: a tempdir we know we can write to.
        import tempfile
        fallback = Path(tempfile.gettempdir()) / 'CehpointScanner'
        try:
            fallback.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
        return fallback
    # Source checkout: behave like the CLI (./ relative).
    return Path(os.getcwd())


try:
    USER_DATA_DIR = _resolve_user_data_dir()
except Exception:
    import tempfile
    USER_DATA_DIR = Path(tempfile.gettempdir())

REPORTS_DIR = USER_DATA_DIR / 'reports'
try:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
except Exception:
    REPORTS_DIR = USER_DATA_DIR

ENV_FILE = USER_DATA_DIR / '.env'

# Playwright Chromium goes into a stable user-data subdir so an EXE rebuild
# does not invalidate the install and Playwright never looks in PyInstaller's
# transient _MEI temp directory for the browser binary.
PLAYWRIGHT_DIR = USER_DATA_DIR / 'playwright-browsers'
try:
    PLAYWRIGHT_DIR.mkdir(parents=True, exist_ok=True)
except Exception:
    pass
os.environ.setdefault('PLAYWRIGHT_BROWSERS_PATH', str(PLAYWRIGHT_DIR))

# NOTE: do NOT call os.chdir() here. Changing the working directory in a
# frozen EXE can interact badly with PyInstaller's bootloader, Qt plugin
# resolution and shell extensions. We use absolute paths everywhere instead.

try:
    from dotenv import load_dotenv, set_key
    try:
        if ENV_FILE.exists():
            load_dotenv(dotenv_path=str(ENV_FILE), override=True)
    except Exception:
        # Never let .env parsing crash boot.
        pass
except ImportError:
    load_dotenv = set_key = None

from PySide6.QtCore import Qt, QThread, Signal, Slot, QTimer, QUrl, QObject
from PySide6.QtGui import QColor, QBrush, QDesktopServices
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QFrame, QLabel, QPushButton, QLineEdit, QCheckBox, QComboBox,
    QStackedWidget, QTableWidget, QTableWidgetItem, QTextEdit,
    QProgressBar, QScrollArea, QSplitter, QHeaderView, QFileDialog,
    QListWidget, QListWidgetItem, QSizePolicy, QDialog, QMessageBox,
)


# ---------------------------------------------------------------------------
# Lazy core imports — pulling these at the very top makes the EXE startup
# slow because they drag in playwright, lxml, cryptography, dns, etc.
# Import only what we need on demand.
# ---------------------------------------------------------------------------
def _import_core():
    from core.branding import BRAND
    from core.environment import health_check
    return BRAND, health_check


# ---------------------------------------------------------------------------
# QSS Stylesheet - Premium Dark Cyber Theme
# ---------------------------------------------------------------------------
CYBER_QSS = """
QMainWindow, QDialog { background-color: #0c0c0e; }

QWidget {
    color: #e2e2e7;
    font-family: "Segoe UI", "SF Pro Display", -apple-system, sans-serif;
    font-size: 13px;
}

/* Sidebar */
QFrame#sidebar {
    background-color: #121216;
    border-right: 1px solid #1f1f26;
}

QLabel#brandLabel {
    color: #00F0FF;
    font-size: 18px;
    font-weight: 800;
    letter-spacing: 1px;
}

/* Sidebar navigation buttons */
QPushButton#navBtn {
    background-color: transparent;
    border: none;
    border-left: 3px solid transparent;
    color: #b0b0bb;
    font-size: 13px;
    font-weight: 600;
    text-align: left;
    padding: 11px 14px 11px 18px;
    border-radius: 0px;
}
QPushButton#navBtn:hover {
    background-color: #1b1b22;
    color: #ffffff;
    border-left: 3px solid #2e2e3b;
}
QPushButton#navBtn:checked {
    background-color: #1b1b22;
    color: #00F0FF;
    border-left: 3px solid #00F0FF;
}

/* Cards */
QFrame[class="card"] {
    background-color: #16161c;
    border: 1px solid #23232c;
    border-radius: 8px;
}

QLabel[class="card-title"] {
    color: #ffffff;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.5px;
}

QLabel[class="section-subtitle"] { color: #8e8e9a; font-size: 11px; }

/* Inputs */
QLineEdit, QComboBox {
    background-color: #1d1d26;
    border: 1px solid #2e2e3b;
    border-radius: 6px;
    padding: 8px 12px;
    color: #ffffff;
    font-size: 13px;
    selection-background-color: #00F0FF;
    selection-color: #0a0a0f;
}
QLineEdit:focus, QComboBox:focus { border: 1px solid #00F0FF; }
QLineEdit:disabled, QComboBox:disabled { color: #4e4e5a; background-color: #16161c; }

QComboBox::drop-down { border: none; width: 24px; }
QComboBox QAbstractItemView {
    background-color: #1d1d26;
    border: 1px solid #2e2e3b;
    selection-background-color: #00F0FF;
    selection-color: #0a0a0f;
    color: #ffffff;
}

QCheckBox { spacing: 8px; color: #d8d8e0; }
QCheckBox::indicator {
    width: 16px; height: 16px;
    border-radius: 3px;
    border: 1px solid #3e3e4d;
    background-color: #1d1d26;
}
QCheckBox::indicator:checked {
    background-color: #00F0FF;
    border: 1px solid #00F0FF;
}

/* Buttons */
QPushButton[class="btn-primary"] {
    background-color: #00F0FF;
    color: #0a0a0f;
    font-weight: 700;
    border: none;
    border-radius: 6px;
    padding: 10px 22px;
    font-size: 13px;
}
QPushButton[class="btn-primary"]:hover  { background-color: #33f3ff; }
QPushButton[class="btn-primary"]:pressed{ background-color: #00c0cc; }
QPushButton[class="btn-primary"]:disabled { background-color: #2a2a36; color: #6e6e7a; }

QPushButton[class="btn-secondary"] {
    background-color: #23232c;
    color: #ffffff;
    font-weight: 600;
    border: 1px solid #2e2e3b;
    border-radius: 6px;
    padding: 10px 18px;
}
QPushButton[class="btn-secondary"]:hover  { background-color: #2b2b36; border: 1px solid #3e3e4d; }
QPushButton[class="btn-secondary"]:pressed{ background-color: #1d1d26; }
QPushButton[class="btn-secondary"]:disabled { color: #4e4e5a; }

QPushButton[class="btn-danger"] {
    background-color: #2a1416;
    color: #ff6b6b;
    font-weight: 700;
    border: 1px solid #5a1f23;
    border-radius: 6px;
    padding: 10px 18px;
}
QPushButton[class="btn-danger"]:hover  { background-color: #3a181c; }

/* Progress bar */
QProgressBar {
    background-color: #1d1d26;
    border: 1px solid #2e2e3b;
    border-radius: 6px;
    text-align: center;
    color: #ffffff;
    font-weight: 700;
}
QProgressBar::chunk { background-color: #00F0FF; border-radius: 5px; }

/* Tables */
QTableWidget {
    background-color: #16161c;
    border: 1px solid #23232c;
    border-radius: 6px;
    gridline-color: #23232c;
    color: #e2e2e7;
}
QTableWidget::item { padding: 8px; border-bottom: 1px solid #1f1f26; }
QTableWidget::item:selected { background-color: #1f3a44; color: #ffffff; }

QHeaderView::section {
    background-color: #1a1a22;
    color: #8e8e9a;
    padding: 8px;
    border: none;
    font-weight: 700;
    font-size: 11px;
    letter-spacing: 0.5px;
}

/* Scroll bars */
QScrollBar:vertical {
    border: none; background-color: #121216; width: 10px; margin: 0px;
}
QScrollBar::handle:vertical { background-color: #2e2e3b; min-height: 30px; border-radius: 5px; }
QScrollBar::handle:vertical:hover { background-color: #00F0FF; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }

QScrollBar:horizontal {
    border: none; background-color: #121216; height: 10px; margin: 0px;
}
QScrollBar::handle:horizontal { background-color: #2e2e3b; min-width: 30px; border-radius: 5px; }

/* Text edit / Console */
QTextEdit {
    background-color: #0a0a0e;
    border: 1px solid #23232c;
    border-radius: 6px;
    color: #d8d8e0;
    font-family: "Cascadia Code", "Consolas", "Monaco", monospace;
    font-size: 12px;
}

/* Scroll area transparent */
QScrollArea { border: none; background-color: transparent; }

/* Lists */
QListWidget {
    background-color: #121216;
    border: 1px solid #23232c;
    border-radius: 8px;
    padding: 8px;
    color: #e2e2e7;
}
QListWidget::item { padding: 10px 12px; border-bottom: 1px solid #1f1f26; border-radius: 4px; }
QListWidget::item:selected { background-color: #1f3a44; color: #ffffff; }
QListWidget::item:hover { background-color: #1c1c24; }
"""


# ---------------------------------------------------------------------------
# Main-thread invoker — Qt's QTimer.singleShot() can only be called from a
# QThread (it warns "Timers can only be used with threads started with QThread"
# and the callback never runs). Plain threading.Thread workers must hand
# back-to-UI work to this object, which lives on the GUI thread.
# ---------------------------------------------------------------------------
class _MainThreadInvoker(QObject):
    _call = Signal(object)

    def __init__(self):
        super().__init__()
        self._call.connect(self._exec, Qt.QueuedConnection)

    @Slot(object)
    def _exec(self, fn):
        try:
            fn()
        except Exception:
            traceback.print_exc()

    def post(self, fn):
        """Schedule fn() to run on the Qt main thread. Safe from any thread."""
        self._call.emit(fn)


# Module-level singleton (constructed in main() so it lives on the main thread)
MAIN_INVOKER: "_MainThreadInvoker | None" = None


def run_on_main(fn):
    """Hand fn back to the GUI thread safely. No-op if invoker not yet set."""
    if MAIN_INVOKER is not None:
        MAIN_INVOKER.post(fn)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def open_path_in_explorer(path: str):
    """Reveal a file or folder in Explorer / system file manager."""
    try:
        path = os.path.normpath(path)
        if not os.path.exists(path):
            return
        if sys.platform == 'win32':
            if os.path.isdir(path):
                os.startfile(path)  # noqa
            else:
                subprocess.Popen(['explorer', '/select,', path])
        elif sys.platform == 'darwin':
            subprocess.Popen(['open', '--', path])
        else:
            subprocess.Popen(['xdg-open', '--', path])
    except Exception:
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))


def is_url(text: str) -> bool:
    t = (text or '').strip().lower()
    return t.startswith(('http://', 'https://'))


# ---------------------------------------------------------------------------
# ApiKeyDialog
# ---------------------------------------------------------------------------
class ApiKeyDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("AI Copilot Activation")
        self.setModal(True)
        self.resize(520, 340)
        self.setStyleSheet(CYBER_QSS)
        self._build()

    def _build(self):
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 28, 28, 24)
        lay.setSpacing(16)

        title = QLabel("COGNITIVE AI LINK ACTIVATION")
        title.setStyleSheet("font-size: 15px; font-weight: 800; color: #00F0FF; letter-spacing: 1.5px;")
        lay.addWidget(title)

        desc = QLabel(
            "Connect the scanner to OpenRouter to unlock AI-assisted features: "
            "intelligent payload generation, business-logic test proposals, multi-vulnerability "
            "attack chaining, and senior-reviewer false-positive triage.<br><br>"
            "<b>Your key is stored locally only</b> — written to <code>.env</code> in your user "
            "data folder. The tool works without a key (deterministic fallback engine)."
        )
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #b0b0b8; font-size: 12px;")
        lay.addWidget(desc)

        lbl = QLabel("OPENROUTER API KEY")
        lbl.setStyleSheet("color: #ffffff; font-size: 11px; font-weight: 700; letter-spacing: 0.8px;")
        lay.addWidget(lbl)

        self.key_input = QLineEdit()
        self.key_input.setPlaceholderText("sk-or-v1-...")
        self.key_input.setEchoMode(QLineEdit.Password)
        self.key_input.setMinimumHeight(38)
        lay.addWidget(self.key_input)

        show_row = QHBoxLayout()
        self.cb_show = QCheckBox("Show key")
        self.cb_show.toggled.connect(
            lambda v: self.key_input.setEchoMode(QLineEdit.Normal if v else QLineEdit.Password))
        show_row.addWidget(self.cb_show)
        show_row.addStretch()
        lay.addLayout(show_row)

        link = QLabel(
            "Need one? Free keys at "
            "<a href='https://openrouter.ai/keys' style='color: #00F0FF;'>openrouter.ai/keys</a>"
        )
        link.setOpenExternalLinks(True)
        link.setStyleSheet("color: #8e8e9a; font-size: 11px;")
        lay.addWidget(link)

        lay.addStretch()

        row = QHBoxLayout()
        row.setSpacing(12)
        self.btn_skip = QPushButton("Skip — Use Fallback Engine")
        self.btn_skip.setProperty("class", "btn-secondary")
        self.btn_skip.setCursor(Qt.PointingHandCursor)
        self.btn_skip.clicked.connect(self.reject)

        self.btn_save = QPushButton("Activate AI Channel")
        self.btn_save.setProperty("class", "btn-primary")
        self.btn_save.setCursor(Qt.PointingHandCursor)
        self.btn_save.clicked.connect(self.accept)

        row.addWidget(self.btn_skip)
        row.addStretch()
        row.addWidget(self.btn_save)
        lay.addLayout(row)

    def get_api_key(self) -> str:
        return self.key_input.text().strip()


# ---------------------------------------------------------------------------
# Worker threads — emit log lines via signals INSTEAD of swapping sys.stdout
# globally (the old approach corrupted Qt streams under --windowed and broke
# any concurrent thread that wrote to stdout).
# ---------------------------------------------------------------------------
class _StreamTee:
    """Thread-safe writer that forwards into a Signal-emitting callable.
    Emits on every newline so the live log surfaces progress in real time."""
    def __init__(self, emit_fn, real_stream=None):
        self._emit = emit_fn
        self._real = real_stream
        self._buf = ''
        self._lock = threading.Lock()

    def write(self, text):
        if not text:
            return
        with self._lock:
            self._buf += text
            if '\n' in self._buf or len(self._buf) > 128:
                emit_now = self._buf
                self._buf = ''
            else:
                emit_now = ''
        if emit_now:
            try:
                self._emit(emit_now)
            except Exception:
                pass
        if self._real is not None:
            try:
                self._real.write(text)
            except Exception:
                pass

    def flush(self):
        with self._lock:
            emit_now = self._buf
            self._buf = ''
        if emit_now:
            try:
                self._emit(emit_now)
            except Exception:
                pass
        if self._real is not None:
            try:
                self._real.flush()
            except Exception:
                pass


class ScanWorker(QThread):
    log_signal = Signal(str)
    phase_signal = Signal(str, str)
    detail_signal = Signal(str)
    findings_count_signal = Signal(int)
    completion_signal = Signal(dict, dict)
    error_signal = Signal(str)

    def __init__(self, target_url, profile, use_ai, output_dir, credentials=None):
        super().__init__()
        self.target_url = target_url
        self.profile = profile
        self.use_ai = use_ai
        self.output_dir = output_dir
        self.credentials = credentials or {}
        self.orchestrator = None
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        # Tell the user something is happening BEFORE the heavy import below,
        # which can take several seconds (drags in playwright/lxml/cryptography
        # and ~20 scanner submodules).
        self.log_signal.emit(f"[*] Initialising scan engine for: {self.target_url}\n")
        self.log_signal.emit("[*] Loading scanner modules (this may take a few seconds)...\n")

        # Swap streams inside run() (worker thread) so the main GUI thread
        # writes never get intercepted.
        old_out, old_err = sys.stdout, sys.stderr
        tee_out = _StreamTee(self.log_signal.emit, old_out)
        tee_err = _StreamTee(self.log_signal.emit, old_err)
        sys.stdout = tee_out
        sys.stderr = tee_err

        try:
            from scanner.orchestrator import ScanOrchestrator
            self.log_signal.emit(f"[+] Scanner modules ready. Engaging target {self.target_url}\n")

            cookie = self.credentials.get('cookie') or None
            auth_header = self.credentials.get('auth_header') or None
            username = self.credentials.get('username') or None
            password = self.credentials.get('password') or None
            rate_raw = self.credentials.get('rate_limit') or ''
            try:
                rate_limit = float(rate_raw) if rate_raw else 0.0
            except ValueError:
                rate_limit = 0.0

            if username and password:
                self.log_signal.emit("[*] Form authentication requested...\n")
                try:
                    from scanner.form_authenticator import FormAuthenticator
                    auth = FormAuthenticator(self.target_url, username, password)
                    result = auth.authenticate()
                    if result:
                        cookie = '; '.join(f'{k}={v}' for k, v in result.get('cookies', {}).items())
                        self.log_signal.emit("[+] Form login successful — session cookies acquired.\n")
                    else:
                        self.log_signal.emit("[-] Form login failed — continuing unauthenticated.\n")
                except Exception as e:
                    self.log_signal.emit(f"[-] Form authentication error: {e}\n")

            deep = self.profile in ('full', 'deep')
            validate = self.profile in ('full', 'deep')
            headless = self.profile in ('full', 'deep')

            # Probe Playwright before asking the orchestrator to run headless.
            # If Chromium isn't installed (frozen EXE without the one-time
            # `playwright install chromium`), keep going with headless OFF so
            # the scan still produces results instead of dying on phase 0.
            if headless:
                try:
                    from playwright.sync_api import sync_playwright
                    with sync_playwright() as p:
                        b = p.chromium.launch(headless=True, args=['--no-sandbox'])
                        b.close()
                except Exception as e:
                    self.log_signal.emit(
                        f"[!] Playwright Chromium not available ({str(e)[:120]}). "
                        f"Continuing without headless DOM checks. Use the "
                        f"'Install Playwright Browser' button in Pre-flight Health to enable them.\n"
                    )
                    headless = False

            self.orchestrator = ScanOrchestrator(
                self.target_url,
                deep_scan=deep,
                use_ai=self.use_ai,
                cookie=cookie,
                auth_header=auth_header,
                validate=validate,
                headless=headless,
                rate_limit=rate_limit,
            )

            def progress_cb(name, status, *args):
                if self._stop:
                    return
                self.phase_signal.emit(name, status)
                if self.orchestrator is not None:
                    try:
                        self.detail_signal.emit(self.orchestrator.live_detail or "Scanning...")
                        self.findings_count_signal.emit(len(self.orchestrator.all_findings))
                    except Exception:
                        pass

            start_time = time.time()
            results = self.orchestrator.run_all(progress_callback=progress_cb)
            elapsed = time.time() - start_time

            stats = {
                'elapsed': elapsed,
                'findings_count': len(self.orchestrator.all_findings or []),
            }
            self.completion_signal.emit(results, stats)

        except Exception as e:
            self.error_signal.emit(f"{e}\n\n{traceback.format_exc()}")
        finally:
            try:
                tee_out.flush(); tee_err.flush()
            except Exception:
                pass
            sys.stdout, sys.stderr = old_out, old_err


class SastWorker(QThread):
    log_signal = Signal(str)
    completion_signal = Signal(list, dict)
    error_signal = Signal(str)

    def __init__(self, source_path, output_dir):
        super().__init__()
        self.source_path = source_path
        self.output_dir = output_dir

    def run(self):
        old_out, old_err = sys.stdout, sys.stderr
        tee_out = _StreamTee(self.log_signal.emit, old_out)
        tee_err = _StreamTee(self.log_signal.emit, old_err)
        sys.stdout = tee_out
        sys.stderr = tee_err

        try:
            from scanner.source_code_scanner import SourceCodeScanner
            self.log_signal.emit(f"[*] SAST analysis target: {self.source_path}\n")

            scanner = SourceCodeScanner(self.source_path)
            t0 = time.time()
            findings = scanner.scan()
            elapsed = time.time() - t0

            os.makedirs(self.output_dir, exist_ok=True)
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')

            json_path = os.path.join(self.output_dir, f'source_scan_{ts}.json')
            with open(json_path, 'w', encoding='utf-8') as f:
                json.dump(findings, f, indent=2, default=str)

            sarif_path = os.path.join(self.output_dir, f'source_scan_{ts}.sarif')
            with open(sarif_path, 'w', encoding='utf-8') as f:
                f.write(scanner.generate_sarif_output())

            stats = {
                'elapsed': elapsed,
                'files_scanned': scanner.files_scanned,
                'lines_scanned': scanner.lines_scanned,
                'json_path': json_path,
                'sarif_path': sarif_path,
            }
            self.completion_signal.emit(findings, stats)

        except Exception as e:
            self.error_signal.emit(f"{e}\n\n{traceback.format_exc()}")
        finally:
            try:
                tee_out.flush(); tee_err.flush()
            except Exception:
                pass
            sys.stdout, sys.stderr = old_out, old_err


# ---------------------------------------------------------------------------
# Main window
# ---------------------------------------------------------------------------
class CehpointScannerApp(QMainWindow):
    PROFILES = [
        ('full',  'Full Web Audit',         'Deep recon, fuzzing, vuln scan, validation, Playwright DOM checks, AI triage.'),
        ('quick', 'Quick Web Scan',         'Fast audit — no deep recon, no active validation.'),
        ('sast',  'Source Code Audit (SAST)','Static analysis: 45+ vuln patterns + 85+ secret patterns.'),
        ('deep',  'Deep Penetration Test',  'Full audit + active exploit validation passes.'),
    ]

    PHASE_LABELS = [
        ('reconnaissance',  'Reconnaissance & OSINT'),
        ('advanced_recon',  'Advanced Reconnaissance'),
        ('crawling',        'Crawling & Asset Discovery'),
        ('fuzzing',         'Fuzzing & Parameter Discovery'),
        ('network_scan',    'Network / Infrastructure'),
        ('web_scan',        'Web Vulnerability Assessment'),
        ('owasp_scan',      'OWASP Top 10 Checks'),
        ('api_scan',        'API Security Testing'),
        ('auth_scan',       'Authentication & Session'),
        ('injection',       'Active Injection Audits'),
        ('business_logic',  'AI Business-Logic Tests'),
        ('stored_xss',      'Stored XSS (Playwright)'),
        ('dependency_scan', 'Dependency CVEs'),
        ('exploit_validation','Active Exploit Validation'),
        ('ai_analysis',     'AI Remediation Guidance'),
        ('ai_triage',       'AI False-Positive Triage'),
    ]

    def __init__(self):
        super().__init__()
        BRAND, _ = _import_core()
        self.BRAND = BRAND
        self.setWindowTitle(f"{BRAND['company']} Enterprise Security Scanner — v{BRAND['version']}")
        self.resize(1320, 820)
        self.setMinimumSize(1100, 700)
        self.setStyleSheet(CYBER_QSS)

        self.findings_pool = []
        self.scan_worker = None
        self.sast_worker = None
        self.scan_start_t = None
        self.timer = None
        self.output_dir = str(REPORTS_DIR)

        self._build_ui()
        QTimer.singleShot(100, self._initial_boot)

    # ---------- UI assembly ----------
    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(240)
        sl = QVBoxLayout(sidebar)
        sl.setContentsMargins(16, 24, 16, 16)
        sl.setSpacing(4)

        brand = QLabel("CEHPOINT")
        brand.setObjectName("brandLabel")
        sub = QLabel("SECURITY SCANNER")
        sub.setStyleSheet("color: #8e8e9a; font-size: 10px; font-weight: 700; letter-spacing: 2.5px;")
        sl.addWidget(brand)
        sl.addWidget(sub)
        sl.addSpacing(20)

        self.nav_buttons = []
        tabs = [
            ("Dashboard",            0),
            ("Pre-flight Health",    1),
            ("Live Scan",            2),
            ("Vulnerability Analyzer", 3),
            ("AI Security Chat",     4),
            ("Reports Explorer",     5),
            ("Settings",             6),
        ]
        for text, idx in tabs:
            btn = QPushButton(text)
            btn.setObjectName("navBtn")
            btn.setCheckable(True)
            btn.setAutoExclusive(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
            btn.setMinimumHeight(40)
            btn.setProperty("tab_index", idx)
            btn.clicked.connect(self._on_nav_click)
            sl.addWidget(btn)
            self.nav_buttons.append(btn)
        self.nav_buttons[0].setChecked(True)

        sl.addStretch()

        footer = QLabel(f"v{self.BRAND['version']}\n© {self.BRAND['company']}")
        footer.setStyleSheet("color: #4e4e5a; font-size: 10px;")
        sl.addWidget(footer)

        root.addWidget(sidebar)

        # Content stack
        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)

        self._make_dashboard()
        self._make_health_tab()
        self._make_live_tab()
        self._make_analyzer_tab()
        self._make_chat_tab()
        self._make_reports_tab()
        self._make_settings_tab()

    def _on_nav_click(self):
        idx = self.sender().property("tab_index")
        self.stack.setCurrentIndex(idx)
        if idx == 5:
            self._refresh_reports()

    # ---------- Tab 0: Dashboard ----------
    def _make_dashboard(self):
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(32, 28, 32, 28)
        outer.setSpacing(18)

        # Header
        title = QLabel("Security Audit Control Panel")
        title.setStyleSheet("font-size: 22px; font-weight: 800; color: #ffffff;")
        sub = QLabel("Configure scan profile, target, credentials and engage an audit.")
        sub.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        outer.addWidget(title)
        outer.addWidget(sub)

        # Profile card
        profile_card = QFrame(); profile_card.setProperty("class", "card")
        pcl = QVBoxLayout(profile_card); pcl.setContentsMargins(18, 16, 18, 16); pcl.setSpacing(10)
        plbl = QLabel("SCAN PROFILE"); plbl.setProperty("class", "card-title")
        pcl.addWidget(plbl)

        self.profile_combo = QComboBox()
        for key, name, desc in self.PROFILES:
            self.profile_combo.addItem(f"{name} — {desc}", key)
        self.profile_combo.setMinimumHeight(38)
        self.profile_combo.currentIndexChanged.connect(self._on_profile_change)
        pcl.addWidget(self.profile_combo)
        outer.addWidget(profile_card)

        # Target card — stacked: URL view OR SAST folder view based on profile
        self.target_card = QFrame(); self.target_card.setProperty("class", "card")
        tcl = QVBoxLayout(self.target_card); tcl.setContentsMargins(18, 16, 18, 16); tcl.setSpacing(10)

        self.target_label = QLabel("TARGET URL")
        self.target_label.setProperty("class", "card-title")
        tcl.addWidget(self.target_label)

        # Single row that adapts to profile
        row = QHBoxLayout(); row.setSpacing(8)
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("https://example.com")
        self.target_input.setMinimumHeight(40)
        row.addWidget(self.target_input, 1)

        self.btn_browse_source = QPushButton("Browse Source Folder…")
        self.btn_browse_source.setProperty("class", "btn-secondary")
        self.btn_browse_source.setMinimumHeight(40)
        self.btn_browse_source.setCursor(Qt.PointingHandCursor)
        self.btn_browse_source.clicked.connect(self._browse_source)
        self.btn_browse_source.setVisible(False)  # Only visible in SAST profile
        row.addWidget(self.btn_browse_source)
        tcl.addLayout(row)

        self.target_hint = QLabel(
            "Enter the full URL of the application to audit. The scanner will only test the host you "
            "provide — subdomains require an explicit allow-list in Settings."
        )
        self.target_hint.setWordWrap(True)
        self.target_hint.setStyleSheet("color: #6e6e7a; font-size: 11px;")
        tcl.addWidget(self.target_hint)

        outer.addWidget(self.target_card)

        # Two-column options + creds
        opts_row = QHBoxLayout(); opts_row.setSpacing(16)

        # Options card
        opts = QFrame(); opts.setProperty("class", "card")
        ol = QVBoxLayout(opts); ol.setContentsMargins(18, 16, 18, 16); ol.setSpacing(10)
        olbl = QLabel("OPTIONS"); olbl.setProperty("class", "card-title")
        ol.addWidget(olbl)

        self.cb_ai = QCheckBox("Augment with OpenRouter AI (triage, payloads, attack chains)")
        self.cb_ai.setChecked(True)
        ol.addWidget(self.cb_ai)

        self.cb_pdf = QCheckBox("Also produce a PDF report (requires Playwright Chromium)")
        ol.addWidget(self.cb_pdf)

        self.cb_legal = QCheckBox("I have written authorization to audit this target.")
        self.cb_legal.setChecked(False)
        self.cb_legal.setStyleSheet("color: #FF9900; font-weight: 600;")
        ol.addWidget(self.cb_legal)

        ol.addStretch()
        opts_row.addWidget(opts, 1)

        # Creds card
        creds = QFrame(); creds.setProperty("class", "card")
        cl = QVBoxLayout(creds); cl.setContentsMargins(18, 16, 18, 16); cl.setSpacing(8)
        clbl = QLabel("AUTHENTICATED SCAN (OPTIONAL)"); clbl.setProperty("class", "card-title")
        cl.addWidget(clbl)

        self.auth_user = QLineEdit(); self.auth_user.setPlaceholderText("Form username / email")
        cl.addWidget(self.auth_user)
        self.auth_pass = QLineEdit(); self.auth_pass.setPlaceholderText("Form password")
        self.auth_pass.setEchoMode(QLineEdit.Password)
        cl.addWidget(self.auth_pass)
        self.auth_cookie = QLineEdit(); self.auth_cookie.setPlaceholderText("Session cookie (e.g. PHPSESSID=...)")
        cl.addWidget(self.auth_cookie)
        self.rate_input = QLineEdit(); self.rate_input.setPlaceholderText("Rate limit (req/sec, 0 = uncapped)")
        cl.addWidget(self.rate_input)

        opts_row.addWidget(creds, 1)
        outer.addLayout(opts_row)

        # Output card
        out_card = QFrame(); out_card.setProperty("class", "card")
        out_l = QHBoxLayout(out_card); out_l.setContentsMargins(18, 14, 18, 14); out_l.setSpacing(10)
        out_title = QLabel("REPORTS WILL BE SAVED TO")
        out_title.setStyleSheet("font-weight: 700; font-size: 11px; color: #8e8e9a; letter-spacing: 0.8px;")
        out_l.addWidget(out_title)
        self.lbl_output_dir = QLabel(self.output_dir)
        self.lbl_output_dir.setStyleSheet("color: #00F0FF; font-family: Consolas, monospace; font-size: 12px;")
        self.lbl_output_dir.setTextInteractionFlags(Qt.TextSelectableByMouse)
        out_l.addWidget(self.lbl_output_dir, 1)

        btn_change_out = QPushButton("Change…")
        btn_change_out.setProperty("class", "btn-secondary")
        btn_change_out.setCursor(Qt.PointingHandCursor)
        btn_change_out.clicked.connect(self._change_output_dir)
        out_l.addWidget(btn_change_out)

        btn_open_out = QPushButton("Open Folder")
        btn_open_out.setProperty("class", "btn-secondary")
        btn_open_out.setCursor(Qt.PointingHandCursor)
        btn_open_out.clicked.connect(lambda: open_path_in_explorer(self.output_dir))
        out_l.addWidget(btn_open_out)

        outer.addWidget(out_card)

        # Action
        action_row = QHBoxLayout()
        self.btn_launch = QPushButton("ENGAGE SECURITY SCAN")
        self.btn_launch.setProperty("class", "btn-primary")
        self.btn_launch.setMinimumHeight(48)
        self.btn_launch.setCursor(Qt.PointingHandCursor)
        self.btn_launch.clicked.connect(self._on_launch)
        action_row.addStretch()
        action_row.addWidget(self.btn_launch)
        outer.addLayout(action_row)

        outer.addStretch()
        self.stack.addWidget(page)

    def _on_profile_change(self, idx):
        if idx < 0 or idx >= len(self.PROFILES):
            return
        key = self.PROFILES[idx][0]
        if key == 'sast':
            self.target_label.setText("SOURCE CODE FOLDER")
            self.target_input.setPlaceholderText(r"C:\Users\you\Projects\MyApp")
            self.btn_browse_source.setVisible(True)
            self.target_hint.setText(
                "Pick the project root. The scanner walks every file under it, matches against 45+ "
                "vulnerability patterns and 85+ secret detectors, and writes SARIF + JSON to the reports folder."
            )
        else:
            self.target_label.setText("TARGET URL")
            self.target_input.setPlaceholderText("https://example.com")
            self.btn_browse_source.setVisible(False)
            self.target_hint.setText(
                "Enter the full URL of the application to audit. The scanner only tests the host you "
                "provide — subdomains require an explicit allow-list in Settings."
            )

    def _browse_source(self):
        folder = QFileDialog.getExistingDirectory(
            self, "Select Source Code Folder for SAST", os.path.expanduser('~'))
        if folder:
            self.target_input.setText(folder)

    def _change_output_dir(self):
        folder = QFileDialog.getExistingDirectory(
            self, "Select Reports Output Folder", self.output_dir)
        if folder:
            self.output_dir = folder
            self.lbl_output_dir.setText(folder)
            try:
                os.makedirs(folder, exist_ok=True)
            except Exception:
                pass
            self._refresh_reports()

    # ---------- Tab 1: Health ----------
    def _make_health_tab(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(32, 28, 32, 28); lay.setSpacing(18)

        title = QLabel("Pre-flight Diagnostics")
        title.setStyleSheet("font-size: 22px; font-weight: 800; color: #ffffff;")
        sub = QLabel("Verify Python, dependencies, Playwright, OpenRouter and internet before launching a scan.")
        sub.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        lay.addWidget(title); lay.addWidget(sub)

        card = QFrame(); card.setProperty("class", "card")
        cl = QVBoxLayout(card); cl.setContentsMargins(20, 18, 20, 18); cl.setSpacing(12)

        self.health_rows = {}
        for key, name in [
            ('python', 'Python Interpreter'),
            ('imports', 'Critical Python Modules'),
            ('playwright', 'Playwright Chromium'),
            ('ai', 'OpenRouter AI Channel'),
            ('internet', 'External Network Access'),
        ]:
            row = QHBoxLayout()
            n = QLabel(f"<b>{name}</b>"); n.setStyleSheet("font-size: 13px; color: #ffffff;")
            s = QLabel("Checking…"); s.setAlignment(Qt.AlignRight)
            s.setStyleSheet("color: #8e8e9a;")
            row.addWidget(n, 1); row.addWidget(s)
            cl.addLayout(row)
            self.health_rows[key] = s
        lay.addWidget(card)

        row = QHBoxLayout()
        btn_refresh = QPushButton("Re-run Diagnostics")
        btn_refresh.setProperty("class", "btn-secondary")
        btn_refresh.setCursor(Qt.PointingHandCursor)
        btn_refresh.clicked.connect(self._run_health_check)
        row.addWidget(btn_refresh)

        btn_install_pw = QPushButton("Install Playwright Browser")
        btn_install_pw.setProperty("class", "btn-secondary")
        btn_install_pw.setCursor(Qt.PointingHandCursor)
        btn_install_pw.clicked.connect(self._install_playwright)
        row.addWidget(btn_install_pw)
        row.addStretch()
        lay.addLayout(row)
        lay.addStretch()
        self.stack.addWidget(page)

    def _install_playwright(self):
        QMessageBox.information(
            self, "Playwright Install",
            "Installing Chromium to:\n\n" + str(PLAYWRIGHT_DIR) + "\n\n"
            "This downloads ~150 MB and may take several minutes. The UI stays responsive; "
            "the diagnostics panel will refresh when the install finishes.")

        for s in self.health_rows.values():
            s.setText("<span style='color:#8e8e9a;'>Installing Chromium… please wait.</span>")

        def worker():
            success = False
            err_msg = ''
            try:
                # In a frozen PyInstaller EXE, `sys.executable` is the GUI EXE
                # itself — `subprocess.run([sys.executable, '-m', 'playwright', ...])`
                # would re-launch the GUI. Use Playwright's bundled Node driver
                # directly so installation works the same in source + frozen mode.
                from playwright._impl._driver import compute_driver_executable, get_driver_env
                node_exe, driver_cli = compute_driver_executable()
                env = get_driver_env()
                env['PLAYWRIGHT_BROWSERS_PATH'] = str(PLAYWRIGHT_DIR)
                completed = subprocess.run(
                    [node_exe, driver_cli, 'install', 'chromium'],
                    env=env, check=False,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                )
                success = completed.returncode == 0
                if not success:
                    err_msg = (completed.stdout or b'').decode('utf-8', errors='replace')[-800:]
            except Exception as e:
                err_msg = f"{e}\n{traceback.format_exc()}"

            def finish():
                if success:
                    QMessageBox.information(
                        self, "Playwright Install",
                        "Chromium installed successfully. Re-running diagnostics.")
                else:
                    QMessageBox.critical(
                        self, "Playwright Install Failed",
                        "Could not install Chromium automatically.\n\n"
                        "You can install it manually with:\n"
                        "  python -m playwright install chromium\n\n"
                        f"Details:\n{err_msg or '(no output)'}")
                self._run_health_check()
            run_on_main(finish)

        threading.Thread(target=worker, daemon=True).start()

    def _run_health_check(self):
        for s in self.health_rows.values():
            s.setText("<span style='color:#8e8e9a;'>Checking…</span>")

        def worker():
            try:
                _, health_check = _import_core()
                report = health_check(target_url=None)
                run_on_main(lambda: self._render_health(report))
            except Exception as e:
                err = {k: {'ok': False, 'detail': f'Probe failed: {e}'} for k in self.health_rows}
                run_on_main(lambda: self._render_health(err))
        threading.Thread(target=worker, daemon=True).start()

    def _render_health(self, report):
        for key, lbl in self.health_rows.items():
            r = report.get(key, {})
            ok = r.get('ok')
            detail = r.get('detail', '')
            if ok:
                lbl.setText(f"<span style='color:#39FF14;'>✔ READY</span> &nbsp; <span style='color:#aaa;'>{detail}</span>")
            else:
                lbl.setText(f"<span style='color:#FF3131;'>✘ ISSUE</span> &nbsp; <span style='color:#aaa;'>{detail}</span>")

    # ---------- Tab 2: Live Scan ----------
    def _make_live_tab(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(32, 28, 32, 28); lay.setSpacing(16)

        # Header
        hdr = QHBoxLayout()
        col = QVBoxLayout()
        self.live_title = QLabel("Live Scan")
        self.live_title.setStyleSheet("font-size: 22px; font-weight: 800; color: #ffffff;")
        self.live_status = QLabel("Awaiting target engagement…")
        self.live_status.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        col.addWidget(self.live_title); col.addWidget(self.live_status)
        hdr.addLayout(col, 1)

        stats = QHBoxLayout(); stats.setSpacing(10)
        self.lbl_stat_findings = QLabel("Findings: 0")
        self.lbl_stat_findings.setStyleSheet(
            "font-size: 14px; font-weight: 700; color: #00F0FF; padding: 8px 14px; "
            "border: 1px solid #23232c; border-radius: 6px; background-color: #16161c;")
        self.lbl_stat_timer = QLabel("Time: 00:00")
        self.lbl_stat_timer.setStyleSheet(
            "font-size: 14px; font-weight: 700; color: #ffffff; padding: 8px 14px; "
            "border: 1px solid #23232c; border-radius: 6px; background-color: #16161c;")
        stats.addWidget(self.lbl_stat_findings)
        stats.addWidget(self.lbl_stat_timer)

        self.btn_stop = QPushButton("Stop Scan")
        self.btn_stop.setProperty("class", "btn-danger")
        self.btn_stop.setCursor(Qt.PointingHandCursor)
        self.btn_stop.setVisible(False)
        self.btn_stop.clicked.connect(self._stop_scan)
        stats.addWidget(self.btn_stop)
        hdr.addLayout(stats)
        lay.addLayout(hdr)

        self.progress_bar = QProgressBar()
        self.progress_bar.setMinimumHeight(22)
        self.progress_bar.setValue(0)
        lay.addWidget(self.progress_bar)

        split = QSplitter(Qt.Horizontal)
        split.setStyleSheet("QSplitter::handle { background-color: #23232c; width: 2px; }")

        phase_card = QFrame(); phase_card.setProperty("class", "card")
        pl = QVBoxLayout(phase_card); pl.setContentsMargins(16, 14, 16, 14); pl.setSpacing(6)
        pt = QLabel("AUDIT PHASES"); pt.setProperty("class", "card-title")
        pl.addWidget(pt)

        self.phase_items = {}
        for key, name in self.PHASE_LABELS:
            row = QHBoxLayout()
            n = QLabel(name); n.setStyleSheet("font-size: 12px; color: #d0d0d8;")
            s = QLabel("•"); s.setAlignment(Qt.AlignRight)
            s.setStyleSheet("color: #4e4e5a; font-weight: 700; font-size: 11px;")
            row.addWidget(n, 1); row.addWidget(s)
            pl.addLayout(row)
            self.phase_items[key] = s
        pl.addStretch()
        split.addWidget(phase_card)

        log_card = QFrame(); log_card.setProperty("class", "card")
        ll = QVBoxLayout(log_card); ll.setContentsMargins(16, 14, 16, 14); ll.setSpacing(8)
        lt = QLabel("REAL-TIME AUDIT LOG"); lt.setProperty("class", "card-title")
        ll.addWidget(lt)
        self.log_view = QTextEdit(); self.log_view.setReadOnly(True)
        ll.addWidget(self.log_view, 1)
        split.addWidget(log_card)
        split.setSizes([360, 720])
        lay.addWidget(split, 1)

        self.stack.addWidget(page)

    # ---------- Tab 3: Analyzer ----------
    def _make_analyzer_tab(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(32, 28, 32, 28); lay.setSpacing(16)

        title = QLabel("Vulnerability Analyzer")
        title.setStyleSheet("font-size: 22px; font-weight: 800; color: #ffffff;")
        sub = QLabel("Click any finding for evidence, AI-generated payloads, remediation and compliance mapping.")
        sub.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        lay.addWidget(title); lay.addWidget(sub)

        # Filter bar
        fbar = QHBoxLayout(); fbar.setSpacing(8)
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter findings by type, URL, severity…")
        self.filter_input.textChanged.connect(self._apply_finding_filter)
        fbar.addWidget(self.filter_input, 1)
        self.filter_sev = QComboBox()
        self.filter_sev.addItems(['All severities', 'Critical', 'High', 'Medium', 'Low', 'Info'])
        self.filter_sev.currentIndexChanged.connect(self._apply_finding_filter)
        fbar.addWidget(self.filter_sev)
        lay.addLayout(fbar)

        split = QSplitter(Qt.Horizontal)
        split.setStyleSheet("QSplitter::handle { background-color: #23232c; width: 2px; }")

        # Table
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Severity", "Vulnerability", "Target", "Status"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setAlternatingRowColors(False)
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self._on_finding_select)
        split.addWidget(self.table)

        # Detail pane
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        scroll.setStyleSheet("background-color: #16161c; border: 1px solid #23232c; border-radius: 8px;")
        inner = QWidget()
        self.detail_layout = QVBoxLayout(inner)
        self.detail_layout.setContentsMargins(18, 18, 18, 18); self.detail_layout.setSpacing(12)

        self.placeholder = QLabel("Select a finding to inspect evidence, payloads, remediation and compliance.")
        self.placeholder.setStyleSheet("color: #8e8e9a; font-size: 13px; font-style: italic;")
        self.placeholder.setAlignment(Qt.AlignCenter); self.placeholder.setWordWrap(True)
        self.detail_layout.addWidget(self.placeholder)

        self.detail_sev = QLabel(); self.detail_sev.setVisible(False)
        self.detail_sev.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        self.detail_layout.addWidget(self.detail_sev)

        self.detail_title = QLabel(); self.detail_title.setStyleSheet("font-size: 18px; font-weight: 800; color: #ffffff;")
        self.detail_title.setWordWrap(True); self.detail_title.setVisible(False)
        self.detail_layout.addWidget(self.detail_title)

        self.detail_url = QLabel(); self.detail_url.setStyleSheet("color: #00F0FF; font-family: Consolas, monospace; font-size: 12px;")
        self.detail_url.setWordWrap(True); self.detail_url.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.detail_url.setVisible(False)
        self.detail_layout.addWidget(self.detail_url)

        self.detail_desc = QLabel(); self.detail_desc.setStyleSheet("color: #d8d8e0;")
        self.detail_desc.setWordWrap(True); self.detail_desc.setVisible(False)
        self.detail_layout.addWidget(self.detail_desc)

        self.lbl_proof = QLabel("VALIDATED EVIDENCE")
        self.lbl_proof.setStyleSheet("font-weight: 800; font-size: 11px; color: #00F0FF; letter-spacing: 0.8px;")
        self.lbl_proof.setVisible(False); self.detail_layout.addWidget(self.lbl_proof)
        self.detail_proof = QTextEdit(); self.detail_proof.setReadOnly(True); self.detail_proof.setFixedHeight(130)
        self.detail_proof.setVisible(False); self.detail_layout.addWidget(self.detail_proof)

        self.lbl_payloads = QLabel("EXAMPLE PAYLOADS")
        self.lbl_payloads.setStyleSheet("font-weight: 800; font-size: 11px; color: #39FF14; letter-spacing: 0.8px;")
        self.lbl_payloads.setVisible(False); self.detail_layout.addWidget(self.lbl_payloads)
        self.detail_payloads = QTextEdit(); self.detail_payloads.setReadOnly(True); self.detail_payloads.setFixedHeight(100)
        self.detail_payloads.setVisible(False); self.detail_layout.addWidget(self.detail_payloads)

        self.lbl_remediation = QLabel("REMEDIATION")
        self.lbl_remediation.setStyleSheet("font-weight: 800; font-size: 11px; color: #FF9900; letter-spacing: 0.8px;")
        self.lbl_remediation.setVisible(False); self.detail_layout.addWidget(self.lbl_remediation)
        self.detail_remediation = QLabel(); self.detail_remediation.setStyleSheet("color: #d8d8e0;")
        self.detail_remediation.setWordWrap(True); self.detail_remediation.setVisible(False)
        self.detail_layout.addWidget(self.detail_remediation)

        self.lbl_compliance = QLabel("COMPLIANCE MAPPING")
        self.lbl_compliance.setStyleSheet("font-weight: 800; font-size: 11px; color: #8e8e9a; letter-spacing: 0.8px;")
        self.lbl_compliance.setVisible(False); self.detail_layout.addWidget(self.lbl_compliance)
        self.detail_compliance = QLabel(); self.detail_compliance.setStyleSheet("color: #aaa; font-size: 12px;")
        self.detail_compliance.setWordWrap(True); self.detail_compliance.setVisible(False)
        self.detail_layout.addWidget(self.detail_compliance)

        self.detail_layout.addStretch()
        scroll.setWidget(inner)
        split.addWidget(scroll)
        split.setSizes([640, 420])
        lay.addWidget(split, 1)
        self.stack.addWidget(page)

    def _apply_finding_filter(self):
        text = self.filter_input.text().lower().strip()
        sev_filter = self.filter_sev.currentText()
        for row in range(self.table.rowCount()):
            sev = (self.table.item(row, 0).text() if self.table.item(row, 0) else '').strip()
            joined = ' '.join(
                (self.table.item(row, c).text() if self.table.item(row, c) else '')
                for c in range(self.table.columnCount())).lower()
            sev_ok = (sev_filter == 'All severities') or (sev == sev_filter)
            txt_ok = (not text) or (text in joined)
            self.table.setRowHidden(row, not (sev_ok and txt_ok))

    def _on_finding_select(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            self._show_detail_placeholder(True)
            return
        row = rows[0].row()
        if row < 0 or row >= len(self.findings_pool):
            return
        self._render_finding(self.findings_pool[row])

    def _show_detail_placeholder(self, show):
        self.placeholder.setVisible(show)
        for w in (self.detail_sev, self.detail_title, self.detail_url, self.detail_desc,
                  self.lbl_proof, self.detail_proof, self.lbl_payloads, self.detail_payloads,
                  self.lbl_remediation, self.detail_remediation,
                  self.lbl_compliance, self.detail_compliance):
            w.setVisible(not show)

    def _render_finding(self, f):
        self._show_detail_placeholder(False)
        sev = f.get('severity', 'Info')
        title = f.get('type', 'Unknown')
        url = f.get('url', '')
        desc = f.get('description', 'No description provided.')
        evidence = f.get('evidence') or f.get('verification', {}).get('detail', 'No explicit validation evidence.')
        remediation = f.get('remediation', '') or "Apply input validation, output encoding and least-privilege defaults."
        compliance = f.get('compliance_mapping', {}) or {}

        palette = {
            'Critical': ('#FF3131', '#0a0a0f'),
            'High':     ('#FF9900', '#0a0a0f'),
            'Medium':   ('#E2C044', '#0a0a0f'),
            'Low':      ('#39FF14', '#0a0a0f'),
            'Info':     ('#2b2b36', '#ffffff'),
        }
        bg, fg = palette.get(sev, ('#2b2b36', '#ffffff'))
        self.detail_sev.setStyleSheet(
            f"background-color: {bg}; color: {fg}; padding: 4px 10px; "
            f"border-radius: 4px; font-size: 11px; font-weight: 800; letter-spacing: 1px;")
        self.detail_sev.setText(sev.upper())

        self.detail_title.setText(title)
        self.detail_url.setText(url or '—')
        self.detail_desc.setText(desc)
        self.detail_proof.setPlainText(str(evidence)[:4000])

        # Payloads — call AI only on demand, in a thread, never on the UI thread.
        self.detail_payloads.setPlainText("Generating example payloads…")
        def gen():
            try:
                from core.ai_engine import SuperpowerAI
                ai = SuperpowerAI()
                payloads = ai.generate_exploit_payload(
                    f.get('type_key', '') or f.get('type', ''),
                    f.get('url', ''),
                    f.get('param', ''),
                ) or []
            except Exception as e:
                payloads = [f"(unable to generate payloads: {e})"]
            text = '\n'.join(str(p) for p in payloads) or 'No payload suggestions available.'
            run_on_main(lambda: self.detail_payloads.setPlainText(text))
        threading.Thread(target=gen, daemon=True).start()

        self.detail_remediation.setText(remediation)

        if compliance:
            parts = []
            for std, clause in compliance.items():
                parts.append(f"<b>{std}</b>: {clause}")
            self.detail_compliance.setText("<br>".join(parts))
        else:
            self.detail_compliance.setText("Standard secure-by-default hardening applies.")

    # ---------- Tab 4: AI Chat ----------
    def _make_chat_tab(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(32, 28, 32, 28); lay.setSpacing(16)

        title = QLabel("AI Security Assistant")
        title.setStyleSheet("font-size: 22px; font-weight: 800; color: #ffffff;")
        sub = QLabel("Consult the OpenRouter-backed copilot about findings, payloads, fixes or compliance.")
        sub.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        lay.addWidget(title); lay.addWidget(sub)

        self.chat_view = QTextEdit()
        self.chat_view.setReadOnly(True)
        lay.addWidget(self.chat_view, 1)
        self.chat_view.append(
            "<span style='color:#00F0FF;'><b>[AI Pentester]</b></span> "
            "I am your security copilot. Ask about payloads, remediation, OWASP mapping or specific findings."
        )

        row = QHBoxLayout()
        self.chat_input = QLineEdit()
        self.chat_input.setPlaceholderText("Ask the AI…")
        self.chat_input.setMinimumHeight(40)
        self.chat_input.returnPressed.connect(self._send_chat)
        row.addWidget(self.chat_input, 1)
        send = QPushButton("Send")
        send.setProperty("class", "btn-primary")
        send.setMinimumHeight(40)
        send.setCursor(Qt.PointingHandCursor)
        send.clicked.connect(self._send_chat)
        row.addWidget(send)
        lay.addLayout(row)
        self.stack.addWidget(page)

    def _send_chat(self):
        msg = self.chat_input.text().strip()
        if not msg:
            return
        self.chat_input.clear()
        self.chat_view.append(f"<br><span style='color:#ffffff;'><b>[You]</b></span> {msg}")
        self.chat_view.append("<span style='color:#8e8e9a;'><i>[AI is thinking…]</i></span>")

        def worker():
            try:
                from core.ai_engine import SuperpowerAI
                ai = SuperpowerAI()
                if not ai.is_available():
                    resp = ("AI channel is offline. Add an OpenRouter API key in Settings to enable "
                            "this assistant. Deterministic features still work without a key.")
                else:
                    prompt = (
                        "You are a Senior Penetration Tester advising a developer. Be concise, "
                        "technical and actionable. Developer asked:\n" + msg)
                    resp = ai.chat_query(prompt)
                run_on_main(lambda: self.chat_view.append(
                    f"<br><span style='color:#39FF14;'><b>[AI Pentester]</b></span> {resp}"))
            except Exception as e:
                err = str(e)
                run_on_main(lambda: self.chat_view.append(
                    f"<br><span style='color:#FF3131;'><b>[Error]</b></span> {err}"))
        threading.Thread(target=worker, daemon=True).start()

    # ---------- Tab 5: Reports Explorer ----------
    def _make_reports_tab(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(32, 28, 32, 28); lay.setSpacing(16)

        title = QLabel("Reports Explorer")
        title.setStyleSheet("font-size: 22px; font-weight: 800; color: #ffffff;")
        sub = QLabel("Open generated HTML, DOCX, JSON, JSONL, SARIF, CSV and PDF audit artefacts.")
        sub.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        lay.addWidget(title); lay.addWidget(sub)

        path_card = QFrame(); path_card.setProperty("class", "card")
        pcl = QHBoxLayout(path_card); pcl.setContentsMargins(16, 12, 16, 12); pcl.setSpacing(10)
        pt = QLabel("Folder:"); pt.setStyleSheet("color:#8e8e9a; font-size: 11px; font-weight: 700;")
        pcl.addWidget(pt)
        self.lbl_reports_path = QLabel(self.output_dir)
        self.lbl_reports_path.setStyleSheet("color: #00F0FF; font-family: Consolas, monospace; font-size: 12px;")
        self.lbl_reports_path.setTextInteractionFlags(Qt.TextSelectableByMouse)
        pcl.addWidget(self.lbl_reports_path, 1)
        btn_open_dir = QPushButton("Open in Explorer")
        btn_open_dir.setProperty("class", "btn-secondary")
        btn_open_dir.setCursor(Qt.PointingHandCursor)
        btn_open_dir.clicked.connect(lambda: open_path_in_explorer(self.output_dir))
        pcl.addWidget(btn_open_dir)
        lay.addWidget(path_card)

        self.reports_list = QListWidget()
        self.reports_list.itemDoubleClicked.connect(lambda *_: self._open_selected_report())
        lay.addWidget(self.reports_list, 1)

        row = QHBoxLayout()
        b1 = QPushButton("Open Selected"); b1.setProperty("class", "btn-primary"); b1.setMinimumHeight(38)
        b1.setCursor(Qt.PointingHandCursor); b1.clicked.connect(self._open_selected_report); row.addWidget(b1)
        b2 = QPushButton("Reveal in Explorer"); b2.setProperty("class", "btn-secondary"); b2.setMinimumHeight(38)
        b2.setCursor(Qt.PointingHandCursor); b2.clicked.connect(self._reveal_selected_report); row.addWidget(b2)
        b3 = QPushButton("Refresh"); b3.setProperty("class", "btn-secondary"); b3.setMinimumHeight(38)
        b3.setCursor(Qt.PointingHandCursor); b3.clicked.connect(self._refresh_reports); row.addWidget(b3)
        row.addStretch()
        lay.addLayout(row)

        self.stack.addWidget(page)

    def _refresh_reports(self):
        self.reports_list.clear()
        self.lbl_reports_path.setText(self.output_dir)
        if not os.path.isdir(self.output_dir):
            try:
                os.makedirs(self.output_dir, exist_ok=True)
            except Exception:
                return
        try:
            files = [f for f in os.listdir(self.output_dir)
                     if f.lower().endswith(('.html', '.json', '.jsonl', '.sarif', '.csv', '.docx', '.pdf'))]
        except OSError:
            return
        files.sort(key=lambda x: os.path.getmtime(os.path.join(self.output_dir, x)), reverse=True)
        for f in files:
            full = os.path.join(self.output_dir, f)
            try:
                size_kb = os.path.getsize(full) / 1024
            except OSError:
                size_kb = 0
            ext = f.split('.')[-1].upper()
            mtime = datetime.fromtimestamp(os.path.getmtime(full)).strftime('%Y-%m-%d %H:%M')
            item = QListWidgetItem(f"[{ext:<5}]  {f}    —  {size_kb:.1f} KB  ({mtime})")
            item.setData(Qt.UserRole, full)
            self.reports_list.addItem(item)

    def _open_selected_report(self):
        item = self.reports_list.currentItem()
        if not item:
            return
        path = item.data(Qt.UserRole)
        if path and os.path.exists(path):
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _reveal_selected_report(self):
        item = self.reports_list.currentItem()
        if not item:
            return
        path = item.data(Qt.UserRole)
        if path:
            open_path_in_explorer(path)

    # ---------- Tab 6: Settings ----------
    def _make_settings_tab(self):
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(32, 28, 32, 28); lay.setSpacing(16)
        title = QLabel("Settings")
        title.setStyleSheet("font-size: 22px; font-weight: 800; color: #ffffff;")
        sub = QLabel("API key, paths and scan defaults. All values persist to your local .env file.")
        sub.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        lay.addWidget(title); lay.addWidget(sub)

        # API Key card
        api_card = QFrame(); api_card.setProperty("class", "card")
        al = QVBoxLayout(api_card); al.setContentsMargins(18, 16, 18, 16); al.setSpacing(8)
        atl = QLabel("OPENROUTER API KEY"); atl.setProperty("class", "card-title")
        al.addWidget(atl)

        existing = os.getenv('OPENROUTER_API_KEY', '') or ''
        self.api_key_input = QLineEdit(existing)
        self.api_key_input.setEchoMode(QLineEdit.Password)
        self.api_key_input.setPlaceholderText("sk-or-v1-…")
        al.addWidget(self.api_key_input)

        row = QHBoxLayout()
        cb_show = QCheckBox("Show key")
        cb_show.toggled.connect(
            lambda v: self.api_key_input.setEchoMode(QLineEdit.Normal if v else QLineEdit.Password))
        row.addWidget(cb_show); row.addStretch()
        btn_save = QPushButton("Save Key")
        btn_save.setProperty("class", "btn-primary"); btn_save.setCursor(Qt.PointingHandCursor)
        btn_save.clicked.connect(self._save_api_key)
        row.addWidget(btn_save)
        btn_clear = QPushButton("Clear")
        btn_clear.setProperty("class", "btn-secondary"); btn_clear.setCursor(Qt.PointingHandCursor)
        btn_clear.clicked.connect(self._clear_api_key)
        row.addWidget(btn_clear)
        al.addLayout(row)

        lk = QLabel("Get a free key at <a href='https://openrouter.ai/keys' style='color:#00F0FF;'>openrouter.ai/keys</a>")
        lk.setOpenExternalLinks(True); lk.setStyleSheet("color:#8e8e9a; font-size: 11px;")
        al.addWidget(lk)
        lay.addWidget(api_card)

        # Paths card
        path_card = QFrame(); path_card.setProperty("class", "card")
        pl = QVBoxLayout(path_card); pl.setContentsMargins(18, 16, 18, 16); pl.setSpacing(8)
        ptl = QLabel("USER DATA & REPORTS"); ptl.setProperty("class", "card-title")
        pl.addWidget(ptl)
        pl.addWidget(QLabel(f"<b>User data folder</b>:<br><code style='color:#00F0FF;'>{USER_DATA_DIR}</code>"))
        pl.addWidget(QLabel(f"<b>Config file</b>:<br><code style='color:#00F0FF;'>{ENV_FILE}</code>"))
        pl.addWidget(QLabel(f"<b>Default reports folder</b>:<br><code style='color:#00F0FF;'>{REPORTS_DIR}</code>"))

        prow = QHBoxLayout()
        b_open_data = QPushButton("Open Data Folder")
        b_open_data.setProperty("class", "btn-secondary"); b_open_data.setCursor(Qt.PointingHandCursor)
        b_open_data.clicked.connect(lambda: open_path_in_explorer(str(USER_DATA_DIR)))
        prow.addWidget(b_open_data)
        b_open_rep = QPushButton("Open Reports Folder")
        b_open_rep.setProperty("class", "btn-secondary"); b_open_rep.setCursor(Qt.PointingHandCursor)
        b_open_rep.clicked.connect(lambda: open_path_in_explorer(self.output_dir))
        prow.addWidget(b_open_rep)
        prow.addStretch()
        pl.addLayout(prow)
        lay.addWidget(path_card)

        # About
        about_card = QFrame(); about_card.setProperty("class", "card")
        ab = QVBoxLayout(about_card); ab.setContentsMargins(18, 16, 18, 16); ab.setSpacing(4)
        tt = QLabel("ABOUT"); tt.setProperty("class", "card-title"); ab.addWidget(tt)
        ab.addWidget(QLabel(
            f"<b>{self.BRAND['tool']}</b><br>"
            f"Version {self.BRAND['version']} · {self.BRAND['tagline']}<br>"
            f"Author: {self.BRAND['author']} &lt;{self.BRAND['email']}&gt;<br>"
            f"Repo: <a href='{self.BRAND['repo']}' style='color:#00F0FF;'>{self.BRAND['repo']}</a>"
        ))
        about = ab.itemAt(ab.count() - 1).widget()
        about.setOpenExternalLinks(True)
        lay.addWidget(about_card)

        lay.addStretch()
        self.stack.addWidget(page)

    def _save_api_key(self):
        key = self.api_key_input.text().strip()
        if not key:
            QMessageBox.warning(self, "API key", "Please enter a key first, or use Clear to remove it.")
            return
        try:
            self._write_env_value('OPENROUTER_API_KEY', key)
            os.environ['OPENROUTER_API_KEY'] = key
            QMessageBox.information(self, "API key", "OpenRouter API key saved. AI features are active.")
        except Exception as e:
            QMessageBox.critical(self, "API key", f"Failed to save key: {e}")

    def _clear_api_key(self):
        try:
            self._write_env_value('OPENROUTER_API_KEY', '')
            os.environ.pop('OPENROUTER_API_KEY', None)
            self.api_key_input.clear()
            QMessageBox.information(self, "API key", "API key removed. Fallback engine will be used.")
        except Exception as e:
            QMessageBox.critical(self, "API key", f"Failed to clear key: {e}")

    @staticmethod
    def _write_env_value(name, value):
        if not ENV_FILE.exists():
            ENV_FILE.write_text('# Cehpoint Scanner Configuration\n', encoding='utf-8')
        if set_key is not None:
            try:
                set_key(str(ENV_FILE), name, value, quote_mode='never')
                return
            except Exception:
                pass
        # Manual fallback
        lines = ENV_FILE.read_text(encoding='utf-8').splitlines()
        found = False
        for i, line in enumerate(lines):
            if line.startswith(f'{name}='):
                lines[i] = f'{name}={value}'
                found = True
                break
        if not found:
            lines.append(f'{name}={value}')
        ENV_FILE.write_text('\n'.join(lines) + '\n', encoding='utf-8')

    # ---------- Boot ----------
    def _initial_boot(self):
        if not os.getenv('OPENROUTER_API_KEY'):
            dlg = ApiKeyDialog(self)
            if dlg.exec() == QDialog.Accepted:
                key = dlg.get_api_key()
                if key:
                    try:
                        self._write_env_value('OPENROUTER_API_KEY', key)
                        os.environ['OPENROUTER_API_KEY'] = key
                    except Exception:
                        pass
        self._run_health_check()

    # ---------- Scan engagement ----------
    def _on_launch(self):
        target = self.target_input.text().strip()
        profile_key = self.profile_combo.currentData()
        if not target:
            QMessageBox.warning(self, "Missing target",
                                "Please enter a target URL (or pick a Source Code Audit folder).")
            return
        if not self.cb_legal.isChecked():
            QMessageBox.warning(
                self, "Authorization required",
                "You must confirm you have written authorization to audit this target. "
                "Unauthorised scanning may violate computer-misuse laws.")
            return

        # Validate target based on profile
        if profile_key == 'sast':
            if not os.path.isdir(target):
                QMessageBox.critical(
                    self, "Invalid folder",
                    "Source Code Audit requires an existing folder path. Use 'Browse Source Folder…' "
                    "or paste a valid directory.")
                return
        else:
            if not is_url(target):
                # Allow path drop → auto-switch to SAST
                if os.path.isdir(target):
                    self.profile_combo.setCurrentIndex(2)
                    self._on_launch()
                    return
                QMessageBox.critical(
                    self, "Invalid URL",
                    "Target must start with http:// or https:// (e.g. https://example.com).")
                return

        # Reset UI
        self.progress_bar.setValue(0)
        self.log_view.clear()
        self.table.setRowCount(0)
        self.findings_pool = []
        self._show_detail_placeholder(True)
        self.lbl_stat_findings.setText("Findings: 0")
        self.lbl_stat_timer.setText("Time: 00:00")
        for s in self.phase_items.values():
            s.setText("•")
            s.setStyleSheet("color: #4e4e5a; font-weight: 700; font-size: 11px;")

        out_dir = self.output_dir
        try:
            os.makedirs(out_dir, exist_ok=True)
        except OSError as e:
            QMessageBox.critical(self, "Reports folder", f"Cannot create reports folder: {e}")
            return

        # Show live tab
        self.stack.setCurrentIndex(2)
        self.nav_buttons[2].setChecked(True)
        self.btn_launch.setEnabled(False)
        self.btn_stop.setVisible(True)

        if profile_key == 'sast':
            self.live_title.setText("SAST Code Audit Running…")
            self.live_status.setText(f"Source: {target}")
            self.sast_worker = SastWorker(target, out_dir)
            self.sast_worker.log_signal.connect(self._append_log)
            self.sast_worker.completion_signal.connect(self._sast_complete)
            self.sast_worker.error_signal.connect(self._scan_failed)
            self.sast_worker.finished.connect(self._scan_finished_cleanup)
            self.scan_start_t = time.time()
            self._start_timer()
            self.sast_worker.start()
        else:
            self.live_title.setText("Web Penetration Audit Running…")
            self.live_status.setText(f"Target: {target}")
            creds = {
                'username': self.auth_user.text().strip(),
                'password': self.auth_pass.text().strip(),
                'cookie':   self.auth_cookie.text().strip(),
                'rate_limit': self.rate_input.text().strip(),
            }
            self.scan_worker = ScanWorker(target, profile_key, self.cb_ai.isChecked(), out_dir, creds)
            self.scan_worker.log_signal.connect(self._append_log)
            self.scan_worker.phase_signal.connect(self._update_phase)
            self.scan_worker.detail_signal.connect(self._update_detail)
            self.scan_worker.findings_count_signal.connect(self._update_findings_count)
            self.scan_worker.completion_signal.connect(self._web_complete)
            self.scan_worker.error_signal.connect(self._scan_failed)
            self.scan_worker.finished.connect(self._scan_finished_cleanup)
            self.scan_start_t = time.time()
            self.progress_bar.setValue(5)
            self._start_timer()
            self.scan_worker.start()

    def _stop_scan(self):
        if self.scan_worker and self.scan_worker.isRunning():
            self.scan_worker.stop()
            self.scan_worker.terminate()
            self.scan_worker.wait(2000)
            self._append_log("\n[!] Scan stopped by user.\n")
            self._scan_finished_cleanup()
        if self.sast_worker and self.sast_worker.isRunning():
            self.sast_worker.terminate()
            self.sast_worker.wait(2000)
            self._append_log("\n[!] SAST stopped by user.\n")
            self._scan_finished_cleanup()

    def _start_timer(self):
        if self.timer is None:
            self.timer = QTimer(self)
            self.timer.timeout.connect(self._tick_timer)
        self.timer.start(1000)

    def _tick_timer(self):
        if self.scan_start_t is None:
            return
        elapsed = int(time.time() - self.scan_start_t)
        self.lbl_stat_timer.setText(f"Time: {elapsed // 60:02d}:{elapsed % 60:02d}")

    @Slot(str)
    def _append_log(self, text):
        self.log_view.moveCursor(self.log_view.textCursor().End)
        self.log_view.insertPlainText(text)
        sb = self.log_view.verticalScrollBar()
        sb.setValue(sb.maximum())

    @Slot(str, str)
    def _update_phase(self, key, status):
        lbl = self.phase_items.get(key)
        if lbl is not None:
            if status == 'running':
                lbl.setText("● RUNNING")
                lbl.setStyleSheet("color: #00F0FF; font-weight: 700; font-size: 11px;")
            elif status == 'done':
                lbl.setText("✔ DONE")
                lbl.setStyleSheet("color: #39FF14; font-weight: 700; font-size: 11px;")
            elif status == 'error':
                lbl.setText("✘ ERROR")
                lbl.setStyleSheet("color: #FF3131; font-weight: 700; font-size: 11px;")
        done = sum(1 for l in self.phase_items.values() if '✔' in l.text())
        total = max(len(self.phase_items), 1)
        progress = max(int(done / total * 100), 5)
        self.progress_bar.setValue(progress)

    @Slot(str)
    def _update_detail(self, text):
        self.live_status.setText(text)

    @Slot(int)
    def _update_findings_count(self, n):
        self.lbl_stat_findings.setText(f"Findings: {n}")

    def _web_complete(self, results, stats):
        if self.timer:
            self.timer.stop()
        self.progress_bar.setValue(100)
        self.live_title.setText("Web Audit Completed ✔")
        self.live_status.setText("Generating reports…")
        findings = results.get('findings', []) if isinstance(results, dict) else []
        self.findings_pool = findings
        self.lbl_stat_findings.setText(f"Findings: {len(findings)}")
        self._populate_table(findings)

        # Generate reports in a worker to avoid blocking the UI on PDF
        def gen():
            try:
                from reporter import generate_reports
                generate_reports(results, self.output_dir, pdf=self.cb_pdf.isChecked())
            except Exception as e:
                err = str(e)
                run_on_main(lambda: self._append_log(f"\n[!] Report generation failed: {err}\n"))
            def finish():
                self._append_log(f"\n[+] Scan completed in {stats.get('elapsed', 0):.1f}s — reports written to {self.output_dir}\n")
                self._refresh_reports()
                self.stack.setCurrentIndex(3)
                self.nav_buttons[3].setChecked(True)
            run_on_main(finish)
        threading.Thread(target=gen, daemon=True).start()

    def _sast_complete(self, findings, stats):
        if self.timer:
            self.timer.stop()
        self.progress_bar.setValue(100)
        self.live_title.setText("SAST Audit Completed ✔")
        self.live_status.setText(
            f"Files: {stats['files_scanned']}  ·  Lines: {stats['lines_scanned']}  ·  Findings: {len(findings)}")
        self.findings_pool = findings
        self.lbl_stat_findings.setText(f"Findings: {len(findings)}")
        self._populate_table(findings)
        self._append_log(f"\n[+] SAST complete. JSON: {stats['json_path']}\n    SARIF: {stats['sarif_path']}\n")
        self._refresh_reports()
        self.stack.setCurrentIndex(3)
        self.nav_buttons[3].setChecked(True)

    def _scan_failed(self, err):
        if self.timer:
            self.timer.stop()
        self.progress_bar.setValue(0)
        self.live_title.setText("Audit Terminated ✘")
        self.live_status.setText("Fatal scanning error — see the log and dialog for details.")
        self._append_log(f"\n[X] Scan error:\n{err}\n")
        # Surface the failure in a modal — the live-log panel can scroll the
        # traceback off-screen, and silent failures are exactly what the user
        # is debugging right now.
        snippet = err.strip().splitlines()
        short = '\n'.join(snippet[-25:]) if len(snippet) > 25 else err
        QMessageBox.critical(self, "Scan failed", short)

    def _scan_finished_cleanup(self):
        self.btn_launch.setEnabled(True)
        self.btn_stop.setVisible(False)

    def _populate_table(self, findings):
        self.table.setRowCount(0)
        palette = {
            'Critical': QColor("#FF3131"),
            'High':     QColor("#FF9900"),
            'Medium':   QColor("#E2C044"),
            'Low':      QColor("#39FF14"),
            'Info':     QColor("#8e8e9a"),
        }
        for f in findings:
            row = self.table.rowCount()
            self.table.insertRow(row)

            sev = f.get('severity', 'Info')
            sev_item = QTableWidgetItem(sev)
            sev_item.setForeground(QBrush(palette.get(sev, QColor("#ffffff"))))
            sev_item.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 0, sev_item)

            self.table.setItem(row, 1, QTableWidgetItem(f.get('type', '—')))
            self.table.setItem(row, 2, QTableWidgetItem(f.get('url', '—')))

            verified = bool(f.get('verified', False))
            stat = QTableWidgetItem("✔ Verified" if verified else "• Unverified")
            stat.setForeground(QBrush(QColor("#39FF14" if verified else "#8e8e9a")))
            stat.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 3, stat)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main():
    # Fix encoding for console (non-windowed) launches
    try:
        import io
        if sys.stdout is not None and hasattr(sys.stdout, 'buffer'):
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
        if sys.stderr is not None and hasattr(sys.stderr, 'buffer'):
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')
    except Exception:
        pass

    # Under PyInstaller --windowed, sys.stdout/stderr are None — give every
    # library that calls print() a destination that won't blow up.
    class _Null:
        def write(self, *a, **k): return
        def flush(self): return
    if sys.stdout is None:
        sys.stdout = _Null()
    if sys.stderr is None:
        sys.stderr = _Null()

    app = QApplication(sys.argv)
    app.setApplicationName("Cehpoint Scanner")
    app.setOrganizationName("Cehpoint")
    app.setStyleSheet(CYBER_QSS)

    # Construct the cross-thread invoker on the main (GUI) thread so any
    # threading.Thread worker can safely schedule UI work via run_on_main().
    global MAIN_INVOKER
    MAIN_INVOKER = _MainThreadInvoker()

    win = CehpointScannerApp()
    win.show()
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
