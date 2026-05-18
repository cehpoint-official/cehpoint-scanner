#!/usr/bin/env python3
"""
Cehpoint Enterprise Security Scanner - Desktop GUI
A premium, dark-cyber themed PySide6 application built with a responsive dashboard,
diagnostics tab, live progress tracker, interactive vulnerability analyzer, and AI chatbot.
"""

import os
import sys
import json
import time
import queue
import traceback
import threading
from datetime import datetime

try:
    from dotenv import load_dotenv, set_key
    load_dotenv(override=True)
except ImportError:
    pass

from PySide6.QtCore import Qt, QThread, Signal, Slot, QSize, QTimer
from PySide6.QtGui import QFont, QColor, QIcon, QTextCursor, QBrush
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QFrame, QLabel, QPushButton, QLineEdit, QCheckBox, QComboBox,
    QStackedWidget, QTableWidget, QTableWidgetItem, QTextEdit,
    QProgressBar, QScrollArea, QSplitter, QHeaderView, QFileDialog,
    QListWidget, QListWidgetItem, QSizePolicy, QDialog
)

# Core imports from the main scanner modules
from core.branding import BRAND, COLORS, PHASE_ICONS, PHASE_DESCRIPTIONS
from core.ai_engine import SuperpowerAI
from core.environment import health_check
from scanner.orchestrator import ScanOrchestrator
from scanner.source_code_scanner import SourceCodeScanner
from reporter import generate_reports


# -----------------------------------------------------------------------------
# QSS Stylesheet - Premium Dark Cyber Theme
# -----------------------------------------------------------------------------
CYBER_QSS = """
QMainWindow {
    background-color: #0c0c0e;
}

QWidget {
    color: #e2e2e7;
    font-family: "Segoe UI", "SF Pro Display", -apple-system, sans-serif;
    font-size: 13px;
}

QDialog {
    background-color: #121216;
}

/* Sidebar Styling */
QFrame#sidebar {
    background-color: #121216;
    border-right: 1px solid #1f1f26;
}

QLabel#brandLabel {
    color: #00F0FF;
    font-size: 18px;
    font-weight: bold;
    letter-spacing: 1px;
    padding: 10px 0px;
}

QPushButton[class="sidebar-btn"] {
    background-color: transparent;
    border: none;
    color: #8e8e9a;
    font-size: 13px;
    font-weight: bold;
    text-align: left;
    padding: 12px 16px;
    border-radius: 6px;
}

QPushButton[class="sidebar-btn"]:hover {
    background-color: #1b1b22;
    color: #ffffff;
}

QPushButton[class="sidebar-btn"]:checked {
    background-color: #1b1b22;
    color: #00F0FF;
    border-left: 3px solid #00F0FF;
    border-radius: 0px 6px 6px 0px;
}

/* Content Area Card Styling */
QFrame[class="card"] {
    background-color: #16161c;
    border: 1px solid #23232c;
    border-radius: 8px;
    padding: 16px;
}

QLabel[class="card-title"] {
    color: #ffffff;
    font-size: 15px;
    font-weight: bold;
    margin-bottom: 8px;
}

QLabel[class="section-subtitle"] {
    color: #8e8e9a;
    font-size: 11px;
}

/* Inputs & Form Styling */
QLineEdit, QComboBox {
    background-color: #1d1d26;
    border: 1px solid #2e2e3b;
    border-radius: 6px;
    padding: 8px 12px;
    color: #ffffff;
    font-size: 13px;
}

QLineEdit:focus, QComboBox:focus {
    border: 1px solid #00F0FF;
}

QCheckBox {
    spacing: 8px;
}

QCheckBox::indicator {
    width: 18px;
    height: 18px;
    border-radius: 4px;
    border: 1px solid #2e2e3b;
    background-color: #1d1d26;
}

QCheckBox::indicator:checked {
    background-color: #00F0FF;
    border: 1px solid #00F0FF;
    image: url(data:image/svg+xml;utf8,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>);
}

/* Buttons */
QPushButton[class="btn-primary"] {
    background-color: #00F0FF;
    color: #0a0a0f;
    font-weight: bold;
    border: none;
    border-radius: 6px;
    padding: 10px 20px;
    font-size: 13px;
}

QPushButton[class="btn-primary"]:hover {
    background-color: #33f3ff;
}

QPushButton[class="btn-primary"]:pressed {
    background-color: #00c0cc;
}

QPushButton[class="btn-secondary"] {
    background-color: #23232c;
    color: #ffffff;
    font-weight: bold;
    border: 1px solid #2e2e3b;
    border-radius: 6px;
    padding: 10px 20px;
}

QPushButton[class="btn-secondary"]:hover {
    background-color: #2b2b36;
}

/* Progress bar */
QProgressBar {
    background-color: #1d1d26;
    border: 1px solid #2e2e3b;
    border-radius: 6px;
    text-align: center;
    color: #ffffff;
    font-weight: bold;
}

QProgressBar::chunk {
    background-color: #00F0FF;
    border-radius: 5px;
}

/* Tables */
QTableWidget {
    background-color: #16161c;
    border: 1px solid #23232c;
    border-radius: 6px;
    gridline-color: #23232c;
}

QTableWidget::item {
    padding: 10px;
    border-bottom: 1px solid #1f1f26;
}

QHeaderView::section {
    background-color: #1a1a22;
    color: #8e8e9a;
    padding: 8px;
    border: none;
    font-weight: bold;
    font-size: 11px;
}

QScrollBar:vertical {
    border: none;
    background-color: #121216;
    width: 10px;
    margin: 0px;
}

QScrollBar::handle:vertical {
    background-color: #2e2e3b;
    min-height: 20px;
    border-radius: 5px;
}

QScrollBar::handle:vertical:hover {
    background-color: #00F0FF;
}

/* Text editors */
QTextEdit {
    background-color: #121216;
    border: 1px solid #23232c;
    border-radius: 6px;
    color: #e2e2e7;
    font-family: Consolas, Monaco, monospace;
}

/* Scroll Area */
QScrollArea {
    border: none;
    background-color: transparent;
}

"""

# -----------------------------------------------------------------------------
# ApiKeyDialog - Themed OpenRouter API Key Request
# -----------------------------------------------------------------------------
class ApiKeyDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("AI Copilot Activation — Cehpoint Enterprise")
        self.setModal(True)
        self.resize(500, 320)
        self.setWindowFlags(self.windowFlags() & ~Qt.WindowContextHelpButtonHint)
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        # Header Title
        header = QLabel("COGNITIVE AI LINK ACTIVATION")
        header.setStyleSheet("font-size: 16px; font-weight: bold; color: #00F0FF; letter-spacing: 1px;")
        layout.addWidget(header)

        # Description
        desc = QLabel(
            "Establish a secure link to the Cehpoint AI Copilot using OpenRouter.<br><br>"
            "This empowers the scanner with advanced cognitive capabilities: dynamic vulnerability chaining, "
            "automated WAF evasion recommendations, intelligent recon guidance, and professional CVSS report summaries."
        )
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #b0b0b8; font-size: 12px; line-height: 1.4;")
        layout.addWidget(desc)

        # Key Input Form
        form_layout = QVBoxLayout()
        form_layout.setSpacing(6)
        
        lbl_key = QLabel("OPENROUTER API KEY")
        lbl_key.setStyleSheet("color: #ffffff; font-size: 11px; font-weight: bold; letter-spacing: 0.5px;")
        form_layout.addWidget(lbl_key)

        self.key_input = QLineEdit()
        self.key_input.setPlaceholderText("sk-or-v1-...")
        self.key_input.setEchoMode(QLineEdit.Password)
        self.key_input.setStyleSheet(
            "background-color: #1d1d26; border: 1px solid #2e2e3b; border-radius: 6px; padding: 10px; color: #ffffff;"
        )
        form_layout.addWidget(self.key_input)
        
        # Link to obtain key
        lbl_link = QLabel(
            "Don't have a key? Get a free API key at "
            "<a href='https://openrouter.ai/keys' style='color: #00F0FF; text-decoration: none;'><b>openrouter.ai/keys</b></a>"
        )
        lbl_link.setOpenExternalLinks(True)
        lbl_link.setStyleSheet("font-size: 11px; color: #8e8e9a;")
        form_layout.addWidget(lbl_link)

        layout.addLayout(form_layout)
        layout.addSpacing(10)

        # Action Buttons
        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(12)

        self.btn_activate = QPushButton("Activate AI Channel")
        self.btn_activate.setProperty("class", "btn-primary")
        self.btn_activate.setCursor(Qt.PointingHandCursor)
        self.btn_activate.clicked.connect(self.accept)
        
        self.btn_skip = QPushButton("Skip / Use Fallback")
        self.btn_skip.setProperty("class", "btn-secondary")
        self.btn_skip.setCursor(Qt.PointingHandCursor)
        self.btn_skip.clicked.connect(self.reject)

        btn_layout.addWidget(self.btn_skip)
        btn_layout.addWidget(self.btn_activate)
        layout.addLayout(btn_layout)

    def get_api_key(self):
        return self.key_input.text().strip()


# -----------------------------------------------------------------------------
# Background Scanner Thread Worker
# -----------------------------------------------------------------------------
class ScanWorker(QThread):
    # Signals to communicate scan progress to GUI
    log_signal = Signal(str)
    phase_signal = Signal(str, str) # phase name, status ('running', 'done', etc.)
    detail_signal = Signal(str)
    findings_count_signal = Signal(int)
    completion_signal = Signal(dict, dict) # results, stats
    error_signal = Signal(str)

    def __init__(self, target_url, profile, use_ai, output_dir, credentials=None):
        super().__init__()
        self.target_url = target_url
        self.profile = profile
        self.use_ai = use_ai
        self.output_dir = output_dir
        self.credentials = credentials or {}
        self.orchestrator = None
        self._is_running = True

        # Redirect stdout/stderr to collect in real-time
        self.log_queue = queue.Queue()
        self._old_stdout = sys.stdout
        self._old_stderr = sys.stderr
        sys.stdout = self
        sys.stderr = self

    def write(self, text):
        if text:
            # Safely queue log messages
            self.log_queue.put(text)

    def flush(self):
        pass

    def stop(self):
        self._is_running = False
        sys.stdout = self._old_stdout
        sys.stderr = self._old_stderr

    def run(self):
        try:
            self.log_signal.emit(f"[*] Starting new security scan session for: {self.target_url}\n")
            
            # Form login parameters
            cookie = self.credentials.get('cookie')
            auth_header = self.credentials.get('auth_header')
            username = self.credentials.get('username')
            password = self.credentials.get('password')
            rate_limit = float(self.credentials.get('rate_limit', 0.0))

            if username and password:
                self.log_signal.emit("[*] Attempting Form Authentication...\n")
                from scanner.form_authenticator import FormAuthenticator
                auth = FormAuthenticator(self.target_url, username, password)
                result = auth.authenticate()
                if result:
                    cookie = '; '.join(f'{k}={v}' for k, v in result.get('cookies', {}).items())
                    self.log_signal.emit("[+] Form login successful - session cookies acquired!\n")
                else:
                    self.log_signal.emit("[-] Form login failed - proceeding without auth.\n")

            # Profile settings mapping
            deep_scan = self.profile in ('full', 'deep')
            validate = self.profile in ('full', 'deep')
            headless = self.profile in ('full', 'deep')

            self.orchestrator = ScanOrchestrator(
                self.target_url,
                deep_scan=deep_scan,
                use_ai=self.use_ai,
                cookie=cookie,
                auth_header=auth_header,
                validate=validate,
                headless=headless,
                rate_limit=rate_limit
            )

            # Poll for stdout logs and forward to the GUI
            def log_poller():
                while self._is_running:
                    try:
                        msg = self.log_queue.get(timeout=0.1)
                        self.log_signal.emit(msg)
                    except queue.Empty:
                        continue

            poller_thread = threading.Thread(target=log_poller, daemon=True)
            poller_thread.start()

            # Define phase progress callback
            def progress_cb(name, status, *args):
                self.phase_signal.emit(name, status)
                if self.orchestrator:
                    self.detail_signal.emit(self.orchestrator.live_detail or "Scanning...")
                    self.findings_count_signal.emit(len(self.orchestrator.all_findings))

            # Trigger standard ScanOrchestrator flow
            start_time = time.time()
            results = self.orchestrator.run_all(progress_callback=progress_cb)
            
            elapsed = time.time() - start_time
            stats = {
                'elapsed': elapsed,
                'findings_count': len(self.orchestrator.all_findings)
            }

            self.stop()
            self.completion_signal.emit(results, stats)

        except Exception as e:
            self.stop()
            err_trace = traceback.format_exc()
            self.error_signal.emit(f"Fatal Scan Error: {str(e)}\n{err_trace}")


# -----------------------------------------------------------------------------
# Background SAST Scanner Worker
# -----------------------------------------------------------------------------
class SastWorker(QThread):
    log_signal = Signal(str)
    completion_signal = Signal(list, dict) # findings, stats
    error_signal = Signal(str)

    def __init__(self, source_path, output_dir):
        super().__init__()
        self.source_path = source_path
        self.output_dir = output_dir
        self.log_queue = queue.Queue()
        self._old_stdout = sys.stdout
        sys.stdout = self

    def write(self, text):
        if text:
            self.log_queue.put(text)

    def flush(self):
        pass

    def run(self):
        try:
            self.log_signal.emit(f"[*] Starting SAST code analysis on: {self.source_path}\n")
            
            # Start queue listener
            def log_poller():
                while True:
                    try:
                        msg = self.log_queue.get(timeout=0.1)
                        self.log_signal.emit(msg)
                    except queue.Empty:
                        if not self.isRunning():
                            break
                        continue

            poller = threading.Thread(target=log_poller, daemon=True)
            poller.start()

            scanner = SourceCodeScanner(self.source_path)
            start_t = time.time()
            findings = scanner.scan()
            elapsed = time.time() - start_t

            os.makedirs(self.output_dir, exist_ok=True)
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')
            json_path = os.path.join(self.output_dir, f'source_scan_{ts}.json')
            with open(json_path, 'w') as f:
                json.dump(findings, f, indent=2, default=str)

            sarif_path = os.path.join(self.output_dir, f'source_scan_{ts}.sarif')
            with open(sarif_path, 'w') as f:
                f.write(scanner.generate_sarif_output())

            stats = {
                'elapsed': elapsed,
                'files_scanned': scanner.files_scanned,
                'lines_scanned': scanner.lines_scanned,
                'json_path': json_path,
                'sarif_path': sarif_path
            }

            sys.stdout = self._old_stdout
            self.completion_signal.emit(findings, stats)

        except Exception as e:
            sys.stdout = self._old_stdout
            self.error_signal.emit(str(e))


# -----------------------------------------------------------------------------
# Main Application Window
# -----------------------------------------------------------------------------
class CehpointScannerApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{BRAND['company']} Enterprise Security Scanner - Desktop v{BRAND['version']}")
        self.resize(1280, 800)
        self.setStyleSheet(CYBER_QSS)

        # State trackers
        self.findings_pool = []
        self.scan_worker = None
        self.sast_worker = None

        # Build visual layers
        self.init_ui()

    def init_ui(self):
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        main_layout = QHBoxLayout(main_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # 1. SIDEBAR NAVIGATION
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(240)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(16, 24, 16, 24)
        sidebar_layout.setSpacing(8)

        # Logo / Brand
        brand_container = QVBoxLayout()
        brand_title = QLabel("CEHPOINT")
        brand_title.setObjectName("brandLabel")
        brand_subtitle = QLabel("SECURITY SCANNER")
        brand_subtitle.setStyleSheet("color: #8e8e9a; font-size: 10px; font-weight: bold; letter-spacing: 2px;")
        brand_container.addWidget(brand_title)
        brand_container.addWidget(brand_subtitle)
        brand_container.addSpacing(20)
        sidebar_layout.addLayout(brand_container)

        # Sidebar tabs buttons
        self.nav_buttons = []
        tab_names = [
            ("Dashboard", 0),
            ("Pre-flight Health", 1),
            ("Live Scan Progress", 2),
            ("Vulnerability Analyzer", 3),
            ("AI Security Chat", 4),
            ("Reports Explorer", 5)
        ]

        for text, index in tab_names:
            btn = QPushButton(text)
            btn.setCheckable(True)
            btn.setAutoExclusive(True)
            btn.setObjectName(f"nav_{index}")
            btn.setProperty("tab_index", index)
            btn.clicked.connect(self.navigation_clicked)
            btn.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
            btn.setFixedHeight(44)
            btn.setStyleSheet("""
                QPushButton {
                    text-align: left;
                    padding-left: 15px;
                }
            """)
            btn.setFlat(True)
            btn.setProperty("class", "sidebar-btn")
            sidebar_layout.addWidget(btn)
            self.nav_buttons.append(btn)

        # Select first nav tab by default
        self.nav_buttons[0].setChecked(True)

        sidebar_layout.addStretch()

        # Company details footer
        company_lbl = QLabel(f"v{BRAND['version']}\n© {BRAND['company']}")
        company_lbl.setStyleSheet("color: #4e4e5a; font-size: 10px;")
        sidebar_layout.addWidget(company_lbl)

        main_layout.addWidget(sidebar)

        # 2. STACKED CONTENT AREA
        self.content_stack = QStackedWidget()
        main_layout.addWidget(self.content_stack)

        # Add tabs contents
        self.create_dashboard_tab()
        self.create_health_tab()
        self.create_live_scan_tab()
        self.create_analyzer_tab()
        self.create_ai_chat_tab()
        self.create_reports_tab()

        # Check API key on first startup and run health pre-flight check in background
        QTimer.singleShot(100, self.check_api_key_and_start_preflight)

    def navigation_clicked(self):
        sender = self.sender()
        tab_idx = sender.property("tab_index")
        self.content_stack.setCurrentIndex(tab_idx)

    # -----------------------------------------------------------------------------
    # TAB 0: Dashboard (Setup)
    # -----------------------------------------------------------------------------
    def create_dashboard_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(20)

        # Title Block
        header = QVBoxLayout()
        title = QLabel("Security Audit Control Panel")
        title.setStyleSheet("font-size: 24px; font-weight: bold; color: #ffffff;")
        subtitle = QLabel("Configure scan profiles, parameters, and credentials to execute penetration tests.")
        subtitle.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        header.addWidget(title)
        header.addWidget(subtitle)
        layout.addLayout(header)

        # Target Configuration Card
        target_card = QFrame()
        target_card.setProperty("class", "card")
        target_card_layout = QVBoxLayout(target_card)
        
        lbl_target = QLabel("TARGET UNIVERSE")
        lbl_target.setProperty("class", "card-title")
        target_card_layout.addWidget(lbl_target)

        target_input_layout = QHBoxLayout()
        self.target_url_input = QLineEdit()
        self.target_url_input.setPlaceholderText("https://example.com  or  C:\\Projects\\MyApp (for SAST)")
        self.target_url_input.setFixedHeight(40)
        target_input_layout.addWidget(self.target_url_input)

        self.btn_select_sast_dir = QPushButton("Browse Folder")
        self.btn_select_sast_dir.setProperty("class", "btn-secondary")
        self.btn_select_sast_dir.setFixedHeight(40)
        self.btn_select_sast_dir.clicked.connect(self.browse_source_folder)
        target_input_layout.addWidget(self.btn_select_sast_dir)
        target_card_layout.addLayout(target_input_layout)
        layout.addWidget(target_card)

        # Configuration Options Card (Split columns)
        config_card = QFrame()
        config_card.setProperty("class", "card")
        config_layout = QHBoxLayout(config_card)
        config_layout.setSpacing(24)

        # Left Column: Profile Selector
        left_col = QVBoxLayout()
        lbl_profile = QLabel("SCAN PROFILE")
        lbl_profile.setProperty("class", "card-title")
        left_col.addWidget(lbl_profile)

        self.profile_combo = QComboBox()
        self.profile_combo.addItems([
            "Full Web Audit (Deep Recon + Vulnerability Fuzzing + Playwright Headless + AI Guidance)",
            "Quick Web Scan (Fast audit — no deep recon, no active validation)",
            "Source Code Audit (SAST: Static Application Security Testing for vulnerabilities & keys)",
            "Deep Audit (Combined deep web penetration test + vulnerability proof validation)"
        ])
        self.profile_combo.setFixedHeight(40)
        left_col.addWidget(self.profile_combo)

        # Auth Options & Rate limit
        left_col.addSpacing(15)
        lbl_adv = QLabel("ADVANCED AUDIT OPTIONS")
        lbl_adv.setStyleSheet("font-weight: bold; font-size: 11px; color: #8e8e9a;")
        left_col.addWidget(lbl_adv)

        self.cb_enable_ai = QCheckBox("Augment Scan with OpenRouter AI Analysis")
        self.cb_enable_ai.setChecked(True)
        left_col.addWidget(self.cb_enable_ai)

        self.cb_legal_agree = QCheckBox("I possess written, signed authorization to audit this target system.")
        self.cb_legal_agree.setChecked(True)
        left_col.addWidget(self.cb_legal_agree)

        left_col.addStretch()
        config_layout.addLayout(left_col, 3)

        # Right Column: Credentials Panel
        right_col = QVBoxLayout()
        lbl_creds = QLabel("AUTHENTICATED SCAN SETTINGS")
        lbl_creds.setProperty("class", "card-title")
        right_col.addWidget(lbl_creds)

        self.auth_user_input = QLineEdit()
        self.auth_user_input.setPlaceholderText("Form Authentication: Username / Email")
        right_col.addWidget(self.auth_user_input)

        self.auth_pass_input = QLineEdit()
        self.auth_pass_input.setPlaceholderText("Form Authentication: Password")
        self.auth_pass_input.setEchoMode(QLineEdit.Password)
        right_col.addWidget(self.auth_pass_input)

        self.auth_cookie_input = QLineEdit()
        self.auth_cookie_input.setPlaceholderText("Custom Cookie Header (e.g. PHPSESSID=abc123xyz)")
        right_col.addWidget(self.auth_cookie_input)

        self.rate_limit_input = QLineEdit()
        self.rate_limit_input.setPlaceholderText("Throttling rate limit (Seconds between requests, e.g. 0.25)")
        right_col.addWidget(self.rate_limit_input)

        config_layout.addLayout(right_col, 2)
        layout.addWidget(config_card)

        # Actions Card
        actions_layout = QHBoxLayout()
        self.btn_launch_scan = QPushButton("ENGAGE SECURITY SCAN")
        self.btn_launch_scan.setObjectName("btnLaunchScan")
        self.btn_launch_scan.setProperty("class", "btn-primary")
        self.btn_launch_scan.setFixedHeight(50)
        self.btn_launch_scan.clicked.connect(self.engage_scan_process)
        actions_layout.addWidget(self.btn_launch_scan)

        layout.addLayout(actions_layout)
        layout.addStretch()

        self.content_stack.addWidget(page)

    def browse_source_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Source Code Directory to Scan")
        if folder:
            self.target_url_input.setText(folder)
            self.profile_combo.setCurrentIndex(2) # Set profile selection to SAST automatically

    # -----------------------------------------------------------------------------
    # TAB 1: Pre-flight Health Check
    # -----------------------------------------------------------------------------
    def create_health_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(20)

        header = QVBoxLayout()
        title = QLabel("Pre-flight Diagnostics & Environment Verification")
        title.setStyleSheet("font-size: 24px; font-weight: bold; color: #ffffff;")
        subtitle = QLabel("Ensuring dependencies, Playwright engines, local internet connectivity, and AI models are fully ready.")
        subtitle.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        header.addWidget(title)
        header.addWidget(subtitle)
        layout.addLayout(header)

        # Health grid panel
        self.health_card = QFrame()
        self.health_card.setProperty("class", "card")
        health_layout = QVBoxLayout(self.health_card)
        health_layout.setSpacing(12)

        self.health_rows = {}
        subsystems = [
            ('python', 'Python Interpreter Environment'),
            ('imports', 'Critical Third-party Python Modules'),
            ('playwright', 'Playwright Headless Browser Engine'),
            ('ai', 'OpenRouter AI Model Connection (openrouter/auto:free)'),
            ('internet', 'External Network Access')
        ]

        for key, name in subsystems:
            row = QHBoxLayout()
            lbl_name = QLabel(f"<b>{name}</b>")
            lbl_name.setStyleSheet("font-size: 14px;")
            lbl_status = QLabel("Checking status...")
            lbl_status.setStyleSheet("color: #8e8e9a;")
            lbl_status.setAlignment(Qt.AlignRight)
            row.addWidget(lbl_name)
            row.addWidget(lbl_status)
            health_layout.addLayout(row)
            self.health_rows[key] = lbl_status

        layout.addWidget(self.health_card)

        # Action: Rerun pre-flight check
        btn_layout = QHBoxLayout()
        btn_refresh = QPushButton("Re-run Environment Check")
        btn_refresh.setProperty("class", "btn-secondary")
        btn_refresh.clicked.connect(self.run_quick_preflight)
        btn_layout.addWidget(btn_refresh)
        btn_layout.addStretch()
        layout.addLayout(btn_layout)

        layout.addStretch()
        self.content_stack.addWidget(page)

    def check_api_key_and_start_preflight(self):
        try:
            from dotenv import load_dotenv, set_key
            load_dotenv(override=True)
        except:
            pass

        # Create .env if missing so set_key doesn't fail
        if not os.path.exists('.env'):
            try:
                with open('.env', 'w') as f:
                    f.write('# Cehpoint Scanner Configuration\n')
                    f.write('OPENROUTER_API_KEY=\n')
            except Exception as e:
                print(f"Failed to create .env file: {e}")

        api_key = os.getenv('OPENROUTER_API_KEY', '')
        if not api_key or api_key == 'your_api_key_here':
            dialog = ApiKeyDialog(self)
            if dialog.exec() == QDialog.Accepted:
                new_key = dialog.get_api_key()
                if new_key:
                    try:
                        set_key('.env', 'OPENROUTER_API_KEY', new_key)
                    except Exception as e:
                        print(f"Failed to write to .env: {e}")
                    os.environ['OPENROUTER_API_KEY'] = new_key
                    try:
                        load_dotenv(override=True)
                    except:
                        pass

        self.run_quick_preflight()

    def run_quick_preflight(self):
        def worker():
            try:
                report = health_check(target_url=None)
                # Safely update GUI components inside main thread
                QTimer.singleShot(0, lambda: self.update_health_gui(report))
            except Exception as e:
                print(f"Error checking health: {e}")

        threading.Thread(target=worker, daemon=True).start()

    def update_health_gui(self, report):
        for key, status_label in self.health_rows.items():
            rep = report.get(key, {})
            ok = rep.get('ok', False)
            detail = rep.get('detail', 'Unknown status')
            if ok:
                status_label.setText(f"<span style='color: #39FF14;'>✔ SUCCESS</span> — {detail}")
            else:
                status_label.setText(f"<span style='color: #FF3131;'>✘ FAILURE</span> — {detail}")

    # -----------------------------------------------------------------------------
    # TAB 2: Live Scan Progress & Console logs
    # -----------------------------------------------------------------------------
    def create_live_scan_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(20)

        # Header Block
        header = QHBoxLayout()
        header_text = QVBoxLayout()
        self.live_title = QLabel("Security Audit In Progress...")
        self.live_title.setStyleSheet("font-size: 24px; font-weight: bold; color: #ffffff;")
        self.live_status_lbl = QLabel("Awaiting target engagement...")
        self.live_status_lbl.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        header_text.addWidget(self.live_title)
        header_text.addWidget(self.live_status_lbl)
        header.addLayout(header_text)

        # Live stats widget
        self.live_stats_box = QHBoxLayout()
        self.lbl_findings_stat = QLabel("Findings: 0")
        self.lbl_findings_stat.setStyleSheet("font-size: 18px; font-weight: bold; color: #00F0FF; padding: 10px; border: 1px solid #23232c; border-radius: 6px; background-color: #16161c;")
        self.lbl_timer_stat = QLabel("Time: 00:00")
        self.lbl_timer_stat.setStyleSheet("font-size: 18px; font-weight: bold; color: #ffffff; padding: 10px; border: 1px solid #23232c; border-radius: 6px; background-color: #16161c;")
        self.live_stats_box.addWidget(self.lbl_findings_stat)
        self.live_stats_box.addWidget(self.lbl_timer_stat)
        header.addLayout(self.live_stats_box)
        layout.addLayout(header)

        # Top level progress bar
        self.overall_progress_bar = QProgressBar()
        self.overall_progress_bar.setFixedHeight(24)
        self.overall_progress_bar.setValue(0)
        layout.addWidget(self.overall_progress_bar)

        # Main splitter for Phase List vs Raw Console Output
        splitter = QSplitter(Qt.Horizontal)
        splitter.setStyleSheet("QSplitter::handle { background-color: #23232c; width: 2px; }")

        # Left Container: Phase-by-Phase status checklist
        phase_panel = QFrame()
        phase_panel.setProperty("class", "card")
        phase_layout = QVBoxLayout(phase_panel)
        phase_layout.setSpacing(10)
        
        lbl_p_title = QLabel("AUDIT SCAN PHASES")
        lbl_p_title.setProperty("class", "card-title")
        phase_layout.addWidget(lbl_p_title)

        self.phase_items = {}
        phases = [
            ('reconnaissance', 'Reconnaissance & OSINT'),
            ('advanced_recon', 'Advanced Reconnaissance'),
            ('crawling', 'Crawling & Asset Discovery'),
            ('fuzzing', 'Fuzzing & Parameter Discovery'),
            ('network_scan', 'Network/Infrastructure Audit'),
            ('web_scan', 'Web Vulnerability Assessment'),
            ('owasp_scan', 'OWASP Security Checks'),
            ('api_scan', 'API Testing Suite'),
            ('auth_scan', 'Authentication Validation'),
            ('injection', 'Active Injection Audits'),
            ('ai_analysis', 'AI Remediation Guidance')
        ]

        for key, name in phases:
            row = QHBoxLayout()
            lbl_name = QLabel(name)
            lbl_name.setStyleSheet("font-size: 12px;")
            lbl_icon = QLabel("[WAIT]")
            lbl_icon.setStyleSheet("color: #4e4e5a; font-weight: bold;")
            lbl_icon.setAlignment(Qt.AlignRight)
            row.addWidget(lbl_name)
            row.addWidget(lbl_icon)
            phase_layout.addLayout(row)
            self.phase_items[key] = lbl_icon

        phase_layout.addStretch()
        splitter.addWidget(phase_panel)

        # Right Container: Real-time Terminal Log viewport
        log_panel = QFrame()
        log_panel.setProperty("class", "card")
        log_layout = QVBoxLayout(log_panel)

        lbl_log_title = QLabel("REAL-TIME AUDIT LOGS")
        lbl_log_title.setProperty("class", "card-title")
        log_layout.addWidget(lbl_log_title)

        self.log_text_edit = QTextEdit()
        self.log_text_edit.setReadOnly(True)
        self.log_text_edit.setStyleSheet("background-color: #0c0c0e; border: 1px solid #1f1f26; border-radius: 4px; font-size: 12px; line-height: 1.4;")
        log_layout.addWidget(self.log_text_edit)
        
        splitter.addWidget(log_panel)
        
        # Set column split sizes
        splitter.setSizes([320, 680])
        layout.addWidget(splitter)

        self.content_stack.addWidget(page)

    # -----------------------------------------------------------------------------
    # TAB 3: Vulnerability Analyzer & Interactive Slide out Detail Drawer
    # -----------------------------------------------------------------------------
    def create_analyzer_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(20)

        header = QVBoxLayout()
        title = QLabel("Autonomous Vulnerability Analyzer")
        title.setStyleSheet("font-size: 24px; font-weight: bold; color: #ffffff;")
        subtitle = QLabel("Browse vulnerabilities, active proof validations, compliance mappings, and AI payloads.")
        subtitle.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        header.addWidget(title)
        header.addWidget(subtitle)
        layout.addLayout(header)

        # Main splitter layout for the dynamic sidebar
        splitter = QSplitter(Qt.Horizontal)
        splitter.setStyleSheet("QSplitter::handle { background-color: #23232c; width: 2px; }")

        # Left Column: Vulnerability list table
        table_container = QWidget()
        table_layout = QVBoxLayout(table_container)
        table_layout.setContentsMargins(0, 0, 0, 0)

        self.findings_table = QTableWidget(0, 4)
        self.findings_table.setHorizontalHeaderLabels(["Severity", "Vulnerability Class", "Target URL", "Status"])
        self.findings_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.findings_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.findings_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.findings_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.findings_table.setSelectionMode(QTableWidget.SingleSelection)
        self.findings_table.itemSelectionChanged.connect(self.finding_selection_changed)
        table_layout.addWidget(self.findings_table)

        splitter.addWidget(table_container)

        # Right Column: Analytical slide-out detail pane (Scroll Area)
        detail_scroll = QScrollArea()
        detail_scroll.setWidgetResizable(True)
        detail_scroll.setStyleSheet("background-color: #16161c; border: 1px solid #23232c; border-radius: 8px;")
        
        detail_widget = QWidget()
        self.detail_layout = QVBoxLayout(detail_widget)
        self.detail_layout.setContentsMargins(20, 20, 20, 20)
        self.detail_layout.setSpacing(16)

        # Placeholder label
        self.placeholder_lbl = QLabel("Select a vulnerability row from the left table to view complete proof analysis, compliance details, and remediation steps.")
        self.placeholder_lbl.setStyleSheet("color: #8e8e9a; font-size: 13px; font-style: italic;")
        self.placeholder_lbl.setAlignment(Qt.AlignCenter)
        self.placeholder_lbl.setWordWrap(True)
        self.detail_layout.addWidget(self.placeholder_lbl)

        # Vulnerability detail elements (hidden by default)
        self.detail_sev_badge = QLabel()
        self.detail_sev_badge.setStyleSheet("font-size: 12px; font-weight: bold; border-radius: 4px; padding: 4px 8px; text-transform: uppercase;")
        self.detail_sev_badge.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        self.detail_sev_badge.setVisible(False)
        self.detail_layout.addWidget(self.detail_sev_badge)

        self.detail_title = QLabel()
        self.detail_title.setStyleSheet("font-size: 20px; font-weight: bold; color: #ffffff;")
        self.detail_title.setWordWrap(True)
        self.detail_title.setVisible(False)
        self.detail_layout.addWidget(self.detail_title)

        self.detail_desc = QLabel()
        self.detail_desc.setStyleSheet("color: #e2e2e7; line-height: 1.4;")
        self.detail_desc.setWordWrap(True)
        self.detail_desc.setVisible(False)
        self.detail_layout.addWidget(self.detail_desc)

        # Proof elements
        self.lbl_proof_title = QLabel("VALIDATED EVIDENCE")
        self.lbl_proof_title.setStyleSheet("font-weight: bold; font-size: 11px; color: #00F0FF;")
        self.lbl_proof_title.setVisible(False)
        self.detail_layout.addWidget(self.lbl_proof_title)

        self.detail_proof_box = QTextEdit()
        self.detail_proof_box.setReadOnly(True)
        self.detail_proof_box.setStyleSheet("background-color: #0c0c0e; border: 1px solid #1f1f26; border-radius: 4px; font-size: 12px;")
        self.detail_proof_box.setFixedHeight(120)
        self.detail_proof_box.setVisible(False)
        self.detail_layout.addWidget(self.detail_proof_box)

        # AI Attack payloads
        self.lbl_payload_title = QLabel("AI ATTACK PAYLOADS")
        self.lbl_payload_title.setStyleSheet("font-weight: bold; font-size: 11px; color: #39FF14;")
        self.lbl_payload_title.setVisible(False)
        self.detail_layout.addWidget(self.lbl_payload_title)

        self.detail_payloads = QTextEdit()
        self.detail_payloads.setReadOnly(True)
        self.detail_payloads.setStyleSheet("background-color: #0c0c0e; border: 1px solid #1f1f26; border-radius: 4px; font-size: 12px;")
        self.detail_payloads.setFixedHeight(100)
        self.detail_payloads.setVisible(False)
        self.detail_layout.addWidget(self.detail_payloads)

        # Remediation
        self.lbl_remediation_title = QLabel("REMEDIATION RECOMMENDATIONS")
        self.lbl_remediation_title.setStyleSheet("font-weight: bold; font-size: 11px; color: #FF9900;")
        self.lbl_remediation_title.setVisible(False)
        self.detail_layout.addWidget(self.lbl_remediation_title)

        self.detail_remediation = QLabel()
        self.detail_remediation.setStyleSheet("color: #e2e2e7; line-height: 1.4;")
        self.detail_remediation.setWordWrap(True)
        self.detail_remediation.setVisible(False)
        self.detail_layout.addWidget(self.detail_remediation)

        # Compliance mappings
        self.lbl_compliance_title = QLabel("REGULATORY COMPLIANCE AFFECTED")
        self.lbl_compliance_title.setStyleSheet("font-weight: bold; font-size: 11px; color: #8e8e9a;")
        self.lbl_compliance_title.setVisible(False)
        self.detail_layout.addWidget(self.lbl_compliance_title)

        self.detail_compliance = QLabel()
        self.detail_compliance.setStyleSheet("color: #8e8e9a; line-height: 1.4; font-size: 12px;")
        self.detail_compliance.setWordWrap(True)
        self.detail_compliance.setVisible(False)
        self.detail_layout.addWidget(self.detail_compliance)

        self.detail_layout.addStretch()
        
        detail_scroll.setWidget(detail_widget)
        splitter.addWidget(detail_scroll)

        splitter.setSizes([600, 400])
        layout.addWidget(splitter)

        self.content_stack.addWidget(page)

    def finding_selection_changed(self):
        selected_rows = self.findings_table.selectionModel().selectedRows()
        if not selected_rows:
            self.show_analyzer_placeholder(True)
            return

        row_idx = selected_rows[0].row()
        finding = self.findings_pool[row_idx]
        self.render_finding_details(finding)

    def show_analyzer_placeholder(self, show):
        self.placeholder_lbl.setVisible(show)
        self.detail_sev_badge.setVisible(not show)
        self.detail_title.setVisible(not show)
        self.detail_desc.setVisible(not show)
        self.lbl_proof_title.setVisible(not show)
        self.detail_proof_box.setVisible(not show)
        self.lbl_payload_title.setVisible(not show)
        self.detail_payloads.setVisible(not show)
        self.lbl_remediation_title.setVisible(not show)
        self.detail_remediation.setVisible(not show)
        self.lbl_compliance_title.setVisible(not show)
        self.detail_compliance.setVisible(not show)

    def render_finding_details(self, finding):
        self.show_analyzer_placeholder(False)

        sev = finding.get('severity', 'Info')
        title = finding.get('type', 'Unknown Finding')
        desc = finding.get('description', 'No description provided.')
        evidence = finding.get('evidence', '') or finding.get('verification', {}).get('detail', 'No explicit validation evidence stored.')
        remediation = finding.get('remediation', '')
        compliance = finding.get('compliance_mapping', {})

        # Dynamic Styles based on Severity
        sev_colors = {
            'Critical': ('#FF3131', 'black'),
            'High': ('#FF9900', 'black'),
            'Medium': ('#E2C044', 'black'),
            'Low': ('#39FF14', 'black'),
            'Info': ('#2b2b36', 'white')
        }
        
        bg_col, text_col = sev_colors.get(sev, ('#2b2b36', 'white'))
        self.detail_sev_badge.setStyleSheet(f"background-color: {bg_col}; color: {text_col}; font-weight: bold; border-radius: 4px; padding: 4px 8px; text-transform: uppercase;")
        self.detail_sev_badge.setText(sev)

        self.detail_title.setText(title)
        self.detail_desc.setText(desc)
        self.detail_proof_box.setText(str(evidence))
        
        # Load AI payloads if available
        ai = SuperpowerAI()
        param = finding.get('param', '')
        url = finding.get('url', '')
        payload_suggestions = ai.generate_exploit_payload(finding.get('type_key', ''), url, param)
        self.detail_payloads.setText("\n".join(payload_suggestions))

        self.detail_remediation.setText(remediation if remediation else "Enforce robust output encoding, patch server parameters, and implement robust web validation filters.")

        # Parse compliance Map
        if compliance:
            comp_txt = ""
            for standard, clause in compliance.items():
                comp_txt += f"<b>{standard}</b>: Clause {clause}<br>"
            self.detail_compliance.setText(comp_txt)
        else:
            self.detail_compliance.setText("Standard security hardening guidelines apply.")

    # -----------------------------------------------------------------------------
    # TAB 4: AI chat assistant
    # -----------------------------------------------------------------------------
    def create_ai_chat_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(20)

        header = QVBoxLayout()
        title = QLabel("AI Security Assistant")
        title.setStyleSheet("font-size: 24px; font-weight: bold; color: #ffffff;")
        subtitle = QLabel("Consult the Cehpoint AI Engine (openrouter/auto:free) dynamically about audit findings and mitigation policies.")
        subtitle.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        header.addWidget(title)
        header.addWidget(subtitle)
        layout.addLayout(header)

        # Chat display area
        self.chat_display = QTextEdit()
        self.chat_display.setReadOnly(True)
        self.chat_display.setStyleSheet("background-color: #121216; border: 1px solid #23232c; border-radius: 8px; color: #e2e2e7; padding: 15px; font-size: 13px; line-height: 1.5;")
        layout.addWidget(self.chat_display)

        # Initial assistant greeting
        self.chat_display.append("<span style='color: #00F0FF;'><b>[AI Pentester]</b></span> Welcome! I am your autonomous pentest adviser, running exclusively on openrouter/auto:free model. Ask me anything about custom payloads, OWASP compliance, code fixes, or finding triage.")

        # Chat Input Row
        input_row = QHBoxLayout()
        self.chat_input = QLineEdit()
        self.chat_input.setPlaceholderText("Ask a question about mitigating vulnerabilities...")
        self.chat_input.setFixedHeight(40)
        self.chat_input.returnPressed.connect(self.send_chat_message)
        input_row.addWidget(self.chat_input)

        self.btn_send_chat = QPushButton("Consult AI")
        self.btn_send_chat.setProperty("class", "btn-primary")
        self.btn_send_chat.setFixedHeight(40)
        self.btn_send_chat.clicked.connect(self.send_chat_message)
        input_row.addWidget(self.btn_send_chat)

        layout.addLayout(input_row)

        self.content_stack.addWidget(page)

    def send_chat_message(self):
        msg = self.chat_input.text().strip()
        if not msg:
            return

        self.chat_input.clear()
        self.chat_display.append(f"<br><span style='color: #ffffff;'><b>[User]</b></span> {msg}")
        
        # Consult OpenRouter in a background thread to prevent UI freezing
        def consult_worker():
            try:
                ai = SuperpowerAI()
                if not ai.is_available():
                    response = "The OpenRouter API Key is not configured or offline. Please set the OPENROUTER_API_KEY value in your .env file to enable this AI consulting channel."
                else:
                    prompt = f"You are a Senior Penetration Tester advising a developer. Keep your response highly technical, detailed, and actionable. Developer asked:\n{msg}"
                    response = ai.chat_query(prompt)
                
                # Append response on main thread
                QTimer.singleShot(0, lambda: self.chat_display.append(f"<br><span style='color: #39FF14;'><b>[AI Pentester]</b></span> {response}"))
            except Exception as e:
                QTimer.singleShot(0, lambda: self.chat_display.append(f"<br><span style='color: #FF3131;'><b>[Error]</b></span> Failed to query AI: {str(e)}"))

        threading.Thread(target=consult_worker, daemon=True).start()

    # -----------------------------------------------------------------------------
    # TAB 5: Reports Explorer
    # -----------------------------------------------------------------------------
    def create_reports_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(20)

        header = QVBoxLayout()
        title = QLabel("Generated Audits & Reports Explorer")
        title.setStyleSheet("font-size: 24px; font-weight: bold; color: #ffffff;")
        subtitle = QLabel("Browse, open, or manage audit files located inside your local reports/ folder.")
        subtitle.setStyleSheet("color: #8e8e9a; font-size: 13px;")
        header.addWidget(title)
        header.addWidget(subtitle)
        layout.addLayout(header)

        # Reports list
        self.reports_list = QListWidget()
        self.reports_list.setStyleSheet("""
            QListWidget {
                background-color: #121216;
                border: 1px solid #23232c;
                border-radius: 8px;
                padding: 10px;
                color: #e2e2e7;
            }
            QListWidget::item {
                padding: 10px;
                border-bottom: 1px solid #1f1f26;
            }
            QListWidget::item:hover {
                background-color: #1c1c24;
            }
        """)
        layout.addWidget(self.reports_list)

        # Buttons row
        btn_layout = QHBoxLayout()
        self.btn_open_report = QPushButton("Open Selected Report File")
        self.btn_open_report.setProperty("class", "btn-primary")
        self.btn_open_report.setFixedHeight(40)
        self.btn_open_report.clicked.connect(self.open_selected_report)
        btn_layout.addWidget(self.btn_open_report)

        btn_refresh = QPushButton("Refresh List")
        btn_refresh.setProperty("class", "btn-secondary")
        btn_refresh.setFixedHeight(40)
        btn_refresh.clicked.connect(self.refresh_reports_folder)
        btn_layout.addWidget(btn_refresh)

        btn_layout.addStretch()
        layout.addLayout(btn_layout)

        # Initial refresh
        self.refresh_reports_folder()

        self.content_stack.addWidget(page)

    def refresh_reports_folder(self):
        self.reports_list.clear()
        rep_dir = os.path.join(os.getcwd(), 'reports')
        if not os.path.exists(rep_dir):
            os.makedirs(rep_dir, exist_ok=True)
            return

        files = [f for f in os.listdir(rep_dir) if f.endswith(('.html', '.json', '.sarif', '.pdf'))]
        # Sort files by newest
        files.sort(key=lambda x: os.path.getmtime(os.path.join(rep_dir, x)), reverse=True)

        for f in files:
            item = QListWidgetItem(f)
            self.reports_list.addItem(item)

    def open_selected_report(self):
        selected_items = self.reports_list.selectedItems()
        if not selected_items:
            return

        fname = selected_items[0].text()
        fpath = os.path.join(os.getcwd(), 'reports', fname)
        if os.path.exists(fpath):
            os.startfile(fpath) # Open standard viewer based on OS

    # -----------------------------------------------------------------------------
    # Dynamic Scan Engine Activation & Workers
    # -----------------------------------------------------------------------------
    def engage_scan_process(self):
        target = self.target_url_input.text().strip()
        if not target:
            self.log_text_edit.append("[X] Error: You must supply a valid target URL or directory folder path first.\n")
            return

        # Check authorization checkbox
        if not self.cb_legal_agree.isChecked():
            self.log_text_edit.append("[X] Legal block: You must verify that you possess signed written authorization prior to engaging active security scanning.\n")
            return

        # Reset components prior to launch
        self.overall_progress_bar.setValue(0)
        self.log_text_edit.clear()
        self.findings_table.setRowCount(0)
        self.findings_pool.clear()
        self.show_analyzer_placeholder(True)

        # Map current profiles index
        profile_idx = self.profile_combo.currentIndex()
        use_ai = self.cb_enable_ai.isChecked()
        out_dir = os.path.join(os.getcwd(), 'reports')

        # Gather advanced credentials
        creds = {
            'username': self.auth_user_input.text().strip(),
            'password': self.auth_pass_input.text().strip(),
            'cookie': self.auth_cookie_input.text().strip(),
            'rate_limit': self.rate_limit_input.text().strip()
        }

        # Clear progress icons
        for icon in self.phase_items.values():
            icon.setText("[WAIT]")
            icon.setStyleSheet("color: #4e4e5a; font-weight: bold;")

        # Navigate immediate to live tracker panel
        self.content_stack.setCurrentIndex(2)
        self.nav_buttons[2].setChecked(True)

        # Engage either SAST (profile index 2) or live orchestrator web audit
        if profile_idx == 2 or (not target.startswith(('http://', 'https://')) and os.path.isdir(target)):
            self.live_title.setText("SAST Audit Executing...")
            self.live_status_lbl.setText(f"Analyzing local codebase: {target}")
            
            self.sast_worker = SastWorker(target, out_dir)
            self.sast_worker.log_signal.connect(self.append_live_log)
            self.sast_worker.completion_signal.connect(self.sast_scan_complete)
            self.sast_worker.error_signal.connect(self.scan_failed)
            self.sast_worker.start()
        else:
            self.live_title.setText("Web Penetration Test Executing...")
            self.live_status_lbl.setText(f"Auditing target: {target}")
            
            profile_keys = ['full', 'quick', 'sast', 'deep']
            profile_key = profile_keys[profile_idx] if profile_idx < len(profile_keys) else 'full'

            self.scan_worker = ScanWorker(target, profile_key, use_ai, out_dir, creds)
            self.scan_worker.log_signal.connect(self.append_live_log)
            self.scan_worker.phase_signal.connect(self.update_scan_phase)
            self.scan_worker.detail_signal.connect(self.update_scan_detail)
            self.scan_worker.findings_count_signal.connect(self.update_findings_count)
            self.scan_worker.completion_signal.connect(self.web_scan_complete)
            self.scan_worker.error_signal.connect(self.scan_failed)
            
            self.scan_start_t = time.time()
            self.overall_progress_bar.setValue(10)
            self.scan_worker.start()

            # Launch duration timer
            self.timer = QTimer(self)
            self.timer.timeout.connect(self.update_scan_timer)
            self.timer.start(1000)

    @Slot(str)
    def append_live_log(self, text):
        self.log_text_edit.insertPlainText(text)
        self.log_text_edit.ensureCursorVisible()

    @Slot(str, str)
    def update_scan_phase(self, phase, status):
        lbl = self.phase_items.get(phase)
        if lbl:
            if status == 'running':
                lbl.setText("• RUNNING")
                lbl.setStyleSheet("color: #00F0FF; font-weight: bold;")
            elif status == 'done':
                lbl.setText("✔ DONE")
                lbl.setStyleSheet("color: #39FF14; font-weight: bold;")
            elif status == 'error':
                lbl.setText("✘ ERROR")
                lbl.setStyleSheet("color: #FF3131; font-weight: bold;")

        # Update dynamic progress indicator value
        done_count = sum(1 for label in self.phase_items.values() if label.text() == "✔ DONE")
        total_phases = len(self.phase_items)
        progress = int((done_count / total_phases) * 100)
        self.overall_progress_bar.setValue(max(progress, 15))

    @Slot(str)
    def update_scan_detail(self, text):
        self.live_status_lbl.setText(text)

    @Slot(int)
    def update_findings_count(self, count):
        self.lbl_findings_stat.setText(f"Findings: {count}")

    def update_scan_timer(self):
        elapsed = time.time() - self.scan_start_t
        mins = int(elapsed // 60)
        secs = int(elapsed % 60)
        self.lbl_timer_stat.setText(f"Time: {mins:02d}:{secs:02d}")

    # Complete callbacks
    def web_scan_complete(self, results, stats):
        if hasattr(self, 'timer'):
            self.timer.stop()

        self.overall_progress_bar.setValue(100)
        self.live_title.setText("Web Penetration Test Completed ✔")
        self.live_status_lbl.setText("Generating reports and parsing findings pool...")

        findings = results.get('findings', [])
        self.findings_pool = findings
        self.lbl_findings_stat.setText(f"Findings: {len(findings)}")

        # Populate vulnerability table
        self.populate_findings_table(findings)

        # Trigger PDF/HTML report generators asynchronously
        out_dir = os.path.join(os.getcwd(), 'reports')
        generate_reports(results, out_dir, pdf=False)
        self.refresh_reports_folder()

        self.log_text_edit.append(f"\n[+] Scan Audit session completed successfully in {stats.get('elapsed', 0):.1f}s!\n")
        
        # Auto navigate to findings analyzer tab
        self.content_stack.setCurrentIndex(3)
        self.nav_buttons[3].setChecked(True)

    def sast_scan_complete(self, findings, stats):
        self.overall_progress_bar.setValue(100)
        self.live_title.setText("SAST Code Scan Completed ✔")
        self.live_status_lbl.setText(f"Scan complete. Codebase metrics: {stats['files_scanned']} files, {stats['lines_scanned']} lines of code.")

        self.findings_pool = findings
        self.lbl_findings_stat.setText(f"Findings: {len(findings)}")

        self.populate_findings_table(findings)
        self.refresh_reports_folder()

        self.log_text_edit.append(f"\n[+] Static analysis complete. Saved findings to:\n -> {stats['json_path']}\n -> {stats['sarif_path']}\n")
        
        # Navigate to findings analyzer
        self.content_stack.setCurrentIndex(3)
        self.nav_buttons[3].setChecked(True)

    def scan_failed(self, error_msg):
        if hasattr(self, 'timer'):
            self.timer.stop()
        self.overall_progress_bar.setValue(0)
        self.live_title.setText("Audit Terminated ✘")
        self.live_status_lbl.setText("Fatal scanning exception encountered.")
        self.log_text_edit.append(f"\n[X] Scan Thread Terminated with error:\n{error_msg}\n")

    def populate_findings_table(self, findings):
        self.findings_table.setRowCount(0)
        for f in findings:
            row = self.findings_table.rowCount()
            self.findings_table.insertRow(row)

            # Severity item
            sev = f.get('severity', 'Info')
            sev_item = QTableWidgetItem(sev)
            sev_colors = {
                'Critical': QColor("#FF3131"),
                'High': QColor("#FF9900"),
                'Medium': QColor("#E2C044"),
                'Low': QColor("#39FF14"),
                'Info': QColor("#8e8e9a")
            }
            sev_item.setForeground(QBrush(sev_colors.get(sev, QColor("white"))))
            sev_item.setTextAlignment(Qt.AlignCenter)
            self.findings_table.setItem(row, 0, sev_item)

            # Class item
            class_item = QTableWidgetItem(f.get('type', 'N/A'))
            self.findings_table.setItem(row, 1, class_item)

            # Target URL item
            url_item = QTableWidgetItem(f.get('url', 'N/A'))
            self.findings_table.setItem(row, 2, url_item)

            # Status item
            verified = f.get('verified', False)
            status_txt = "✔ Verified" if verified else "• Unverified"
            status_item = QTableWidgetItem(status_txt)
            status_item.setForeground(QBrush(QColor("#39FF14" if verified else "#8e8e9a")))
            status_item.setTextAlignment(Qt.AlignCenter)
            self.findings_table.setItem(row, 3, status_item)


# -----------------------------------------------------------------------------
# Main Execution Trigger
# -----------------------------------------------------------------------------
if __name__ == '__main__':
    # Fix standard character encoding inside Windows Command Shell (if console exists)
    import io
    if sys.stdout is not None and hasattr(sys.stdout, 'buffer'):
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    if sys.stderr is not None and hasattr(sys.stderr, 'buffer'):
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

    # Initialize PySide6
    app = QApplication(sys.argv)
    
    # Establish high-end cybersecurity dark layout styles
    app.setStyleSheet(CYBER_QSS)

    window = CehpointScannerApp()
    window.show()

    sys.exit(app.exec())
