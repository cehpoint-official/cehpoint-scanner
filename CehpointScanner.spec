# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec for the Cehpoint Enterprise Security Scanner desktop GUI.

Build:
    python -m PyInstaller --noconfirm CehpointScanner.spec

The scanner orchestrator loads dozens of submodules via plain `import`, and the
reporter / AI engine pull in extra runtime deps that PyInstaller's static
analysis sometimes misses. Everything imported at scan-time is listed in
`hidden_imports` so the EXE doesn't blow up on first launch.
"""

import os
from PyInstaller.utils.hooks import collect_submodules, collect_data_files

# ---------------------------------------------------------------------------
# Hidden imports — anything imported by name at runtime that PyInstaller
# cannot infer from a top-level `import x` in gui.py.
# ---------------------------------------------------------------------------
hidden_imports = [
    # Qt
    'PySide6', 'PySide6.QtCore', 'PySide6.QtGui', 'PySide6.QtWidgets',
    # Config / env
    'dotenv', 'dotenv.main',
    # Network stack
    'requests', 'urllib3', 'charset_normalizer', 'idna', 'certifi',
    # Parsers
    'bs4', 'lxml', 'lxml.etree', 'lxml._elementpath',
    # Crypto / TLS
    'cryptography', 'cryptography.hazmat.backends.openssl',
    'cryptography.hazmat.primitives.serialization',
    # CLI rendering
    'rich', 'rich.console', 'rich.table', 'rich.panel',
    'rich.progress', 'rich.box',
    # DNS / WHOIS / utilities
    'dns', 'dns.resolver', 'whois',
    # Browser automation (loaded by environment.health_check and stored_xss_scanner)
    'playwright', 'playwright.sync_api', 'playwright.async_api',
    'playwright._impl._driver',
    # JWT
    'jwt', 'PyJWT',
    # SAST
    'yaml',
    # Numeric / report visuals
    'json', 'csv', 'sqlite3',
]

# Pull every Cehpoint package fully so dynamically-imported scanner modules
# (the orchestrator does `from scanner.<x>_scanner import ...`) are bundled.
hidden_imports += collect_submodules('cli')
hidden_imports += collect_submodules('core')
hidden_imports += collect_submodules('scanner')
hidden_imports += collect_submodules('reporter')
hidden_imports += collect_submodules('utils')

# ---------------------------------------------------------------------------
# Data files
# ---------------------------------------------------------------------------
datas = []
# certifi CA bundle (requests needs it at runtime when frozen)
try:
    datas += collect_data_files('certifi')
except Exception:
    pass

# Playwright bundles a Node driver + package/cli.js that the install button
# shells out to. PyInstaller's default hook copies the .py files but not the
# embedded node.exe + driver scripts, so we pull the entire driver tree in
# explicitly.
try:
    datas += collect_data_files('playwright', include_py_files=False)
except Exception:
    pass

# Embed the HTML documentation so a Help action can show it offline.
if os.path.isdir('docs'):
    datas.append(('docs', 'docs'))

# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------
a = Analysis(
    ['gui.py'],
    pathex=[os.path.abspath('.')],
    binaries=[],
    datas=datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # The GUI never needs Tk; keeping it out shrinks the bundle ~10 MB
        'tkinter', 'tcl', 'tk',
        # Test machinery
        'pytest', '_pytest', 'unittest',
        # ML mega-deps that some optional libs pull conditionally
        'torch', 'tensorflow', 'numpy.distutils',
    ],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

# ---------------------------------------------------------------------------
# One-file Windows EXE
# ---------------------------------------------------------------------------
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='CehpointScanner',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,                    # UPX-packed Qt DLLs sometimes crash on launch
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,                # GUI app — no console window
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)
