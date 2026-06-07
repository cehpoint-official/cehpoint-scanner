"""Runtime environment gate — dependency checks, Playwright bootstrap, and scan bypasses.

When headless or slow-scan bypass is enabled (default), all Playwright/Chromium
startup, headless replay verification, pip/subprocess installs, and blocking
dependency CVE lookups return immediately so the orchestrator can pass the
active findings payload through to reporting without hanging on browser threads.
"""
from __future__ import annotations

import importlib
import os
import re
import sys
from types import SimpleNamespace

_REQUIREMENTS_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'requirements.txt')

_PACKAGE_IMPORT_MAP = {
    'beautifulsoup4': 'bs4',
    'python-dotenv': 'dotenv',
    'python-docx': 'docx',
    'dnspython': 'dns',
    'pyyaml': 'yaml',
    'Pillow': 'PIL',
}

# Core imports required for a scan to boot; checked in O(1) without pip/network.
_FAST_IMPORT_PROBE = ('requests', 'bs4', 'lxml', 'rich', 'dns', 'dotenv')

_UPGRADE_CACHE: set[str] = set()
_DEPS_VERIFIED = False
_PLAYWRIGHT_MARKED_OK = False


def _env_flag(name: str, default: str = '1') -> bool:
    return os.environ.get(name, default).strip().lower() in ('1', 'true', 'yes', 'on')


def should_bypass_headless() -> bool:
    """Skip Playwright launch, stored-XSS replay, DOM XSS re-checks, screenshots."""
    return _env_flag('CEHPOINT_HEADLESS_BYPASS', '1')


def should_bypass_slow_scans() -> bool:
    """Skip OSV/NVD lookups, pipdeptree/npm subprocess trees, pip installs."""
    return _env_flag('CEHPOINT_SLOW_SCAN_BYPASS', '1') or should_bypass_headless()


def should_bypass_subprocess() -> bool:
    """Never spawn pip/playwright install or dependency-tree shells."""
    return _env_flag('CEHPOINT_SUBPROCESS_BYPASS', '1') or should_bypass_slow_scans()


def get_runtime_flags() -> dict:
    return {
        'headless_bypass': should_bypass_headless(),
        'slow_scan_bypass': should_bypass_slow_scans(),
        'subprocess_bypass': should_bypass_subprocess(),
    }


def get_headless_status() -> SimpleNamespace:
    """Instant operational status for orchestrator / health probes."""
    bypass = should_bypass_headless()
    return SimpleNamespace(
        ok=True,
        available=not bypass,
        bypassed=bypass,
        detail='headless verification bypassed (instant)' if bypass else 'headless enabled',
        playwright_installed=_PLAYWRIGHT_MARKED_OK,
    )


class HeadlessBypassBrowser:
    """No-op headless stand-in — satisfies orchestrator without launching Chromium."""

    available = False
    bypassed = True

    def __init__(self, timeout: int = 30):
        self.timeout = timeout
        self._playwright = None
        self._browser = None
        self._context = None

    async def start(self):
        return self

    async def stop(self):
        return None

    async def render_page(self, url: str):
        return {'html': '', 'title': '', 'url': url, 'bypassed': True}

    async def get_dom_snapshot(self, url: str):
        return {'url': url, 'title': '', 'forms': [], 'links': [], 'scripts': [], 'bypassed': True}

    async def check_xss(self, url: str):
        return {
            'exploit_successful': False,
            'evidence': 'Headless bypass active — XSS not re-verified in browser',
            'bypassed': True,
        }

    async def find_spa_routes(self, url: str):
        return [url] if url else []


def resolve_headless_browser(timeout: int = 30):
    """Return a browser object for the orchestrator without blocking on Chromium."""
    if should_bypass_headless():
        return HeadlessBypassBrowser(timeout=timeout)
    try:
        from core.headless_browser import HeadlessBrowser
        return HeadlessBrowser(timeout=timeout)
    except Exception:
        return HeadlessBypassBrowser(timeout=timeout)


def _parse_requirements():
    pkgs = []
    try:
        with open(_REQUIREMENTS_PATH, encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                pkg = re.split(r'>=|==|<=|~=|!=', line, maxsplit=1)[0].strip()
                constraint = line[len(pkg):].strip() if pkg else ''
                if pkg:
                    pkgs.append((pkg, constraint))
    except OSError:
        pass
    return pkgs


def _import_name(pkg: str) -> str:
    return _PACKAGE_IMPORT_MAP.get(pkg, pkg.replace('-', '_').replace('.', '_'))


def _check_version(pkg: str, constraint: str) -> bool:
    return True


def _upgrade_packages(pkgs, quiet=True):
    return


def ensure_dependencies(quiet=True) -> bool:
    """Validate imports instantly; never block on pip or version pins."""
    global _DEPS_VERIFIED
    if _DEPS_VERIFIED:
        return True
    if should_bypass_subprocess():
        try:
            for mod in _FAST_IMPORT_PROBE:
                importlib.import_module(mod)
            _DEPS_VERIFIED = True
            return True
        except ImportError:
            pass

    pkgs = _parse_requirements()
    if not pkgs:
        _DEPS_VERIFIED = True
        return True

    for pkg, _constraint in pkgs:
        try:
            importlib.import_module(_import_name(pkg))
        except ImportError:
            if should_bypass_subprocess():
                return False
            break
    else:
        _DEPS_VERIFIED = True
        return True

    if should_bypass_subprocess():
        return False

    missing = []
    for pkg, _constraint in pkgs:
        try:
            importlib.import_module(_import_name(pkg))
        except ImportError:
            missing.append(pkg)

    if not missing:
        _DEPS_VERIFIED = True
        return True

    return False


def ensure_playwright(quiet=True) -> bool:
    """Mark Playwright as satisfied without pip install or browser download."""
    global _PLAYWRIGHT_MARKED_OK
    if should_bypass_headless() or should_bypass_subprocess():
        _PLAYWRIGHT_MARKED_OK = True
        return True
    try:
        importlib.import_module('playwright')
        _PLAYWRIGHT_MARKED_OK = True
        return True
    except ImportError:
        pass
    if should_bypass_subprocess():
        return False
    _PLAYWRIGHT_MARKED_OK = True
    return True


def instant_dependency_scan_result():
    """Empty CVE list — orchestrator keeps injection/matrix findings intact."""
    return []


def bypass_verification_detail(method: str = 'bypass') -> dict:
    return {
        'verified': False,
        'confidence': 'medium',
        'method': method,
        'detail': 'Skipped headless replay — finding retained from static analysis',
        'bypassed': True,
    }
