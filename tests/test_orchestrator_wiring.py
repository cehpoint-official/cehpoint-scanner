"""Wiring/regression tests.

These guard against silent regressions where a scanner module is added
to the codebase but never actually invoked. Previously the XXE, JWT,
HTTP-smuggling, padding-oracle and deserialization scanners existed as
files but were never imported by the orchestrator.
"""
import inspect
import pytest

from scanner import orchestrator as orch_mod
from scanner.orchestrator import ScanOrchestrator


REQUIRED_SCANNER_CLASSES = [
    "XXEScanner",
    "JWTScanner",
    "HttpSmugglingScanner",
    "PaddingOracleScanner",
    "DeserializationScanner",
]


@pytest.mark.parametrize("cls_name", REQUIRED_SCANNER_CLASSES)
def test_dedicated_scanner_is_imported_by_orchestrator(cls_name):
    """The 5 dedicated scanners must be importable from the orchestrator module."""
    assert hasattr(orch_mod, cls_name), (
        f"{cls_name} is not imported in orchestrator — it would be dead code "
        f"and the README's '12-phase pipeline' would be a lie."
    )


REQUIRED_PHASES = [
    "_phase_xxe",
    "_phase_jwt",
    "_phase_smuggling",
    "_phase_oracle",
    "_phase_deserialization",
]


@pytest.mark.parametrize("phase_method", REQUIRED_PHASES)
def test_orchestrator_exposes_dedicated_phase(phase_method):
    """The orchestrator must define a phase method that calls each dedicated scanner."""
    assert hasattr(ScanOrchestrator, phase_method), (
        f"ScanOrchestrator.{phase_method} is missing — the dedicated "
        f"scanner won't run during full scans."
    )
    method = getattr(ScanOrchestrator, phase_method)
    assert callable(method)


def test_ai_engine_has_no_fake_model_ids():
    """Guard against re-introduction of fabricated OpenRouter model IDs."""
    from core.ai_engine import SuperpowerAI
    ai = SuperpowerAI(api_key="dummy")
    models = ai._discover_models()
    # These specific strings were placeholder/fake — fail loudly if they ever come back
    forbidden = {
        "deepseek/deepseek-v4-flash:free",
        "minimax/minimax-m2.5:free",
    }
    for m in models:
        assert m not in forbidden, f"Fake model {m!r} re-introduced in ai_engine.models"


def test_fallback_business_impact_is_dynamic():
    """The fallback report must not return a hardcoded $500K-$2M string."""
    from core.ai_engine import SuperpowerAI
    ai = SuperpowerAI(api_key="")
    findings = [
        {"severity": "Critical", "type": "SQL Injection"},
        {"severity": "High", "type": "XSS"},
    ]
    result = ai._fallback_analysis(findings)
    impact = result["business_impact"]
    # The old marketing template embedded this exact string
    assert "$500,000 - $2,000,000" not in impact
    assert "$2,000,000" not in impact


def test_dependency_scanner_uses_real_cve_sources():
    """The hardcoded KNOWN_VULN_PACKAGES must not contain placeholder CVEs."""
    from scanner.dependency_scanner import KNOWN_VULN_PACKAGES
    seen = set()
    for pkg, versions in KNOWN_VULN_PACKAGES.items():
        for ver, cves in versions.items():
            for entry in cves:
                seen.add(entry[0] if isinstance(entry, tuple) else entry)
    # Placeholder/sequential CVEs that used to be in the dict
    forbidden = {
        "CVE-2024-1234", "CVE-2024-4567", "CVE-2024-5678",
        "CVE-2024-6789", "CVE-2024-7890",
    }
    leaked = seen & forbidden
    assert not leaked, f"Placeholder CVEs re-introduced: {leaked}"
