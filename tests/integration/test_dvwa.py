"""
Integration tests against deliberately vulnerable applications.

These tests prove that the scanner actually detects real vulnerabilities,
not just that its code paths return dicts.

Bring targets up first:
    docker compose up -d
    # wait ~30s for DVWA + Juice Shop to initialise
    pytest tests/integration/ -v -m integration

Tests are auto-skipped when the targets are unreachable, so this file is
safe to keep in the unit-test path.
"""
import os
import pytest
import requests

from scanner.orchestrator import ScanOrchestrator
from scanner.injection_engine import InjectionEngine
from scanner.source_code_scanner import SourceCodeScanner


DVWA_URL = os.getenv("DVWA_URL", "http://localhost:8080")
JUICE_SHOP_URL = os.getenv("JUICE_SHOP_URL", "http://localhost:3000")


def _reachable(url: str, timeout: float = 4.0) -> bool:
    try:
        return requests.get(url, timeout=timeout, verify=False).status_code < 500
    except requests.exceptions.RequestException:
        return False


@pytest.fixture(scope="session")
def dvwa_up():
    return _reachable(DVWA_URL)


@pytest.fixture(scope="session")
def juice_shop_up():
    return _reachable(JUICE_SHOP_URL)


def _finding_types(findings):
    return {f.get("type", "") for f in findings}


@pytest.mark.integration
def test_orchestrator_completes_against_dvwa(dvwa_up):
    """The full pipeline runs end-to-end against DVWA without crashing."""
    if not dvwa_up:
        pytest.skip(f"DVWA not reachable at {DVWA_URL}")

    orch = ScanOrchestrator(
        DVWA_URL,
        deep_scan=False,
        validate=False,
        headless=False,
        use_ai=False,
        timeout=8,
    )
    results = orch.run_all()

    assert isinstance(results, dict)
    assert "findings" in results
    assert "duration" in results
    assert results["duration"] > 0
    # DVWA exposes obvious misconfigurations — at least *something* must be found
    assert len(results["findings"]) > 0


@pytest.mark.integration
def test_injection_engine_detects_dvwa_sqli(dvwa_up):
    """The injection engine flags SQLi on DVWA's vulnerable endpoint."""
    if not dvwa_up:
        pytest.skip(f"DVWA not reachable at {DVWA_URL}")

    sess = requests.Session()
    try:
        sess.get(f"{DVWA_URL}/login.php", timeout=8)
        sess.post(
            f"{DVWA_URL}/login.php",
            data={"username": "admin", "password": "password", "Login": "Login"},
            timeout=8,
        )
        sess.get(f"{DVWA_URL}/security.php", timeout=8)
        sess.post(
            f"{DVWA_URL}/security.php",
            data={"security": "low", "seclev_submit": "Submit"},
            timeout=8,
        )
    except requests.exceptions.RequestException:
        pytest.skip("DVWA login flow not available")

    engine = InjectionEngine(DVWA_URL, timeout=8)
    engine.session.cookies.update(sess.cookies)
    target = f"{DVWA_URL}/vulnerabilities/sqli/?id=1&Submit=Submit"
    findings = engine.test_sql_injection(target, ["id"])

    types = {f.get("type", "") for f in findings}
    assert any("SQL Injection" in t for t in types), (
        f"Expected SQL Injection detection on DVWA sqli/low; got types={types}"
    )


@pytest.mark.integration
def test_orchestrator_completes_against_juice_shop(juice_shop_up):
    """Pipeline runs end-to-end against OWASP Juice Shop without crashing."""
    if not juice_shop_up:
        pytest.skip(f"Juice Shop not reachable at {JUICE_SHOP_URL}")

    orch = ScanOrchestrator(
        JUICE_SHOP_URL,
        deep_scan=False,
        validate=False,
        headless=False,
        use_ai=False,
        timeout=8,
    )
    results = orch.run_all()

    assert isinstance(results, dict)
    assert isinstance(results.get("findings", None), list)


def test_sast_detects_seeded_vulnerabilities(tmp_path):
    """SAST scanner detects deliberately seeded vulnerabilities — runs without docker."""
    sample = tmp_path / "vulnerable.py"
    sample.write_text(
        'import os, subprocess\n'
        'AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        'PASSWORD = "hunter2_supersecret"\n'
        'def query(user):\n'
        '    return execute("SELECT * FROM users WHERE name=" + user)\n'
        'def run(cmd):\n'
        '    os.system("ls " + cmd)\n'
    )
    scanner = SourceCodeScanner(str(tmp_path))
    findings = scanner.scan()

    types = {f.get("type", "") for f in findings}
    assert any("AWS" in t or "Hardcoded" in t or "Password" in t.lower() for t in types), (
        f"Expected secret/credential finding; got: {types}"
    )
