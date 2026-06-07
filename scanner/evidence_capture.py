"""Per-finding evidence capture: raw HTTP request/response transcripts
and (when Playwright is available) a PNG screenshot of the vulnerable
page.

A finding is much more credible when it includes:
  - the exact ``GET /…\nHost: …`` request the scanner sent
  - the full response status line, headers, and a body excerpt
  - a picture of the page rendered in a real browser

Without these, every report reads like "trust me bro". With them, a
developer or triage analyst can reproduce the bug from the report
alone — no scanner re-run required.

We store evidence on disk under ``<output_dir>/evidence/<finding_id>/``
and add three new fields to the finding dict:

* ``raw_request``  — text transcript (HTTP/1.1 style)
* ``raw_response`` — text transcript with truncated body
* ``screenshot``   — relative path to a PNG, or empty string

These fields are picked up by the HTML / DOCX / SARIF / disclosure
markdown writers automatically.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import time
from typing import Optional

import requests


def _safe_slug(s: str, length: int = 24) -> str:
    s = re.sub(r'[^a-zA-Z0-9]+', '-', s).strip('-').lower()[:length]
    return s or 'finding'


def _finding_id(finding: dict) -> str:
    """Stable per-finding id used as the evidence subdirectory name."""
    base = f"{finding.get('type', '')}|{finding.get('url', '')}|{finding.get('param', '')}|{(finding.get('evidence') or '')[:60]}"
    digest = hashlib.sha1(base.encode('utf-8', errors='replace')).hexdigest()[:10]
    slug = _safe_slug(finding.get('type', 'finding'))
    return f"{slug}-{digest}"


def render_request(prep: requests.PreparedRequest) -> str:
    """Format a prepared `requests` request as an HTTP transcript."""
    path_q = prep.path_url or '/'
    lines = [f"{prep.method} {path_q} HTTP/1.1"]
    for k, v in prep.headers.items():
        lines.append(f"{k}: {v}")
    body = prep.body or b''
    if isinstance(body, bytes):
        try:
            body = body.decode('utf-8')
        except Exception:
            body = repr(body)
    transcript = '\n'.join(lines) + '\n\n' + (body or '')
    return transcript[:8000]


def render_response(resp: requests.Response, body_limit: int = 4096) -> str:
    """Format a requests.Response as an HTTP transcript with truncated body."""
    lines = [f"HTTP/{resp.raw.version / 10 if getattr(resp.raw, 'version', None) else 1.1} "
             f"{resp.status_code} {resp.reason or ''}".rstrip()]
    for k, v in resp.headers.items():
        lines.append(f"{k}: {v}")
    body_text = ''
    try:
        body_text = resp.text[:body_limit]
        if len(resp.text) > body_limit:
            body_text += f"\n\n[... {len(resp.text) - body_limit} more bytes truncated ...]"
    except Exception:
        pass
    return '\n'.join(lines) + '\n\n' + body_text


def attach_http_transcript(finding: dict, session: requests.Session,
                           method: str = 'GET', timeout=None) -> None:
    """Re-issue the finding's URL using the supplied session, capture the
    raw request and response transcripts, and attach them to the finding.

    This is a best-effort enrichment — failures are swallowed so a flaky
    target cannot prevent the rest of the report from being written.
    """
    url = finding.get('url')
    if not url:
        return
    try:
        from scanner.injection_resilience import clamp_injection_timeout
        req_timeout = clamp_injection_timeout(timeout)
        req = requests.Request(method.upper(), url)
        prep = session.prepare_request(req)
        try:
            resp = session.send(prep, timeout=req_timeout, verify=False, allow_redirects=False)
        except Exception:
            resp = None
        finding['raw_request'] = render_request(prep)
        if resp is not None:
            finding['raw_response'] = render_response(resp)
    except Exception:
        pass


async def _capture_screenshot_async(url: str, output_png: str,
                                    timeout_ms: int = 15000) -> Optional[str]:
    """Render `url` headlessly and save a PNG to `output_png`. Returns
    the path on success, None on failure. Uses Playwright's async API."""
    try:
        from playwright.async_api import async_playwright
    except Exception:
        return None
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True,
                                              args=['--no-sandbox', '--ignore-certificate-errors'])
            ctx = await browser.new_context(ignore_https_errors=True,
                                            viewport={'width': 1280, 'height': 800})
            page = await ctx.new_page()
            try:
                await page.goto(url, wait_until='domcontentloaded', timeout=timeout_ms)
                await page.screenshot(path=output_png, full_page=True, type='png')
            finally:
                await browser.close()
        return output_png
    except Exception:
        return None


def attach_screenshot(finding: dict, output_dir: str) -> None:
    """Take a Playwright screenshot of the finding's URL. Stores under
    ``<output_dir>/evidence/<finding-id>/screenshot.png``. Skips silently
    if Playwright isn't available or the page can't be rendered."""
    url = finding.get('url')
    if not url:
        return
    finding_dir = os.path.join(output_dir, 'evidence', _finding_id(finding))
    try:
        os.makedirs(finding_dir, exist_ok=True)
    except Exception:
        return
    png_path = os.path.join(finding_dir, 'screenshot.png')
    try:
        loop = asyncio.new_event_loop()
        try:
            asyncio.set_event_loop(loop)
            saved = loop.run_until_complete(_capture_screenshot_async(url, png_path))
        finally:
            try:
                loop.close()
            except Exception:
                pass
    except Exception:
        saved = None
    if saved and os.path.exists(saved):
        finding['screenshot'] = os.path.relpath(saved, output_dir).replace('\\', '/')


def enrich(findings: list, output_dir: str, session: Optional[requests.Session] = None,
           do_screenshots: bool = False, max_findings: int = 50,
           progress_cb=None) -> list:
    """Enrich up to `max_findings` findings (Critical/High first) with
    raw HTTP transcripts and optional screenshots. Returns the same
    list (mutated in-place) for chaining.

    `do_screenshots` is off by default because Playwright rendering is
    the most expensive evidence operation. The orchestrator turns it on
    only for the Kitchen Sink / deep profile.
    """
    if session is None:
        # Lazy import to avoid pulling infrastructure when the caller
        # already passed their own session.
        from scanner.infrastructure import build_hardened_session
        session = build_hardened_session(timeout=10)

    severity_rank = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0}
    findings_sorted = sorted(findings,
                             key=lambda f: severity_rank.get(f.get('severity', 'Info'), 0),
                             reverse=True)

    enriched_count = 0
    for f in findings_sorted:
        if enriched_count >= max_findings:
            break
        if not isinstance(f, dict) or not f.get('url'):
            continue
        try:
            attach_http_transcript(f, session)
            if do_screenshots:
                attach_screenshot(f, output_dir)
            enriched_count += 1
            if progress_cb:
                try:
                    progress_cb(enriched_count, max_findings)
                except Exception:
                    pass
        except Exception:
            continue
    return findings
