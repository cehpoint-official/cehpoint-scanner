"""Stored/persistent XSS detector via Playwright.

Reflected XSS is easy: send payload, look for it in the immediate response.
Stored XSS is harder: the payload must survive a state transition
(submit -> moderate -> display elsewhere). This scanner:

1. Plants a uniquely-marked payload via every discovered form.
2. Revisits every crawled page in a real Chromium tab and watches for
   the payload to *fire* (dialog handler + console eval markers).
3. Reports only payloads that actually executed JavaScript — no false
   positives from echo-without-execution.

If Playwright isn't available, the module no-ops and reports nothing
rather than producing fake findings.
"""
from __future__ import annotations

import asyncio
import random
import string
from typing import Any
from urllib.parse import urljoin, urlparse


def _marker() -> str:
    return 'sxss_' + ''.join(random.choices(string.ascii_lowercase + string.digits, k=10))


class StoredXSSScanner:
    """Submit XSS into every form, then revisit pages with a real browser."""

    def __init__(self, target_url: str, crawl_results: dict | None = None,
                 headless_browser=None, max_forms: int = 12, max_revisits: int = 20,
                 timeout: int = 15):
        self.target_url = target_url
        self.crawl_results = crawl_results or {}
        self.headless = headless_browser
        self.max_forms = max_forms
        self.max_revisits = max_revisits
        self.timeout = timeout
        self.findings: list[dict] = []
        self.planted: list[dict] = []

    def _build_payloads(self, marker: str) -> list[str]:
        # Each payload registers the marker via a different sink so we can
        # tell which one fired in the headless browser.
        return [
            f'<script>window.__sxss=window.__sxss||[];window.__sxss.push("{marker}")</script>',
            f'<img src=x onerror="window.__sxss=(window.__sxss||[]).concat(\'{marker}\')">',
            f'<svg/onload="window.__sxss=(window.__sxss||[]).concat(\'{marker}\')">',
            f'<iframe srcdoc="&lt;script&gt;parent.__sxss=(parent.__sxss||[]).concat(\'{marker}\')&lt;/script&gt;">',
        ]

    async def _plant_payload(self, page, form: dict, payload: str, marker: str) -> dict | None:
        action = form.get('action') or self.target_url
        method = (form.get('method') or 'POST').upper()
        url = urljoin(self.target_url, action)
        inputs = form.get('inputs', []) or []

        text_fields = [i for i in inputs
                       if (i.get('type', '').lower() in ('text', 'textarea', 'search', '', 'email', 'url')
                           and i.get('name'))]
        if not text_fields:
            return None

        try:
            await page.goto(url, wait_until='domcontentloaded', timeout=self.timeout * 1000)
        except Exception:
            return None

        for f in text_fields:
            name = f['name']
            try:
                sel = f'[name="{name}"]'
                if await page.locator(sel).count() == 0:
                    continue
                await page.locator(sel).first.fill(payload, timeout=3000)
            except Exception:
                continue

        # Submit the form. Try to click a submit button; fall back to Enter.
        try:
            submit = page.locator('button[type=submit], input[type=submit]').first
            if await submit.count() > 0:
                await submit.click(timeout=3000)
            else:
                await page.keyboard.press('Enter')
            await page.wait_for_load_state('networkidle', timeout=self.timeout * 1000)
        except Exception:
            pass

        return {'url': url, 'method': method, 'marker': marker, 'payload': payload}

    async def _revisit_and_detect(self, page, target_urls: list[str]) -> list[dict]:
        hits: list[dict] = []
        # Inject a marker collector at every navigation start
        for url in target_urls[:self.max_revisits]:
            dialog_marker = []

            async def on_dialog(dialog, _hits=dialog_marker):
                _hits.append(dialog.message)
                try:
                    await dialog.dismiss()
                except Exception:
                    pass

            page.on('dialog', on_dialog)
            try:
                await page.goto(url, wait_until='networkidle', timeout=self.timeout * 1000)
                await page.wait_for_timeout(1500)
                try:
                    fired = await page.evaluate('() => window.__sxss || []')
                except Exception:
                    fired = []
                # Match each planted marker against what fired or alerted
                for plant in self.planted:
                    marker = plant['marker']
                    if marker in fired or any(marker in d for d in dialog_marker):
                        hits.append({'url': url, 'marker': marker, 'plant': plant})
            except Exception:
                pass
            page.remove_listener('dialog', on_dialog)
        return hits

    async def _scan_async(self) -> list[dict]:
        if not self.headless or not getattr(self.headless, 'available', False):
            return []
        if not getattr(self.headless, '_context', None):
            return []

        forms = (self.crawl_results.get('forms') or [])[: self.max_forms]
        pages = [p.get('url') for p in (self.crawl_results.get('pages') or []) if p.get('url')]
        revisit_targets = list(dict.fromkeys([self.target_url] + pages))

        # Plant a unique payload via each form
        ctx = self.headless._context
        page = await ctx.new_page()
        try:
            for form in forms:
                marker = _marker()
                payload = self._build_payloads(marker)[0]
                plant = await self._plant_payload(page, form, payload, marker)
                if plant:
                    self.planted.append(plant)
        finally:
            await page.close()

        if not self.planted:
            return []

        # Revisit every crawled page in a fresh browser context to look for fires
        detector = await ctx.new_page()
        try:
            hits = await self._revisit_and_detect(detector, revisit_targets)
        finally:
            await detector.close()

        for h in hits:
            self.findings.append({
                'type': 'Stored XSS',
                'severity': 'Critical',
                'url': h['url'],
                'description': f'Stored XSS confirmed — payload from {h["plant"]["url"]} executed when {h["url"]} was rendered',
                'evidence': (f'Planted marker {h["marker"]} via {h["plant"]["method"]} '
                             f'{h["plant"]["url"]}; fired when visiting {h["url"]}'),
                'methodology_tags': ['OWASP Top 10 A03 (Injection)', 'OWASP ASVS 5.3'],
                'verified': True,
                'verification': {
                    'verified': True,
                    'confidence': 'high',
                    'method': 'Playwright stored-XSS replay',
                    'detail': f'JS executed in real Chromium when visiting {h["url"]} after planting via {h["plant"]["url"]}',
                },
            })
        return self.findings

    def scan(self) -> list[dict]:
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                return loop.run_until_complete(self._scan_async())
            finally:
                loop.close()
        except Exception:
            return []
