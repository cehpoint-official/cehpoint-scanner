"""Playwright wrapper — defers to dependency_manager bypass when enabled."""

from core.dependency_manager import (
    HeadlessBypassBrowser,
    ensure_playwright,
    should_bypass_headless,
)

ensure_playwright(quiet=True)

if should_bypass_headless():
    HeadlessBrowser = HeadlessBypassBrowser  # noqa: A001 — orchestrator import name
    _PLAYWRIGHT_AVAIL = False
    _ASYNC_PLAYWRIGHT = None
else:
    _PLAYWRIGHT_AVAIL = False
    _ASYNC_PLAYWRIGHT = None
    try:
        from playwright.async_api import async_playwright
        _ASYNC_PLAYWRIGHT = async_playwright
        _PLAYWRIGHT_AVAIL = True
    except ImportError:
        pass

    class HeadlessBrowser:
        def __init__(self, timeout: int = 30):
            self.timeout = timeout
            self._playwright = None
            self._browser = None
            self._context = None

        @property
        def available(self):
            return _PLAYWRIGHT_AVAIL

        async def start(self):
            if not _PLAYWRIGHT_AVAIL or not _ASYNC_PLAYWRIGHT:
                return self
            self._playwright = await _ASYNC_PLAYWRIGHT().start()
            self._browser = await self._playwright.chromium.launch(
                headless=True,
                args=['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
            )
            self._context = await self._browser.new_context(
                user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                viewport={'width': 1280, 'height': 720},
                ignore_https_errors=True,
            )
            return self

        async def stop(self):
            if self._browser:
                await self._browser.close()
            if self._playwright:
                await self._playwright.stop()

        async def render_page(self, url: str):
            if not _PLAYWRIGHT_AVAIL:
                return None
            page = await self._context.new_page()
            try:
                await page.goto(url, wait_until='networkidle', timeout=self.timeout * 1000)
                await page.wait_for_timeout(1500)
                html = await page.content()
                title = await page.title()
                return {'html': html, 'title': title, 'url': page.url}
            except Exception as e:
                return {'error': str(e)[:200]}
            finally:
                await page.close()

        async def get_dom_snapshot(self, url: str):
            if not _PLAYWRIGHT_AVAIL:
                return None
            page = await self._context.new_page()
            try:
                await page.goto(url, wait_until='networkidle', timeout=self.timeout * 1000)
                await page.wait_for_timeout(2000)
                return await page.evaluate('''() => {
                    const forms = Array.from(document.forms).map(f => ({
                        action: f.action, method: f.method,
                        inputs: Array.from(f.elements).map(e => ({name: e.name, type: e.type, value: e.value}))
                    }));
                    const links = Array.from(document.querySelectorAll('a[href]')).map(a => a.href);
                    const scripts = Array.from(document.scripts).map(s => s.src).filter(Boolean);
                    return {
                        url: window.location.href,
                        title: document.title,
                        cookies: document.cookie,
                        localStorage: Object.entries(localStorage).reduce((a,[k,v]) => (a[k]=v,a), {}),
                        forms, links, scripts,
                    };
                }''')
            except Exception as e:
                return {'error': str(e)[:200]}
            finally:
                await page.close()

        async def check_xss(self, url: str):
            if not _PLAYWRIGHT_AVAIL:
                return {'exploit_successful': False, 'evidence': 'Playwright not installed'}
            page = await self._context.new_page()
            js_executed = False
            alerts = []

            async def on_dialog(dialog):
                alerts.append(dialog.message)
                nonlocal js_executed
                js_executed = True
                await dialog.dismiss()

            page.on('dialog', on_dialog)
            try:
                await page.goto(url, wait_until='domcontentloaded', timeout=self.timeout * 1000)
                await page.wait_for_timeout(3000)
                if js_executed or alerts:
                    return {
                        'exploit_successful': True,
                        'evidence': f'JavaScript executed in headless browser — alerts: {alerts}',
                    }
                return {'exploit_successful': False, 'evidence': 'No JS execution detected'}
            except Exception as e:
                return {'exploit_successful': False, 'evidence': f'Browser error: {str(e)[:100]}'}
            finally:
                await page.close()

        async def find_spa_routes(self, url: str):
            if not _PLAYWRIGHT_AVAIL:
                return []
            page = await self._context.new_page()
            routes = set()
            try:
                await page.goto(url, wait_until='networkidle', timeout=self.timeout * 1000)
                routes.add(page.url)
                links = await page.evaluate('''() =>
                    Array.from(document.querySelectorAll('a[href]'))
                        .map(a => a.href)
                        .filter(h => h.startsWith(window.location.origin))
                ''')
                routes.update(links)
                for link in list(links)[:15]:
                    try:
                        async with page.expect_navigation(timeout=5000, wait_until='networkidle'):
                            await page.click(f'a[href="{link}"]')
                        routes.add(page.url)
                        await page.go_back()
                        await page.wait_for_timeout(500)
                    except Exception:
                        pass
                return sorted(routes)
            except Exception:
                return list(routes)
            finally:
                await page.close()
