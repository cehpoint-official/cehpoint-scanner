"""Web crawler.

Rewritten 2026-05-18. The previous implementation had two bugs that
together capped real-world detection at "1 page, 0 forms, 0 endpoints"
on perfectly normal sites:

  1. `title` and `result` were referenced when the headless branch
     didn't run -> NameError on every non-headless page -> page silently
     dropped.

  2. The outer while-loop only checked `to_visit` *between* concurrent
     batches. New URLs discovered inside `_fetch_page` could miss the
     visited-count cutoff and never get scheduled.

This rewrite also:

  - Seeds the crawl from `sitemap.xml` / `sitemap_index.xml` (every CMS
    publishes its full URL list there) and `robots.txt` Disallow rules.
  - Extracts links from <a>, <form>, <iframe>, <area>, <link>, <script>
    plus inline JS endpoint references (fetch('...'), axios.get('...'),
    XMLHttpRequest URL strings, relative-path string literals).
  - Normalises URLs (strip fragments, collapse trailing slashes,
    canonicalise query order) so /foo, /foo/, /foo#section all map to
    the same node.
  - Bounds depth so faceted-nav loops can't eat the page budget.
  - Drops obviously-noisy params (utm_*, fbclid, gclid, _ga, ref).
  - Returns the same shape as before so the rest of the pipeline is
    untouched: {pages, forms, endpoints, js_files, external_links}.
"""
from __future__ import annotations

import asyncio
import re
from collections import deque
from urllib.parse import urljoin, urlparse, parse_qsl, urlencode, urlunparse
from typing import Optional

import aiohttp
from bs4 import BeautifulSoup

from utils.helpers import extract_forms


# Query parameters we collapse out before deduping URLs. They're tracking
# noise that creates infinite-looking URL spaces without changing content.
_TRACKING_PARAMS = (
    'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
    'fbclid', 'gclid', 'dclid', 'msclkid', '_ga', '_gl',
    'mc_cid', 'mc_eid', 'ref', 'referrer',
)

# File extensions we never want to fetch full content for.
_SKIP_EXTENSIONS = (
    '.jpg', '.jpeg', '.png', '.gif', '.svg', '.webp', '.ico', '.bmp',
    '.mp4', '.webm', '.mov', '.avi', '.mp3', '.wav', '.ogg',
    '.pdf', '.zip', '.tar', '.tar.gz', '.tgz', '.gz', '.7z', '.rar',
    '.woff', '.woff2', '.ttf', '.eot', '.otf',
)

# Regex to extract endpoint references from inline JavaScript.
_JS_ENDPOINT_RE = re.compile(
    r'''(?ix)
    (?:
        fetch\s*\(\s*[\'"](?P<fetch>[^\'"]+)[\'"]
      | axios\s*\.\s*(?:get|post|put|patch|delete)\s*\(\s*[\'"](?P<axios>[^\'"]+)[\'"]
      | \$\.(?:get|post|ajax)\s*\(\s*[\'"](?P<jq>[^\'"]+)[\'"]
      | XMLHttpRequest[^;]{0,80}open\s*\(\s*[\'"][A-Z]+[\'"]\s*,\s*[\'"](?P<xhr>[^\'"]+)[\'"]
      | [\'"](?P<endpoint>/(?:api|wp-json|graphql|v\d+|admin|user|auth)/[\w/\-.]+)[\'"]
    )
    '''
)


def _normalise_url(url: str) -> str:
    """Canonicalise a URL so duplicates collapse to one queue entry."""
    try:
        p = urlparse(url)
    except Exception:
        return url
    # Drop fragment, drop default ports, lowercase host, strip trailing /
    scheme = (p.scheme or 'http').lower()
    netloc = (p.netloc or '').lower()
    if netloc.endswith(':80') and scheme == 'http':
        netloc = netloc[:-3]
    elif netloc.endswith(':443') and scheme == 'https':
        netloc = netloc[:-4]
    path = p.path or '/'
    if len(path) > 1 and path.endswith('/'):
        path = path.rstrip('/')
    # Strip tracking params and sort the rest for canonical ordering
    qs = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
          if k.lower() not in _TRACKING_PARAMS]
    qs.sort()
    query = urlencode(qs)
    return urlunparse((scheme, netloc, path, '', query, ''))


def _looks_skippable(url: str) -> bool:
    low = url.lower()
    if low.startswith(('mailto:', 'tel:', 'javascript:', 'data:')):
        return True
    if any(low.split('?', 1)[0].endswith(ext) for ext in _SKIP_EXTENSIONS):
        return True
    return False


class WebCrawler:
    def __init__(self, target_url: str, max_pages: int = 150,
                 concurrency: int = 15, timeout: int = 20,
                 headless_browser=None, max_depth: int = 5):
        self.target_url = target_url
        self.max_pages = max_pages
        self.concurrency = concurrency
        self.timeout = timeout
        self.headless = headless_browser
        self.max_depth = max_depth

        self.visited: set[str] = set()
        # (depth, url) so BFS stays bounded
        self.queue: deque[tuple[int, str]] = deque()
        self.results = {
            'pages': [],
            'forms': [],
            'endpoints': set(),
            'js_files': set(),
            'external_links': set(),
        }
        self.domain = urlparse(target_url).netloc.lower()

    # ------------------------------------------------------------------
    # Seeding
    # ------------------------------------------------------------------
    async def _seed_from_target_and_well_known(self, session: aiohttp.ClientSession):
        """Queue the target URL plus URLs found in robots.txt / sitemap.xml."""
        self.queue.append((0, _normalise_url(self.target_url)))

        base = f'{urlparse(self.target_url).scheme}://{self.domain}'

        # robots.txt -> queue every Disallow path so we actually probe them.
        try:
            async with session.get(
                f'{base}/robots.txt',
                timeout=aiohttp.ClientTimeout(total=min(self.timeout, 8)),
                ssl=False,
            ) as resp:
                if resp.status == 200:
                    body = await resp.text()
                    for line in body.splitlines():
                        line = line.strip()
                        if not line or line.startswith('#'):
                            continue
                        m = re.match(r'(?i)(?:dis)?allow\s*:\s*(.+)', line)
                        if m:
                            path = m.group(1).strip().split()[0]
                            if path and path != '/':
                                self.queue.append((1, _normalise_url(urljoin(base, path))))
                        m2 = re.match(r'(?i)sitemap\s*:\s*(\S+)', line)
                        if m2:
                            await self._seed_from_sitemap(session, m2.group(1).strip())
        except Exception:
            pass

        # Common sitemap locations even if robots.txt didn't point at one.
        for path in ('/sitemap.xml', '/sitemap_index.xml', '/wp-sitemap.xml'):
            await self._seed_from_sitemap(session, f'{base}{path}')

    async def _seed_from_sitemap(self, session: aiohttp.ClientSession, sitemap_url: str):
        """Parse a sitemap (or sitemap-index) and queue every <loc> URL."""
        try:
            async with session.get(
                sitemap_url,
                timeout=aiohttp.ClientTimeout(total=min(self.timeout, 10)),
                ssl=False,
            ) as resp:
                if resp.status != 200:
                    return
                body = await resp.text()
        except Exception:
            return

        # Sitemap-index recursion: <sitemap><loc>...</loc></sitemap>
        index_locs = re.findall(r'<sitemap>\s*<loc>\s*([^<]+)\s*</loc>', body, re.I)
        if index_locs:
            for child in index_locs[:25]:
                await self._seed_from_sitemap(session, child.strip())
            return

        # Regular sitemap: <url><loc>...</loc></url>
        for loc in re.findall(r'<loc>\s*([^<]+)\s*</loc>', body, re.I)[:500]:
            loc = loc.strip()
            if not loc:
                continue
            if self.domain in urlparse(loc).netloc.lower():
                self.queue.append((1, _normalise_url(loc)))

    # ------------------------------------------------------------------
    # Crawl loop
    # ------------------------------------------------------------------
    async def crawl(self):
        connector = aiohttp.TCPConnector(limit=self.concurrency, ssl=False)
        timeout = aiohttp.ClientTimeout(total=self.timeout, connect=min(self.timeout, 8))
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                          'AppleWebKit/537.36 (KHTML, like Gecko) '
                          'Chrome/125.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        }
        async with aiohttp.ClientSession(connector=connector, timeout=timeout,
                                          headers=headers) as session:
            await self._seed_from_target_and_well_known(session)

            semaphore = asyncio.Semaphore(self.concurrency)
            in_flight: set[asyncio.Task] = set()

            async def _worker(depth: int, url: str):
                async with semaphore:
                    await self._fetch_page(session, depth, url)

            while True:
                # Schedule new work while we have capacity AND budget
                while self.queue and len(self.visited) < self.max_pages \
                        and len(in_flight) < self.concurrency:
                    depth, url = self.queue.popleft()
                    if url in self.visited:
                        continue
                    if depth > self.max_depth:
                        continue
                    self.visited.add(url)
                    in_flight.add(asyncio.create_task(_worker(depth, url)))

                if not in_flight:
                    break

                done, in_flight = await asyncio.wait(
                    in_flight, return_when=asyncio.FIRST_COMPLETED)
                # Surface exceptions but don't kill the crawl
                for t in done:
                    if t.exception():
                        pass

        # ── SPA fallback ───────────────────────────────────────────────
        # If the async HTTP crawler found <= 3 pages with a body that looks
        # like a hollow client-rendered shell (React/Vue/Angular boot div
        # with no inline links), it means we're scanning an SPA. Spin up
        # Playwright once, render the target, and harvest the post-JS
        # links / forms / endpoints so the rest of the pipeline has a
        # real surface to attack instead of an empty <div id="app"></div>.
        try:
            await self._spa_fallback_if_needed()
        except Exception:
            pass

        # Convert sets -> lists where downstream code expects iterability
        self.results['endpoints'] = sorted(self.results['endpoints'])
        self.results['external_links'] = sorted(self.results['external_links'])
        self.results['js_files'] = sorted(self.results['js_files'])
        return self.results

    async def _spa_fallback_if_needed(self):
        """Detect SPA shells (React/Vue/Angular) and re-crawl via a real
        browser so dynamically-injected links/forms become visible to the
        scanner. Bails out cleanly if Playwright isn't installed."""
        pages = self.results.get('pages', [])
        endpoints = self.results.get('endpoints') or set()
        # Heuristic: very few pages AND very few endpoints AND the seed
        # body looks like a JS shell.
        if len(pages) > 4 and len(endpoints) > 8:
            return
        seed_body = ''
        for p in pages:
            if p.get('url', '').rstrip('/') == self.target_url.rstrip('/'):
                seed_body = p.get('content', '') or p.get('html', '') or ''
                break
        if not seed_body:
            return
        spa_markers = (
            '<div id="app"', '<div id="root"',
            'window.__NUXT__', 'window.__NEXT_DATA__',
            'data-reactroot', 'ng-version',
            '/_next/', '/static/js/main.', '/assets/index-',
        )
        if not any(m in seed_body for m in spa_markers):
            return

        try:
            from playwright.async_api import async_playwright
        except Exception:
            return

        discovered_links: set = set()
        discovered_endpoints: set = set()

        async with async_playwright() as p:
            try:
                browser = await p.chromium.launch(
                    headless=True,
                    args=['--no-sandbox', '--ignore-certificate-errors'])
            except Exception:
                return
            try:
                ctx = await browser.new_context(
                    ignore_https_errors=True,
                    user_agent='Mozilla/5.0 (Cehpoint Scanner; SPA-fallback)',
                    viewport={'width': 1280, 'height': 800},
                )
                # Capture every XHR/fetch the SPA fires — these are the API
                # endpoints a static crawler can never see.
                def _on_request(req):
                    try:
                        u = req.url
                        if u.startswith(('http://', 'https://')) and self.domain in u:
                            discovered_endpoints.add(u)
                    except Exception:
                        pass
                ctx.on('request', _on_request)
                page = await ctx.new_page()
                try:
                    await page.goto(self.target_url, wait_until='networkidle',
                                    timeout=20000)
                    # Allow client-side router to flush a tick
                    await page.wait_for_timeout(1500)
                    anchors = await page.eval_on_selector_all(
                        'a[href]', 'els => els.map(e => e.href)')
                    for a in anchors or []:
                        if self.domain in a:
                            discovered_links.add(a)
                except Exception:
                    pass
            finally:
                await browser.close()

        # Merge into results
        if discovered_links:
            seen = {p.get('url') for p in pages}
            for link in list(discovered_links)[:50]:
                if link not in seen:
                    self.results['pages'].append({
                        'url': link, 'status': 200,
                        'title': '(SPA-discovered route)',
                        'depth': 1, 'content': '', 'forms': [],
                    })
        if discovered_endpoints:
            for ep in discovered_endpoints:
                self.results['endpoints'].add(ep)

    # ------------------------------------------------------------------
    # Per-page fetch
    # ------------------------------------------------------------------
    async def _fetch_page(self, session: aiohttp.ClientSession,
                          depth: int, url: str):
        if _looks_skippable(url):
            return

        text: Optional[str] = None
        status = 0
        headers: dict = {}
        title = ''
        rendered_with_js = False

        # Headless path for JS-heavy pages (if available)
        if self.headless and getattr(self.headless, 'available', False):
            try:
                result = await self.headless.render_page(url)
                if isinstance(result, dict) and 'html' in result:
                    text = result['html']
                    status = 200
                    title = result.get('title', '') or ''
                    rendered_with_js = True
            except Exception:
                text = None

        if text is None:
            try:
                async with session.get(url, ssl=False, allow_redirects=True) as resp:
                    text = await resp.text(errors='replace')
                    status = resp.status
                    headers = dict(resp.headers)
            except Exception as e:
                self.results['pages'].append({'url': url, 'error': str(e)[:200]})
                return

        try:
            soup = BeautifulSoup(text, 'html.parser')
        except Exception:
            soup = None

        if soup and not title and soup.title and soup.title.string:
            title = soup.title.string.strip()

        self.results['pages'].append({
            'url': url,
            'status': status,
            'content_type': headers.get('Content-Type', '') if headers else '',
            'content_length': len(text or ''),
            'server': headers.get('Server', '') if headers else '',
            'title': title,
            'depth': depth,
            'rendered_with_js': rendered_with_js,
        })

        if not soup:
            return

        # Forms (existing helper handles the parsing)
        try:
            self.results['forms'].extend(extract_forms(soup, url))
        except Exception:
            pass

        # Extract every link/embed/script reference
        for tag, attr in (
            ('a', 'href'), ('link', 'href'), ('area', 'href'),
            ('form', 'action'), ('iframe', 'src'), ('frame', 'src'),
            ('script', 'src'), ('img', 'src'),
            ('source', 'src'), ('embed', 'src'),
        ):
            for el in soup.find_all(tag, **{attr: True}):
                raw = (el.get(attr) or '').strip()
                if not raw:
                    continue
                full = urljoin(url, raw)
                self._consume_url(full, depth, source_tag=tag)

        # Inline JS endpoint references — very useful for SPAs.
        for script in soup.find_all('script'):
            if script.get('src'):
                continue
            body = script.string or script.text or ''
            if not body:
                continue
            for m in _JS_ENDPOINT_RE.finditer(body):
                ref = next((m.group(g) for g in m.groupdict() if m.group(g)), None)
                if ref:
                    self._consume_url(urljoin(url, ref), depth, source_tag='script-inline')

    def _consume_url(self, full: str, parent_depth: int,
                     source_tag: str = ''):
        if not full or _looks_skippable(full):
            return
        try:
            parsed = urlparse(full)
        except Exception:
            return
        if parsed.scheme and parsed.scheme not in ('http', 'https'):
            return
        canonical = _normalise_url(full)
        host = parsed.netloc.lower()

        if source_tag == 'script' or canonical.lower().endswith('.js'):
            self.results['js_files'].add(canonical)

        if host and host != self.domain:
            self.results['external_links'].add(canonical)
            return

        # Same-origin
        self.results['endpoints'].add(canonical)
        if canonical not in self.visited:
            self.queue.append((parent_depth + 1, canonical))
