import asyncio
import aiohttp
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup
from collections import deque
from utils.helpers import extract_forms, extract_js_endpoints


class WebCrawler:
    def __init__(self, target_url, max_pages=150, concurrency=15, timeout=20, headless_browser=None):
        self.target_url = target_url
        self.max_pages = max_pages
        self.concurrency = concurrency
        self.timeout = timeout
        self.headless = headless_browser
        self.visited = set()
        self.to_visit = deque([target_url])
        self.results = {
            'pages': [],
            'forms': [],
            'endpoints': set(),
            'js_files': [],
            'external_links': set(),
        }
        self.domain = urlparse(target_url).netloc

    async def crawl(self):
        connector = aiohttp.TCPConnector(limit=self.concurrency, ssl=False)
        async with aiohttp.ClientSession(connector=connector) as session:
            tasks = []
            while self.to_visit and len(self.visited) < self.max_pages:
                url = self.to_visit.popleft()
                if url in self.visited:
                    continue
                self.visited.add(url)
                task = self._fetch_page(session, url)
                tasks.append(task)
                if len(tasks) >= self.concurrency:
                    await asyncio.gather(*tasks)
                    tasks = []
            if tasks:
                await asyncio.gather(*tasks)
        return self.results

    async def _fetch_page(self, session, url):
        try:
            use_headless = self.headless and self.headless.available
            text = None
            status = 0
            headers = {}

            if use_headless:
                result = await self.headless.render_page(url)
                if result and 'html' in result:
                    text = result['html']
                    status = 200
                    title = result.get('title', '')
                    page_url = result.get('url', url)
                else:
                    text = None

            if text is None:
                async with session.get(
                    url, timeout=aiohttp.ClientTimeout(total=self.timeout),
                    headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'},
                    ssl=False
                ) as resp:
                    text = await resp.text()
                    status = resp.status
                    headers = resp.headers

            soup = BeautifulSoup(text, 'html.parser')
            if not soup.title and not title:
                title = soup.title.string if soup.title else ''

            page_info = {
                'url': url,
                'status': status,
                'content_type': headers.get('Content-Type', '') if isinstance(headers, dict) else headers.get('Content-Type', ''),
                'content_length': len(text),
                'server': headers.get('Server', '') if isinstance(headers, dict) else headers.get('Server', ''),
                'title': title or (soup.title.string if soup.title else ''),
                'rendered_with_js': bool(use_headless and result and 'html' in (result or {})),
            }
            self.results['pages'].append(page_info)

            forms = extract_forms(soup, url)
            self.results['forms'].extend(forms)

            js_endpoints = extract_js_endpoints(soup, url)
            self.results['js_files'].extend(js_endpoints)

            for link in soup.find_all('a', href=True):
                href = link['href']
                full_url = urljoin(url, href)
                parsed = urlparse(full_url)
                if self.domain in parsed.netloc and full_url not in self.visited:
                    self.to_visit.append(full_url)
                elif self.domain not in parsed.netloc and full_url.startswith('http'):
                    self.results['external_links'].add(full_url)
                self.results['endpoints'].add(full_url)

        except Exception as e:
            self.results['pages'].append({'url': url, 'error': str(e)})
