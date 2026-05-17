import asyncio
import requests
import re
from urllib.parse import urljoin, urlparse


class FormAuthenticator:
    def __init__(self, target_url, username, password, timeout=15):
        self.target_url = target_url
        self.username = username
        self.password = password
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        })
        self._auth_cookies = {}
        self._auth_headers = {}

    def authenticate(self, allow_playwright: bool = True):
        """Try requests-based login first; fall back to Playwright for JS-heavy
        logins (Auth0, Okta, multi-step OTP, SPAs that render the form via JS).

        ``allow_playwright`` defaults to True. Set False to force the
        lightweight requests-only path.
        """
        login_urls = self._find_login_urls()
        for url in login_urls:
            result = self._try_login(url)
            if result:
                return result
        form_page = self._crawl_for_login_form()
        if form_page:
            result = self._try_login(form_page)
            if result:
                return result

        if allow_playwright:
            pw = self._try_playwright_login()
            if pw:
                return pw
        return None

    def _try_playwright_login(self):
        """Use a real Chromium browser to handle JS-rendered login forms.

        Detects username/password inputs by name/id/type heuristic, fills
        them, submits the form, and returns the cookie jar after
        navigation settles. Safe no-op if Playwright is not installed.
        """
        try:
            from playwright.async_api import async_playwright  # type: ignore
        except ImportError:
            return None

        async def _run():
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    headless=True,
                    args=['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
                )
                context = await browser.new_context(
                    user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                    ignore_https_errors=True,
                )
                page = await context.new_page()
                try:
                    candidates = self._find_login_urls() or [self.target_url]
                    for url in candidates[:3]:
                        try:
                            await page.goto(url, wait_until='domcontentloaded',
                                            timeout=self.timeout * 1000)
                        except Exception:
                            continue
                        try:
                            await page.wait_for_load_state('networkidle', timeout=8000)
                        except Exception:
                            pass

                        user_sel = (
                            'input[type=email], input[name*=user i], input[name*=email i], '
                            'input[id*=user i], input[id*=email i], input[autocomplete=username]'
                        )
                        pass_sel = (
                            'input[type=password], input[name*=pass i], '
                            'input[id*=pass i], input[autocomplete=current-password]'
                        )
                        user_locator = page.locator(user_sel).first
                        pass_locator = page.locator(pass_sel).first
                        if await user_locator.count() == 0 or await pass_locator.count() == 0:
                            continue
                        try:
                            await user_locator.fill(self.username, timeout=4000)
                            await pass_locator.fill(self.password, timeout=4000)
                        except Exception:
                            continue

                        submit = page.locator(
                            'button[type=submit], input[type=submit], '
                            'button:has-text("Sign in"), button:has-text("Log in"), '
                            'button:has-text("Login")'
                        ).first
                        try:
                            if await submit.count() > 0:
                                async with page.expect_navigation(
                                        timeout=self.timeout * 1000,
                                        wait_until='networkidle'):
                                    await submit.click()
                            else:
                                await pass_locator.press('Enter')
                                await page.wait_for_load_state('networkidle',
                                                               timeout=self.timeout * 1000)
                        except Exception:
                            pass

                        cookies = await context.cookies()
                        if cookies:
                            jar = {c['name']: c['value'] for c in cookies}
                            self._auth_cookies = jar
                            for c in cookies:
                                self.session.cookies.set(
                                    c['name'], c['value'],
                                    domain=c.get('domain') or urlparse(self.target_url).hostname,
                                    path=c.get('path', '/'),
                                )
                            verify = self.session.get(self.target_url,
                                                      timeout=self.timeout, verify=False)
                            auth_indicators = ('logout', 'sign out', 'my account', 'profile', 'dashboard')
                            looks_authed = any(x in (verify.text or '').lower() for x in auth_indicators)
                            return {
                                'cookies': jar,
                                'session': self.session,
                                'method': 'playwright_login',
                                'url': url,
                                'confidence': 'high' if looks_authed else 'medium',
                            }
                    return None
                finally:
                    await context.close()
                    await browser.close()

        try:
            try:
                loop = asyncio.get_event_loop()
                if loop.is_running():
                    raise RuntimeError('event loop already running')
            except RuntimeError:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
            return loop.run_until_complete(_run())
        except Exception:
            return None

    def _find_login_urls(self):
        candidates = ['/login', '/signin', '/auth/login', '/account/login',
                      '/user/login', '/admin/login', '/wp-login.php',
                      '/administrator/', '/admin/', '/login.php', '/signin.php']
        parsed = urlparse(self.target_url)
        base = f'{parsed.scheme}://{parsed.netloc}'
        found = []
        for path in candidates:
            url = base + path
            try:
                r = self.session.get(url, timeout=self.timeout, verify=False)
                if r.status_code in (200, 401, 403):
                    if any(x in r.text.lower() for x in ['password', 'login', 'sign in', 'log in']):
                        found.append(url)
            except:
                pass
        return found

    def _crawl_for_login_form(self):
        try:
            r = self.session.get(self.target_url, timeout=self.timeout, verify=False)
            form_patterns = [
                r'<form[^>]*action=["\']([^"\']+)["\']',
                r'<input[^>]*type=["\']password["\']',
                r'<input[^>]*name=["\'](password|passwd|pwd)["\']',
            ]
            html = r.text
            for pattern in form_patterns[1:]:
                if re.search(pattern, html, re.I):
                    m = re.search(form_patterns[0], html, re.I)
                    if m:
                        action = m.group(1)
                        return urljoin(self.target_url, action)
                    return self.target_url
        except:
            pass
        return None

    def _try_login(self, login_url):
        try:
            r = self.session.get(login_url, timeout=self.timeout, verify=False)
            html = r.text

            csrf_token = None
            csrf_patterns = [
                r'<input[^>]*name=["\'](csrf_token|_token|csrfmiddlewaretoken|authenticity_token)["\'][^>]*value=["\']([^"\']+)["\']',
                r'<meta[^>]*name=["\']csrf-token["\'][^>]*content=["\']([^"\']+)["\']',
                r'<input[^>]*name=["\']csrf"[\'][^>]*value=["\']([^"\']+)["\']',
            ]
            for pattern in csrf_patterns:
                m = re.search(pattern, html, re.I)
                if m:
                    groups = m.groups()
                    csrf_token = groups[-1] if len(groups) > 1 else groups[0]
                    break

            form_data = {}
            input_pattern = re.compile(r'<input[^>]*name=["\']([^"\']+)["\'][^>]*', re.I)
            for m in input_pattern.finditer(html):
                name = m.group(1).lower()
                value_m = re.search(r'value=["\']([^"\']*)["\']', m.group())
                value = value_m.group(1) if value_m else ''
                form_data[m.group(1)] = value

            username_fields = ['username', 'user_login', 'email', 'user', 'login', 'log']
            password_fields = ['password', 'passwd', 'pwd', 'pass', 'user_pass']

            user_key = next((k for k in form_data if k.lower() in username_fields), 'username')
            pass_key = next((k for k in form_data if k.lower() in password_fields), 'password')

            form_data[user_key] = self.username
            form_data[pass_key] = self.password

            if csrf_token:
                for key, val in form_data.items():
                    if key in ('csrfmiddlewaretoken', 'authenticity_token', '_token', 'csrf'):
                        form_data[key] = csrf_token
                        break
                    if 'csrf' in key.lower():
                        form_data[key] = csrf_token
                        break

            content_type = 'application/x-www-form-urlencoded'
            login_result = self.session.post(
                login_url, data=form_data, timeout=self.timeout,
                headers={'Content-Type': content_type}, allow_redirects=True,
                verify=False,
            )

            if login_result.status_code in (200, 302, 301):
                cookie_jar = self.session.cookies.get_dict()
                if cookie_jar:
                    self._auth_cookies = cookie_jar
                    redirect_check = self.session.get(self.target_url, timeout=self.timeout, verify=False)
                    auth_indicators = ['logout', 'my account', 'profile', 'dashboard', 'welcome']
                    if any(x in redirect_check.text.lower() for x in auth_indicators):
                        return {
                            'cookies': cookie_jar,
                            'session': self.session,
                            'method': 'form_login',
                            'url': login_url,
                        }
                    return {
                        'cookies': cookie_jar,
                        'session': self.session,
                        'method': 'form_login',
                        'url': login_url,
                    }
        except:
            pass
        return None

    def get_auth_session(self):
        return self.session, self._auth_cookies
