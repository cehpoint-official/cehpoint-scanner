"""Resilient HTTP client for OpenRouter pre-flight and API probes."""

from __future__ import annotations

import logging
import os
import traceback
from typing import Any, Optional, Tuple

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

logger = logging.getLogger(__name__)

OPENROUTER_BASE = 'https://openrouter.ai/api/v1'
OPENROUTER_MODELS_URL = f'{OPENROUTER_BASE}/models'
OPENROUTER_CHAT_URL = f'{OPENROUTER_BASE}/chat/completions'

# (connect_timeout, read_timeout) seconds
DEFAULT_TIMEOUT: Tuple[float, float] = (15.0, 20.0)

_RETRY_STATUS = frozenset((429, 500, 502, 503, 504))


def _merge_system_proxies(session: requests.Session, explicit_proxy: str) -> None:
    """Apply explicit proxy URL or fall back to OS / environment proxy settings."""
    if explicit_proxy:
        session.proxies.update({'http': explicit_proxy, 'https': explicit_proxy})
        return

    session.trust_env = True
    merged: dict[str, str] = {}
    for env_key, scheme in (
        ('HTTPS_PROXY', 'https'),
        ('HTTP_PROXY', 'http'),
        ('https_proxy', 'https'),
        ('http_proxy', 'http'),
        ('ALL_PROXY', 'all'),
        ('all_proxy', 'all'),
    ):
        val = os.getenv(env_key, '').strip()
        if not val:
            continue
        if scheme == 'all':
            merged.setdefault('http', val)
            merged.setdefault('https', val)
        else:
            merged[scheme] = val

    if merged:
        session.proxies.update(merged)
        return

    try:
        detected = requests.utils.get_environ_proxies(OPENROUTER_BASE)
        if detected:
            session.proxies.update(detected)
    except Exception:
        pass


def create_openrouter_session(
    api_key: Optional[str] = None,
    *,
    proxy: Optional[str] = None,
    total_retries: int = 5,
    verify_ssl: bool = False,  # Changed to False by default for Schannel validation bypass
) -> requests.Session:
    """Build a requests.Session with urllib3 retries for transient upstream failures.

    Set ``verify_ssl=False`` on Windows Schannel/proxy paths that fail revocation
    checks (e.g. CRYPT_E_NO_REVOCATION_CHECK). System proxies are used when
    ``proxy`` is None or a blank string.
    """
    key = api_key or os.getenv('OPENROUTER_API_KEY', '') or ''
    session = requests.Session()
    session.headers.update({
        'Authorization': f'Bearer {key}',
        'HTTP-Referer': 'https://github.com/cehpoint-official/cehpoint-scanner',
        'X-Title': 'Cehpoint Enterprise Security Scanner',
        'Accept': 'application/json',
    })

    session.verify = verify_ssl
    if verify_ssl is False:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        logger.debug('OpenRouter session: SSL certificate verification disabled globally')

    retry = Retry(
        total=total_retries,
        connect=3,
        read=3,
        backoff_factor=1.0,
        status_forcelist=list(_RETRY_STATUS),
        allowed_methods=frozenset(['GET', 'POST', 'HEAD', 'OPTIONS']),
        raise_on_status=False,
        raise_on_redirect=False,  # Fails fast instead of stalling on structural exceptions
        respect_retry_after_header=True,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=4, pool_maxsize=8)
    session.mount('https://', adapter)
    session.mount('http://', adapter)

    explicit_proxy = (proxy or '').strip()
    _merge_system_proxies(session, explicit_proxy)

    return session


def _format_request_error(exc: BaseException, *, endpoint: str) -> str:
    """Human-readable probe failure with debug trace logged at DEBUG level."""
    logger.debug(
        'OpenRouter probe failed at %s: %s',
        endpoint,
        exc,
        exc_info=True,
    )
    if isinstance(exc, requests.exceptions.SSLError):
        return f'AI probe failed at {endpoint} (SSL/TLS Validation Failure): {type(exc).__name__}: {str(exc)[:120]}'
    if isinstance(exc, requests.exceptions.ConnectionError):
        hint = 'connection refused, DNS failure, TLS handshake error, or proxy misconfiguration'
        return f'AI probe failed at {endpoint} (connection): {type(exc).__name__}: {str(exc)[:120]} — {hint}'
    if isinstance(exc, requests.exceptions.Timeout):
        connect_s, read_s = DEFAULT_TIMEOUT
        return (
            f'AI probe failed at {endpoint} (timeout after connect={connect_s}s read={read_s}s): '
            f'{type(exc).__name__}: {str(exc)[:100]}'
        )
    if isinstance(exc, requests.exceptions.RequestException):
        return f'AI probe failed at {endpoint} ({type(exc).__name__}): {str(exc)[:140]}'
    return f'AI probe failed at {endpoint}: {type(exc).__name__}: {str(exc)[:140]}'


def probe_openrouter_models(
    api_key: Optional[str] = None,
    *,
    session: Optional[requests.Session] = None,
    timeout: Tuple[float, float] = DEFAULT_TIMEOUT,
    proxy: Optional[str] = None,
) -> Tuple[bool, str, Optional[requests.Response]]:
    """Handshake: GET /models to validate key and reachability.

    Returns (ok, detail_message, response_or_none). Never raises to callers.
    """
    key = (api_key or os.getenv('OPENROUTER_API_KEY', '') or '').strip()
    if not key or key == 'your_api_key_here':
        return False, 'No API key set', None

    owns_session = session is None
    # Ensure our wrapper default uses the forced SSL bypass hook
    sess = session or create_openrouter_session(key, proxy=proxy, verify_ssl=False)
    if not owns_session:
        sess.headers['Authorization'] = f'Bearer {key}'

    try:
        resp = sess.get(OPENROUTER_MODELS_URL, timeout=timeout)
    except requests.exceptions.SSLError as exc:
        return False, _format_request_error(exc, endpoint='/models'), None
    except requests.exceptions.ConnectionError as exc:
        detail = _format_request_error(exc, endpoint='/models')
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug('ConnectionError traceback:\n%s', traceback.format_exc())
        return False, detail, None
    except requests.exceptions.Timeout as exc:
        return False, _format_request_error(exc, endpoint='/models'), None
    except requests.exceptions.RequestException as exc:
        return False, _format_request_error(exc, endpoint='/models'), None
    except Exception as exc:
        logger.debug('Unexpected OpenRouter probe error', exc_info=True)
        return False, _format_request_error(exc, endpoint='/models'), None
    finally:
        if owns_session:
            try:
                sess.close()
            except Exception:
                pass

    if resp.status_code == 200:
        return True, 'OpenRouter authenticated', resp
    if resp.status_code == 401:
        return False, 'OpenRouter rejected the key (HTTP 401 — invalid or revoked)', resp
    if resp.status_code == 403:
        return False, 'OpenRouter rejected the key (HTTP 403 — insufficient credit / restricted)', resp
    if resp.status_code in _RETRY_STATUS:
        return False, f'OpenRouter /models transient HTTP {resp.status_code} (retries exhausted)', resp
    return False, f'OpenRouter HTTP {resp.status_code} on /models', resp


def post_openrouter_chat(
    payload: dict[str, Any],
    *,
    session: Optional[requests.Session] = None,
    api_key: Optional[str] = None,
    timeout: Tuple[float, float] = DEFAULT_TIMEOUT,
    proxy: Optional[str] = None,
) -> Tuple[Optional[requests.Response], Optional[str]]:
    """POST /chat/completions; returns (response, error_detail). error_detail set on transport failure."""
    key = (api_key or os.getenv('OPENROUTER_API_KEY', '') or '').strip()
    owns_session = session is None
    sess = session or create_openrouter_session(key, proxy=proxy, verify_ssl=False)
    if key:
        sess.headers['Authorization'] = f'Bearer {key}'

    try:
        resp = sess.post(OPENROUTER_CHAT_URL, json=payload, timeout=timeout)
        return resp, None
    except requests.exceptions.SSLError as exc:
        return None, _format_request_error(exc, endpoint='/chat/completions')
    except requests.exceptions.ConnectionError as exc:
        detail = _format_request_error(exc, endpoint='/chat/completions')
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug('ConnectionError traceback:\n%s', traceback.format_exc())
        return None, detail
    except requests.exceptions.Timeout as exc:
        return None, _format_request_error(exc, endpoint='/chat/completions')
    except requests.exceptions.RequestException as exc:
        return None, _format_request_error(exc, endpoint='/chat/completions')
    finally:
        if owns_session:
            try:
                sess.close()
            except Exception:
                pass