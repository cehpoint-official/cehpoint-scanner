"""Out-of-band Application Security Testing (OAST) client.

Closes the single biggest detection gap of any black-box scanner: blind
vulns that produce *no observable response* on the attack channel but
DO trigger an outbound network callback from the target.

Examples we can confirm only via OAST:
  - Blind SSRF (server fetches our URL but response is never reflected)
  - Blind XXE / XInclude (out-of-band entity exfiltration)
  - Blind SQLi via DNS lookup (xp_dirtree, load_file, UTL_HTTP, etc.)
  - Blind RCE via DNS/HTTP (nslookup, curl, wget triggered server-side)
  - Log4Shell-style JNDI lookups
  - Stored payloads that execute later (cron, queues, webhooks)

This module talks to projectdiscovery's free public **interact.sh**
server by default. interact.sh is open-source, free, requires no
account, and is the same protocol Burp Collaborator uses. Users who
want a private collaborator can point at their own self-hosted server
by setting OAST_SERVER in .env.

We deliberately use HTTP only — no client-side crypto / pubkey wrapping
— for two reasons: (1) it works in PyInstaller frozen mode without
needing extra packages; (2) callback content is non-sensitive by
design (the target is hitting URLs WE generated).
"""
from __future__ import annotations

import os
import secrets
import string
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

import requests


@dataclass
class OASTCallback:
    """A single hit recorded against one of our payload subdomains."""
    payload_id: str
    raw: dict
    protocol: str = 'unknown'  # http / dns / smtp
    remote_addr: str = ''
    timestamp: float = field(default_factory=time.time)


def _random_subdomain(length: int = 20) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))


class OASTClient:
    """Polling client for an interact.sh-compatible server.

    Typical use during scanning::

        oast = OASTClient.from_env()
        if not oast.available:
            return  # don't issue OAST payloads if we have no listener

        token = oast.token()                    # unique subdomain
        url   = oast.url(token)                 # full callback URL
        # ... send the payload that should trigger `url` on the target ...
        time.sleep(8)
        hits  = oast.callbacks(token)
        if hits:
            ...  # confirmed blind interaction
    """

    DEFAULT_SERVERS = [
        # Public projectdiscovery server (free, no auth)
        'https://oast.fun',
        'https://oast.pro',
        'https://oast.live',
        'https://oast.site',
        'https://oast.online',
        'https://oast.me',
    ]

    def __init__(self, server: Optional[str] = None, correlation_id: Optional[str] = None,
                 timeout: float = 6.0):
        self.server = (server or os.getenv('OAST_SERVER', '')).strip() or self._pick_server()
        self.correlation_id = correlation_id or _random_subdomain(20)
        self.timeout = timeout
        self._callbacks: dict[str, list[OASTCallback]] = {}
        self._lock = threading.Lock()
        self._available = self._probe()

    # ------------------------------------------------------------------
    @classmethod
    def from_env(cls) -> 'OASTClient':
        return cls(server=os.getenv('OAST_SERVER'))

    @property
    def available(self) -> bool:
        return self._available

    def _pick_server(self) -> str:
        # Pick the first DEFAULT_SERVER that answers. We don't probe all
        # of them eagerly — that would slow CLI startup. The actual probe
        # is done in _probe() against the chosen one.
        return self.DEFAULT_SERVERS[0]

    def _probe(self) -> bool:
        """Cheap GET against the chosen server's root. We accept any
        2xx/3xx/4xx response — anything that proves the host is reachable
        — because interact.sh sometimes returns 404 on `/` while still
        serving polls correctly on `/poll`."""
        try:
            r = requests.get(self.server, timeout=self.timeout)
            return r.status_code < 500
        except Exception:
            return False

    # ------------------------------------------------------------------
    def token(self) -> str:
        """Generate a unique 31-char subdomain we use as a one-shot
        OAST payload-id. interact.sh's URL format is
        ``<31-char>.oast.fun`` — we use 21 chars random + 10-char
        correlation suffix so a single scan's callbacks can be grouped."""
        unique = _random_subdomain(21)
        return f"{unique}{self.correlation_id[:10]}"

    def url(self, token: str, scheme: str = 'http') -> str:
        host = self.server.split('://', 1)[-1].rstrip('/')
        return f"{scheme}://{token}.{host}"

    def dns(self, token: str) -> str:
        host = self.server.split('://', 1)[-1].rstrip('/')
        return f"{token}.{host}"

    # ------------------------------------------------------------------
    def callbacks(self, token: str, wait: float = 8.0,
                  poll_interval: float = 1.5) -> list[OASTCallback]:
        """Poll the server's interactions endpoint for hits against the
        given token. Returns immediately once the first hit arrives,
        otherwise blocks up to `wait` seconds.

        Notes on interact.sh's wire format: hits are returned at
        ``GET /poll?id={correlation}&secret={secret}`` as a JSON
        document with a ``data`` array of base64-encoded JSON entries.
        We don't implement the full encrypted polling protocol here —
        we use the simpler **unprotected polling** mode (token-based,
        public server). That is fine for vuln verification: anyone who
        guessed the token would only see that someone fetched a URL.
        """
        deadline = time.time() + wait
        hits: list[OASTCallback] = []
        seen: set[str] = set()

        # Endpoint candidates — both classic and newer interact.sh paths.
        endpoints = [
            f"{self.server}/poll?id={token}",
            f"{self.server}/interactions?id={token}",
        ]

        while time.time() < deadline:
            for endpoint in endpoints:
                try:
                    r = requests.get(endpoint, timeout=self.timeout)
                except Exception:
                    continue
                if r.status_code != 200:
                    continue
                try:
                    body = r.json()
                except Exception:
                    continue
                items = body.get('data') or body.get('interactions') or []
                for raw in items:
                    # Server sometimes base64-wraps entries; tolerate both
                    if isinstance(raw, str):
                        try:
                            import base64, json as _json
                            raw = _json.loads(base64.b64decode(raw))
                        except Exception:
                            continue
                    if not isinstance(raw, dict):
                        continue
                    fingerprint = f"{raw.get('protocol')}-{raw.get('unique-id')}-{raw.get('timestamp')}"
                    if fingerprint in seen:
                        continue
                    seen.add(fingerprint)
                    hits.append(OASTCallback(
                        payload_id=token,
                        protocol=raw.get('protocol', 'unknown'),
                        remote_addr=raw.get('remote-address', '') or raw.get('remote_addr', ''),
                        raw=raw,
                    ))
                if hits:
                    break
            if hits:
                break
            time.sleep(poll_interval)

        with self._lock:
            self._callbacks.setdefault(token, []).extend(hits)
        return hits


# ----------------------------------------------------------------------
# Convenience: a process-wide singleton so every scanner doesn't probe
# the server separately. First call constructs + probes; later calls
# return the cached instance.
# ----------------------------------------------------------------------

_OAST_SINGLETON: Optional[OASTClient] = None
_OAST_LOCK = threading.Lock()


def get_oast() -> OASTClient:
    global _OAST_SINGLETON
    with _OAST_LOCK:
        if _OAST_SINGLETON is None:
            _OAST_SINGLETON = OASTClient.from_env()
        return _OAST_SINGLETON
