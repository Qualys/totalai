"""Minimal read-only Qualys API client (standard library only).

Credentials stay in this process: they are never sent to the browser, written to disk or logged.
HTTPS_PROXY / NO_PROXY / SSL_CERT_FILE work through urllib as usual.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "ai-inventory-view/1.0"
sleep = time.sleep  # module-level so tests can patch it
RATE_LIMIT_RETRIES = 4  # HTTP 429: retries on top of the normal ones, waiting Retry-After or 5, 10, 20, 40 s (max 60)


class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never forward credentials to another host (or over plain http) when a redirect is followed."""
    SECRET = ("Authorization", "Clientid", "Clientsecret")

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            old, nu = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(new.full_url)
            if (old.hostname, old.port) != (nu.hostname, nu.port) or nu.scheme != "https":
                for h in self.SECRET:
                    new.headers.pop(h, None)
                    new.unredirected_hdrs.pop(h, None)
        return new


_OPENER = urllib.request.build_opener(_RedirectHandler)  # keeps the default proxy / HTTPS handlers


def _urlopen(req, timeout):
    return _OPENER.open(req, timeout=timeout)


def _rate_wait(e: urllib.error.HTTPError, n: int) -> float:
    """Seconds to wait before rate-limit retry n (0-based): Retry-After when the server sends one, else 5, 10, 20, 40; max 60."""
    try:
        ra = float((e.headers or {}).get("Retry-After") or "")
    except (TypeError, ValueError):
        ra = None
    return min(60.0, ra if ra is not None and ra >= 0 else 5.0 * 2 ** n)

PLATFORMS = {  # short name -> (VM API, gateway). Source: https://www.qualys.com/platform-identification
    "us01": ("https://qualysapi.qualys.com", "https://gateway.qg1.apps.qualys.com"),
    "us02": ("https://qualysapi.qg2.apps.qualys.com", "https://gateway.qg2.apps.qualys.com"),
    "us03": ("https://qualysapi.qg3.apps.qualys.com", "https://gateway.qg3.apps.qualys.com"),
    "us04": ("https://qualysapi.qg4.apps.qualys.com", "https://gateway.qg4.apps.qualys.com"),
    "gov01": ("https://qualysapi.gov1.qualys.us", "https://gateway.gov1.qualys.us"),
    "eu01": ("https://qualysapi.qualys.eu", "https://gateway.qg1.apps.qualys.eu"),
    "eu02": ("https://qualysapi.qg2.apps.qualys.eu", "https://gateway.qg2.apps.qualys.eu"),
    "eu03": ("https://qualysapi.qg3.apps.qualys.it", "https://gateway.qg3.apps.qualys.it"),
    "in01": ("https://qualysapi.qg1.apps.qualys.in", "https://gateway.qg1.apps.qualys.in"),
    "ca01": ("https://qualysapi.qg1.apps.qualys.ca", "https://gateway.qg1.apps.qualys.ca"),
    "ae01": ("https://qualysapi.qg1.apps.qualys.ae", "https://gateway.qg1.apps.qualys.ae"),
    "uk01": ("https://qualysapi.qg1.apps.qualys.co.uk", "https://gateway.qg1.apps.qualys.co.uk"),
    "au01": ("https://qualysapi.qg1.apps.qualys.com.au", "https://gateway.qg1.apps.qualys.com.au"),
    "ksa01": ("https://qualysapi.qg1.apps.qualysksa.com", "https://gateway.qg1.apps.qualysksa.com"),
}
PLATFORM_NAMES = {"us01": "US Platform 1", "us02": "US Platform 2", "us03": "US Platform 3", "us04": "US Platform 4",
                  "gov01": "US Gov Platform 1", "eu01": "EU Platform 1", "eu02": "EU Platform 2",
                  "eu03": "EU Platform 3", "in01": "India Platform 1", "ca01": "Canada Platform 1",
                  "ae01": "UAE Platform 1", "uk01": "UK Platform 1", "au01": "Australia Platform 1",
                  "ksa01": "KSA Platform 1"}


class QualysError(RuntimeError):
    """An API call failed; the message is safe to show (no credentials)."""


class QualysTimeout(QualysError):
    """A VM API request got no complete answer within the timeout (raised when the caller handles timeouts itself)."""


# Seconds one VM API request may take. A detection call over a whole large subscription can be slow (Qualys reads every
# host before it answers); a detection page that still times out is asked for again in half the size (collect.vm_pages).
API_TIMEOUT = int(os.environ.get("QUALYS_API_TIMEOUT") or 900)


def _unquote(v: str) -> str:
    """One surrounding quote pair is removed; inside double quotes \\ and \" are unescaped."""
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        q, v = v[0], v[1:-1]
        if q == '"':
            v = re.sub(r'\\(["\\])', r"\1", v)
    return v


def load_env(path: str | None) -> dict:
    """KEY=VALUE file (BOM, CRLF, quotes and comments are fine). Environment variables win."""
    env: dict = {}
    if path and os.path.exists(path):
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    k = k.strip()
                    if k.startswith("export "):
                        k = k[7:].strip()
                    env[k] = _unquote(v.strip())
    file_keys = set(env)
    for k in ENV_ALIASES:  # other common names in the file count as the canonical one (canonical wins)
        for alias in ENV_ALIASES[k]:
            if not env.get(k) and env.get(alias):
                env[k] = env[alias]
    from_alias = set()
    for k in ENV_ALIASES:  # environment variables win over the file, canonical name first
        for name in (k, *ENV_ALIASES[k]):
            if os.environ.get(name):
                env[k] = os.environ[name]
                if name != k:
                    from_alias.add(k)
                break
    if env.get("QUALYS_POD"):  # an explicit platform beats URLs that only came from other tools' names
        for k in ("QUALYS_API_URL", "QUALYS_GATEWAY_URL"):
            if k in from_alias or (k not in os.environ and k not in file_keys):
                env.pop(k, None)
    return env


# canonical environment name -> other names accepted for it (QUALYS_USERNAME / QUALYS_API_BASE / ... as other Qualys tools use)
ENV_ALIASES = {
    "QUALYS_USER": ("QUALYS_USERNAME",), "QUALYS_PASS": ("QUALYS_PASSWORD",),
    "QUALYS_CLIENT_ID": (), "QUALYS_CLIENT_SECRET": (),
    "QUALYS_POD": ("QUALYS_PLATFORM",),
    "QUALYS_API_URL": ("QUALYS_API_BASE", "QUALYS_API_SERVER"), "QUALYS_GATEWAY_URL": ("QUALYS_GATEWAY",),
}


def pod_from_url(url: str | None) -> str | None:
    """A known platform's VM API or gateway URL -> its key ('https://gateway.qg1.apps.qualys.ca' -> 'ca01')."""
    u = (url or "").strip().rstrip("/").lower()
    for pod, urls in PLATFORMS.items():
        if u and u in urls:
            return pod
    return None


def normalize_pod(v) -> str:
    """'US2', 'us02', 'qg2', 'CA1', 'ksa1' -> the PLATFORMS key ('us02', 'ca01', 'ksa01')."""
    s = re.sub(r"[\s_-]", "", str(v or "").lower())
    m = re.fullmatch(r"([a-z]+?)0*(\d)", s)
    if m:
        k = f"{m.group(1)}0{m.group(2)}"
        if k in PLATFORMS:
            return k
    return s


def endpoints(env: dict) -> tuple[str, str]:
    """(VM API base, gateway base) from QUALYS_POD, or explicit QUALYS_API_URL + QUALYS_GATEWAY_URL."""
    api, gw = env.get("QUALYS_API_URL"), env.get("QUALYS_GATEWAY_URL")
    if api and gw:
        for k, v in (("QUALYS_API_URL", api), ("QUALYS_GATEWAY_URL", gw)):
            if not v.lower().startswith("https://"):
                raise QualysError(f"{k} must start with https:// (got {v.split('?')[0][:80]})")
        return api.rstrip("/"), gw.rstrip("/")
    pod = normalize_pod(env.get("QUALYS_POD")) if env.get("QUALYS_POD") else (pod_from_url(api) or pod_from_url(gw) or "")
    if pod not in PLATFORMS:
        raise QualysError(f"Set QUALYS_POD to one of: {' '.join(PLATFORMS)} "
                          "(or set both QUALYS_API_URL and QUALYS_GATEWAY_URL, or one of them for a known platform)")
    return PLATFORMS[pod]


def _http_error(e: urllib.error.HTTPError, what: str) -> QualysError:
    try:
        body = e.read().decode("utf-8", "replace")[:300]
    except Exception:
        body = ""
    finally:
        e.close()
    hint = {401: "wrong username/password, or the user has no API access",
            403: "this user has no access to it (module or permission missing)",
            404: "not available on this platform or subscription",
            429: "rate limited"}.get(e.code, "")
    return QualysError(f"{what}: HTTP {e.code}" + (f" - {hint}" if hint else "") + (f" ({body.strip()})" if body.strip() and e.code not in (401,) else ""))


class Qualys:
    def __init__(self, user: str | None, password: str | None, api: str, gateway: str, timeout: int = 300,
                 client_id: str | None = None, client_secret: str | None = None):
        """Username + password, or an OAuth client (client ID + secret, from Auth ID Client Management)."""
        self.client_id, self._secret = (client_id or None), (client_secret or None)
        if not (self.client_id and self._secret) and not (user and password):
            raise QualysError("Set QUALYS_CLIENT_ID + QUALYS_CLIENT_SECRET, or QUALYS_USER + QUALYS_PASS, in .env")
        self.user, self._pw = user, password
        self.api, self.gw = api.rstrip("/"), gateway.rstrip("/")
        self.timeout = timeout
        self._tok, self._tok_at = None, 0.0
        self.calls = 0
        self._lock = threading.Lock()  # token login / refresh and the call counter are shared by worker threads

    def _count(self) -> None:
        with self._lock:
            self.calls += 1

    # ── gateway (JWT) ───────────────────────────────────────────────────
    def _client_token(self) -> str:
        """JWT for an OAuth client: POST /auth/oauth (subscription-level client) or /auth/oidc (user-level client),
        with clientId / clientSecret headers. The reply is the raw JWT, valid 4 hours."""
        last = None
        for path in ("/auth/oauth", "/auth/oidc"):
            req = urllib.request.Request(self.gw + path, b"", {"clientId": self.client_id, "clientSecret": self._secret,
                                                               "User-Agent": UA}, method="POST")
            try:
                with _urlopen(req, timeout=60) as r:
                    tok = r.read().decode().strip()
                if tok.count(".") == 2:
                    return tok
                last = QualysError(f"Token request {path}: unexpected reply")
            except urllib.error.HTTPError as e:
                last = _http_error(e, f"Token request {path}")
                if e.code not in (400, 401, 403, 404):
                    raise last from None
            except urllib.error.URLError as e:
                raise QualysError(f"Cannot reach {self.gw} ({e.reason}) - check network / proxy") from None
        raise QualysError(f"OAuth client login failed (check the client ID / secret and that the client is enabled): {last}")

    def token(self) -> str:
        with self._lock:
            return self._token()

    def _drop_token(self, bad: str) -> None:
        with self._lock:
            if self._tok == bad:  # another thread may already have logged in again
                self._tok = None

    def _token(self) -> str:
        if not self._tok or time.time() - self._tok_at > 3000:
            if self.client_id:
                self._tok, self._tok_at = self._client_token(), time.time()
                return self._tok
            data = urllib.parse.urlencode(dict(username=self.user, password=self._pw, token="true")).encode()
            req = urllib.request.Request(self.gw + "/auth", data, {
                "Content-Type": "application/x-www-form-urlencoded", "User-Agent": UA})
            try:
                with _urlopen(req, timeout=60) as r:
                    self._tok = r.read().decode().strip()
            except urllib.error.HTTPError as e:
                raise _http_error(e, "Gateway login") from None
            except urllib.error.URLError as e:
                raise QualysError(f"Cannot reach {self.gw} ({e.reason}) - check network / proxy") from None
            self._tok_at = time.time()
        return self._tok

    def gw_call(self, method: str, path: str, body=None, content_type: str = "application/json",
                retries: int = 3, ok_empty=(204,)):
        """Gateway call. JSON response -> dict/list; 204 / empty -> {}."""
        attempt, limited = 0, 0
        while attempt < retries:
            tok = self.token()
            h = {"Authorization": "Bearer " + tok, "User-Agent": UA, "Accept": "application/json"}
            data = None
            if body is not None:
                data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
                h["Content-Type"] = content_type
            elif method == "POST":
                data = b""
            req = urllib.request.Request(self.gw + path, data, h, method=method)
            self._count()
            attempt += 1
            try:
                with _urlopen(req, timeout=self.timeout) as r:
                    if r.status in ok_empty:
                        return {}
                    txt = r.read().decode()
                return json.loads(txt) if txt.strip() else {}
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 1:
                    self._drop_token(tok)
                    e.close()
                    continue
                if e.code == 429 and limited < RATE_LIMIT_RETRIES:
                    wait = _rate_wait(e, limited)
                    limited += 1
                    attempt -= 1  # rate limiting has its own retry budget
                    e.close()
                    sleep(wait)
                    continue
                if e.code in (502, 503, 504) and attempt < retries:
                    e.close()
                    sleep(5 * attempt)
                    continue
                raise _http_error(e, f"{method} {path.split('?')[0]}") from None
            except (urllib.error.URLError, TimeoutError) as e:
                if attempt < retries:
                    sleep(5 * attempt)
                    continue
                raise QualysError(f"Cannot reach {self.gw} ({getattr(e, 'reason', e)}) - check network / proxy") from None
        raise QualysError(f"{method} {path.split('?')[0]}: gave up after {retries} attempts")

    # ── VM API (Basic auth, XML) ────────────────────────────────────────
    def api_call(self, path: str, params: dict, retries: int = 3, retry_timeouts: bool = True) -> str:
        """retry_timeouts=False: a timeout raises QualysTimeout at once, so the caller can ask for less."""
        attempt, limited = 0, 0
        while attempt < retries:
            # OAuth client: the same JWT works on the classic API (/api/2.0 and later); otherwise Basic auth
            auth = ("Bearer " + self.token()) if self.client_id else \
                "Basic " + base64.b64encode(f"{self.user}:{self._pw}".encode()).decode()
            h = {"Authorization": auth, "X-Requested-With": UA, "User-Agent": UA}
            req = urllib.request.Request(self.api + path, urllib.parse.urlencode(params).encode(), h, method="POST")
            self._count()
            attempt += 1
            try:
                with _urlopen(req, timeout=API_TIMEOUT) as r:
                    return r.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                if e.code == 429 and limited < RATE_LIMIT_RETRIES:
                    wait = _rate_wait(e, limited)
                    limited += 1
                    attempt -= 1
                    e.close()
                    sleep(wait)
                    continue
                if e.code in (409, 502, 503, 504) and attempt < retries:  # 409 = concurrency limit
                    e.close()
                    sleep(15 * attempt)
                    continue
                raise _http_error(e, f"POST {path}") from None
            except (urllib.error.URLError, TimeoutError, http.client.IncompleteRead, ConnectionResetError) as e:
                timed_out = isinstance(e, TimeoutError) or isinstance(getattr(e, "reason", None), TimeoutError)
                if timed_out and not retry_timeouts:
                    raise QualysTimeout(f"POST {path}: no answer in {API_TIMEOUT}s") from None
                if attempt < retries:
                    sleep(10 * attempt)
                    continue
                if timed_out:
                    raise QualysError(f"POST {path}: no answer in {API_TIMEOUT}s after {retries} tries - set "
                                      f"QUALYS_API_TIMEOUT higher, or narrow the run with --tags") from None
                raise QualysError(f"Cannot reach {self.api} ({getattr(e, 'reason', e)}) - check network / proxy") from None
        raise QualysError(f"POST {path}: gave up after {retries} attempts")
