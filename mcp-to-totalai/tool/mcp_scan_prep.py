#!/usr/bin/env python3
"""
mcp_scan_prep.py - find MCP servers from VMDR QID 48288, classify how sure we
are, and give the URL to confirm and scan in TotalAI.

Flow (read-only):
  1-2. Detections VMDR host detection API, qids=48288[,5004519], show_results=1
                  -> the flagged hosts plus the probe reply / process list.
                  One call by default: the API cost is the subscription-wide QID
                  filter (it reads every host in scope), not the result text.
                  --two-step: host list (show_results=0) then details by host ID.
                  --ids:      details for known host IDs only.
  3. Classify     one row per host + port (see VERDICTS below)
  4. Cross-check  (optional, --totalai) TotalAI MCP assets, matched on
                  host + port, so you can see what is already onboarded

QID 48288 "Model Context Protocol (MCP) Server Detected" carries Qualys' own
label in the first line of RESULTS:
  "Model Context Protocol (MCP) Server detected on N port."   -> DETECTED
  "Potential Model Context Protocol (MCP) Server detected..."  -> POTENTIAL
  process list (no port, agent)                                -> AGENT
QID 5004519 "MCP SDK Detected" (agent) -> SDK

VERDICTS (our read of the RESULTS text, strongest first):
  definitive          the probe got an MCP reply: an SSE endpoint event
                      ("event: endpoint" or "data: .../messages...") or a
                      JSON-RPC initialize result. URL comes from the probe.
  likely_network      the port answered with a JSON-RPC error (typically a
                      stateful server wanting a session ID) - MCP, not confirmed.
  likely_agent        agent saw an MCP server process listening on --port N.
                      Path is inferred from the transport - verify first.
  auth_required       401/403 with an OAuth challenge (MCP authorization spec).
  self_described      the port returned JSON calling itself MCP ("mcp": true,
                      an endpoints list) but no protocol handshake.
  local_only          agent saw a server bound to 127.0.0.1/localhost.
  agent_no_port       agent saw an MCP process with no port (stdio).
  false_positive_echo server echoed our request back (not MCP).
  weak                port answered, but not with MCP (often a web page).
  sdk_only            MCP library installed, no running server seen.

Credentials: QUALYS_USER / QUALYS_PASS (or QUALYS_USERNAME / QUALYS_PASSWORD),
optionally loaded from --env-file. The user needs VM API access; --totalai
also needs TotalAI.

Usage:
  python3 mcp_scan_prep.py --env-file .env -o mcp_servers.xlsx
  python3 mcp_scan_prep.py --env-file .env --totalai --save-xml raw/ -o out.xlsx
  python3 mcp_scan_prep.py --from-xml raw/*.xml -o out.csv          # offline
"""
import argparse, base64, csv, html, http.client, json, os, re, socket, sys, time
import urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET

import mcp_evidence as mev                         # noqa: E402  shared process rules + redaction

QID_SERVER, QID_SDK = 48288, 5004519
PODS = {  # short name -> (VM API, gateway)
    "us01": ("https://qualysapi.qualys.com", "https://gateway.qg1.apps.qualys.com"),
    "us02": ("https://qualysapi.qg2.apps.qualys.com", "https://gateway.qg2.apps.qualys.com"),
    "us03": ("https://qualysapi.qg3.apps.qualys.com", "https://gateway.qg3.apps.qualys.com"),
    "us04": ("https://qualysapi.qg4.apps.qualys.com", "https://gateway.qg4.apps.qualys.com"),
    "eu01": ("https://qualysapi.qualys.eu", "https://gateway.qg1.apps.qualys.eu"),
    "eu02": ("https://qualysapi.qg2.apps.qualys.eu", "https://gateway.qg2.apps.qualys.eu"),
    "ca01": ("https://qualysapi.qg1.apps.qualys.ca", "https://gateway.qg1.apps.qualys.ca"),
    "in01": ("https://qualysapi.qg1.apps.qualys.in", "https://gateway.qg1.apps.qualys.in"),
}
ORDER = ["definitive", "likely_network", "likely_agent", "auth_required", "self_described",
         "local_only", "agent_no_port", "false_positive_echo", "weak", "sdk_only"]
CONFIDENCE = {"definitive": "High", "likely_network": "Medium", "likely_agent": "Medium",
              "auth_required": "Medium", "self_described": "Medium", "local_only": "Low",
              "agent_no_port": "Low", "sdk_only": "Low", "false_positive_echo": "None", "weak": "None"}
ACTION = {
    "definitive": "Create MCP server in TotalAI with this URL and scan",
    "likely_network": "Real endpoint that rejected the probe (usually needs a session) - create and scan",
    "likely_agent": "Verify with one initialize handshake, then create and scan",
    "auth_required": "MCP behind OAuth - get credentials, then create and scan with auth",
    "self_described": "Says it is MCP but did not handshake - verify the listed endpoint first",
    "local_only": "Bound to localhost - not reachable for a network scan",
    "agent_no_port": "stdio server (no port) - not network-scannable",
    "false_positive_echo": "Dismiss - echo server, not MCP",
    "weak": "Do not scan - port answered but not with MCP",
    "sdk_only": "Signal only - MCP library installed, no server seen",
}
UA = "mcp_scan_prep/2.0"
# network hiccups worth a retry (HTTPError is handled separately, before these)
RETRYABLE = (urllib.error.URLError, TimeoutError, socket.timeout, http.client.IncompleteRead, ConnectionResetError)
log = lambda *a: print(*a, file=sys.stderr, flush=True)
clock = time.time                                 # the run's clock (mcp_detect_to_scan pins it for a resumed plan)

# ================================================================ HTTP
# Seconds one VM API request may take. A detection call over a whole large subscription can be slow (Qualys reads every
# host before it answers), so this is generous; a page that still times out is asked for again in half the size.
API_TIMEOUT = int(os.environ.get("QUALYS_API_TIMEOUT") or 900)
MIN_PAGE = 10                                     # smallest truncation_limit a timed-out page is cut down to
# Hosts per detection page. Every page costs about as much server time as the first (us02: ~70 s each, however
# small), so pages stay large and are cut down only when one times out.
PAGE = 500


class VMApiError(RuntimeError):
    """A VM API call failed for good (raised instead of exiting when the caller can carry on without it)."""


class _Timeout(Exception):
    pass


def _timed_out(e):
    return isinstance(e, (TimeoutError, socket.timeout)) or isinstance(getattr(e, "reason", None), (TimeoutError, socket.timeout))


def _fail(msg, fatal):
    if fatal:
        sys.exit(msg)
    raise VMApiError(msg)


def _open(req, timeout, what, retries=4, retry_timeouts=True, fatal=True, raise_401=False):
    """urlopen with backoff on 409 (VM API concurrency limit) / 429 / 5xx.
    retry_timeouts=False: a timeout raises _Timeout at once, so the caller can ask for less instead of the same again.
    fatal=False: a final failure raises VMApiError instead of exiting.
    raise_401=True: HTTP 401 raises _Unauthorized (the caller renews its token) instead of exiting."""
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            body = e.read()[:600].decode(errors="replace")
            if e.code == 401:
                if raise_401:
                    raise _Unauthorized() from None
                sys.exit(f"{what}: HTTP 401 - check the username/password")
            if e.code in (409, 429, 500, 502, 503, 504) and attempt < retries:
                wait = int(e.headers.get("Retry-After") or 0) or 30 * (attempt + 1)
                log(f"  {what}: HTTP {e.code}, retrying in {wait}s")
                time.sleep(wait)
                continue
            _fail(f"{what}: HTTP {e.code}\n{body}", fatal)
        except RETRYABLE as e:
            if _timed_out(e) and not retry_timeouts:
                raise _Timeout() from None
            why = getattr(e, "reason", None) or type(e).__name__
            if attempt < retries:
                log(f"  {what}: {why}, retrying"); time.sleep(15); continue
            _fail(f"{what}: {why}", fatal)


def _with_limit(url, n):
    """The same request URL with truncation_limit=n."""
    u = urllib.parse.urlsplit(url)
    q = [(k, v) for k, v in urllib.parse.parse_qsl(u.query, keep_blank_values=True) if k != "truncation_limit"]
    return urllib.parse.urlunsplit(u._replace(query=urllib.parse.urlencode(q + [("truncation_limit", str(n))])))


def vm_detections(api, auth, params, what, save_dir=None, fatal=True):
    """Call the VM host detection API, following WARNING/URL pagination.
    A page that times out is asked for again with half the truncation_limit (down to MIN_PAGE), not repeated as is.
    fatal=False: a page that still fails raises VMApiError (the caller decides) instead of exiting."""
    # v6.0, the latest version: same parameters and output as v4.0. Qualys supports an older major version for six
    # months after a newer one is released.
    url = api.rstrip("/") + "/api/6.0/fo/asset/host/vm/detection/"
    nxt, pages, timeouts = url + "?" + urllib.parse.urlencode(params), [], 0
    while nxt:
        t0 = time.time()
        req = urllib.request.Request(nxt, headers={"Authorization": f"Basic {auth}",
                                                   "X-Requested-With": UA, "User-Agent": UA})
        try:
            body = _open(req, API_TIMEOUT, what, retry_timeouts=False, fatal=fatal)
        except _Timeout:
            lim = int(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(nxt).query)).get("truncation_limit") or 0)
            if lim > MIN_PAGE:
                lim = max(MIN_PAGE, lim // 2)
                log(f"  {what}: no answer in {API_TIMEOUT}s, asking for {lim} hosts per page")
                nxt = _with_limit(nxt, lim)
                continue
            timeouts += 1
            if timeouts <= 2:
                log(f"  {what}: no answer in {API_TIMEOUT}s, retrying (set QUALYS_API_TIMEOUT for longer)")
                continue
            _fail(f"{what}: no answer in {API_TIMEOUT}s after 3 tries - set QUALYS_API_TIMEOUT higher, or narrow "
                  f"the run with --tags / --ids / --ips", fatal)
        try:
            root = ET.fromstring(body)
        except ET.ParseError as e:              # a cut-off or garbled answer: this batch failed, the caller decides
            _fail(f"{what}: the answer is not valid XML ({e}; {len(body):,} bytes)", fatal)
        code = root.findtext(".//RESPONSE/CODE")
        if code:  # SIMPLE_RETURN error envelope
            _fail(f"{what}: API error {code}: {root.findtext('.//RESPONSE/TEXT')}", fatal)
        pages.append(body)
        log(f"  {what} page {len(pages)}: {len(root.findall('.//HOST'))} hosts, "
            f"{len(body):,} bytes, {time.time() - t0:.0f}s")
        if save_dir:
            os.makedirs(save_dir, exist_ok=True)
            slug = re.sub(r"\W+", "_", what)
            fn = os.path.join(save_dir, f"{slug}_{len(pages)}.xml")
            with open(fn, "wb") as f:
                f.write(body)
        w = root.find(".//WARNING/URL")
        nxt = w.text if w is not None and w.text else None
    return pages

# ================================================================ new host detection API (JSON, through the gateway)
# POST {gateway}/vmrs/api/1.0/host/list/detections - the newer, JSON host detection API. It answers the same
# questions several times faster and takes up to 10,000 hosts per page, so a whole subscription is usually one call.
# Not every subscription has it yet: when it is missing the caller falls back to the classic API above.
# Its pages are converted to the classic XML layout, so the parsers, --save-xml and --from-xml work unchanged.
HLD_PATH = "/vmrs/api/1.0/host/list/detections"
TOKEN_MAX_AGE = 3 * 3600                          # gateway tokens last 4 hours: renew well before that


class _Unauthorized(Exception):
    """HTTP 401 from the gateway: the token expired or was revoked."""


class GatewayToken:
    """A gateway login token that renews itself: before it gets old (TOKEN_MAX_AGE) and when the gateway answers
    401. mint() returns a new token; `value` is an existing one to start with (minted now if not given)."""

    def __init__(self, mint, value=None, now=time.time):
        self._mint, self._now = mint, now
        self.value, self.issued = (value, now()) if value else (mint(), now())
        self.renewals = 0

    def get(self):
        if self._now() - self.issued > TOKEN_MAX_AGE:
            log("  gateway token is getting old - logging in again")
            self.renew()
        return self.value

    def renew(self):
        self.value, self.issued = self._mint(), self._now()
        self.renewals += 1
        return self.value


def _token(t):
    return t.get() if isinstance(t, GatewayToken) else t
HLD_PAGE = 10000                                  # hosts per page (the API maximum)
# The new API only returns hosts whose last scan falls inside a scan-date window (6 months when none is given, at
# most 12 months per request), so a run walks back one 12-month window at a time.
HLD_WINDOW_DAYS = 365


class HLDUnavailable(RuntimeError):
    """The new host detection API is not enabled for this subscription / user (fall back to the classic API)."""


def _hld_error(raw):
    try:
        d = json.loads(raw)
        return f"{d.get('errorCode', '')} {'; '.join(d.get('errors') or [])}".strip() or raw[:300].decode(errors="replace")
    except (ValueError, AttributeError):
        return raw[:300].decode(errors="replace") if isinstance(raw, bytes) else str(raw)[:300]


def _hld_open(req, what):
    """One new-API request -> parsed JSON. 404/405/403 = not available here (HLDUnavailable); 429 / 409 / 5xx are
    retried by _open; a timeout raises _Timeout so the caller can ask for a smaller page."""
    try:
        with urllib.request.urlopen(req, timeout=API_TIMEOUT) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        raw = e.read()
        if e.code == 401:
            raise _Unauthorized() from None
        if e.code in (403, 404, 405, 501):
            raise HLDUnavailable(f"HTTP {e.code} {_hld_error(raw)}") from None
        if e.code in (409, 429, 500, 502, 503, 504):
            time.sleep(5)
            raw = _open(urllib.request.Request(req.full_url, data=req.data, method=req.get_method(),
                                               headers=dict(req.header_items())),
                        API_TIMEOUT, what, retry_timeouts=False, fatal=False, raise_401=True)
        else:
            raise VMApiError(f"{what}: HTTP {e.code} {_hld_error(raw)}") from None
    except RETRYABLE as e:
        if _timed_out(e):
            raise _Timeout() from None
        time.sleep(5)
        raw = _open(urllib.request.Request(req.full_url, data=req.data, method=req.get_method(),
                                           headers=dict(req.header_items())),
                    API_TIMEOUT, what, retry_timeouts=False, fatal=False, raise_401=True)
    try:
        d = json.loads(raw)
    except ValueError:
        raise VMApiError(f"{what}: not JSON: {raw[:200]!r}") from None
    if not isinstance(d, dict):
        raise VMApiError(f"{what}: unexpected answer: {raw[:200]!r}")
    if str(d.get("status", "success")).lower() != "success":
        raise VMApiError(f"{what}: {_hld_error(raw)}")
    return d


XML_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _x(parent, tag, value):
    if value not in (None, "", [], {}):
        ET.SubElement(parent, tag).text = XML_ILLEGAL.sub("", str(value))   # e.g. ESC / NUL bytes in a probe reply


def hld_to_xml(d, seen=None):
    """One new-API page -> the classic HOST_LIST_VM_DETECTION_OUTPUT XML (only the fields this tool reads).
    Like the classic API, hosts with no matching detection are left out; so are host IDs already in `seen`."""
    root = ET.Element("HOST_LIST_VM_DETECTION_OUTPUT")
    hl = ET.SubElement(ET.SubElement(root, "RESPONSE"), "HOST_LIST")
    for h in (d.get("hostListDetections") or {}).get("hostList") or []:
        dets = h.get("detectionList") or []
        if not dets or (seen is not None and str(h.get("id")) in seen):
            continue
        if seen is not None:
            seen.add(str(h.get("id")))
        he = ET.SubElement(hl, "HOST")
        for tag, key in (("ID", "id"), ("ASSET_ID", "assetId"), ("IP", "ip"), ("TRACKING_METHOD", "trackingMethod"),
                         ("OS", "os"), ("DNS", "dns"), ("NETBIOS", "netbios"), ("CLOUD_PROVIDER", "cloudProvider"),
                         ("CLOUD_SERVICE", "cloudService"), ("CLOUD_RESOURCE_ID", "cloudResourceId"),
                         ("LAST_SCAN_DATETIME", "lastScanDatetime"), ("LAST_VM_SCANNED_DATE", "lastVmScannedDate")):
            _x(he, tag, h.get(key))
        md = h.get("metadata")
        for m in (md if isinstance(md, list) else [md] if md else []):
            me = ET.SubElement(ET.SubElement(he, "METADATA"), (m.get("type") or "CLOUD").upper())
            for at in m.get("attributes") or []:
                ae = ET.SubElement(me, "ATTRIBUTE")
                _x(ae, "NAME", at.get("name")); _x(ae, "VALUE", at.get("value"))
        dl = ET.SubElement(he, "DETECTION_LIST")
        for det in dets:
            de = ET.SubElement(dl, "DETECTION")
            if "ssl" in det:                      # classic layout: SSL is 1 or 0
                det = dict(det, ssl="1" if str(det["ssl"]).strip().lower() in ("1", "true", "yes") else "0")
            for tag, key in (("UNIQUE_VULN_ID", "uniqueVulnId"), ("QID", "qid"), ("TYPE", "type"),
                             ("SEVERITY", "severity"), ("PORT", "port"), ("PROTOCOL", "protocol"), ("SSL", "ssl"),
                             ("STATUS", "status"), ("FIRST_FOUND_DATETIME", "firstFoundDatetime"),
                             ("LAST_FOUND_DATETIME", "lastFoundDatetime"), ("RESULTS", "results")):
                _x(de, tag, det.get(key))
    return ET.tostring(root, encoding="utf-8")


def hld_windows(days, now=None):
    """Contiguous scan-date windows (after, before) as UTC timestamps, newest first, each 364 days, covering the last
    `days` days (at least one window). The first ends a minute ago: the API refuses a 'before' in the future.
    Neighbouring windows share their boundary second; hld_detections drops a host it has already returned."""
    now = (clock() if now is None else now) - 60
    span = (HLD_WINDOW_DAYS - 1) * 86400
    n = max(1, -(-int(days or 0) // (HLD_WINDOW_DAYS - 1)))
    ts = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    return [(ts(now - (i + 1) * span), ts(now - i * span)) for i in range(n)]


def hld_detections(gateway, token, body, what, save_dir=None, years=1, max_pages=0, found_since=None):
    """New host detection API: POST the request body, follow nextPageRef, once per 12-month scan-date window.
    -> list of classic-XML pages. Raises HLDUnavailable when the API is not there, VMApiError when a call fails.
    A first page that times out is asked for again with half the hosts per page.
    found_since (UTC 'YYYY-MM-DDTHH:MM:SSZ'): only detections found since then (detectionUpdatedDateTime.after, the
    new API's name for the classic detection_processed_after)."""
    url = gateway.rstrip("/") + HLD_PATH

    def call(full_url, data, label):
        """One request with the current token. On 401 a GatewayToken is renewed and the request sent once more."""
        for attempt in (1, 2):
            hdr = {"Authorization": f"Bearer {_token(token)}", "Content-Type": "application/json",
                   "Accept": "application/json", "User-Agent": UA}
            req = urllib.request.Request(full_url, method="POST" if data is not None else "GET", data=data, headers=hdr)
            try:
                return _hld_open(req, label)
            except _Unauthorized:
                if attempt == 2 or not isinstance(token, GatewayToken):
                    raise VMApiError(f"{label}: HTTP 401 - the gateway refused the login token") from None
                log(f"  {label}: gateway token expired - logging in again")
                token.renew()
    pages, seen = [], set()
    wins = hld_windows(years * (HLD_WINDOW_DAYS - 1))
    for wi, (after, before) in enumerate(wins):
        per = int(body.get("assetsPerPage") or HLD_PAGE)
        label = what + (f" [{after}..{before}]" if len(wins) > 1 else "")
        while True:
            df = {"scanDateTime": {"after": after, "before": before}}
            if found_since:
                df["detectionUpdatedDateTime"] = {"after": found_since}
            b = dict(body, assetsPerPage=per, dateFilter=df)
            t0 = time.time()
            try:
                d = call(url, json.dumps(b).encode(), label)
                break
            except _Timeout:
                if per <= MIN_PAGE * 10:
                    raise VMApiError(f"{label}: no answer in {API_TIMEOUT}s - set QUALYS_API_TIMEOUT higher, or "
                                     f"narrow the run with --tags / --ids / --ips") from None
                per = max(MIN_PAGE * 10, per // 2)
                log(f"  {label}: no answer in {API_TIMEOUT}s, asking for {per} hosts per page")
        n = 0
        while True:
            n += 1
            body_xml = hld_to_xml(d, seen)
            pages.append(body_xml)
            total = d.get("totalPages") or "?"
            hosts = (d.get("hostListDetections") or {}).get("hostList") or []
            log(f"  {label} page {n}/{total}: {sum(1 for h in hosts if h.get('detectionList'))} host(s) with "
                f"detections of {len(hosts)} in scope, {time.time() - t0:.0f}s")
            if save_dir:
                os.makedirs(save_dir, exist_ok=True)
                slug = re.sub(r"\W+", "_", what)
                with open(os.path.join(save_dir, f"{slug}_w{wi + 1}_{n}.xml"), "wb") as f:
                    f.write(body_xml)
            nxt = d.get("nextPageRef")
            if not nxt or (max_pages and n >= max_pages):
                break
            nxt = urllib.parse.urljoin(url, nxt)
            here, there = urllib.parse.urlsplit(url), urllib.parse.urlsplit(nxt)
            if there.scheme != "https" or there.netloc != here.netloc:
                raise VMApiError(f"{label}: next page is on another server ({there.scheme}://{there.netloc}) - "
                                 f"not followed, the login token is only sent to {here.netloc}")
            t0 = time.time()
            try:
                d = call(nxt, None, label)
            except _Timeout:
                raise VMApiError(f"{label} page {n + 1}: no answer in {API_TIMEOUT}s - set QUALYS_API_TIMEOUT "
                                 f"higher, or narrow the run with --tags / --ids / --ips") from None
    return pages


def list_flagged_hosts(api, auth, qids, save_dir=None):
    """Step 1: host IDs with an open detection for the QIDs (no RESULTS text)."""
    pages = vm_detections(api, auth, {
        "action": "list", "qids": qids, "show_results": "0", "show_igs": "1",
        "status": "New,Active,Re-Opened", "truncation_limit": "1000",
        "output_format": "XML"}, "host list", save_dir)
    ids = []
    for body in pages:
        ids += [h.findtext("ID") for h in ET.fromstring(body).iter("HOST")]
    return sorted(set(filter(None, ids)), key=int)

def fetch_details(api, auth, ids, qids, batch=100, save_dir=None):
    """Step 2: detection RESULTS for those hosts, in batches of host IDs."""
    pages = []
    for i in range(0, len(ids), batch):
        chunk = ids[i:i + batch]
        pages += vm_detections(api, auth, {
            "action": "list", "ids": ",".join(chunk), "qids": qids,
            "show_results": "1", "show_igs": "1", "show_asset_id": "1",
            "status": "New,Active,Re-Opened", "truncation_limit": str(PAGE),
            "output_format": "XML"},
            f"details {i // batch + 1}/{-(-len(ids) // batch)}", save_dir)
    return pages

# ================================================================ classify
def qualys_label(first_line, port):
    if not port:
        return "AGENT"
    if first_line.startswith("Potential"):
        return "POTENTIAL"
    if "Server detected" in first_line:
        return "DETECTED"
    return ""

HEADER_LINE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[ \t]?[^\n]*")
SSE_FIELD = re.compile(r"(event|data|id|retry):")   # server-sent event fields (lowercase by spec), not headers


def header_block(text):
    """text that starts with HTTP header lines -> (headers, rest). The headers end at the first blank line or at the
    first line that is not a header (an SSE field such as 'event:' or 'data:' is not one): the classic detection API
    keeps the blank line, the new one drops it."""
    lines = text.split("\n")
    i = 1 if lines and not lines[0].strip() else 0     # the newline right after the request / status line
    start = i
    while i < len(lines) and lines[i].strip() and HEADER_LINE.fullmatch(lines[i].rstrip("\r")) and \
            not SSE_FIELD.match(lines[i]):
        i += 1
    headers = "\n".join(lines[start:i])
    while i < len(lines) and not lines[i].strip():     # the blank line(s) after the headers, if any
        i += 1
    return headers, "\n".join(lines[i:])


def split_probe(r):
    """-> (method, path, host_header, response_text) for a network probe."""
    m = re.search(r"^(GET|POST|PUT|OPTIONS|HEAD) (\S+) HTTP/[\d.]+$", r, re.M)
    if not m:
        return "", "/", "", r
    headers, after = header_block(r[m.end():])
    host = (re.search(r"^Host:\s*(\S+)", headers, re.M | re.I) or [None, ""])[1]
    clen = re.search(r"^Content-Length:\s*(\d+)", headers, re.M | re.I)
    if clen:  # skip our own request body so it is never mistaken for a reply
        after = after[int(clen.group(1)):]
    return m.group(1), m.group(2), host, after

def classify_probe(r, ip, port, ssl):
    method, path, host, resp = split_probe(r)
    host = host or f"{ip}:{port}"
    if not re.search(r":\d+$", host):
        host = f"{host}:{port}"
    scheme = "https" if ssl or str(port) == "443" else "http"
    url = f"{scheme}://{host}{path}"
    first_resp = next((l.strip() for l in resp.splitlines() if l.strip()), "")[:160]
    # The reply: response headers (only when Qualys printed the status line) and the body
    st = re.search(r"^HTTP/\d(?:\.\d)? \d{3}", resp, re.M)
    if st:
        reply = resp[st.start():]
        status_line, _, rest = reply.partition("\n")
        hdrs, body = header_block(rest)
        hdrs = status_line + "\n" + hdrs
    else:
        hdrs, body = "", resp
    # our own request reflected back in the BODY (JSON echo servers, PHP var_dump / IIS ALL_HTTP pages, error pages
    # that print the requested path). An echo can contain any marker we sent.
    if re.search(r'"mcp-protocol-version"\s*:|qualys-scan|HTTP_MCP_PROTOCOL_VERSION|'
                 r'^[ \t]*MCP-Protocol-Version:[ \t]*\S+[ \t]*\r?$', body, re.I | re.M):
        return dict(verdict="false_positive_echo", url=url, evidence="echoed our request headers")
    if path not in ("", "/") and re.search(r"Cannot (GET|POST) " + re.escape(path) + r"|" +
                                           r"(not found|404)[^\n]{0,80}" + re.escape(path), body, re.I) and \
            not re.search(r'"jsonrpc"|^event:', body, re.M):
        return dict(verdict="false_positive_echo", url=url, evidence=f"error page that repeats the path {path}")
    # SSE transport (2024-11-05): the spec's endpoint event. A bare data line without it is not something an MCP
    # client accepts (the SDK clients wait for 'event: endpoint'), so it is only likely.
    ep = re.search(r"^data:[ \t]*(\S+)", resp, re.M)
    if re.search(r"^event:[ \t]*endpoint[ \t]*\r?$", resp, re.M) and ep:
        return dict(verdict="definitive", transport="sse", url=url, evidence=f"SSE endpoint event -> {ep.group(1)}")
    if ep and re.search(r"/messages?\b", ep.group(1)):
        return dict(verdict="likely_network", transport="sse", url=url,
                    evidence=f"SSE data line {ep.group(1)} without the 'endpoint' event - non-standard MCP or a "
                             f"look-alike; verify before scanning")
    # Streamable HTTP: initialize result (protocolVersion is a date) or a 2026 server/discover result
    if re.search(r'"jsonrpc"\s*:', resp) and re.search(r'"result"\s*:', resp) and (
            re.search(r'"protocolVersion"\s*:\s*"\d{4}-\d{2}-\d{2}"', resp) or
            re.search(r'"supportedVersions"\s*:\s*\[\s*"\d{4}-\d{2}-\d{2}"', resp)):
        name = re.search(r'"serverInfo"\s*:\s*\{[^}]*"name"\s*:\s*"([^"]+)"', resp) or \
            re.search(r'"io\.modelcontextprotocol/serverInfo"\s*:\s*\{[^}]*"name"\s*:\s*"([^"]+)"', resp)
        return dict(verdict="definitive", transport="streamable-http", url=url,
                    server=name.group(1) if name else "",
                    evidence="MCP initialize result" + (f" ({name.group(1)})" if name else ""))
    # MCP SDK / spec error literals: only MCP servers produce these
    lit = re.search(r"Not Acceptable: Client must accept (both application/json and )?text/event-stream|"
                    r"Unsupported Media Type: Content-Type must be application/json|"
                    r"No valid session ID provided|Bad Request: (Missing|No valid) session ID|"
                    r'"code"\s*:\s*-320(20|22)\b|Unsupported protocol version[^"\n]{0,80}\d{4}-\d{2}-\d{2}|'
                    r"MCP-Protocol-Version[^\"\n]{0,60}supported", resp, re.I)
    if lit:
        return dict(verdict="definitive", transport="streamable-http", url=url,
                    evidence=f"MCP SDK / spec error: {lit.group(0)[:90]}")
    # only MCP servers hand out an Mcp-Session-Id header (a response header, not text in a body). The value is a
    # session credential: it is not copied into the evidence.
    if re.search(r"^Mcp-Session-Id:[ \t]*\S", hdrs, re.M | re.I):
        return dict(verdict="definitive", transport="streamable-http", url=url,
                    evidence="Mcp-Session-Id header returned")
    # MCP authorization: a 401 alone, or a generic Bearer challenge, is any protected API (QID 48288 D14 FPs).
    # It counts only when the challenge, its metadata URL, the realm or the error text names MCP - a plain Bearer
    # challenge never counts because of the path we probed (48288 always probes /mcp and /sse).
    status = (re.search(r"^HTTP/[\d.]+ (\d{3})", resp, re.M) or [None, ""])[1]
    if status in ("401", "403"):
        meta = (re.search(r'resource_metadata="?([^",\s]+)', resp, re.I) or [None, ""])[1]
        realm = (re.search(r'realm="([^"]*)"', resp, re.I) or [None, ""])[1]
        # RFC 9728 metadata is (in practice) an MCP-auth feature, so on an /mcp or /sse probe it counts even when the
        # metadata URL does not name MCP; a plain Bearer realm there does not.
        named = re.search(r"mcp", meta + " " + realm, re.I) or re.search(
            r"MCP (client|server)|clear authentication tokens in your MCP client", body, re.I) or \
            (meta and re.search(r"(^|/)(mcp|sse)(/|$)", path, re.I))
        if named:
            return dict(verdict="auth_required", transport="streamable-http", url=url,
                        evidence=f"HTTP {status} auth challenge naming MCP" +
                                 (f" (metadata {meta})" if meta else f" (realm {realm})" if realm else ""))
        if meta or re.search(r"WWW-Authenticate:[ \t]*Bearer", resp, re.I):
            return dict(verdict="weak", url=url, evidence=f"HTTP {status} OAuth/Bearer challenge that does not name "
                                                          f"MCP - any protected API looks like this")
    # JSON-RPC error: MCP-ish only when it talks about sessions / MCP (or is the stateless SDK's GET reply);
    # a bare -32601/-32600/-32700 is any JSON-RPC server (Ethereum nodes, generic RPC)
    if re.search(r'"jsonrpc"\s*:\s*"2\.0"', resp) and re.search(r'"error"\s*:\s*\{', resp):
        msg = (re.search(r'"message"\s*:\s*"([^"]{0,120})', resp) or [None, ""])[1]
        if re.search(r"session|mcp|initiali[sz]|^Method not allowed\.?$", msg, re.I):
            return dict(verdict="likely_network", transport="streamable-http", url=url,
                        evidence=f"JSON-RPC error reply: {msg}")
        return dict(verdict="weak", url=url, evidence=f"generic JSON-RPC error ({msg or 'no message'}) - not "
                                                      f"MCP-specific")
    # JSON that describes itself as MCP (manifest / discovery doc) without a handshake
    if not re.search(r"<!DOCTYPE|<html", resp, re.I) and (
            re.search(r'"mcp"\s*:\s*true|"mcp_endpoints"\s*:', resp, re.I) or
            re.search(r'"endpoints"\s*:\s*\[[^\]]*"/mcp', resp, re.I) or
            re.search(r'^\s*\{.*Model Context Protocol', resp, re.I | re.S)):
        name = (re.search(r'"(?:server|name)"\s*:\s*"([^"]+)"', resp) or [None, ""])[1]
        eps = re.findall(r'"((?:https?://[^"\s]+)?/[^"\s]*mcp[^"\s]*)"', resp, re.I)
        full = [e for e in eps if e.startswith("http")]
        scan = full[0] if full else (f"{scheme}://{host}{eps[0]}" if eps else url)
        return dict(verdict="self_described", transport="unknown", url=scan, server=name,
                    evidence=f"JSON says MCP, no handshake; {len(eps)} endpoint(s): " + ", ".join(eps[:4]))
    kind = "HTML page" if re.search(r"<!DOCTYPE|<html", resp, re.I) else \
        ("JSON-RPC error" if re.search(r'"jsonrpc"', resp) else "non-MCP reply")
    return dict(verdict="weak", url=url, evidence=f"{kind}: {first_resp}")

def agent_name(cmd):
    """An MCP-named word of an agent process line: an @modelcontextprotocol package, mcp-x / mcp_x, an MCP-named
    'module:app', or x-mcp / x_mcp. Walks over words (no backtracking on long command lines)."""
    m = re.search(r"@modelcontextprotocol/[\w.-]+|\bmcp[-_][\w.-]+", cmd, re.I)
    if m:
        return m.group()
    m = next((x for x in mev._APP.finditer(cmd) if "mcp" in x.group(1).lower()), None)
    if m:
        return m.group()
    for run in re.findall(r"[\w-]+", cmd):
        run = run.lstrip("-")
        if re.search(r"(?<=.)[-_]mcp\b", run, re.I):
            return run
    return ""


def classify_agent(r, ip):
    """Agent process list -> one result per distinct listening port (or one stdio row)."""
    by_port, stdio = {}, []
    for line in r.splitlines():
        if not line.strip() or line.strip() == "MCP Server detected":
            continue
        cmd = mev.command_of(line)              # ps columns + env removed; redacted below, before any output
        # Qualys flagged this line. Drop it only when it is positively not a server (GitLab Runner, log tee, an
        # mcp-named file) or when 'mcp' was only in the environment.
        if mev.NOT_SERVER.search(cmd) or not re.search(r"mcp|modelcontextprotocol|--transport|--outputTransport",
                                                       mev.drop_mcp_files(cmd), re.I):
            continue
        name = agent_name(cmd)
        port = re.search(r"--port[ =](\d+)", cmd)
        if not port:
            if name: stdio.append(name)
            continue
        p = port.group(1)
        bind = (re.search(r"--host[ =](\S+)", cmd) or [None, ""])[1]
        base = (re.search(r"--baseUrl[ =](\S+)", cmd) or [None, ""])[1]
        tr = (re.search(r"--outputTransport[ =](\S+)", cmd) or [None, ""])[1].lower()
        if tr.startswith("streamable"):
            transport, path = "streamable-http", "/mcp"
        elif "supergateway" in cmd:
            transport, path = "sse", "/sse"
        else:
            transport, path = "unknown", "/mcp"
        e = by_port.setdefault(p, dict(names=set(), bind=bind, base=base,
                                       transport=transport, path=path, cmd=cmd[:200]))
        if name: e["names"].add(name)
        e["bind"] = e["bind"] or bind
        e["base"] = e["base"] or base
    out = []
    for p, e in sorted(by_port.items(), key=lambda kv: int(kv[0])):
        local = mev.is_loopback(e["bind"])
        server = ", ".join(sorted(e["names"]))
        out.append(dict(
            verdict="local_only" if local else "likely_agent", port=p, transport=e["transport"],
            url=f"http://{ip}:{p}{e['path']}", server=server,
            evidence=mev.redact((f"bind {e['bind']} " if e["bind"] else "") +
                                (f"baseUrl {e['base']} " if e["base"] else "") + "| " + e["cmd"])))
    if not out:
        out.append(dict(verdict="agent_no_port", port="", transport="stdio", url="",
                        server=", ".join(sorted(set(stdio))),
                        evidence="MCP process with no listening port"))
    elif stdio:
        out[-1]["evidence"] += f" | also stdio: {', '.join(sorted(set(stdio)))}"
    return out

def classify_sdk(r):
    """5004519 RESULTS is a TSV: Package, Installed Version, Required Version, Language, Install Path.
    The install path usually names the MCP server that bundles the SDK."""
    sdks, owners = set(), set()
    for line in r.splitlines():
        f = line.split("\t")
        if len(f) < 5 or f[0] == "Package":
            continue
        sdks.add(f"{f[0]} {f[1]} ({f[3]})")
        own = re.search(r"(?:tools|node_modules)[/\\](@[\w.-]+[/\\])?([\w.-]*(?:mcp|server)[\w.-]*)", f[4], re.I)
        if own and own.group(2).lower() not in ("sdk", "mcp"):
            owners.add((own.group(1) or "").replace("\\", "/") + own.group(2))
    return dict(verdict="sdk_only", transport="", url="", server=", ".join(sorted(owners)[:6]),
                evidence=("SDK: " + ", ".join(sorted(sdks)[:4])) if sdks else r.strip()[:160])

def parse(pages, qids=None):
    """VM detection XML pages -> classified rows; qids: only these QIDs (others are skipped before any parsing)."""
    want = {int(q) for q in qids} if qids else None
    rows = []
    for body in pages:
        for h in ET.fromstring(body).iter("HOST"):
            t = lambda tag: (h.findtext(tag) or "").strip()
            hostinfo = dict(host_id=t("ID"), asset_id=t("ASSET_ID"), ip=t("IP"),
                            dns=t("DNS") or t("NETBIOS"), os=t("OS"))
            for d in h.iter("DETECTION"):
                dt = lambda tag: (d.findtext(tag) or "").strip()
                qid = int(dt("QID") or 0)
                if want is not None and qid not in want:
                    continue
                r = html.unescape(d.findtext("RESULTS") or "")
                port = dt("PORT") if dt("PORT") not in ("", "0") else ""
                first = r.splitlines()[0].strip() if r else ""
                base = dict(hostinfo, qid=qid, last_found=dt("LAST_FOUND_DATETIME"),
                            first_found=dt("FIRST_FOUND_DATETIME"))
                if qid == QID_SDK:
                    results = [dict(classify_sdk(r), port="")]
                    label = "SDK"
                elif port:
                    results = [dict(classify_probe(r, hostinfo["ip"], port, dt("SSL") == "1"), port=port)]
                    label = qualys_label(first, port)
                else:
                    results = classify_agent(r, hostinfo["ip"])
                    label = "AGENT"
                for c in results:
                    rows.append(dict(base, qualys_label=label, **c))
    # an agent row for a port the network probe already proved is redundant
    proven = {(r["host_id"], r["port"]) for r in rows if r["verdict"] == "definitive"}
    rows = [r for r in rows if not (r["qualys_label"] == "AGENT" and (r["host_id"], r["port"]) in proven)]
    for r in rows:
        r["evidence"] = mev.redact(r.get("evidence") or "")   # session ids, tokens: never in the CSV / log
        r["action"] = ACTION[r["verdict"]]
        r["confidence"] = CONFIDENCE[r["verdict"]]
    rows.sort(key=lambda x: (ORDER.index(x["verdict"]), x["dns"] or x["ip"], int(x["port"] or 0)))
    return rows

# ================================================================ TotalAI cross-check
def totalai_mcp_assets(gateway, user, pw):
    """All TotalAI MCP assets (CONFIRMED and POTENTIAL). Status is filtered client-side:
    asset.status is not a supported QQL token (QAPI-400005)."""
    gw = gateway.rstrip("/")
    tok = _open(urllib.request.Request(gw + "/auth", method="POST", data=urllib.parse.urlencode(
        {"username": user, "password": pw, "token": "true"}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": UA}), 60, "gateway auth").decode().strip()
    out, scroll = [], None
    while True:
        body = {"filter": {"assetQql": "asset.type: MCP"}, "size": 200,
                "fields": "id,name,status,runtime,url,endpoints,lastUpdatedDate"}
        if scroll:
            body["scrollInfo"] = scroll
        data = json.loads(_open(urllib.request.Request(
            gw + "/tai/api/1.1/asset/search", method="POST", data=json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json",
                     "Accept": "application/json", "User-Agent": UA}), 120, "TotalAI asset search"))
        items = data.get("content") or []
        out += items
        scroll = data.get("scrollInfo")
        if not items or not scroll or len(out) >= int(data.get("totalElements") or 0):
            return out

def url_key(url):
    m = re.match(r"(https?)://([^/:]+)(?::(\d+))?", url or "", re.I)
    if not m:
        return None
    return m.group(2).lower(), m.group(3) or ("443" if m.group(1).lower() == "https" else "80")

def cross_check(rows, assets):
    """Mark rows already present in TotalAI; return TotalAI assets with no VMDR row."""
    idx = {}
    for a in assets:
        k = url_key(a.get("url"))
        if k: idx.setdefault(k, a)
    used = set()
    for r in rows:
        keys = {(r["ip"].lower(), r["port"])}
        for v in (r.get("dns"), (url_key(r.get("url")) or ("", ""))[0]):
            if not v:
                continue
            keys.add((v.lower(), r["port"]))
            # EC2 public DNS embeds the public IP TotalAI is usually given
            ec2 = re.match(r"ec2-(\d+)-(\d+)-(\d+)-(\d+)\.", v, re.I)
            if ec2:
                keys.add((".".join(ec2.groups()), r["port"]))
        hit = next((idx[k] for k in keys if k in idx), None)
        r["totalai"] = f'{hit.get("status")}: {hit.get("name")} (id {hit.get("id")})' if hit else ""
        if hit: used.add(hit.get("id"))
    return [a for a in assets if a.get("id") not in used]

# ================================================================ output
COLS = ["confidence", "verdict", "qualys_label", "host_id", "asset_id", "ip", "dns", "port", "url",
        "transport", "server", "evidence", "totalai", "qid", "last_found", "action"]
TAI_COLS = ["id", "name", "status", "url", "endpoints"]
FILLS = {"definitive": "E6F4EA", "likely_network": "FFF4E0", "auth_required": "FFF4E0",
         "likely_agent": "FFF4E0", "self_described": "FFF9DB", "local_only": "F3F4F6",
         "agent_no_port": "F3F4F6", "false_positive_echo": "FDECEA", "weak": "FFFFFF",
         "sdk_only": "EEF2FF"}

def write(rows, out, tai_only=None, summary=None):
    if out.endswith(".xlsx"):
        try:
            from openpyxl import Workbook
            from openpyxl.styles import Font, PatternFill
        except ImportError:
            out = out[:-5] + ".csv"
            log("openpyxl not installed - writing CSV instead")
        else:
            wb = Workbook()
            ws = wb.active; ws.title = "MCP endpoints"
            ws.append(COLS)
            for r in rows:
                ws.append([str(r.get(k, "")) if k != "qid" else r.get(k) for k in COLS])
                for c in ws[ws.max_row]:
                    c.fill = PatternFill("solid", fgColor=FILLS.get(r["verdict"], "FFFFFF"))
            widths = [11, 18, 12, 12, 12, 15, 34, 7, 60, 16, 30, 70, 34, 9, 21, 52]
            for i, w in enumerate(widths):
                ws.column_dimensions[chr(65 + i)].width = w
            if tai_only is not None:
                ws2 = wb.create_sheet("TotalAI not in VMDR")
                ws2.append(TAI_COLS)
                for a in tai_only:
                    ws2.append([", ".join(a.get(k) or []) if k == "endpoints" else str(a.get(k, "")) for k in TAI_COLS])
            if summary:
                ws3 = wb.create_sheet("Summary")
                for line in summary:
                    ws3.append([line])
            for s in wb.worksheets:
                if s.max_row:
                    for c in s[1]: c.font = Font(bold=True)
                    s.freeze_panes = "A2"
                    if s.title != "Summary": s.auto_filter.ref = s.dimensions
            wb.save(out)
            return out
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLS, extrasaction="ignore")
        w.writeheader(); w.writerows(rows)
    return out

def summarize(rows, tai_only):
    lines = [f"{len(rows)} rows from {len({r['host_id'] for r in rows})} hosts"]
    for v in ORDER:
        sel = [r for r in rows if r["verdict"] == v]
        if sel:
            lines.append(f"  {v:<20} {len(sel):>4} rows  {len({r['host_id'] for r in sel}):>3} hosts")
    labels = {}
    for r in rows: labels[r["qualys_label"]] = labels.get(r["qualys_label"], 0) + 1
    lines.append("Qualys label: " + ", ".join(f"{k or '?'}={n}" for k, n in sorted(labels.items())))
    pot_def = sum(1 for r in rows if r["qualys_label"] == "POTENTIAL" and r["verdict"] == "definitive")
    if pot_def:
        lines.append(f"{pot_def} rows Qualys labels POTENTIAL that answered as MCP (definitive)")
    if tai_only is not None:
        lines.append(f"TotalAI: {sum(1 for r in rows if r.get('totalai'))} rows already in TotalAI, "
                     f"{len(tai_only)} TotalAI MCP assets with no VMDR detection")
    return lines

# ================================================================ main
def env_value(v):
    """.env value: 'quoted' / "quoted" -> the text inside the quotes; unquoted -> up to a ' #' comment."""
    v = v.strip()
    if v[:1] in ("'", '"'):
        end = v.find(v[0], 1)
        return v[1:end] if end > 0 else v[1:]
    return re.split(r"\s+#", v, maxsplit=1)[0].strip()

def load_env(path):
    with open(path, encoding="utf-8-sig") as f:          # -sig: a BOM (Windows Notepad) would hide the first key
        lines = f.read().splitlines()
    for line in lines:
        m = re.match(r"\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*?)\s*$", line)
        if m and not line.lstrip().startswith("#"):
            os.environ.setdefault(m.group(1), env_value(m.group(2)))

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pod", choices=sorted(PODS), default="us02", help="sets --api and --gateway (default us02)")
    ap.add_argument("--api", help="VM API server, overrides --pod")
    ap.add_argument("--gateway", help="gateway, overrides --pod (only used with --totalai)")
    ap.add_argument("--env-file", help="file with QUALYS_USER/QUALYS_PASS lines")
    ap.add_argument("--no-sdk", action="store_true", help=f"skip QID {QID_SDK} (MCP SDK)")
    ap.add_argument("--totalai", action="store_true", help="cross-check against TotalAI MCP assets")
    ap.add_argument("--two-step", action="store_true",
                    help="list flagged hosts first, then fetch details by host ID (slower on large subscriptions)")
    ap.add_argument("--ids", help="comma-separated VM host IDs: skip discovery, fetch details for these only")
    ap.add_argument("--batch", type=int, default=100, help="host IDs per details call (default 100)")
    ap.add_argument("--save-xml", metavar="DIR", help="keep raw API responses for --from-xml reruns")
    ap.add_argument("--from-xml", nargs="+", metavar="FILE", help="classify saved detection XML (no API)")
    ap.add_argument("-o", "--out", default="mcp_servers.xlsx")
    a = ap.parse_args()
    if a.env_file:
        load_env(a.env_file)
    api = a.api or PODS[a.pod][0]
    gateway = a.gateway or PODS[a.pod][1]
    user = os.environ.get("QUALYS_USER") or os.environ.get("QUALYS_USERNAME")
    pw = os.environ.get("QUALYS_PASS") or os.environ.get("QUALYS_PASSWORD")
    qids = str(QID_SERVER) if a.no_sdk else f"{QID_SERVER},{QID_SDK}"
    if (not a.from_xml or a.totalai) and not (user and pw):
        sys.exit("Set QUALYS_USER and QUALYS_PASS (or pass --env-file)")

    t0 = time.time()
    if a.from_xml:
        pages = []
        for x in a.from_xml:
            with open(x, "rb") as f:
                pages.append(f.read())
    else:
        auth = base64.b64encode(f"{user}:{pw}".encode()).decode()
        if a.ids:
            ids = [i.strip() for i in a.ids.split(",") if i.strip()]
            log(f"[2/3] detection details for {len(ids)} given hosts on {api}")
            pages = fetch_details(api, auth, ids, qids, a.batch, a.save_xml)
        elif a.two_step:
            log(f"[1/3] hosts with QID {qids} on {api}")
            ids = list_flagged_hosts(api, auth, qids, a.save_xml)
            log(f"      {len(ids)} hosts")
            if not ids:
                sys.exit("No hosts have these QIDs open - nothing to do")
            log(f"[2/3] detection details for {len(ids)} hosts")
            pages = fetch_details(api, auth, ids, qids, a.batch, a.save_xml)
        else:
            # One call: the API's cost is the subscription-wide QID filter, not the
            # RESULTS text (us02: 893s without results vs 960s with), so splitting
            # into list + details roughly doubles the runtime.
            log(f"[1-2/3] detections with results for QID {qids} on {api} (can take 15+ min)")
            pages = vm_detections(api, auth, {
                "action": "list", "qids": qids, "show_results": "1", "show_igs": "1",
                "show_asset_id": "1", "status": "New,Active,Re-Opened",
                "truncation_limit": str(PAGE), "output_format": "XML"}, "detections", a.save_xml)
    rows = parse(pages)
    if a.no_sdk:
        rows = [r for r in rows if r["qid"] != QID_SDK]
    tai_only = None
    if a.totalai:
        log(f"[3/3] TotalAI MCP assets on {gateway}")
        assets = totalai_mcp_assets(gateway, user, pw)
        log(f"      {len(assets)} assets")
        tai_only = cross_check(rows, assets)
    summary = summarize(rows, tai_only)
    out = write(rows, a.out, tai_only, summary)
    print("\n".join(summary))
    print(f"-> {out}  ({time.time() - t0:.0f}s)")

if __name__ == "__main__":
    main()
