"""
totalai.py - create MCP server assets in Qualys TotalAI and launch scans against them.

TotalAI public API (gateway, Bearer JWT) - from the TotalAI OpenAPI spec + live checks on qg2:
  POST /tai/api/1.1/asset/          create (trailing slash REQUIRED - without it the API returns 500)
       {name, type:"MCP", runtime:"MCP_SERVER", url:"http://host:port", endpoints:["/sse"], authRecord?}
       (option profiles are not applicable to MCP assets)
  POST /tai/api/1.1/asset/search    {"filter":{"assetQql":"asset.type: MCP"}, "fields":..., "size":N}
  POST /tai/api/1.1/scan/launch     {name, targetAssetId, scannerType:"EXTERNAL"|"INTERNAL", selectedScannerAppliance?}
  GET  /tai/api/1.1/scan/{id}

plan()   - read-only: group the selected endpoints into one asset per server (scheme://host:port) and mark
           which servers already exist in TotalAI (reused, never duplicated).
execute()- writes: create the missing assets, optionally launch one scan per asset.
"""
import http.client, ipaddress, json, logging, re, time, types, urllib.error, urllib.parse, urllib.request
from datetime import datetime

UA = "mcp-to-totalai/1.0"
AUTH_TYPES = ("BEARER_TOKEN", "BASIC", "API_KEY")
CGNAT = ipaddress.ip_network("100.64.0.0/10")
RETRY_WAITS = (2, 4, 8)                       # seconds between retries (Retry-After wins when numeric)
MAX_PAGES = 10000                             # hard stop for scroll paging
_sleep = time.sleep                           # patched in tests
warn = lambda msg: logging.getLogger("mcp_detect_to_scan").warning(msg)


def is_private_host(host):
    """Private / loopback / link-local / CGNAT / ULA address, or an internal-looking host name
    (localhost, *.internal / *.local / *.lan, AWS-style ip-10-0-1-5)."""
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return False
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        m = re.match(r"^ip-(\d+)-(\d+)-(\d+)-(\d+)(\.|$)", h)
        if m:
            return is_private_host(".".join(m.groups()[:4]))
        return bool(re.match(r"^(localhost|[\w.-]+\.(internal|local|lan|localdomain))\.?$", h))
    return ip.is_private or ip.is_loopback or ip.is_link_local or (ip.version == 4 and ip in CGNAT)


PRIVATE = types.SimpleNamespace(match=is_private_host)   # old name: PRIVATE.match(host) still works


class TotalAIError(Exception):
    pass


def _call(gw, tok, method, path, body=None, timeout=120):
    """One TotalAI call with retries: 429 and connection errors (no request reached the server) always;
    5xx, timeouts and broken replies only for reads (GET, POST .../search) - a create or launch may have
    gone through, so it is never sent twice."""
    idem = method == "GET" or path.rstrip("/").endswith("/search")
    for attempt in range(len(RETRY_WAITS) + 1):
        last = attempt == len(RETRY_WAITS)
        req = urllib.request.Request(gw.rstrip("/") + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json",
                                              "Accept": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            detail = e.read()[:400].decode(errors="replace")
            try:
                j = json.loads(detail); detail = j.get("message") or j.get("hint") or detail
            except Exception:
                pass
            if not last and (e.code == 429 or (e.code >= 500 and idem)):
                ra = str((e.headers or {}).get("Retry-After") or "").strip()
                wait = int(ra) if ra.isdigit() else RETRY_WAITS[attempt]
                warn(f"TotalAI {method} {path}: HTTP {e.code}, retry in {wait}s")
                _sleep(wait)
                continue
            raise TotalAIError(f"HTTP {e.code} from {method} {path}: {detail}")
        except urllib.error.URLError as e:            # raised before a response: safe to resend
            if not last:
                warn(f"TotalAI {method} {path}: {e.reason}, retry in {RETRY_WAITS[attempt]}s")
                _sleep(RETRY_WAITS[attempt])
                continue
            raise TotalAIError(f"cannot reach TotalAI: {e.reason}")
        except (TimeoutError, ConnectionResetError, http.client.IncompleteRead) as e:
            if idem and not last:                     # request was sent: resend reads only
                warn(f"TotalAI {method} {path}: {type(e).__name__}, retry in {RETRY_WAITS[attempt]}s")
                _sleep(RETRY_WAITS[attempt])
                continue
            if isinstance(e, TimeoutError):
                raise TotalAIError(f"TotalAI did not answer {method} {path} within {timeout}s")
            raise TotalAIError(f"TotalAI {method} {path}: connection broken ({type(e).__name__})")


def existing_mcp_assets(gw, tok):
    """All TotalAI MCP assets -> {normalised base url: asset}."""
    out, scroll, seen = {}, None, set()
    for _ in range(MAX_PAGES):
        body = {"filter": {"assetQql": "asset.type: MCP"}, "size": 200,
                "fields": "id,name,status,url,endpoints,lastScanDate"}
        if scroll:
            body["scrollInfo"] = scroll
        d = _call(gw, tok, "POST", "/tai/api/1.1/asset/search", body)
        items = d.get("content") or []
        for a in items:
            k = base_url(a.get("url") or "")[0]
            if k:
                out.setdefault(k, a)
        scroll = d.get("scrollInfo")
        if not items or not scroll:
            return out
        if not scroll_new(scroll, items, seen, "TotalAI MCP asset search"):
            return out
    warn(f"TotalAI MCP asset search: stopped after {MAX_PAGES} pages")
    return out


def scroll_new(scroll, items, seen, what):
    """False (and a warning) when the API repeats a scroll token with the same page - paging would loop."""
    k = json.dumps([scroll, [str(x.get("id")) for x in items if isinstance(x, dict)]], sort_keys=True, default=str)
    if k in seen:
        warn(f"{what}: the API repeated its scroll token - stopped paging (results may be incomplete)")
        return False
    seen.add(k)
    return True


def base_url(url):
    """'http://Host:8001/sse' -> ('http://host:8001', '/sse'); default ports made explicit."""
    m = re.match(r"^(https?)://([^/:?#]+)(?::(\d+))?([^?#]*)", (url or "").strip(), re.I)
    if not m:
        return "", ""
    scheme, host = m.group(1).lower(), m.group(2).lower()
    port = m.group(3) or ("443" if scheme == "https" else "80")
    return f"{scheme}://{host}:{port}", (m.group(4) or "/")


def default_name(host, port, server=""):
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", server or "").strip("-")
    return (f"{s} ({host}:{port})" if s else f"MCP {host}:{port}")[:120]


def plan(gw, tok, items):
    """items: [{url, server?, name?, machine?}] -> list of planned assets (no writes)."""
    have = existing_mcp_assets(gw, tok)
    def lookup(b):
        if b in have:
            return have[b]
        m = re.match(r"^(https?)://ec2-(\d+)-(\d+)-(\d+)-(\d+)\.[^:]+:(\d+)$", b)
        return have.get(f"{m.group(1)}://{m.group(2)}.{m.group(3)}.{m.group(4)}.{m.group(5)}:{m.group(6)}") if m else None
    groups = {}
    for it in items:
        b, path = base_url(it.get("url"))
        if not b:
            continue
        g = groups.setdefault(b, dict(url=b, endpoints=[], server=it.get("server") or "", name=it.get("name") or "",
                                      machines=set(), machine_status=""))
        ms = it.get("machine_status") or ""
        if ms in ("terminated", "stopped") and g["machine_status"] != "terminated":
            g["machine_status"] = ms
        if path and path != "/" and path not in g["endpoints"]:
            g["endpoints"].append(path)
        if it.get("machine"):
            g["machines"].add(it["machine"])
        g["server"] = g["server"] or it.get("server") or ""
        g["name"] = g["name"] or it.get("name") or ""
    out = []
    for b, g in sorted(groups.items()):
        host, port = b.split("://", 1)[1].rsplit(":", 1)
        ex = lookup(b)
        out.append(dict(
            url=b, endpoints=g["endpoints"], machines=sorted(g["machines"]),
            name=g["name"] or (ex or {}).get("name") or default_name(host, port, g["server"]),
            action="skip" if g["machine_status"] == "terminated" else ("reuse" if ex else "create"),
            machine_status=g["machine_status"],
            warning=("The machine is terminated - this MCP server no longer exists, so it is skipped"
                     if g["machine_status"] == "terminated" else
                     "The machine is stopped - a scan now will find nothing (NO_HOST_ALIVE)" if g["machine_status"] == "stopped" else ""),
            existing=dict(id=str(ex.get("id")), name=ex.get("name"), status=ex.get("status"),
                          endpoints=ex.get("endpoints") or []) if ex else None,
            private_address=is_private_host(host),
            missing_endpoints=[e for e in g["endpoints"] if ex and e not in (ex.get("endpoints") or [])]))
    return out


def _int_id(v, what):
    """'123' -> 123, else a TotalAIError naming the bad value (never a bare ValueError)."""
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        raise TotalAIError(f"{what} must be a numeric TotalAI ID, not {v!r}")


def _auth_record(auth):
    if not auth or not auth.get("type"):
        return None
    t = auth["type"].upper()
    if t not in AUTH_TYPES:
        raise TotalAIError(f"unsupported auth type {t}")
    if t == "BEARER_TOKEN":
        return {"authType": t, "bearerToken": auth.get("token", "")}
    if t == "API_KEY":
        return {"authType": t, "apiKey": auth.get("api_key", "")}
    return {"authType": t, "basicUsername": auth.get("username", ""), "basicPassword": auth.get("password", "")}


def execute(gw, tok, planned, launch_scan=True, scanner_type="EXTERNAL", scanner_appliance=None,
            auth=None, on_item=None, scanner_tags=None):
    """Create missing assets and (optionally) launch a scan per asset. -> results list.
    on_item(index, result) is called as each server is processed."""
    results = []
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    rec = _auth_record(auth)
    for i, p in enumerate(planned):
        r = dict(url=p["url"], name=p["name"], action=p["action"], asset_id=(p.get("existing") or {}).get("id"),
                 scan_id=None, scan_status=None, error=None)
        if p["action"] == "skip":
            r["error"] = None
            r["skipped"] = p.get("warning") or "skipped"
            results.append(r)
            if on_item:
                on_item(i, r)
            continue
        try:
            if p["action"] == "create":
                body = {"name": p["name"], "type": "MCP", "runtime": "MCP_SERVER", "url": p["url"]}
                if p["endpoints"]:
                    body["endpoints"] = p["endpoints"]
                if rec:
                    body["authRecord"] = rec
                a = _call(gw, tok, "POST", "/tai/api/1.1/asset/", body)
                r["asset_id"] = str(a.get("id") or "")
                if not r["asset_id"]:
                    raise TotalAIError(f"asset create returned no id: {json.dumps(a)[:200]}")
            if launch_scan and r["asset_id"]:
                body = {"name": f"MCP scan - {p['name']} - {stamp}"[:120], "targetAssetId": _int_id(r["asset_id"], "asset id"),
                        "scannerType": scanner_type}
                if scanner_type == "INTERNAL" and scanner_tags:          # tag pool: any appliance with the tag
                    body["selectedScannerTags"] = [{"id": _int_id(t, "scanner tag id")} for t in scanner_tags]
                elif scanner_type == "INTERNAL" and scanner_appliance:
                    body["selectedScannerAppliance"] = _int_id(scanner_appliance, "scanner appliance id")
                s = _call(gw, tok, "POST", "/tai/api/1.1/scan/launch", body)
                r["scan_id"] = str(s.get("id") or "")
                r["scan_status"] = s.get("status") or s.get("scanStatus") or "LAUNCHED"
        except TotalAIError as e:
            r["error"] = str(e)
        results.append(r)
        if on_item:
            on_item(i, r)
    return results


def scan_status(gw, tok, scan_id):
    d = _call(gw, tok, "GET", f"/tai/api/1.1/scan/{urllib.parse.quote(str(scan_id))}")
    return {k: d.get(k) for k in ("id", "name", "status", "scanStatus", "resultStatus", "scanDate", "startDate",
                                  "endDate", "totalVulnCount", "scanner") if k in d}

