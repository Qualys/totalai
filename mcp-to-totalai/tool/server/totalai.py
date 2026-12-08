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
import json, re, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime

UA = "mcp-to-totalai/1.0"
AUTH_TYPES = ("BEARER_TOKEN", "BASIC", "API_KEY")
PRIVATE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|localhost|[\w-]+\.(internal|local|lan)$)", re.I)


class TotalAIError(Exception):
    pass


def _call(gw, tok, method, path, body=None, timeout=120):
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
        raise TotalAIError(f"HTTP {e.code} from {method} {path}: {detail}")
    except urllib.error.URLError as e:
        raise TotalAIError(f"cannot reach TotalAI: {e.reason}")
    except TimeoutError:
        raise TotalAIError(f"TotalAI did not answer {method} {path} within {timeout}s")


def existing_mcp_assets(gw, tok):
    """All TotalAI MCP assets -> {normalised base url: asset}."""
    out, scroll = {}, None
    while True:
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
            private_address=bool(PRIVATE.match(host)),
            missing_endpoints=[e for e in g["endpoints"] if ex and e not in (ex.get("endpoints") or [])]))
    return out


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
                body = {"name": f"MCP scan - {p['name']} - {stamp}"[:120], "targetAssetId": int(r["asset_id"]),
                        "scannerType": scanner_type}
                if scanner_type == "INTERNAL" and scanner_tags:          # tag pool: any appliance with the tag
                    body["selectedScannerTags"] = [{"id": int(t)} for t in scanner_tags]
                elif scanner_type == "INTERNAL" and scanner_appliance:
                    body["selectedScannerAppliance"] = int(scanner_appliance)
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


def delete_asset(gw, tok, asset_id):
    """Permanently delete one TotalAI asset and verify it is gone.
    On qg2 the documented DELETE /tai/api/1.1/asset/delete/{id} returns HTTP 500 (with or without a trailing slash);
    the bulk POST /tai/api/1.1/asset/delete with an exact asset.id QQL filter works but can take >2 min to answer.
    The bulk path is used only after a search confirms the filter matches exactly this one asset."""
    aid = str(asset_id)
    if not aid.isdigit():
        raise TotalAIError("asset id must be numeric")
    def gone():
        try:
            _call(gw, tok, "GET", f"/tai/api/1.1/asset/{aid}")
            return False
        except TotalAIError as e:
            return "HTTP 404" in str(e)
    try:
        _call(gw, tok, "DELETE", f"/tai/api/1.1/asset/delete/{aid}")
    except TotalAIError:
        pass
    if gone():
        return {"id": aid, "deleted": True, "method": "delete-by-id"}
    q = {"filter": {"assetQql": f"asset.id: {aid}"}, "fields": "id", "size": 5}
    hits = _call(gw, tok, "POST", "/tai/api/1.1/asset/search", q).get("content") or []
    if [str(h.get("id")) for h in hits] != [aid]:
        raise TotalAIError(f"refusing bulk delete: filter asset.id: {aid} matched {len(hits)} assets")
    try:
        _call(gw, tok, "POST", "/tai/api/1.1/asset/delete", {"filter": {"assetQql": f"asset.id: {aid}"}}, timeout=600)
    except TotalAIError:
        pass                                   # slow or odd response: the read-back below decides
    if not gone():
        raise TotalAIError(f"asset {aid} still exists after delete")
    return {"id": aid, "deleted": True, "method": "bulk-by-exact-id"}
