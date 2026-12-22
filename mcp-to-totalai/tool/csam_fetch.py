#!/usr/bin/env python3
"""
csam_fetch.py - CSAM (Global AssetView) software data for the MCP report. Read-only.

  installed  installed software for given CSAM asset IDs (= VMDR ASSET_ID)
  ai         every asset with software in an AI category (software.category1)
  gpu        every asset with an AI-capable GPU (CSAM UI API, Basic auth)
  components software components (libraries inside programs) per asset (includeFields=softwareComponent)

API: POST {gateway}/rest/2.0/search/am/asset  (JWT from {gateway}/auth)
Paging: hasMore + lastSeenAssetId.

  python3 csam_fetch.py --env-file .env installed --asset-ids 1,2,3 -o installed.json
  python3 csam_fetch.py --env-file .env installed --from-xml detections.xml -o installed.json
  python3 csam_fetch.py --env-file .env ai -o ai_assets.json
"""
import argparse, http.client, json, os, re, socket, sys, time, urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET

GATEWAYS = {"us01": "https://gateway.qg1.apps.qualys.com", "us02": "https://gateway.qg2.apps.qualys.com",
            "us03": "https://gateway.qg3.apps.qualys.com", "us04": "https://gateway.qg4.apps.qualys.com",
            "eu01": "https://gateway.qg1.apps.qualys.eu", "eu02": "https://gateway.qg2.apps.qualys.eu",
            "ca01": "https://gateway.qg1.apps.qualys.ca", "in01": "https://gateway.qg1.apps.qualys.in"}
AI_CATEGORY = "Artificial intelligence and Machine learning"
SW_KEYS = ("fullName", "productName", "publisher", "version", "category1", "category2",
           "isPackage", "installPath", "discoverySources", "lastUseDate", "installDate")
UA = "mcp-to-totalai/1.0"  # explicit: Cloudflare (error 1010) blocks Python-urllib's default UA
log = lambda *a: print(*a, file=sys.stderr, flush=True)
MAX_PAGES = 10000                                  # hard stop for hasMore paging
# network hiccups worth a retry (HTTPError is handled separately, before these)
RETRYABLE = (urllib.error.URLError, TimeoutError, socket.timeout, http.client.IncompleteRead, ConnectionResetError)

def token(gw, user, pw):
    req = urllib.request.Request(gw + "/auth", method="POST", data=urllib.parse.urlencode(
        {"username": user, "password": pw, "token": "true"}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": UA})
    try:
        return urllib.request.urlopen(req, timeout=60).read().decode().strip()
    except urllib.error.HTTPError as e:
        sys.exit(f"gateway auth: HTTP {e.code} - check credentials")

def search(gw, tok, filters, page_size=100, what="CSAM search", include=None):
    """Yield assets for the filters, following hasMore/lastSeenAssetId.
    include: CSAM includeFields value. softwareComponent is ONLY returned when asked for this way
    (and then the default blocks such as softwareListData are left out)."""
    last, page = None, 0
    while page < MAX_PAGES:
        q = {"pageSize": page_size}
        if include:
            q["includeFields"] = include
        if last:
            q["lastSeenAssetId"] = last
        url = f"{gw}/rest/2.0/search/am/asset?{urllib.parse.urlencode(q)}"
        for attempt in range(5):
            req = urllib.request.Request(url, method="POST", data=json.dumps({"filters": filters}).encode(), headers={
                "Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Accept": "application/json",
                "User-Agent": UA})
            t0 = time.time()
            try:
                raw = urllib.request.urlopen(req, timeout=300).read()
                d = json.loads(raw) if raw.strip() else {}   # no matches -> CSAM returns an empty body, not JSON
                break
            except urllib.error.HTTPError as e:
                body = e.read()[:300]
                if e.code in (429, 500, 502, 503, 504) and attempt < 4:
                    log(f"  {what}: HTTP {e.code}, retry in {30 * (attempt + 1)}s"); time.sleep(30 * (attempt + 1)); continue
                sys.exit(f"{what}: HTTP {e.code} {body}")
            except RETRYABLE as e:
                why = getattr(e, "reason", None) or type(e).__name__
                if attempt < 4:
                    log(f"  {what}: {why}, retry in {30 * (attempt + 1)}s"); time.sleep(30 * (attempt + 1)); continue
                sys.exit(f"{what}: {why}")
        page += 1
        assets = (d.get("assetListData") or {}).get("asset") or []
        log(f"  {what} page {page}: {len(assets)} assets in {time.time() - t0:.1f}s (total count {d.get('count')})")
        yield from assets
        if not d.get("hasMore") or not assets:
            return
        nxt = d.get("lastSeenAssetId")
        if not nxt or str(nxt) == str(last):          # hasMore but no new cursor: paging would loop
            log(f"  WARNING {what}: hasMore but lastSeenAssetId is {'missing' if not nxt else 'repeated'} - "
                "stopped paging (results may be incomplete)")
            return
        last = nxt
    log(f"  WARNING {what}: stopped after {MAX_PAGES} pages")

def slim(a, sw_filter=None):
    os_ = a.get("operatingSystem") or {}
    sw = (a.get("softwareListData") or {}).get("software") or []
    if sw_filter:
        sw = [s for s in sw if sw_filter(s)]
    return dict(
        assetId=str(a.get("assetId")), hostId=str(a.get("hostId") or a.get("qwebHostId") or ""),
        name=a.get("assetName") or a.get("dnsName") or a.get("netbiosName") or "",
        address=a.get("address") or "", os=os_.get("osName") or os_.get("fullName") or "",
        cloud=(a.get("cloudProvider") or "") if isinstance(a.get("cloudProvider"), str) else "",
        lastSeen=((a.get("activity") or {}).get("lastScannedDate") or a.get("lastModifiedDate") or ""),
        software_total=len((a.get("softwareListData") or {}).get("software") or []),
        software=[{k: s.get(k) for k in SW_KEYS} for s in sw])

def gpu_assets(gw, user, pw, query="gpu.isAIModelSupported:true", workers=8):
    """GPU assets. The gateway search API has no gpu.* fields, so this uses the CSAM UI
    endpoints on qualysguard.<pod> (HTTP Basic only - a JWT returns 500):
      GET /am/rest/1.0/asset/list?query=<QQL>           assets
      GET /am/rest/1.0/asset/{uuid}/systemInformation   GPU model / memory / tensor cores"""
    import base64
    from concurrent.futures import ThreadPoolExecutor
    ui = gw.replace("gateway.", "qualysguard.")
    hdr = {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode(),
           "Accept": "application/json", "X-Requested-With": UA, "User-Agent": UA}
    def get(url):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=120) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            body = e.read()[:400].decode(errors="replace")
            if "No matching assets found" in body:   # CSAM answers an empty QQL result with HTTP 500 + this text
                return {"content": [], "totalCount": 0}
            raise
    end = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    found, off = [], 0
    while True:
        d = get(f"{ui}/am/rest/1.0/asset/list?" + urllib.parse.urlencode(
            {"limit": 300, "offset": off, "query": query, "startAt": "2000-01-01T00:00:00.000Z", "endAt": end,
             "groupByPivot": "ALL", "havingQuery": "", "searchPivotToken": ""}))
        page = d.get("content") or []
        found += page; off += len(page)
        log(f"  GPU assets offset {off - len(page)}: {len(page)} (total {d.get('totalCount')})")
        if not page or off >= int(d.get("totalCount") or 0):
            break
    def si(a):
        try: return a["uuid"], get(f"{ui}/am/rest/1.0/asset/{a['uuid']}/systemInformation")
        except Exception as e: return a["uuid"], {"error": str(e)}
    with ThreadPoolExecutor(workers) as ex:
        info = dict(ex.map(si, found))
    out = []
    for a in found:
        asset, s = a.get("asset") or {}, info.get(a["uuid"]) or {}
        ips = [ip for i in asset.get("ipInterfaces") or [] for ip in (i.get("addressIpV4") or [])]
        out.append(dict(
            assetId=str(a.get("id") or ""), uuid=a["uuid"],
            name=asset.get("assetName") or asset.get("hostName") or asset.get("name") or
                 next((i.get("hostname") for i in asset.get("ipInterfaces") or [] if i.get("hostname")), "") or "",
            address=next((ip for ip in ips if not ip.startswith(("172.17.", "127.", "169.254."))), "")
                    or asset.get("address") or "", ips=ips,
            os=(a.get("operatingSystem") or {}).get("fullName") or (a.get("operatingSystem") or {}).get("osName") or "",
            source=(a.get("inventory") or {}).get("source") or "",
            gpus=[{k: g.get(k) for k in ("name", "model", "manufacturer", "architecture", "memorySize", "tensorCores")}
                  for g in s.get("gpus") or []]))
    return out

STATE_FIELDS = "inventory,agent,cloudProvider,sensor,activity,lastModifiedDate,lastBoot,provider"

def _ms(v):
    """epoch ms / ISO string -> ISO string ("" if missing)"""
    if v in (None, "", 0):
        return ""
    if isinstance(v, (int, float)) or str(v).isdigit():
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(v) / 1000))
    return str(v)

def asset_state(a):
    """Machine state from a CSAM asset: cloud instance state (any provider), last updated / check-in dates."""
    cp = a.get("cloudProvider") or {}
    inst_state, inst_id, provider = "", "", a.get("provider") or ""
    for prov, block in cp.items() if isinstance(cp, dict) else []:
        for _, svc in (block or {}).items() if isinstance(block, dict) else []:
            if not isinstance(svc, dict):
                continue
            st = svc.get("instanceState") or svc.get("state") or svc.get("powerState") or svc.get("status")
            if st:
                inst_state, provider = str(st), provider or prov.upper()
                inst_id = svc.get("instanceId") or svc.get("vmId") or svc.get("instanceName") or ""
    inv, agent, sensor = a.get("inventory") or {}, a.get("agent") or {}, a.get("sensor") or {}
    return dict(provider=provider, instance_id=inst_id, instance_state=inst_state.upper(),
                inventory_last_updated=_ms(inv.get("lastUpdated")), inventory_source=inv.get("source") or "",
                agent_last_checked_in=_ms(agent.get("lastCheckedIn")), agent_last_activity=_ms(agent.get("lastActivity")),
                last_vm_scan=_ms(sensor.get("lastVMScan")), last_modified=_ms(a.get("lastModifiedDate")),
                created=_ms((inv or {}).get("created")))

def load_env(path):
    from mcp_scan_prep import load_env as _load       # one .env parser (quotes, ' #' comments, BOM)
    _load(path)

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pod", choices=sorted(GATEWAYS), default="us02")
    ap.add_argument("--gateway")
    ap.add_argument("--env-file")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("installed")
    i.add_argument("--asset-ids", help="comma-separated CSAM asset IDs")
    i.add_argument("--from-xml", nargs="+", help="VMDR detection XML: use its ASSET_IDs")
    i.add_argument("--chunk", type=int, default=50)
    a_ = sub.add_parser("ai")
    a_.add_argument("--category", default=AI_CATEGORY, help=f"software.category1 value (default: {AI_CATEGORY})")
    g = sub.add_parser("gpu", help="assets with an AI-capable GPU (CSAM UI API, Basic auth)")
    g.add_argument("--query", default="gpu.isAIModelSupported:true")
    c_ = sub.add_parser("components", help="software components (libraries inside programs) per asset")
    c_.add_argument("--asset-ids", help="comma-separated CSAM asset IDs")
    c_.add_argument("--from-json", help="take asset IDs from an installed/ai JSON written by this script")
    c_.add_argument("--chunk", type=int, default=10)
    for p in (i, a_, g, c_):
        p.add_argument("-o", "--out", required=True)
    a = ap.parse_args()
    if a.env_file:
        load_env(a.env_file)
    user = os.environ.get("QUALYS_USER") or os.environ.get("QUALYS_USERNAME")
    pw = os.environ.get("QUALYS_PASS") or os.environ.get("QUALYS_PASSWORD")
    if not (user and pw):
        sys.exit("Set QUALYS_USER/QUALYS_PASS or pass --env-file")
    gw = (a.gateway or GATEWAYS[a.pod]).rstrip("/")
    t0 = time.time()
    if a.cmd == "gpu":
        out = gpu_assets(gw, user, pw, a.query)
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(dict(kind="gpu", query=a.query, fetched=time.strftime("%Y-%m-%d %H:%M"), assets=out), f, indent=1)
        log(f"{len(out)} GPU assets, {sum(len(x['gpus']) for x in out)} GPUs -> {a.out}")
        return
    tok = token(gw, user, pw)
    if a.cmd == "components":
        ids = [x.strip() for x in (a.asset_ids or "").split(",") if x.strip()]
        if a.from_json:
            with open(a.from_json, encoding="utf-8") as f:
                ids += [x["assetId"] for x in json.load(f)["assets"]]
        ids = sorted(set(ids), key=int)
        out = []
        for k in range(0, len(ids), a.chunk):
            chunk = ids[k:k + a.chunk]
            for x in search(gw, tok, [{"field": "asset.id", "operator": "IN", "value": ",".join(chunk)}],
                            page_size=a.chunk, what=f"components {k // a.chunk + 1}/{-(-len(ids) // a.chunk)}",
                            include="softwareComponent"):
                comps = (x.get("softwareComponent") or {}).get("softwareComponent") or []
                out.append(dict(assetId=str(x.get("assetId")), count=len(comps), capped=len(comps) >= 2000,
                                components=[dict(name=c.get("Name"), version=c.get("Version"), tech=c.get("Technology"),
                                                 path=c.get("TargetPath"), qid=c.get("SourceQid"), updated=c.get("UpdatedDate"))
                                            for c in comps]))
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(dict(kind="components", fetched=time.strftime("%Y-%m-%d %H:%M"), assets=out), f)
        log(f"{len(out)} assets, {sum(x['count'] for x in out):,} components "
            f"({sum(1 for x in out if x['capped'])} assets at the 2000 cap) -> {a.out}")
        return
    if a.cmd == "installed":
        ids = [x.strip() for x in (a.asset_ids or "").split(",") if x.strip()]
        for f in a.from_xml or []:
            ids += [h.findtext("ASSET_ID") for h in ET.parse(f).getroot().iter("HOST") if h.findtext("ASSET_ID")]
        ids = sorted(set(ids), key=int)
        if not ids:
            sys.exit("no asset IDs")
        out = []
        for k in range(0, len(ids), a.chunk):
            chunk = ids[k:k + a.chunk]
            out += [slim(x) for x in search(gw, tok, [{"field": "asset.id", "operator": "IN", "value": ",".join(chunk)}],
                                            what=f"installed {k // a.chunk + 1}")]
        found = {x["assetId"] for x in out}
        res = dict(kind="installed", requested=ids, missing=[x for x in ids if x not in found], assets=out)
        log(f"{len(out)}/{len(ids)} assets found in CSAM, {sum(len(x['software']) for x in out):,} software rows")
    else:
        flt = [{"field": "software.category1", "operator": "EQUALS", "value": a.category}]
        out = [slim(x, lambda s: s.get("category1") == a.category) for x in search(gw, tok, flt, what="AI assets")]
        res = dict(kind="ai", category=a.category, assets=out)
        log(f"{len(out)} assets with '{a.category}' software, {sum(len(x['software']) for x in out):,} AI software rows")
    res["fetched"] = time.strftime("%Y-%m-%d %H:%M")
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    log(f"-> {a.out} ({time.time() - t0:.0f}s)")

if __name__ == "__main__":
    main()
