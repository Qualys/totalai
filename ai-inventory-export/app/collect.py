"""Pull the AI inventory of one Qualys subscription (read-only) into one snapshot JSON.

Sources, each independent (a failure in one is recorded and the rest still run):
  assets      CSAM assets with AI software (software.category1 = "Artificial intelligence and Machine learning")
  components  CSAM software components (Software Composition Analysis) on those assets
  detections  VMDR detections of the AI information-gathered QIDs in ai_qids.json
  cloud       TotalCloud AI resources (Bedrock, SageMaker, Azure AI, Vertex AI, OCI AI, ...)
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import re
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

from ai_catalog import classify_package
from qualys import Qualys, QualysError
import exposure
import totalai_cs

HERE = Path(__file__).resolve().parent
AI_CATEGORY = "Artificial intelligence and Machine learning"
CLOUD_AI_TYPES = re.compile(
    r"BEDROCK|SAGEMAKER|COGNITIVE|OPENAI|VERTEX_AI|GENERATIVE_AI|AI_FOUNDRY|AI_LANGUAGE|AI_VISION|"
    r"AI_DOCUMENT|AI_SPEECH|KENDRA|COMPREHEND|DATASCIENCE|^MACHINE_LEARNING$|"
    r"LEX_BOT|PERSONALIZE|TRANSLATE_CUSTOM|RUNTIME_TEMPLATE|WORKBENCH")
ASSET_FIELDS = ("assetId,assetUUID,assetName,address,dnsName,qwebHostId,assetType,operatingSystem,software,"
                "cloudProvider,provider,agent,sensor,activity,riskScore,criticality,tagList,lastModifiedDate,"
                "hardware,isContainerHost")
# extensions before processes: a host whose only AI is an extension still gets its processes read (ai_host_ids)
SOURCES = ("assets", "detections", "extensions", "processes", "components", "exposure", "vulns", "cloud", "posture", "totalai", "containers")


def ai_qids() -> list[dict]:
    """The AI detection QIDs: their detections are AI evidence. ai_qids.json also lists the other QIDs the app reads
    (extension lists, running processes / containers, headless browsers): those are parsed by their own collectors and
    only what they show to be AI counts."""
    return [x for x in json.loads((HERE / "ai_qids.json").read_text())["qids"] if x.get("use", "AI detection") == "AI detection"]


def _ms(v):
    """epoch-ms / ISO / 'YYYY-MM-DD HH:MM:SS' -> ISO date-time string (or None)."""
    if v in (None, "", 0):
        return None
    if isinstance(v, (int, float)):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(v / 1000)) if v > 0 else None
    s = str(v).replace(" ", "T")
    return s[:19] + "Z" if len(s) >= 19 and s[10] == "T" else s


# ── CSAM assets with AI software ────────────────────────────────────────────
def collect_assets(q: Qualys, progress) -> dict:
    flt = {"filters": [{"field": "software.category1", "operator": "EQUALS", "value": AI_CATEGORY}]}
    out, last = [], None
    while True:
        path = f"/rest/2.0/search/am/asset?pageSize=100&includeFields={ASSET_FIELDS}"
        if last:
            path += f"&lastSeenAssetId={last}"
        r = q.gw_call("POST", path, flt)
        for a in (r.get("assetListData") or {}).get("asset") or []:
            out.append(_slim_asset(a))
        progress(f"{len(out)} AI assets")
        if not r.get("hasMore"):
            break
        last = r["lastSeenAssetId"]
    return {"assets": out}


def _slim_asset(a: dict) -> dict:
    os_ = a.get("operatingSystem") or {}
    agent = a.get("agent") or {}
    sensor = a.get("sensor") or {}
    sw = [s for s in (a.get("softwareListData") or {}).get("software") or [] if s.get("category1") == AI_CATEGORY]
    acct = _cloud_account(a.get("cloudProvider"))
    prov = acct.get("cloud") or a.get("provider") or None
    return {
        "assetId": a.get("assetId"), "assetUuid": a.get("assetUUID"), "hostId": a.get("qwebHostId") or a.get("hostId"),
        "name": a.get("assetName") or a.get("dnsName") or a.get("address"),
        "address": a.get("address"), "dns": a.get("dnsName"), "type": a.get("assetType"),
        "os": os_.get("osName") or os_.get("fullName"), "osCategory": os_.get("category1"),
        "cloud": prov.upper() if isinstance(prov, str) else None,
        "account": acct.get("account"), "region": acct.get("region"), "instanceId": acct.get("instance"),
        "publicIp": acct.get("publicIp"), "publicDns": acct.get("publicDns"),
        "agent": bool(agent.get("agentId")), "agentId": agent.get("agentId"), "agentVersion": agent.get("version"),
        "lastSeen": _ms((a.get("activity") or {}).get("lastScannedDate")) or a.get("lastModifiedDate"),
        "lastVmScan": _ms(sensor.get("lastVMScan")),
        "trurisk": a.get("riskScore"), "criticality": (a.get("criticality") or {}).get("score"),
        "tags": [t.get("tagName") for t in (a.get("tagList") or {}).get("tag") or [] if t.get("tagName")],
        "software": [{
            "id": s.get("id"), "name": s.get("fullName") or s.get("productName"), "product": s.get("productName"),
            "publisher": s.get("publisher"), "version": s.get("version"), "category": s.get("category2"),
            "type": s.get("softwareType"), "lifecycle": (s.get("lifecycle") or {}).get("stage"),
            "eol": (s.get("lifecycle") or {}).get("eolDate"), "authorization": s.get("authorization"),
            "source": ", ".join(dict.fromkeys(x.strip() for x in (s.get("discoverySources") or "").split(",") if x.strip())), "installPath": s.get("installPath"),
            "lastUpdated": s.get("lastUpdated"),
        } for s in sw],
    }


ACCOUNT_KEYS = ("accountId", "subscriptionId", "projectId", "tenancyId", "compartmentId")
INSTANCE_KEYS = ("instanceId", "vmId", "resourceId", "ocid")


def _cloud_account(cp) -> dict:
    """CSAM cloudProvider -> {cloud, account, region, instance}; works for aws/azure/gcp/oci shapes."""
    if not isinstance(cp, dict):
        return {}
    for cloud, body in cp.items():
        if not isinstance(body, dict) or not body:
            continue
        found = {"cloud": cloud}

        def walk(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    if k in ACCOUNT_KEYS and v and "account" not in found:
                        found["account"] = str(v)
                    elif k in INSTANCE_KEYS and v and "instance" not in found and not isinstance(v, (dict, list)):
                        found["instance"] = str(v)
                    elif k in ("publicIpAddress", "publicIp", "publicIPAddress") and v and not isinstance(v, (dict, list)):
                        found.setdefault("publicIp", str(v))
                    elif k in ("publicDNS", "publicDns", "publicDnsName") and v and not isinstance(v, (dict, list)):
                        found.setdefault("publicDns", str(v).lower())
                    elif k in ("region", "location") and v and "region" not in found:
                        found["region"] = v.get("code") or v.get("name") if isinstance(v, dict) else str(v)
                    elif isinstance(v, dict):
                        walk(v)
        walk(body)
        return found
    return {}


# ── CSAM software components on AI assets ───────────────────────────────────

# Components have no AI category of their own: ai_catalog.classify_package() names the AI ones (by ecosystem).
COMPONENT_FILTER = ('<AssetSoftwareComponentFilterRequest><assetSoftwareFilter><filters>'
                    f'<criteria field="software.category1" operator="EQUALS"><value>{AI_CATEGORY}</value></criteria>'
                    '</filters></assetSoftwareFilter></AssetSoftwareComponentFilterRequest>')


def collect_components(q: Qualys, progress, asset_ids: list) -> dict:
    """Every SwCA component on each AI asset (per-asset API), plus which AI software each sits inside.

    The per-asset API returns every component but not the parent software; the bulk API with a
    software.category1 filter returns only components inside AI software, with their parent software.
    The two are merged on the component ID."""
    parents: dict = {}
    failed: list = []  # one asset / page that fails is recorded; the rest are still read
    last = None
    while True:  # 1) parent software for components inside AI-category software
        path = "/rest/2.0/am/asset/component?pageSize=1000" + (f"&lastSeenAssetComponentId={last}" if last else "")
        try:
            r = q.gw_call("POST", path, COMPONENT_FILTER, content_type="application/xml")
        except QualysError as e:
            failed.append(f"parent software list: {e}")
            break
        items = r.get("assetComponentsList") or []
        for it in items:
            c = it.get("component") or {}
            ps = [{"name": p.get("name"), "version": p.get("version")} for p in c.get("parentSoftwareList") or []]
            if ps and c.get("assetComponentId"):
                parents[c["assetComponentId"]] = ps
        if not items or not r.get("hasMore") or not r.get("lastAssetComponentId"):
            break
        last = r["lastAssetComponentId"]

    out: list = []
    lock = threading.Lock()
    done = [0]

    def one(aid):
        got, last = [], None
        while True:  # 2) every component on this asset
            path = f"/rest/2.0/am/asset/component/{aid}?pageSize=1000"
            if last:
                path += f"&lastSeenAssetComponentId={last}"
            try:
                r = q.gw_call("POST", path, "", content_type="application/xml")
            except QualysError as e:
                with lock:
                    failed.append(f"asset {aid}: {e}")
                break
            items = r.get("componentsList") or []
            for c in items:
                got.append({
                    "assetId": aid, "id": c.get("assetComponentId"), "name": c.get("name"),
                    "version": c.get("version"), "technology": c.get("technology"),
                    "installPath": c.get("installPath"), "firstFound": _ms(c.get("firstFoundAt")),
                    "lastFound": _ms(c.get("lastFoundAt")), "parents": parents.get(c.get("assetComponentId"), []),
                    "family": (classify_package(c.get("name"), c.get("technology")) or (None,))[0],
                })
            if not items or not r.get("hasMore") or not r.get("lastAssetComponentId"):
                break
            last = r["lastAssetComponentId"]
        with lock:
            out.extend(got)
            done[0] += 1
            progress(f"{len(out)} software components from {done[0]}/{len(asset_ids)} AI assets")

    with cf.ThreadPoolExecutor(4) as ex:
        list(ex.map(one, asset_ids))
    return {"components": out, "assetsChecked": len(asset_ids), "failed": failed}


def ai_asset_ids(data: dict) -> list:
    """CSAM asset IDs of AI assets: CSAM AI-software assets plus VMDR hosts with an AI QID
    (a GPU QID counts only for a datacenter GPU - same rule as model.py)."""
    from model import GPU_QID  # local import: model imports nothing from here
    import hostinfo
    ids = {a["assetId"] for a in (data.get("assets") or {}).get("assets") or [] if a.get("assetId")}
    det = data.get("detections") or {}
    host_asset = {h["hostId"]: h.get("assetId") for h in det.get("hosts") or []}
    for d in det.get("detections") or []:
        aid = host_asset.get(d["hostId"])
        if aid and (d["qid"] != GPU_QID or hostinfo.has_ai_gpu(d.get("results") or "")):
            ids.add(aid)
    for src in ("processes", "extensions"):  # hosts running an AI process / container, or with an AI extension
        for h in (data.get(src) or {}).get("hosts") or []:
            if h.get("assetId"):
                ids.add(h["assetId"])
    return sorted(ids)


# ── VMDR detections of AI IG QIDs ───────────────────────────────────────────
def collect_detections(q: Qualys, progress) -> dict:
    qids = [str(x["qid"]) for x in ai_qids()]
    params = {"action": "list", "qids": ",".join(qids), "show_results": "1", "show_igs": "1",
              "show_asset_id": "1", "status": "New,Active,Re-Opened", "truncation_limit": "1000",
              "output_format": "XML"}
    hosts, dets, page = {}, [], 0
    while True:
        page += 1
        xml = q.api_call("/api/4.0/fo/asset/host/vm/detection/", params)
        nxt = _parse_detections(xml, hosts, dets)
        progress(f"{len(hosts)} hosts, {len(dets)} AI QID detections (page {page})")
        if not nxt:
            break
        params = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(nxt).query).items()}
    return {"hosts": list(hosts.values()), "detections": dets}


def _txt(el, tag):
    x = el.find(tag)
    return x.text.strip() if x is not None and x.text else None


def _parse_detections(xml: str, hosts: dict, dets: list) -> str | None:
    root = ET.fromstring(xml)
    err = root.find("RESPONSE/TEXT") if root.tag == "SIMPLE_RETURN" else root.find(".//SIMPLE_RETURN/RESPONSE/TEXT")
    if err is not None and root.find(".//HOST_LIST") is None and "no host" not in (err.text or "").lower():
        raise QualysError(f"VM detection API: {err.text}")
    for h in root.iter("HOST"):
        hid = _txt(h, "ID")
        hosts[hid] = {"hostId": int(hid) if hid and hid.isdigit() else hid,
                      "assetId": int(_txt(h, "ASSET_ID")) if (_txt(h, "ASSET_ID") or "").isdigit() else None,
                      "address": _txt(h, "IP") or _txt(h, "IPV6"), "dns": _txt(h, "DNS"),
                      "netbios": _txt(h, "NETBIOS"), "os": _txt(h, "OS"),
                      "cloud": _txt(h, "CLOUD_PROVIDER"), "lastScan": _txt(h, "LAST_SCAN_DATETIME")}
        for d in h.iter("DETECTION"):
            res = _txt(d, "RESULTS") or ""
            limit = 50000 if int(_txt(d, "QID") or 0) in (45680, 45682, 48288) else 2000  # model-file lists / MCP replies kept whole
            dets.append({"hostId": hosts[hid]["hostId"], "qid": int(_txt(d, "QID")), "status": _txt(d, "STATUS"),
                         "firstFound": _txt(d, "FIRST_FOUND_DATETIME"), "lastFound": _txt(d, "LAST_FOUND_DATETIME"),
                         "port": _txt(d, "PORT"), "results": res[:limit], "truncated": len(res) > limit})
    w = root.find(".//WARNING/URL")
    return w.text.strip() if w is not None and w.text else None


# ── Running AI processes and containers (process / container IG QIDs) ─────────
def collect_processes(q: Qualys, progress, host_ids: list | None) -> dict:
    """host_ids: VM host IDs to read (the AI assets), or None for every host in the subscription."""
    import processes as P
    base = {"action": "list", "qids": ",".join(map(str, P.ALL_QIDS)), "show_results": "1", "show_igs": "1",
            "show_asset_id": "1", "status": "New,Active,Re-Opened", "truncation_limit": "500", "output_format": "XML"}
    batches = [None] if host_ids is None else [host_ids[i:i + 500] for i in range(0, len(host_ids), 500)]
    hosts, found, read = {}, [], 0
    unc: dict = {}  # name -> {hostIds, instances}: processes / containers no AI pattern matched
    for batch in batches:
        params = dict(base, **({"ids": ",".join(map(str, batch))} if batch else {}))
        while True:
            xml = q.api_call("/api/4.0/fo/asset/host/vm/detection/", params)
            root = ET.fromstring(xml)
            err = root.find("RESPONSE/TEXT") if root.tag == "SIMPLE_RETURN" else None
            if err is not None:
                raise QualysError(f"VM detection API: {err.text}")
            for h in root.iter("HOST"):
                read += 1
                hid = int(_txt(h, "ID") or 0)
                hits = []

                def miss(name, hid=hid):
                    u = unc.setdefault(name, {"name": name, "hostIds": set(), "instances": 0})
                    u["hostIds"].add(hid)
                    u["instances"] += 1
                for d in h.iter("DETECTION"):
                    qid = int(_txt(d, "QID") or 0)
                    for x in P.parse(qid, _txt(d, "RESULTS") or "", miss):
                        x.update(hostId=hid, qid=qid, lastFound=_txt(d, "LAST_FOUND_DATETIME"))
                        hits.append(x)
                if hits:
                    found.extend(hits)
                    hosts[hid] = {"hostId": hid,
                                  "assetId": int(_txt(h, "ASSET_ID")) if (_txt(h, "ASSET_ID") or "").isdigit() else None,
                                  "address": _txt(h, "IP"), "dns": _txt(h, "DNS"), "os": _txt(h, "OS")}
            progress(f"{read} hosts read, {len(found)} AI processes / containers on {len(hosts)} hosts")
            w = root.find(".//WARNING/URL")
            if w is None or not w.text:
                break
            params = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(w.text.strip()).query).items()}
    return {"hosts": list(hosts.values()), "processes": found, "scope": "all" if host_ids is None else "ai-assets",
            "hostsRead": read, "unclassified": _unc_list(unc)}


def _unc_list(unc: dict) -> list:
    return sorted(({**u, "hostIds": sorted(u["hostIds"])} for u in unc.values()), key=lambda u: (-len(u["hostIds"]), u["name"]))


# ── AI browser extensions and IDE plugins (extension-list IG QIDs) ──────────────
def collect_extensions(q: Qualys, progress) -> dict:
    """Every host's extension lists (an AI extension is often the only AI on a laptop), keeping AI extensions only."""
    import extensions as X
    import hostinfo as H
    params = {"action": "list", "qids": ",".join(map(str, X.QIDS + tuple(H.HEADLESS))), "show_results": "1", "show_igs": "1",
              "show_asset_id": "1", "status": "New,Active,Re-Opened", "truncation_limit": "500", "output_format": "XML"}
    hosts, found, headless, read = {}, [], [], 0
    unc: dict = {}  # (app, name) -> {hostIds, instances}: extensions no AI pattern matched
    while True:
        xml = q.api_call("/api/4.0/fo/asset/host/vm/detection/", params)
        root = ET.fromstring(xml)
        err = root.find("RESPONSE/TEXT") if root.tag == "SIMPLE_RETURN" else None
        if err is not None:
            raise QualysError(f"VM detection API: {err.text}")
        for h in root.iter("HOST"):
            read += 1
            hid = int(_txt(h, "ID") or 0)
            hits = []
            for d in h.iter("DETECTION"):
                qid = int(_txt(d, "QID") or 0)
                hb = H.parse_headless(qid, _txt(d, "RESULTS") or "")
                if hb:  # headless browser use: an automation signal, not an extension. It is shown only on assets that are
                    # already in the inventory for another reason (a headless browser alone does not make an AI asset)
                    headless.append(dict(hb, hostId=hid, qid=qid, lastFound=_txt(d, "LAST_FOUND_DATETIME")))
                    continue
                app = X.BROWSER.get(qid) or X.IDE.get(qid) or ""

                def miss(name, eid="", hid=hid, app=app):
                    u = unc.setdefault((app, name.lower()), {"name": name, "app": app, "id": eid, "hostIds": set(), "instances": 0})
                    u["hostIds"].add(hid)
                    u["instances"] += 1
                for x in X.parse(qid, _txt(d, "RESULTS") or "", miss):
                    x.update(hostId=hid, qid=qid, lastFound=_txt(d, "LAST_FOUND_DATETIME"))
                    hits.append(x)
            if hits:
                found.extend(hits)
                hosts[hid] = {"hostId": hid,
                              "assetId": int(_txt(h, "ASSET_ID")) if (_txt(h, "ASSET_ID") or "").isdigit() else None,
                              "address": _txt(h, "IP"), "dns": _txt(h, "DNS"), "os": _txt(h, "OS")}
        progress(f"{read} hosts read, {len(found)} AI extensions on {len(hosts)} hosts")
        w = root.find(".//WARNING/URL")
        if w is None or not w.text:
            break
        params = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(w.text.strip()).query).items()}
    return {"hosts": list(hosts.values()), "extensions": found, "headless": headless, "hostsRead": read,
            "unclassified": _unc_list(unc)}


def ai_host_ids(data: dict) -> list:
    """VM host IDs of AI assets (for the process step)."""
    ids = {a["hostId"] for a in (data.get("assets") or {}).get("assets") or [] if a.get("hostId")}
    from model import GPU_QID
    import hostinfo
    for d in (data.get("detections") or {}).get("detections") or []:
        if d["qid"] != GPU_QID or hostinfo.has_ai_gpu(d.get("results") or ""):
            ids.add(d["hostId"])
    for h in (data.get("extensions") or {}).get("hosts") or []:  # hosts with an AI browser extension / IDE plugin
        ids.add(h["hostId"])
    return sorted(ids)


# ── TotalCloud AI resources ─────────────────────────────────────────────────
def _not_available(e: Exception) -> bool:
    """HTTP 404: the resource type / account has nothing on this subscription - expected, not a failed read."""
    return "HTTP 404" in str(e)


def collect_cloud(q: Qualys, progress) -> dict:
    types = q.gw_call("GET", "/cloudview-api/rest/v1/resourceTypes")
    out, failed, na = [], [], []
    for cloud, lst in (types or {}).items():
        for t in lst:
            rt = t.get("resourceType") or ""
            if not CLOUD_AI_TYPES.search(rt):
                continue
            marker = None
            while True:
                path = f"/cloudview-api/rest/v2/resource/{rt}/{cloud}?pageSize=1000"
                if marker:
                    path += "&marker=" + urllib.parse.quote(marker)
                try:
                    r = q.gw_call("GET", path)
                except QualysError as e:
                    (na if _not_available(e) else failed).append(f"{cloud}/{rt}: {e}")
                    break
                for it in r.get("content") or []:
                    if it.get("deletedFromCloud"):
                        continue
                    out.append(_slim_cloud(it, cloud, rt, t.get("displayName")))
                if not r.get("hasNext") or not r.get("marker"):
                    break
                marker = r["marker"]
            progress(f"{len(out)} cloud AI resources ({cloud} {t.get('displayName') or rt})")
    return {"resources": out, "failed": failed, "notAvailable": na}


def account_from_id(rid) -> str | None:
    """ARN account / Azure subscription / GCP project, from a cloud resource ID."""
    rid = str(rid or "")
    m = (re.match(r"arn:aws[\w-]*:[^:]*:[^:]*:(\d{12}):", rid) or re.match(r"(?i)/subscriptions/([0-9a-f-]{36})", rid)
         or re.match(r"projects/([^/]+)", rid))
    return m.group(1) if m else None


# ── AI posture (TotalCloud "<cloud> AI Service Best Practices Policy" controls) ─────────────────────────────
POSTURE_CLOUDS = ("AWS", "AZURE", "GCP")  # OCI has no AI controls
AI_POLICY = "AI Service Best Practices Policy"


def _cv_paged(q: Qualys, path: str, size: int, key: str = "content", max_pages: int = 200, capped: list | None = None) -> list:
    """CloudView paging is pageNo (0-based). Stop on "last" when the page envelope has it, else on a short page.
    Hitting max_pages is recorded in `capped` (the data is incomplete)."""
    rows, page = [], 0
    sep = "&" if "?" in path else "?"
    while True:
        if page >= max_pages:
            if capped is not None:
                capped.append(f"{path.split('?')[0]}: stopped after {max_pages} pages of {size}, results are incomplete")
            break
        r = q.gw_call("GET", f"{path}{sep}pageSize={size}&pageNo={page}") or {}
        got = r.get(key) or []
        rows += got
        last = r.get("last") if key == "content" else None
        if not got or (last if isinstance(last, bool) else len(got) < size):
            break
        page += 1
    return rows


def collect_posture(q: Qualys, progress, cloud: list) -> dict:
    """PASS/FAIL of every AI-policy control on every AI resource, for the accounts that own AI resources."""
    accounts = sorted({(r["cloud"].upper(), str(r.get("account") or account_from_id(r.get("resourceId"))))
                       for r in cloud if r.get("cloud", "").upper() in POSTURE_CLOUDS
                       and (r.get("account") or account_from_id(r.get("resourceId")))})
    controls, failed, results, na = {}, [], [], []
    for csp in sorted({c for c, _ in accounts}):
        for c in _cv_paged(q, f"/cloudview-api/rest/v1/controls/metadata/list?filter=provider%3A{csp}", 300, "control", capped=failed):
            pol = [p for p in (c.get("policyNames") or []) if p == f"{'Azure' if csp == 'AZURE' else csp} {AI_POLICY}"
                   or p.endswith(AI_POLICY)]
            if pol:
                controls[f"{csp}:{c.get('cid')}"] = {
                    "cid": str(c.get("cid")), "cloud": csp, "title": c.get("controlName"),
                    "criticality": c.get("criticality"), "service": c.get("serviceType"),
                    "resourceType": c.get("resourceType"), "remediation": (c.get("manualRemediation") or "")[:2000]}
        progress(f"{sum(1 for k in controls if k.startswith(csp + ':'))} {csp} AI controls")
    for csp, acct in accounts:
        try:
            evals = _cv_paged(q, f"/cloudview-api/rest/v1/{csp.lower()}/evaluations/{acct}", 300, capped=failed)
        except QualysError as e:
            (na if _not_available(e) else failed).append(f"{csp} {acct}: {e}")
            continue
        for ev in evals:
            cid = str(ev.get("controlId") or "")
            n = sum(int(ev.get(k) or 0) for k in ("passedResources", "failedResources", "passWithExceptionResources"))
            if f"{csp}:{cid}" not in controls or not n:
                continue
            try:
                rows = _cv_paged(q, f"/cloudview-api/rest/v1/{csp.lower()}/evaluations/{acct}/resources/{cid}", 50, capped=failed)
            except QualysError as e:
                (na if _not_available(e) else failed).append(f"{csp} {acct} control {cid}: {e}")
                continue
            for r in rows:
                results.append({"cloud": csp, "account": acct, "cid": cid, "resourceId": r.get("resourceId"),
                                "result": str(r.get("result") or "").upper(),
                                "evaluatedOn": r.get("evaluatedOn") or (r.get("evaluationDates") or {}).get("lastEvaluated"),
                                "evidence": [f"{e.get('settingName')}: {e.get('actualValue')}"
                                             for e in (r.get("evidences") or [])[:3]]})
        progress(f"{csp} {acct}: {len(results)} AI control results")
    return {"controls": list(controls.values()), "results": results, "failed": failed, "notAvailable": na,
            "accounts": len(accounts)}


def _slim_cloud(it: dict, cloud: str, rt: str, type_name: str | None) -> dict:
    return {
        "cloud": cloud, "type": rt, "typeName": type_name or rt.replace("_", " ").title(),
        "name": it.get("displayName") or it.get("resourceName") or it.get("name"),
        "resourceId": it.get("cloudResourceId") or it.get("resourceId"),
        "account": it.get("cloudAccountId") or it.get("accountId") or account_from_id(it.get("cloudResourceId")),
        "accountAlias": it.get("accountAlias"),
        "region": it.get("region"),
        "firstSeen": it.get("firstDiscovered") or it.get("createdOn"),
        "lastUpdated": it.get("lastUpdated") or it.get("updated"),
        "failedControls": it.get("controlFailedCount"),
        "stale": bool(it.get("notDiscoveredInLast7Days")),
        "hasAttackPath": bool(it.get("hasAttackPath")),
    }


COLLECTORS = {"assets": collect_assets, "components": collect_components,
              "detections": collect_detections, "cloud": collect_cloud}


def collect(q: Qualys, platform: str, progress=lambda src, msg: None, only=SOURCES,
            process_scope: str = "ai-assets") -> dict:
    """Run every source; never raises for a single source failing."""
    snap = {"platform": platform, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "sources": {}, "data": {}}
    for src in only:
        t0 = time.time()
        progress(src, "starting")
        try:
            say = lambda m, s=src: progress(s, m)
            if src == "posture":
                snap["data"][src] = collect_posture(q, say, (snap["data"].get("cloud") or {}).get("resources") or [])
            elif src == "totalai":
                snap["data"][src] = totalai_cs.collect_totalai(q, say)
            elif src == "containers":
                snap["data"][src] = totalai_cs.collect_containers(q, say)
            elif src == "exposure":
                snap["data"][src] = exposure.collect_exposure(q, say, ai_asset_ids(snap["data"]), exposure.ai_hints(snap["data"]))
            elif src == "vulns":
                snap["data"][src] = exposure.collect_vulns(q, say, ai_host_ids(snap["data"]), qids=sorted(exposure.ai_vuln_qids()))
            elif src == "components":
                snap["data"][src] = collect_components(q, say, ai_asset_ids(snap["data"]))
            elif src == "extensions":
                snap["data"][src] = collect_extensions(q, say)
            elif src == "processes":
                ids = None if process_scope == "all" else ai_host_ids(snap["data"])
                snap["data"][src] = collect_processes(q, say, ids)
            else:
                snap["data"][src] = COLLECTORS[src](q, say)
            status, msg = "ok", ""
            na = snap["data"][src].get("notAvailable") or []
            if na:  # HTTP 404 for some accounts / types: expected (nothing there), noted but still ok
                msg = f"{len(na)} not available: {na[0]}"
            bad = snap["data"][src].get("failed") or []
            if bad:  # some items / pages failed: the data is incomplete (counts as a failed source for the exit code)
                n = snap["data"][src].get("failedCount") or len(bad)
                status, msg = "partial", f"{n} failed: {bad[0]}"
                if any(x.startswith("WARNING") or "stopped after" in x for x in bad):
                    progress(src, "WARNING: page limit reached, results are incomplete")
        except QualysError as e:
            status, msg = "error", str(e)
        except Exception as e:  # unexpected: keep the other sources
            status, msg = "error", f"{type(e).__name__}: {e}"
        snap["sources"][src] = {"status": status, "message": msg, "seconds": round(time.time() - t0, 1)}
        progress(src, f"{status} {msg}".strip())
    snap["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    snap["apiCalls"] = q.calls
    return snap
