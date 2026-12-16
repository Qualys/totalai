"""TotalAI (AI models, MCP servers and their scan findings) and Container Security (AI images and the containers
running them). Read-only calls only; field names were checked against live payloads.

  POST /tai/api/1.1/asset/search      {"filter":{"assetQql":""},"fields":...,"size":200[,"scrollInfo":s]}
  POST /tai/api/1.0/detection/search  {"filter":{},"fields":...,"size":"1000","orderBy":"id","sortOrder":"DESC"[,"scrollInfo":s]}
  GET  /csapi/v1.3/images | /containers ?pageSize=250&pageNumber=N  -> {"count", "data"}
  GET  /csapi/v1.3/images/{sha}/software?pageSize=1000&pageNumber=1

TotalAI MCP findings carry no server reference (no "model", and the asset.id filter returns nothing for MCP assets),
so they are kept with assetId None and shown per QID.
"""
from __future__ import annotations

import concurrent.futures as cf
import re
import threading
import time
import urllib.parse
from collections import Counter

from ai_catalog import classify_image, classify_package, classify_software
from qualys import Qualys, QualysError

GO_MODULE = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+/[\w.-]+/")
NOT_SUBSCRIBED = re.compile(r"HTTP 404\b")
# a 403 whose reply says the module is simply not part of the subscription (any other 401 / 403 is an access error)
MODULE_OFF = re.compile(r"HTTP 403\b.*(not subscribed|not enabled|no subscription|not licensed|module is disabled)", re.I | re.S)


def _ms(v):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(v / 1000)) if v > 0 else None


def _not_subscribed(e: QualysError) -> bool:
    """404, or a 403 that says the module is not enabled: the module is not in the subscription (a note, not a failure).
    401 / other 403s / a failed login are access errors and must fail the source."""
    m = str(e)
    if "Gateway login" in m or "OAuth client login failed" in m or "Token request" in m:
        return False
    return bool(NOT_SUBSCRIBED.search(m) or MODULE_OFF.search(m))


# ── TotalAI ─────────────────────────────────────────────────────────────────
TAI_ASSET_FIELDS = ("id,uuid,name,type,runtime,modelId,url,endpoints,region,status,lastScanDate,"
                    "lastUpdatedDate,createdDate,launchEligible,tags")
TAI_DET_FIELDS = ("id,qid,name,attack,severity,result,firstDetected,lastDetected,lastTested,totalQuestions,"
                  "passedQuestions,failedQuestions,erroredQuestions,isJailBreak,failTestPercentage,"
                  "owaspTopTen.name,categories.name,model")
_REGION_IN_URL = (re.compile(r"bedrock-runtime\.([a-z0-9-]+)\.amazonaws\.com"),
                  re.compile(r"runtime\.sagemaker\.([a-z0-9-]+)\.amazonaws\.com"),
                  re.compile(r"//([a-z0-9-]+)-aiplatform\.googleapis\.com"))
_EC2_DNS = re.compile(r"^ec2-(\d+)-(\d+)-(\d+)-(\d+)\.")
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _tai_search(q: Qualys, path: str, body: dict, progress, what: str) -> list:
    out, scroll = [], None
    while True:
        b = dict(body, **({"scrollInfo": scroll} if scroll else {}))
        r = q.gw_call("POST", path, b)
        items = r.get("content") or []
        out += items
        progress(f"{len(out)}/{r.get('totalElements')} TotalAI {what}")
        scroll = r.get("scrollInfo")
        if not items or not scroll:
            return out


def _join_keys(a: dict) -> dict:
    """How to tie a TotalAI asset to the rest of the snapshot."""
    url = a.get("url") or ""
    p = urllib.parse.urlsplit(url if "//" in url else "//" + url)
    host = (p.hostname or "").lower()
    region = next((m.group(1) for rx in _REGION_IN_URL for m in [rx.search(url)] if m), None)
    ip = host if _IP.match(host) else (".".join(_EC2_DNS.match(host).groups()) if _EC2_DNS.match(host) else None)
    k = {"host": host or None, "port": p.port, "ip": ip, "regionCode": region}
    rt = a.get("runtime")
    if rt == "AWS_BEDROCK":  # cloud: BEDROCK_* resources (custom-model ARN contains the base modelId) in regionCode
        k["cloud"], k["match"] = "AWS", {"modelId": a.get("modelId"), "region": region}
    elif rt == "AZURE_AI":   # cloud: COGNITIVE_SERVICE whose name == first label of the host
        k["cloud"], k["match"] = "AZURE", {"accountName": host.split(".")[0] if host else None,
                                            "deployment": a.get("modelId")}
    elif rt == "GOOGLE_VERTEX":
        k["cloud"], k["match"] = "GCP", {"modelId": a.get("modelId"), "region": region}
    elif ip or rt in ("MCP_SERVER", "CHAT_COMPLETION"):  # host: CSAM address / public IP / dns
        k["match"] = {"address": ip or host, "port": p.port}
    return k


def collect_totalai(q: Qualys, progress) -> dict:
    try:
        assets = _tai_search(q, "/tai/api/1.1/asset/search",
                             {"filter": {"assetQql": ""}, "fields": TAI_ASSET_FIELDS, "size": 200}, progress, "assets")
    except QualysError as e:
        if _not_subscribed(e):
            return {"models": [], "findings": [], "note": f"TotalAI not available for this user: {e}"}
        raise
    dets = _tai_search(q, "/tai/api/1.0/detection/search",
                       {"filter": {}, "fields": TAI_DET_FIELDS, "size": "1000", "orderBy": "id", "sortOrder": "DESC"},
                       progress, "findings")

    findings, agg = [], {}
    for d in dets:
        mid = (d.get("model") or {}).get("id")  # MCP findings come back WITHOUT model -> unattributed
        f = {"id": d.get("id"), "assetId": mid, "qid": d.get("qid"), "name": d.get("name"), "attack": d.get("attack"),
             "severity": d.get("severity"), "result": d.get("result"), "jailbreak": bool(d.get("isJailBreak")),
             "failPct": d.get("failTestPercentage"), "questions": d.get("totalQuestions"),
             "failed": d.get("failedQuestions"), "passed": d.get("passedQuestions"),
             "categories": [c.get("name") for c in d.get("categories") or []],
             "owasp": [o.get("name") for o in d.get("owaspTopTen") or []],
             "lastTested": _ms(d.get("lastTested")), "firstDetected": _ms(d.get("firstDetected"))}
        findings.append(f)
        if mid is None:
            continue
        g = agg.setdefault(mid, {"total": 0, "PASS": 0, "FAIL": 0, "ERROR": 0, "failBySeverity": Counter(),
                                 "jailbreaks": 0, "cats": Counter(), "owasp": Counter(), "lastTested": None})
        g["total"] += 1
        g[f["result"] if f["result"] in ("PASS", "FAIL", "ERROR") else "ERROR"] += 1
        if f["result"] == "FAIL":
            g["failBySeverity"][str(f["severity"])] += 1
            g["jailbreaks"] += f["jailbreak"]
            g["cats"].update(f["categories"])
            g["owasp"].update(f["owasp"])
        g["lastTested"] = max(filter(None, [g["lastTested"], f["lastTested"]]), default=None)

    models = []
    for a in assets:
        g = agg.get(a.get("id"))
        models.append({
            "id": a.get("id"), "uuid": a.get("uuid"), "name": a.get("name"), "type": a.get("type"),
            "runtime": a.get("runtime"), "modelId": a.get("modelId"), "url": a.get("url"),
            "endpoints": a.get("endpoints"), "region": a.get("region"), "status": a.get("status"),
            "created": _ms(a.get("createdDate")), "lastScan": _ms(a.get("lastScanDate")),
            "launchEligible": a.get("launchEligible"), "tags": [t.get("name") for t in a.get("tags") or []],
            "findings": None if not g else {
                "total": g["total"], "pass": g["PASS"], "fail": g["FAIL"], "error": g["ERROR"],
                "failBySeverity": dict(g["failBySeverity"]), "jailbreaks": g["jailbreaks"],
                "topCategories": g["cats"].most_common(5), "topOwasp": g["owasp"].most_common(5),
                "lastTested": g["lastTested"]},
            "join": _join_keys(a),
        })
    return {"models": models, "findings": findings,
            "unattributedFindings": sum(1 for f in findings if f["assetId"] is None)}


# ── Container Security ──────────────────────────────────────────────────────
SOFTWARE_SCOPE = "sca"  # none | in-use (images with containers) | sca (every SCA-scanned image); ~1.2 s per image call


def _cs_paged(q: Qualys, path: str, progress, what: str | None, size: int = 250, max_pages: int = 10000) -> list:
    out, page = [], 1
    while page <= max_pages:
        r = q.gw_call("GET", f"{path}{'&' if '?' in path else '?'}pageSize={size}&pageNumber={page}") or {}
        data = r.get("data") or []
        out += data
        if what:
            progress(f"{len(out)}/{r.get('count')} {what}")
        # stop on count: asking for a page past the end is HTTP 400 "Please provide valid PageNumber or PageSize";
        # with no count, keep going while pages come back full
        count = r.get("count")
        if not data or (len(out) >= count if isinstance(count, int) else len(data) < size):
            return out
        page += 1
    progress(f"WARNING: {path.split('?')[0]}: stopped after {max_pages} pages")
    return out


def _eco(path: str | None):
    p = path or ""
    if "site-packages" in p or "dist-packages" in p or ".dist-info" in p or ".egg-info" in p:
        return "Python"
    if "node_modules" in p:
        return "Node.js"
    if p.endswith((".jar", ".war", ".ear")):
        return "Java"
    return None


def _repo_refs(img: dict) -> list:
    return [(f"{r['registry']}/" if r.get("registry") else "") + (r.get("repository") or "") +
            (f":{r['tag']}" if r.get("tag") else "") for r in img.get("repo") or []]


def _vulns(v: dict | None) -> dict:
    v = v or {}
    return {str(s): v.get(f"severity{s}Count") or 0 for s in range(1, 6)}


def collect_containers(q: Qualys, progress, software_scope: str = SOFTWARE_SCOPE, workers: int = 6) -> dict:
    try:
        images = _cs_paged(q, "/csapi/v1.3/images", progress, "images")
    except QualysError as e:
        if _not_subscribed(e):
            return {"images": [], "containers": [], "note": f"Container Security not available for this user: {e}"}
        raise
    containers = _cs_paged(q, "/csapi/v1.3/containers", progress, "containers")
    in_use = {c.get("imageUuid") for c in containers if c.get("state") == "RUNNING"}

    hits: dict = {}  # image uuid -> {"via": set, "families": Counter, "packages": []}
    for i in images:
        for ref in _repo_refs(i):
            fam = classify_image(ref)
            if fam:
                h = hits.setdefault(i["uuid"], {"via": set(), "families": Counter(), "packages": []})
                h["via"].add("image-name"); h["families"][fam[0]] += 1
        if i.get("hasAiSoftware"):
            hits.setdefault(i["uuid"], {"via": set(), "families": Counter(), "packages": []})["via"].add("qualys-flag")

    todo = []
    if software_scope != "none":
        todo = [i for i in images if "SCA" in (i.get("scanTypes") or []) or i.get("hasAiSoftware")]
        if software_scope == "in-use":
            todo = [i for i in todo if i["uuid"] in in_use or i.get("associatedContainersCount")]
    lock, done, failed = threading.Lock(), [0], []

    def software(img):
        try:
            sw = _cs_paged(q, f"/csapi/v1.3/images/{img['sha']}/software", progress, None, size=1000, max_pages=100)
        except QualysError as e:
            with lock:
                failed.append(f"{img['sha'][:12]}: {e}")
            return img, []
        found = []
        for s in sw:
            eco = _eco(s.get("packagePath"))
            if not eco and GO_MODULE.match(s.get("name") or ""):
                eco = "Go"  # module compiled into a binary: weak on its own (e.g. an OpenAI client inside a scanner)
            fam = classify_package(s.get("name"), eco) if eco and eco != "Go" else classify_software(s.get("name"))
            if fam or s.get("isAiSoftware"):
                found.append({"name": s.get("name"), "version": s.get("version"), "path": s.get("packagePath"),
                              "ecosystem": eco, "family": fam[0] if fam else None, "group": fam[1] if fam else None,
                              "qualysAi": bool(s.get("isAiSoftware")), "vulns": len(s.get("vulnerabilities") or [])})
        with lock:
            done[0] += 1
            if done[0] % 25 == 0 or done[0] == len(todo):
                progress(f"software of {done[0]}/{len(todo)} images")
        return img, found

    with cf.ThreadPoolExecutor(workers) as ex:
        for img, found in ex.map(software, todo):
            fams = [f for f in found if f["family"] and f["ecosystem"] != "Go"]  # isAiSoftware alone also marks numpy/pandas
            if fams:
                h = hits.setdefault(img["uuid"], {"via": set(), "families": Counter(), "packages": []})
                h["via"].add("package"); h["families"].update(f["family"] for f in fams)
            if img["uuid"] in hits:
                hits[img["uuid"]]["packages"] = found

    out_imgs = []
    for i in images:
        h = hits.get(i["uuid"])
        if not h:
            continue
        out_imgs.append({
            "uuid": i["uuid"], "sha": i.get("sha"), "imageId": i.get("imageId"), "repos": _repo_refs(i),
            "source": i.get("source"), "scanTypes": i.get("scanTypes"), "created": _ms(i.get("created")),
            "updated": _ms(i.get("updated")), "lastScanned": _ms(i.get("lastScannedBySensor") or i.get("lastAssessed")),
            "vulns": _vulns(i.get("vulnerabilities")), "riskScore": i.get("riskScore"), "qds": i.get("qdsSeverity"),
            "containers": i.get("associatedContainersCount"), "hosts": i.get("associatedHostsCount"),
            "qualysAi": bool(i.get("hasAiSoftware")), "via": sorted(h["via"]),
            "families": [f for f, _ in h["families"].most_common()], "aiPackages": h["packages"],
        })
    ai = {i["uuid"] for i in out_imgs}
    out_ctrs = []
    for c in containers:
        if c.get("imageUuid") not in ai:
            continue
        host, cl = c.get("host") or {}, c.get("cluster") or {}
        ns = (c.get("namespaceQlp") or "").rsplit("/", 1)[-1] or None
        out_ctrs.append({
            "uuid": c.get("uuid"), "sha": c.get("sha"), "containerId": c.get("containerId"), "name": c.get("name"),
            "state": c.get("state"), "imageUuid": c.get("imageUuid"), "imageId": c.get("imageId"),
            "host": host.get("hostname"), "ip": host.get("ipAddress"), "sensorUuid": host.get("sensorUuid") or c.get("sensorUuid"),
            "cluster": cl.get("name"), "clusterUid": cl.get("uid"), "namespace": ns,
            "pod": (c.get("podQlp") or "").rsplit("/", 1)[-1] or None, "cloudResourceId": c.get("cloudResourceId"),
            "isRoot": c.get("isRoot"), "exposed": c.get("isExposedToWorld"), "vulns": _vulns(c.get("vulnerabilities")),
            "riskScore": c.get("riskScore"), "created": _ms(c.get("created")), "stateChanged": _ms(c.get("stateChanged")),
            "updated": _ms(c.get("updated")),
        })
    return {"images": out_imgs, "containers": out_ctrs,
            "totals": {"images": len(images), "containers": len(containers),
                       "running": sum(1 for c in containers if c.get("state") == "RUNNING"),
                       "softwareChecked": len(todo)},
            "failed": failed[:20], "failedCount": len(failed)}
