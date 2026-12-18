"""Join one snapshot (collect.py) into the single inventory view the exports are built from.

One row per asset, keyed by CSAM asset ID (VM host ID when there is none), combining:
  AI software (CSAM) + software components (CSAM SwCA) + AI IG QID detections (VMDR).
Cloud AI resources (TotalCloud) are a separate list, summarised by cloud, type and account.

Counting rules (one place, so every screen and export agrees):
  * "AI-Adjacent Library" software (NumPy, Flask, ...) is shown but marked adjacent; on its own it does not make
    an asset an AI asset.
  * QID 45649 (GPU detected) is AI hardware only for datacenter NVIDIA GPUs; virtual display adapters are shown
    but do not make an asset an AI asset.
"""
from __future__ import annotations

import json
import re
import mcp as mcp_mod  # noqa: E402
import totalai_model
import hostinfo
from extensions import CONTROLS as EXT_CONTROLS, QSP as EXT_QSP  # noqa: E402
from ai_catalog import classify_package, classify_software
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ADJACENT = "AI-Adjacent Library"
GPU_QID = 45649
AI_GPU = hostinfo.AI_GPU
# QIDs reported with the asset that do not on their own make it an AI asset (README "When is an asset an AI asset?"):
# model files on disk. The MCP network probe (48288) counts only when its reply shows MCP (Confirmed / Likely).
NOT_EVIDENCE_QIDS = {hostinfo.MODEL_FILES_QID, hostinfo.MODEL_PERMS_QID}


def qid_is_evidence(d: dict) -> bool:
    """Does this AI QID detection on its own make the asset an AI asset?"""
    q = d.get("qid")
    if q == GPU_QID:
        return bool(hostinfo.has_ai_gpu(d.get("results") or ""))
    if q in NOT_EVIDENCE_QIDS:
        return False
    if q == mcp_mod.NET_QID:  # a cut reply can hide the MCP answer: then it counts, as before 1.3.0
        return bool(d.get("truncated")) or mcp_mod.probe_confidence(d) in ("Confirmed", "Likely")
    return True


def skey(s: dict) -> str:
    return f"{s.get('product') or s.get('name') or ''}|{s.get('publisher') or ''}"


def ckey(c: dict) -> str:
    return f"{c.get('name') or ''}|{c.get('version') or ''}|{c.get('technology') or ''}"


def acct_key(cloud, account) -> str | None:
    return f"{str(cloud).upper()}|{account}" if cloud and account else None


_VCAT = None


def vuln_catalog() -> dict:
    """qid -> AI-product vulnerability QID (ai_vuln_qids.json, built offline from the KnowledgeBase)."""
    global _VCAT
    if _VCAT is None:
        import catalog
        _VCAT = catalog.load()
    return _VCAT


def qid_catalog() -> dict:
    return {x["qid"]: x for x in json.loads((HERE / "ai_qids.json").read_text())["qids"]}


CRIT = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _rid_key(cloud, rid):
    rid = str(rid or "").strip()
    return (str(cloud or "").upper(), rid.lower() if str(cloud or "").upper() == "AZURE" else rid)


def _account_from_id(rid):
    rid = str(rid or "")
    m = (re.match(r"arn:aws[\w-]*:[^:]*:[^:]*:(\d{12}):", rid) or re.match(r"(?i)/subscriptions/([0-9a-f-]{36})", rid)
         or re.match(r"projects/([^/]+)", rid))
    return m.group(1) if m else None


TYPE_ALIASES = {"COGNITIVE_SERVICE": ("azureopenai", "aifoundry"), "COGNITIVE_SEARCH": ("aisearch",),
                "OPENAI": ("azureopenai",), "AI_FOUNDRY": ("aifoundry",)}


def _tnorm(t) -> str:
    t = re.sub(r"[^a-z]", "", str(t or "").lower())
    return t[:-1] if t.endswith("s") else t


def _covered(names, res) -> bool:
    """Does the AI policy have a control for this resource type? Control types are display names."""
    if not names:
        return False
    tn = _tnorm(res.get("typeName"))
    if any(n and (tn == n or tn.endswith(n)) for n in names):
        return True
    return any(a in names for a in TYPE_ALIASES.get(str(res.get("type") or ""), ()))


def _region_from_id(rid: str):
    """Region written into the ID: ARN field 4 (AWS), /locations/<r>/ (GCP). Azure IDs carry no region."""
    m = re.match(r"arn:aws[\w-]*:[^:]*:([a-z]{2}(?:-gov)?-[a-z]+-\d):", rid) or re.search(r"/locations/([a-z]+-[a-z]+\d+)/", rid)
    return m.group(1) if m else None


def _findings(posture: dict, cloud: list) -> list:
    """One row per AI control result (control x resource), joined to the cloud AI resource when it is in the inventory."""
    by_rid = {_rid_key(c.get("cloud"), c.get("resourceId")): c for c in cloud}
    ctl = {(c["cloud"], c["cid"]): c for c in posture.get("controls") or []}
    out = []
    for i, r in enumerate(posture.get("results") or []):
        c = ctl.get((r["cloud"], r["cid"]), {})
        res = by_rid.get(_rid_key(r.get("cloud"), r.get("resourceId")))
        rid = str(r.get("resourceId") or "")
        out.append({"id": i, "cid": r["cid"], "title": c.get("title") or f"Control {r['cid']}",
                    "criticality": str(c.get("criticality") or "").upper() or None, "service": c.get("service"),
                    "cloud": r["cloud"], "account": r.get("account"), "resourceId": rid,
                    "resource": (res or {}).get("name") or re.split(r"[/:]", rid)[-1] or rid,
                    "resourceType": (res or {}).get("typeName") or c.get("resourceType"), "region": (res or {}).get("region") or _region_from_id(rid),
                    "result": r.get("result"), "evaluatedOn": r.get("evaluatedOn"), "evidence": r.get("evidence") or [],
                    "cloudId": (res or {}).get("id"), "acctKey": (res or {}).get("acctKey") or acct_key(r["cloud"], r.get("account"))})
    out.sort(key=lambda f: (f["result"] != "FAIL", CRIT.get(f["criticality"] or "", 9), f["cid"], f["resource"]))
    return out


def _recent(d, cutoff: str) -> bool:
    """Keep records with no date (we cannot tell) or a date on/after the cutoff (ISO strings compare as text)."""
    return not d or str(d).replace(" ", "T")[:19] >= cutoff


def apply_window(snap: dict, days: int, now: float | None = None) -> dict:
    """Only data seen in the last `days` days (0 = everything). Cloud resources are current state and are kept."""
    if not days:
        return snap
    import time
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime((now or time.time()) - days * 86400))
    data = dict(snap.get("data") or {})
    if data.get("assets"):
        data["assets"] = dict(data["assets"], assets=[a for a in data["assets"].get("assets") or []
                                                       if _recent(a.get("lastSeen"), cutoff)])
    if data.get("components"):
        data["components"] = dict(data["components"], components=[
            c for c in data["components"].get("components") or [] if _recent(c.get("lastFound"), cutoff)])
    if data.get("detections"):
        data["detections"] = dict(data["detections"], detections=[
            d for d in data["detections"].get("detections") or [] if _recent(d.get("lastFound"), cutoff)])
    if data.get("processes"):
        data["processes"] = dict(data["processes"], processes=[
            p for p in data["processes"].get("processes") or [] if _recent(p.get("lastFound"), cutoff)])
    if data.get("extensions"):
        data["extensions"] = dict(data["extensions"], extensions=[
            x for x in data["extensions"].get("extensions") or [] if _recent(x.get("lastFound"), cutoff)],
            headless=[x for x in data["extensions"].get("headless") or [] if _recent(x.get("lastFound"), cutoff)])
    return dict(snap, data=data)


def build(snap: dict) -> dict:
    data = snap.get("data") or {}
    qcat = qid_catalog()
    csam = (data.get("assets") or {}).get("assets") or []
    comps = (data.get("components") or {}).get("components") or []
    det = data.get("detections") or {}
    cloud = (data.get("cloud") or {}).get("resources") or []
    procs = data.get("processes") or {}
    exts = data.get("extensions") or {}

    rows: dict = {}
    by_host: dict = {}

    def key_for(asset_id, host_id):
        if asset_id and f"a{asset_id}" in rows:
            return f"a{asset_id}"
        if host_id and host_id in by_host:
            return by_host[host_id]
        return f"a{asset_id}" if asset_id else f"h{host_id}"

    for a in csam:
        k = key_for(a.get("assetId"), a.get("hostId"))
        rows[k] = dict(a, key=k, inventory="CSAM", components=[], detections=[])
        if a.get("hostId"):
            by_host[a["hostId"]] = k

    for h in det.get("hosts") or []:
        k = key_for(h.get("assetId"), h.get("hostId"))
        if k not in rows:
            rows[k] = {"key": k, "assetId": h.get("assetId"), "hostId": h.get("hostId"),
                       "name": h.get("dns") or h.get("netbios") or h.get("address"), "address": h.get("address"),
                       "dns": h.get("dns"), "os": h.get("os"), "cloud": h.get("cloud"), "type": "HOST",
                       "inventory": "VMDR", "lastSeen": h.get("lastScan"), "software": [], "components": [],
                       "detections": [], "tags": []}
        elif not rows[k].get("cloud") and h.get("cloud"):
            rows[k]["cloud"] = h["cloud"]
        if h.get("hostId"):
            by_host[h["hostId"]] = k

    for h in list(procs.get("hosts") or []) + list(exts.get("hosts") or []):  # hosts found only through a running AI process / container or an AI extension
        k = key_for(h.get("assetId"), h.get("hostId"))
        if k not in rows:
            rows[k] = {"key": k, "assetId": h.get("assetId"), "hostId": h.get("hostId"),
                       "name": h.get("dns") or h.get("address"), "address": h.get("address"), "dns": h.get("dns"),
                       "os": h.get("os"), "type": "HOST", "inventory": "VMDR", "software": [], "components": [],
                       "detections": [], "tags": []}
        if h.get("hostId"):
            by_host[h["hostId"]] = k
    for r in rows.values():
        r.setdefault("processes", [])
        r["extensions"] = []
    seen_ext = set()
    for x in exts.get("extensions") or []:
        k = by_host.get(x.get("hostId"))
        ident = (k, x["app"], x["product"], x.get("id") or x["name"], x.get("version"), x.get("user"))
        if k and ident not in seen_ext:
            seen_ext.add(ident)
            rows[k]["extensions"].append(x)
    seen_proc = set()
    for p in procs.get("processes") or []:
        k = by_host.get(p.get("hostId"))
        # the container QIDs (45367 / 48206 / 370440) can list the same container: keep one per host
        ident = (k, p.get("kind"), p.get("name") or p.get("exe"), p.get("image"), p.get("cmd"))
        if k and ident not in seen_proc:
            seen_proc.add(ident)
            rows[k]["processes"].append(p)

    for d in det.get("detections") or []:
        k = by_host.get(d.get("hostId"))
        if not k:
            continue
        info = qcat.get(d["qid"], {})
        ai_gpu = None
        if d["qid"] == GPU_QID:
            ai_gpu = bool(hostinfo.has_ai_gpu(d.get("results") or ""))
        rows[k]["detections"].append(dict(d, title=info.get("title", f"QID {d['qid']}"),
                                          category=info.get("category"), aiGpu=ai_gpu))

    # GPUs, model files and headless browsers, parsed from their QID results
    for r in rows.values():
        r["gpus"], r["modelFiles"], r["headless"] = [], [], []
    for r in rows.values():
        insecure, perms_unread = set(), False
        for d in r["detections"]:
            if d["qid"] == hostinfo.GPU_QID:
                r["gpus"] = hostinfo.parse_gpus(d.get("results")) or (
                    [{"name": "AI GPU (see QID 45649 result)", "vendor": "", "driver": "", "memory": "", "ai": True, "virtual": False}]
                    if hostinfo.has_ai_gpu(d.get("results")) else [])
            elif d["qid"] == hostinfo.MODEL_PERMS_QID:
                paths = {f["path"] for f in hostinfo.parse_model_files(d.get("results"))}
                insecure |= paths
                perms_unread |= not paths  # 45682 fired but its paths could not be read
        for d in r["detections"]:
            if d["qid"] == hostinfo.MODEL_FILES_QID:
                files = hostinfo.parse_model_files(d.get("results"))
                for f in files:
                    # when 45682 fired but named no readable path, every model file on the host is flagged
                    r["modelFiles"].append(dict(f, insecure=f["path"] in insecure or perms_unread, lastFound=d.get("lastFound")))
                if not files:  # format not recognised: keep the text so nothing is hidden (not counted as a model file)
                    r["modelFiles"].append({"path": "", "file": "(see QID 45680 result)", "format": "", "size": None, "perms": "",
                                            "insecure": False, "placeholder": True, "raw": (d.get("results") or "")[:2000],
                                            "lastFound": d.get("lastFound")})
        for p in sorted(insecure - {f["path"] for f in r["modelFiles"]}):  # 45682 paths 45680 did not list
            r["modelFiles"].append({"path": p, "file": re.split(r"[\\/]", p)[-1], "format": "", "size": None, "perms": "", "insecure": True})
        if perms_unread and not any(f["insecure"] for f in r["modelFiles"]):  # nothing to attach it to: keep the finding visible
            r["modelFiles"].append({"path": "", "file": "(see QID 45682 result)", "format": "", "size": None, "perms": "",
                                    "insecure": True, "placeholder": True})
    seen_hl = set()
    for x in (exts.get("headless") or []):
        k = by_host.get(x.get("hostId"))
        if k and (k, x["qid"], x.get("version")) not in seen_hl:
            seen_hl.add((k, x["qid"], x.get("version")))
            rows[k]["headless"].append(x)

    for c in comps:
        k = key_for(c.get("assetId"), None)
        if k in rows:
            rows[k]["components"].append(c)

    for r in rows.values():
        r["ports"], r["vulns"] = [], []
    for pr in (data.get("exposure") or {}).get("ports") or []:
        k = key_for(pr.get("assetId"), pr.get("hostId"))
        if k in rows:
            rows[k]["ports"].append(pr)
    vcat = vuln_catalog()
    for d in (data.get("vulns") or {}).get("detections") or []:
        k = by_host.get(d.get("hostId"))
        if not k:
            continue
        info = vcat.get(d["qid"], {})
        rows[k]["vulns"].append(dict(d, title=info.get("title") or f"QID {d['qid']}", product=info.get("product") or d.get("aiProduct"),
                                     tier=info.get("tier") or d.get("aiTier"), cves=(info.get("cves") or [])[:5]))
    for r in rows.values():
        r["ports"].sort(key=lambda x: ({"high": 0, "medium": 1}.get(x.get("confidence"), 2), x.get("port") or 0))
        r["vulns"].sort(key=lambda x: (-(x.get("qds") or 0), -(x.get("severity") or 0), x["qid"]))

    assets = []
    for r in rows.values():
        for s_ in r.get("software") or []:
            s_["skey"] = skey(s_)
        for c in r["components"]:
            c["ckey"] = ckey(c)
        r["acctKey"] = acct_key(r.get("cloud"), r.get("account"))
        core = [s for s in r.get("software") or [] if s.get("category") != ADJACENT]
        adjacent = len(r.get("software") or []) - len(core)
        real_qids = [d for d in r["detections"] if d["qid"] != GPU_QID]
        evidence_qids = [d for d in real_qids if qid_is_evidence(d)]
        ai_gpu = any(d.get("aiGpu") for d in r["detections"])
        other_gpu = any(d["qid"] == GPU_QID and not d.get("aiGpu") for d in r["detections"])
        for c in r["components"]:
            if "family" not in c:  # snapshots from before the signature catalog
                c["family"] = (classify_package(c.get("name"), c.get("technology")) or (None,))[0]
            c["ai"] = bool(c["family"] or c.get("parents"))
        ai_comps = sum(1 for c in r["components"] if c["ai"])
        evidence = []
        if core:
            evidence.append("software")
        if ai_comps:
            evidence.append("components")
        if evidence_qids:
            evidence.append("qid")
        if r["processes"]:
            evidence.append("process")
        ai_ext = [x for x in r["extensions"] if x["category"] not in EXT_CONTROLS]
        if ai_ext:
            evidence.append("extension")
        if ai_gpu:
            evidence.append("gpu")
        r["signals"] = {"software": len(core), "adjacent": adjacent, "components": len(r["components"]),
                        "aiComponents": ai_comps,
                        "processes": len(r["processes"]),
                        "running": sorted({p["family"] for p in r["processes"]}),
                        "extensions": len({(x["app"], x["product"]) for x in ai_ext}),
                        "qsp": any(x["product"] == EXT_QSP for x in r["extensions"]),
                        "gpus": sum(1 for g in r["gpus"] if not g["virtual"]), "aiGpus": sum(1 for g in r["gpus"] if g["ai"]),
                        "modelFiles": len(r["modelFiles"]),
                        "insecureModels": sum(1 for f in r["modelFiles"] if f.get("insecure")),
                        "headless": len(r["headless"]),
                        "qids": len({d["qid"] for d in real_qids}), "aiGpu": ai_gpu, "otherGpu": other_gpu,
                        "ports": len(r["ports"]), "vulns": len(r["vulns"]),
                        "vulnsCritical": sum(1 for v in r["vulns"] if (v.get("qds") or 0) >= 90 or v.get("severity") == 5),
                        "maxQds": max([v.get("qds") or 0 for v in r["vulns"]] or [0])}
        r["evidence"] = evidence
        r["aiAsset"] = bool(evidence)
        r["weakOnly"] = not evidence  # only adjacent libraries, a non-AI GPU, model files and/or a non-MCP probe reply
        assets.append(r)
    assets.sort(key=lambda r: (not r["aiAsset"], -(r.get("trurisk") or 0), str(r.get("name") or "")))

    posture = data.get("posture") or {}
    pres = defaultdict(list)
    for r in posture.get("results") or []:
        pres[_rid_key(r.get("cloud"), r.get("resourceId"))].append(r)
    pctl = {(c["cloud"], c["cid"]): c for c in posture.get("controls") or []}
    covered = defaultdict(set)  # cloud -> normalised resource-type names that have an AI control
    for c in posture.get("controls") or []:
        covered[c["cloud"]].add(_tnorm(c.get("resourceType")))
    evaluated_accts = {(r["cloud"], str(r.get("account"))) for r in posture.get("results") or []}
    for i, c in enumerate(cloud):
        c["id"] = i
        if not c.get("account"):
            c["account"] = _account_from_id(c.get("resourceId"))
        c["acctKey"] = acct_key(c.get("cloud"), c.get("account"))
        res = pres.get(_rid_key(c.get("cloud"), c.get("resourceId"))) or []
        if res:
            ctl = []
            for r in res:
                info = pctl.get((r["cloud"], r["cid"]), {})
                ctl.append({"cid": r["cid"], "title": info.get("title") or f"Control {r['cid']}",
                            "criticality": info.get("criticality"), "result": r["result"],
                            "evaluatedOn": r.get("evaluatedOn"), "evidence": r.get("evidence") or []})
            ctl.sort(key=lambda x: (x["result"] != "FAIL", CRIT.get(str(x["criticality"]).upper(), 9), x["cid"]))
            fails = [x for x in ctl if x["result"] == "FAIL"]
            c["posture"] = {"fail": len(fails), "pass": sum(x["result"] == "PASS" for x in ctl), "controls": ctl,
                            "worst": (str(fails[0]["criticality"] or "").upper() or None) if fails else None,
                            "critical": sum(1 for x in fails if str(x["criticality"]).upper() in ("CRITICAL", "HIGH"))}
            c["postureState"] = "fail" if fails else "pass"
        elif not posture:
            c["postureState"] = "notCollected"
        elif not _covered(covered.get(str(c.get("cloud")).upper()), c):
            c["postureState"] = "noControl"
        else:
            c["postureState"] = "accountNotEvaluated" if (str(c.get("cloud")).upper(), str(c.get("account"))) not in evaluated_accts else "notEvaluated"
    software = _software(assets)
    components = [g for g in _components(assets) if g["ai"]]  # all components stay in the per-asset panel
    # software -> components found inside it (matched on the parent software's product name)
    by_parent = defaultdict(set)
    for g in components:
        for pn in g["parentNames"]:
            by_parent[pn.lower()].add(g["key"])
    for g in software:
        g["componentKeys"] = sorted(by_parent.get(str(g["product"] or "").lower(), ()))
    running = _running(assets)
    _match_running(running, software, components)
    mcp_rows = mcp_mod.build(assets, {a["key"]: a.get("components") or [] for a in assets})
    tc = totalai_model.build(data, assets, cloud, mcp_rows)
    # full per-asset component lists are served on demand (/api/asset), not in the main view
    asset_components = {a["key"]: a.pop("components") for a in assets}
    unclassified = _unclassified(procs, exts, assets, asset_components, by_host)
    return {
        **tc,
        "_assetComponents": asset_components,
        "platform": snap.get("platform"), "collected": snap.get("finished") or snap.get("started"), "catalog": snap.get("catalog"),
        "sources": snap.get("sources") or {}, "cloudFailed": (data.get("cloud") or {}).get("failed") or [],
        # per source: what failed inside a source that otherwise ran (items, pages, accounts), for the summary
        "sourceFailures": {k: {"count": (x or {}).get("failedCount") or len((x or {}).get("failed") or []), "items": (x or {}).get("failed")}
                           for k, x in data.items() if isinstance(x, dict) and x.get("failed")},
        "notInCsamSearch": len((data.get("exposure") or {}).get("notInCsamSearch") or []),
        "summary": _summary(assets, cloud),
        "assets": assets,
        "software": software,
        "components": components,
        "running": running,
        "extensions": _extensions(assets),
        "compute": _compute(assets),
        "mcp": mcp_rows,
        "processScope": procs.get("scope"),
        "qids": _qids(assets, qcat),
        "cloud": cloud,
        "cloudSummary": _cloud_summary(cloud),
        "findings": _findings(posture, cloud),
        "postureControls": [{k: c.get(k) for k in ("cid", "cloud", "title", "criticality", "service", "resourceType", "remediation")}
                            for c in posture.get("controls") or []],
        "postureStatus": {"controls": len(posture.get("controls") or []), "results": len(posture.get("results") or []),
                          "accounts": posture.get("accounts"), "failed": posture.get("failed") or []},
        "accounts": _accounts(assets, cloud),
        "unclassified": unclassified,
    }


UNCLASSIFIED_TOP = 200  # names kept per kind (most AI hosts first); every name that looks AI-related is kept as well
_LOOKS_AI = re.compile(r"(?i)(?:^|[^a-z])(?:ai|ml|llm|llms|gpt|rag|nlp|genai|inference|copilot|assistant|chatbot|embedding|"
                       r"embeddings|neural|transformers?|vector)(?:[^a-z]|$)|mcp(?![a-z])|mcp[-_]?server|llm|gpt|copilot|chatbot|"
                       r"torch|tensorflow|tensorrt|onnx|diffus|whisper|langchain|langgraph|llama|ollama|openai|anthropic|claude|"
                       r"gemini|mistral|huggingface|hugging-face|vllm|deepseek|qwen|agentic|ai[-_]agent")


def _unclassified(procs: dict, exts: dict, assets: list, comps: dict, by_host: dict) -> dict:
    """What was seen on AI assets but matched no AI pattern: processes / containers, browser extensions / IDE plugins and
    software components. Counted per name so new AI tools can be spotted and added to the catalogs; "possibleAi" marks
    names with an AI-sounding word. Names only: no command lines or paths."""
    ai_keys = {a["key"] for a in assets if a.get("aiAsset")}

    def rows(items, kind, detail=lambda u: ""):
        out = []
        for u in items:
            keys = {by_host.get(h) for h in u.get("hostIds") or []} & ai_keys
            if keys:
                out.append({"kind": kind, "name": u["name"], "detail": detail(u), "aiHosts": len(keys),
                            "instances": u.get("instances") or len(keys), "possibleAi": bool(_LOOKS_AI.search(u["name"]))})
        return out

    agg: dict = {}
    for k, cs in comps.items():
        if k not in ai_keys:
            continue
        for c in cs:
            if c.get("ai") or not c.get("name"):
                continue
            g = agg.setdefault((c["name"], c.get("technology") or ""), {"hosts": set(), "n": 0, "versions": set()})
            g["hosts"].add(k)
            g["n"] += 1
            if c.get("version"):
                g["versions"].add(c["version"])
    comp_rows = [{"kind": "component", "name": n, "detail": t, "aiHosts": len(g["hosts"]), "instances": g["n"],
                  "possibleAi": bool(_LOOKS_AI.search(n))} for (n, t), g in agg.items()]

    out = {}
    for kind, items in (("process", rows(procs.get("unclassified") or [], "process")),
                        ("extension", rows(exts.get("unclassified") or [], "extension", lambda u: u.get("app") or "")),
                        ("component", comp_rows)):
        items.sort(key=lambda r: (-r["aiHosts"], -r["instances"], r["name"].lower()))
        keep = items[:UNCLASSIFIED_TOP] + [r for r in items[UNCLASSIFIED_TOP:] if r["possibleAi"]]
        out[kind] = {"collected": (procs if kind == "process" else exts).get("unclassified") is not None if kind != "component" else bool(comps),
                     "names": len(items), "instances": sum(r["instances"] for r in items),
                     "possibleAi": sum(1 for r in items if r["possibleAi"]), "top": keep}
    return out


def _compute(assets):
    """GPU models and model files across assets: one row per GPU model, one per model file name + format."""
    agg: dict = {}
    for a in assets:
        for g in a["gpus"]:
            if g["virtual"]:
                continue
            k = f"gpu|{g['name']}".lower()
            r = agg.setdefault(k, {"key": k, "kind": "GPU", "name": g["name"], "detail": g["vendor"], "ai": g["ai"],
                                   "assets": set(), "count": 0, "sizes": set(), "insecure": 0, "paths": set(), "lastFound": None})
            r["assets"].add(a["key"]); r["count"] += 1
            if g.get("memory"):
                r["sizes"].add(g["memory"])
        for f in a["modelFiles"]:
            if f.get("placeholder"):
                continue
            k = f"model|{f['file']}|{f['format']}".lower()
            r = agg.setdefault(k, {"key": k, "kind": "Model file", "name": f["file"], "detail": f["format"], "ai": True,
                                   "assets": set(), "count": 0, "sizes": set(), "insecure": 0, "paths": set(), "lastFound": None})
            r["assets"].add(a["key"]); r["count"] += 1
            if f.get("size"):
                r["sizes"].add(f["size"])
            if f.get("path"):
                r["paths"].add(f["path"])
            r["insecure"] += 1 if f.get("insecure") else 0
            if f.get("lastFound") and (not r["lastFound"] or f["lastFound"] > r["lastFound"]):
                r["lastFound"] = f["lastFound"]
    out = [dict(r, assets=len(r["assets"]), assetKeys=sorted(r["assets"]), sizes=sorted(r["sizes"], key=str)[:5], paths=sorted(r["paths"])[:20])
           for r in agg.values()]
    return sorted(out, key=lambda r: (r["kind"] != "GPU", not r["ai"], -r["assets"], r["name"].lower()))


def _extensions(assets):
    """One row per AI extension product per browser / IDE, across assets."""
    agg: dict = {}
    for a in assets:
        for x in a["extensions"]:
            k = f"{x['app']}|{x['product']}".lower()
            g = agg.setdefault(k, {"key": k, "product": x["product"], "category": x["category"], "app": x["app"],
                                   "kind": x["kind"], "ids": set(), "names": set(), "versions": set(), "users": set(),
                                   "assets": set(), "installs": 0, "lastFound": None, "qid": x.get("qid")})
            g["assets"].add(a["key"])
            g["installs"] += 1
            for f, v in (("ids", x.get("id")), ("names", x.get("name")), ("versions", x.get("version")), ("users", x.get("user"))):
                if v:
                    g[f].add(v)
            if x.get("lastFound") and (not g["lastFound"] or x["lastFound"] > g["lastFound"]):
                g["lastFound"] = x["lastFound"]
    out = [dict(g, assets=len(g["assets"]), assetKeys=sorted(g["assets"]), ids=sorted(g["ids"]), names=sorted(g["names"])[:5],
                versions=sorted(g["versions"])[-5:], users=len(g["users"])) for g in agg.values()]
    return sorted(out, key=lambda g: (-g["assets"], g["product"].lower(), g["app"]))


def _summary(assets, cloud):
    ai = [a for a in assets if a["aiAsset"]]
    return {
        "aiAssets": len(ai), "weakOnly": len(assets) - len(ai),
        "withSoftware": sum(1 for a in ai if a["signals"]["software"]),
        "withComponents": sum(1 for a in ai if a["signals"]["components"]),
        "withAiComponents": sum(1 for a in ai if a["signals"]["aiComponents"]),
        "aiComponents": sum(a["signals"]["aiComponents"] for a in assets),
        "withQids": sum(1 for a in ai if a["signals"]["qids"]),
        "withAiGpu": sum(1 for a in ai if a["signals"]["aiGpu"]),
        "withProcesses": sum(1 for a in ai if a["signals"]["processes"]),
        "processes": sum(a["signals"]["processes"] for a in assets),
        "runningProducts": len({f for a in assets for f in a["signals"]["running"]}),
        "softwareTitles": len({(s.get("product"), s.get("publisher")) for a in ai for s in a.get("software") or []
                               if s.get("category") != ADJACENT}),
        "components": sum(a["signals"]["components"] for a in assets),
        "qidDetections": sum(1 for a in assets for d in a["detections"] if d["qid"] != GPU_QID),
        "withPorts": sum(1 for a in ai if a["signals"]["ports"]),
        "withVulns": sum(1 for a in ai if a["signals"]["vulns"]),
        "aiVulns": sum(a["signals"]["vulns"] for a in ai),
        "cloudResources": len(cloud),
        "cloudAccounts": len({(r.get("cloud"), r.get("account")) for r in cloud if r.get("account")}),
    }


def _software(assets):
    agg: dict = {}
    for a in assets:
        for s in a.get("software") or []:
            k = (s.get("product") or s.get("name"), s.get("publisher"))
            g = agg.setdefault(k, {"key": skey(s), "product": k[0], "publisher": k[1], "category": s.get("category"),
                                   "adjacent": s.get("category") == ADJACENT, "versions": Counter(),
                                   "assets": set(), "eol": 0, "unauthorized": 0})
            g["versions"][s.get("version") or "-"] += 1
            g["assets"].add(a["key"])
            if (s.get("lifecycle") or "").upper() in ("EOL", "EOS", "EOL/EOS"):
                g["eol"] += 1
            if (s.get("authorization") or "").lower() == "unauthorized":
                g["unauthorized"] += 1
    out = []
    for g in agg.values():
        out.append(dict(g, assets=len(g["assets"]), assetKeys=sorted(g["assets"]),
                        versions=[{"version": v, "count": n} for v, n in g["versions"].most_common()]))
    return sorted(out, key=lambda g: (g["adjacent"], -g["assets"], str(g["product"])))


def _components(assets):
    agg: dict = {}
    for a in assets:
        for c in a["components"]:
            k = (c.get("name"), c.get("version"), c.get("technology"))
            g = agg.setdefault(k, {"key": ckey(c), "name": k[0], "version": k[1], "technology": k[2],
                                   "ai": False, "parents": set(), "parentNames": set(), "assets": set(),
                                   "lastFound": None})
            g["ai"] = g["ai"] or bool(c.get("ai") or c.get("parents"))
            g["family"] = g.get("family") or c.get("family")
            g["assets"].add(a["key"])
            for p in c.get("parents") or []:
                g["parents"].add(f"{p.get('name')} {p.get('version') or ''}".strip())
                if p.get("name"):
                    g["parentNames"].add(p["name"])
            if c.get("lastFound") and (not g["lastFound"] or c["lastFound"] > g["lastFound"]):
                g["lastFound"] = c["lastFound"]
    out = [dict(g, parents=sorted(g["parents"]), parentNames=sorted(g["parentNames"]), assets=len(g["assets"]),
                assetKeys=sorted(g["assets"]))
           for g in agg.values()]
    return sorted(out, key=lambda g: (not g["ai"], -g["assets"], str(g["name"]), str(g["version"])))


LIST_NOTE = {"Browser extension list": "assets with an AI browser extension in this list",
             "IDE plugin list": "assets with an AI IDE plugin in this list",
             "Running processes": "assets with a running AI process in this list",
             "Running containers": "assets with a running AI container in this list",
             "Headless browser use": "AI assets where this headless browser is in use"}


def _qids(assets, qcat):
    """Every QID the app reads. AI detection QIDs count the assets they were detected on; list QIDs (extensions,
    processes, containers, headless browsers) count the assets where the list showed AI."""
    agg: dict = defaultdict(lambda: {"assets": set(), "aiGpu": 0})
    for a in assets:
        for d in a["detections"]:
            g = agg[d["qid"]]
            g["assets"].add(a["key"])
            if d.get("aiGpu"):
                g["aiGpu"] += 1
        ai_ext = [x for x in a.get("extensions") or [] if x.get("category") not in EXT_CONTROLS]
        for x in ai_ext + (a.get("headless") or []) + (a.get("processes") or []) + (a.get("vulns") or []):
            if x.get("qid"):
                agg[x["qid"]]["assets"].add(a["key"])
    out = []
    vcat = vuln_catalog()
    for qid in sorted(set(agg) | set(qcat) | set(vcat)):  # every QID the app reads, detected or not
        g = agg.get(qid) or {"assets": set(), "aiGpu": 0}
        if qid in vcat and qid not in qcat:  # AI product vulnerability QID
            info = vcat[qid]
            out.append({"qid": qid, "title": info.get("title", f"QID {qid}"), "category": info.get("category"),
                        "kind": info.get("kind") or "AI/ML vulnerability", "use": "AI vulnerability", "group": info.get("product") or "Other AI",
                        "severity": info.get("severity"), "detection": info.get("detection"), "type": info.get("type") or "Vulnerability",
                        "published": info.get("published"), "detected": bool(g["assets"]),
                        "assets": len(g["assets"]), "assetKeys": sorted(g["assets"]), "note": ", ".join((info.get("cves") or [])[:3])})
            continue
        info = qcat.get(qid, {})
        use = info.get("use", "AI detection")
        out.append({"qid": qid, "title": info.get("title", f"QID {qid}"), "category": info.get("category"),
                    "group": info.get("group") or "Other AI", "severity": info.get("severity"), "use": use,
                    "kind": "IG: AI detection" if use == "AI detection" else "IG: list read for AI",
                    "detection": info.get("detection"), "type": info.get("type"),
                    "published": info.get("published"), "detected": bool(g["assets"]),
                    "assets": len(g["assets"]), "assetKeys": sorted(g["assets"]),
                    "note": (f"{g['aiGpu']} AI accelerator GPU(s); the rest are virtual or display adapters"
                             if qid == GPU_QID else f"Counts {LIST_NOTE[use]}" if use in LIST_NOTE else "")})
    return sorted(out, key=lambda g: (not g["detected"], -g["assets"], g["qid"]))


def _cloud_summary(cloud):
    by_type = Counter((r["cloud"], r["typeName"]) for r in cloud)
    by_acct = Counter((r["cloud"], r.get("account") or "?", r.get("accountAlias") or "") for r in cloud)
    return {
        "byCloud": dict(Counter(r["cloud"] for r in cloud)),
        "byType": [{"cloud": c, "type": t, "count": n} for (c, t), n in by_type.most_common()],
        "byAccount": [{"cloud": c, "account": a, "alias": al, "count": n} for (c, a, al), n in by_acct.most_common()],
        "stale": sum(1 for r in cloud if r.get("stale")),
    }


def _accounts(assets, cloud):
    """Cloud accounts seen on either side: AI hosts (CSAM) and cloud AI resources (TotalCloud)."""
    acc: dict = {}
    for a in assets:
        if a.get("acctKey"):
            g = acc.setdefault(a["acctKey"], {"key": a["acctKey"], "cloud": a["cloud"], "account": a["account"],
                                              "alias": None, "assetKeys": [], "resources": 0})
            g["assetKeys"].append(a["key"])
    for c in cloud:
        if c.get("acctKey"):
            g = acc.setdefault(c["acctKey"], {"key": c["acctKey"], "cloud": c["cloud"], "account": c["account"],
                                              "alias": None, "assetKeys": [], "resources": 0})
            g["resources"] += 1
            g["alias"] = g["alias"] or c.get("accountAlias")
    return sorted(acc.values(), key=lambda g: (-(g["resources"] + len(g["assetKeys"])), g["key"]))


def _proc_name(p):
    """Name a running AI process / container is listed under: the matched executable, script or module
    ('vllm', 'tritonserver', 'ecs_mcp_server'), or the container image name ('chroma', 'open-webui')."""
    if p.get("kind") == "container":
        img = (p.get("image") or "").split("@")[0].split("/")[-1].split(":")[0]
        return img or p.get("name") or p.get("match") or p["family"]
    return (p.get("match") or p.get("exe") or p["family"]).split(":")[0]


def _running(assets):
    """One row per distinct running AI process / container (name + kind), across assets."""
    agg: dict = {}
    for a in assets:
        for p in a["processes"]:
            name = _proc_name(p)
            k = f"{p['kind']}|{name.lower()}|{p['family']}"
            g = agg.setdefault(k, {"key": k, "name": name, "kind": p["kind"], "family": p["family"], "group": p["group"],
                                   "assets": set(), "instances": 0, "commands": [], "lastFound": None, "qids": set()})
            g["assets"].add(a["key"])
            g["instances"] += 1
            g["qids"].add(p.get("qid"))
            if p.get("cmd") and p["cmd"] not in g["commands"] and len(g["commands"]) < 3:
                g["commands"].append(p["cmd"])
            if p.get("lastFound") and (not g["lastFound"] or p["lastFound"] > g["lastFound"]):
                g["lastFound"] = p["lastFound"]
    out = [dict(g, assets=len(g["assets"]), assetKeys=sorted(g["assets"]), qids=sorted(q for q in g["qids"] if q))
           for g in agg.values()]
    return sorted(out, key=lambda g: (-g["assets"], g["family"], g["name"].lower()))


def _norm(s) -> str:
    return re.sub(r"[^a-z0-9]", "", str(s or "").lower())


def _match_running(running, software, components):
    """Link each running process to the installed software (else the AI component) it is an instance of, so one
    product shows as one row: same name, or same AI product family with one name containing the other."""
    fam = {g["key"]: (classify_software(g["product"]) or (None,))[0] for g in software if not g["adjacent"]}
    comp_by_name: dict = {}
    for c in components:
        comp_by_name.setdefault(_norm(c["name"]), []).append(c)
    for r in running:
        n = _norm(r["name"])
        sw = [g for g in software if not g["adjacent"] and n and (
            _norm(g["product"]) == n or
            (fam.get(g["key"]) == r["family"] and len(n) >= 3 and (n in _norm(g["product"]) or _norm(g["product"]) in n)))]
        sw.sort(key=lambda g: -g["assets"])
        comps = [] if sw else sorted(comp_by_name.get(n, []), key=lambda c: -c["assets"])
        r["matches"] = {"software": [g["key"] for g in sw[:1]], "components": [c["key"] for c in comps[:1]]}
