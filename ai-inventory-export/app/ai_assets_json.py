"""Flat AI asset JSON: one record per asset, each with the AI findings on it. Built from the same view the app shows.

Companion to the CycloneDX AI-BOM (aibom.py) for people and scripts that want plain JSON instead of a BOM:

  {
    "schema": "qualys-ai-inventory-assets", "schema_version": "1.0", ...run details...,
    "summary": {"assets": {...count per asset_type}, "findings": {...count per finding_type}},
    "assets": [
      {"asset_type": "host", "asset_uid": "qualys:asset:123", "qualys_asset_id": 123, ..., "findings": [
          {"finding_type": "installed_software", ...}, {"finding_type": "ai_library", ...}, {"finding_type": "mcp_server", ...},
          {"finding_type": "vulnerability", "qid": ..., "cves": [...]}, ...]},
      {"asset_type": "cloud_resource", ...,  "findings": [{"finding_type": "posture_control", ...}]},
      {"asset_type": "llm", ...,             "findings": [{"finding_type": "totalai_test", ...}]},
      {"asset_type": "mcp_server", ...       (TotalAI MCP servers not tied to a host)},
      {"asset_type": "container_image", ..., "findings": [{"finding_type": "ai_package", ...}, {"finding_type": "container", ...}]}
    ]
  }

Keys are snake_case. "asset_uid" is the same string as the asset's bom-ref in the AI-BOM, so the two files join on it.
Empty values are left out of each record.

Optional (include_unclassified=True): an "unclassified" section - processes, extensions and software components seen on
AI assets that matched no AI pattern, counted per name (names only, no command lines or paths).
"""
from __future__ import annotations

import time

import aibom

SCHEMA = "qualys-ai-inventory-assets"
SCHEMA_VERSION = "1.0"


def _clean(d: dict) -> dict:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


def _host_uid(a: dict) -> str:
    return f"qualys:asset:{a['assetId']}" if a.get("assetId") else f"qualys:host:{a.get('hostId') or a['key']}"


def unclassified(v: dict) -> dict:
    """model's "unclassified" counts in this file's snake_case form."""
    out = {}
    for kind, u in (v.get("unclassified") or {}).items():
        out[kind] = {"distinct_names": u.get("names"), "instances": u.get("instances"), "possible_ai_names": u.get("possibleAi"),
                     "top": [_clean({"name": r["name"], "detail": r.get("detail"), "ai_assets": r["aiHosts"],
                                     "instances": r["instances"], "possible_ai": r["possibleAi"] or None}) for r in u.get("top") or []]}
    return out


def build(v: dict, comps: dict | None, tool_version: str, include_unclassified: bool = False) -> dict:
    comps = comps or {}
    assets: list[dict] = []
    by_key = {a["key"]: a for a in v.get("assets") or []}
    qinfo = {q["qid"]: q for q in v.get("qids") or []}
    ai_sw = {g["key"] for g in v.get("software") or [] if not g.get("adjacent")}
    ext_keys = {x["key"] for x in v.get("extensions") or []}
    running = {}
    for r in v.get("running") or []:
        for k in r.get("assetKeys") or []:
            running.setdefault(k, []).append(r)
    mcp_by_host: dict = {}
    mcp_totalai = set()
    for s in v.get("mcp") or []:
        if s.get("confidence") in ("Confirmed", "Likely"):
            mcp_by_host.setdefault(s.get("assetKey"), []).append(s)
            mcp_totalai.update(t.get("id") for t in s.get("totalai") or [])
    models_by_host: dict = {}
    for m in v.get("aiModels") or []:
        if m.get("assetKey"):
            models_by_host.setdefault(m["assetKey"], []).append(m)

    # ── hosts ────────────────────────────────────────────────────────────────
    for a in v.get("assets") or []:
        if not a.get("aiAsset"):
            continue
        f: list[dict] = []
        running_products = {str(p).lower() for r in running.get(a["key"]) or [] for sk in (r.get("matches") or {}).get("software") or []
                            for p in [sk.split("|")[0]]}
        for s in a.get("software") or []:
            if s.get("skey") in ai_sw:
                f.append(_clean({"finding_type": "installed_software", "qualys_software_id": s.get("id"), "name": s.get("product") or s.get("name"),
                                 "full_name": s.get("name"), "version": s.get("version"), "publisher": s.get("publisher"),
                                 "category": s.get("category"), "lifecycle_stage": s.get("lifecycle"), "eol_date": s.get("eol"),
                                 "install_path": s.get("installPath"), "discovery_sources": s.get("source"),
                                 "running": True if str(s.get("product") or "").lower() in running_products else None,
                                 "last_updated": s.get("lastUpdated")}))
        seen = set()
        for x in comps.get(a["key"]) or []:
            if x.get("ai") and x.get("id") not in seen:
                seen.add(x.get("id"))
                parents = [f"{p.get('name') or ''} {p.get('version') or ''}".strip() if isinstance(p, dict) else str(p) for p in x.get("parents") or []]
                f.append(_clean({"finding_type": "ai_library", "qualys_component_id": x.get("id"), "name": x.get("name"),
                                 "version": x.get("version"), "technology": x.get("technology"), "ai_family": x.get("family"),
                                 "purl": aibom._purl(x.get("name"), x.get("version") or "", x.get("technology")),
                                 "parent_software": parents, "install_path": x.get("installPath"), "last_found": x.get("lastFound")}))
        for x in a.get("extensions") or []:
            if f"{x.get('app')}|{x.get('product')}".lower() in ext_keys:
                f.append(_clean({"finding_type": "ide_plugin" if x.get("kind") == "IDE plugin" else "browser_extension",
                                 "name": x.get("product"), "extension_id": x.get("id"), "display_name": x.get("name"),
                                 "version": x.get("version"), "host_app": x.get("app"), "category": x.get("category"),
                                 "user": x.get("user"), "qid": x.get("qid"), "last_found": x.get("lastFound")}))
        for r in running.get(a["key"]) or []:
            m = r.get("matches") or {}
            if m.get("software") or m.get("components"):
                continue  # shown as "running" on the installed software
            cmds = [p.get("cmd") or p.get("exe") for p in a.get("processes") or [] if p.get("family") == r.get("family") and (p.get("cmd") or p.get("exe"))]
            f.append(_clean({"finding_type": "running_container" if r.get("kind") == "container" else "running_process",
                             "name": r.get("name"), "ai_family": r.get("family"), "group": r.get("group"),
                             "commands": list(dict.fromkeys(cmds or r.get("commands") or []))[:3], "qids": r.get("qids"),
                             "last_found": r.get("lastFound")}))
        for g in a.get("gpus") or []:
            if g.get("ai"):
                f.append(_clean({"finding_type": "ai_accelerator", "name": g.get("name"), "vendor": g.get("vendor"),
                                 "driver": g.get("driver"), "memory": g.get("memory"), "qid": 45649}))
        for m in a.get("modelFiles") or []:
            f.append(_clean({"finding_type": "model_file", "name": m.get("file"), "path": m.get("path"), "format": m.get("format"),
                             "size_bytes": m.get("size"), "permissions": m.get("perms"), "insecure_permissions": bool(m.get("insecure")) or None,
                             "qid": 45680}))
        for s in mcp_by_host.get(a["key"]) or []:
            f.append(_clean({"finding_type": "mcp_server", "name": s.get("name"), "confidence": str(s.get("confidence")).lower(),
                             "detected_by": [aibom.MCP_SEEN.get(k, k) for k in s.get("kinds") or []], "ports": s.get("ports"),
                             "transports": s.get("transports"), "urls": s.get("urls"), "publicly_exposed": bool(s.get("public")) or None,
                             "packages": s.get("versions"), "qids": s.get("qids"),
                             "totalai_model_ids": [t.get("id") for t in s.get("totalai") or []], "last_found": s.get("lastFound")}))
        for m in models_by_host.get(a["key"]) or []:
            f.append(_clean({"finding_type": "llm_served", "name": m.get("name"), "totalai_model_id": m.get("id"),
                             "model_identifier": m.get("modelId"), "endpoint": m.get("url"), "runtime": m.get("runtime"),
                             "port": m.get("port")}))
        for d in a.get("detections") or []:
            if d.get("qid"):
                f.append(_clean({"finding_type": "ai_detection_qid", "qid": d["qid"], "title": d.get("title"),
                                 "qid_kind": (qinfo.get(d["qid"]) or {}).get("kind"), "first_found": d.get("firstFound"),
                                 "last_found": d.get("lastFound"), "result": (d.get("results") or "")[:1000] or None}))
        for x in a.get("vulns") or []:
            f.append(_clean({"finding_type": "vulnerability", "qid": x.get("qid"), "title": x.get("title"),
                             "severity": x.get("severity"), "qds": x.get("qds"), "qds_severity": x.get("qdsSeverity"),
                             "status": x.get("status"), "vuln_category": (qinfo.get(x.get("qid")) or {}).get("kind"),
                             "ai_product": x.get("product"), "cves": x.get("cves"), "port": x.get("port"),
                             "first_found": x.get("firstFound"), "last_found": x.get("lastFound"), "times_found": x.get("timesFound")}))
        assets.append(_clean({
            "asset_type": "host", "asset_uid": _host_uid(a), "name": a.get("name"),
            "qualys_asset_id": a.get("assetId"), "qualys_host_id": a.get("hostId"), "qualys_asset_uuid": a.get("assetUuid"),
            "qualys_agent_id": a.get("agentId"), "agent_version": a.get("agentVersion"), "inventory_source": a.get("inventory"),
            "ip_address": a.get("address"), "dns_name": a.get("dns"), "public_ip_address": a.get("publicIp"),
            "os": a.get("os"), "os_category": a.get("osCategory"), "cloud_provider": a.get("cloud"),
            "cloud_account_id": a.get("account"), "cloud_region": a.get("region"), "cloud_instance_id": a.get("instanceId"),
            "trurisk_score": a.get("trurisk"), "criticality_score": a.get("criticality"), "last_seen": a.get("lastSeen"),
            "tags": a.get("tags"), "ai_evidence": a.get("evidence"), "findings": f}))

    # ── cloud AI resources ───────────────────────────────────────────────────
    alias = {x["key"]: x.get("alias") for x in v.get("accounts") or []}
    for c in v.get("cloud") or []:
        _, kind = aibom.cloud_kind(c.get("typeName") or c.get("type"))
        f = [_clean({"finding_type": "posture_control", "control_id": x.get("cid"), "title": x.get("title"),
                     "criticality": x.get("criticality"), "result": x.get("result"), "evaluated_on": x.get("evaluatedOn"),
                     "evidence": x.get("evidence")}) for x in (c.get("posture") or {}).get("controls") or []]
        assets.append(_clean({
            "asset_type": "cloud_resource", "asset_uid": f"qualys:cloud-resource:{c.get('resourceId') or aibom._slug(c.get('name'))}",
            "name": c.get("name"), "resource_kind": kind, "resource_type": c.get("typeName"), "resource_id": c.get("resourceId"),
            "cloud_provider": c.get("cloud"), "cloud_account_id": c.get("account"), "cloud_account_alias": alias.get(c.get("acctKey")),
            "cloud_region": c.get("region"), "first_seen": c.get("firstSeen"), "last_updated": c.get("lastUpdated"),
            "not_seen_last_7_days": bool(c.get("stale")) or None, "on_attack_path": bool(c.get("hasAttackPath")) or None,
            "posture_state": c.get("postureState"), "failing_ai_controls": (c.get("posture") or {}).get("fail"),
            "findings": f}))

    # ── TotalAI models (LLMs) and MCP servers not tied to a host ─────────────
    tests: dict = {}
    for t in v.get("aiFindings") or []:
        tests.setdefault(t.get("modelId"), []).append(t)
    for m in v.get("aiModels") or []:
        is_mcp = m.get("type") == "MCP"
        if is_mcp and m.get("id") in mcp_totalai:
            continue  # listed on its host
        host = by_key.get(m.get("assetKey")) or {}
        f = [_clean({"finding_type": "totalai_test", "qid": t.get("qid"), "title": t.get("name"), "attack": t.get("attack"),
                     "severity": t.get("severity"), "result": t.get("result"), "jailbreak": bool(t.get("jailbreak")) or None,
                     "fail_percent": t.get("failPct"), "owasp": t.get("owasp"), "categories": t.get("categories"),
                     "last_tested": t.get("lastTested")}) for t in tests.get(m.get("id")) or []]
        assets.append(_clean({
            "asset_type": "mcp_server" if is_mcp else "llm", "asset_uid": f"qualys:totalai:{m.get('id')}", "name": m.get("name"),
            "totalai_model_id": m.get("id"), "totalai_model_uuid": m.get("uuid"), "model_type": m.get("type"),
            "runtime": m.get("runtime"), "model_identifier": m.get("modelId"), "endpoint": m.get("url"), "region": m.get("region"),
            "status": m.get("status"), "linked_to": m.get("link"), "host_asset_uid": _host_uid(host) if host else None,
            "host_name": m.get("asset"), "last_scan": m.get("lastScan"), "tests_total": m.get("total"), "tests_failed": m.get("fail"),
            "tests_passed": m.get("pass"), "jailbreaks": m.get("jailbreaks"), "top_owasp": m.get("topOwasp"), "findings": f}))

    # ── container images (their containers are findings on them) ───────────
    containers: dict = {}
    for c in v.get("containers") or []:
        containers.setdefault(c.get("imageUuid"), []).append(c)
    for i in v.get("images") or []:
        f = [_clean({"finding_type": "ai_package", "name": p.get("name"), "version": p.get("version"), "ecosystem": p.get("ecosystem"),
                     "ai_family": p.get("family"), "path": p.get("path"), "vulnerabilities": p.get("vulns")}) for p in i.get("packages") or []]
        f += [_clean({"finding_type": "container", "qualys_container_uuid": c.get("uuid"), "container_id": c.get("containerId"),
                      "name": c.get("name"), "state": c.get("state"), "host_name": c.get("host"), "ip_address": c.get("ip"),
                      "cluster": c.get("cluster"), "namespace": c.get("namespace"), "pod": c.get("pod"),
                      "runs_as_root": bool(c.get("isRoot")) or None, "exposed": bool(c.get("exposed")) or None,
                      "severity_4_5_vulns": c.get("sev45")}) for c in containers.get(i.get("uuid")) or []]
        assets.append(_clean({
            "asset_type": "container_image", "asset_uid": f"qualys:image:{i.get('uuid')}", "name": i.get("repo"),
            "qualys_image_uuid": i.get("uuid"), "image_id": i.get("imageId"), "sha256": i.get("sha"), "repositories": i.get("repos"),
            "ai_found": i.get("families"), "found_by": i.get("via"), "running_containers": i.get("running"),
            "vulnerabilities_by_severity": i.get("vulns"), "severity_4_5_vulns": i.get("sev45"), "risk_score": i.get("riskScore"),
            "last_scanned": i.get("lastScanned"), "findings": f}))

    seen: set = set()
    for a in assets:  # same rule as the AI-BOM: a repeated ID (e.g. two TotalCloud records with one ARN) gets "#2", "#3" ...
        uid, n = a["asset_uid"], 2
        while uid in seen:
            uid, n = f"{a['asset_uid']}#{n}", n + 1
        seen.add(uid)
        a["asset_uid"] = uid
    count = lambda key, rows: dict(sorted(__import__("collections").Counter(r[key] for r in rows).items()))
    return {
        "schema": SCHEMA, "schema_version": SCHEMA_VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": {"name": "Qualys AI Inventory", "version": tool_version},
        "platform": v.get("platform"), "snapshot": v.get("snapshot"), "collected_at": v.get("collected"), "window_days": v.get("windowDays"),
        "summary": {"assets": count("asset_type", assets),
                    "findings": count("finding_type", [x for a in assets for x in a.get("findings") or []])},
        "assets": assets,
        **({"unclassified": unclassified(v)} if include_unclassified else {}),
    }
