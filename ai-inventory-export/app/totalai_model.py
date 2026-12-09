"""TotalAI models / findings and Container Security images / containers, joined to the rest of the inventory.

Joins:
  TotalAI MCP server or self-hosted endpoint -> host   by IP or DNS name in its URL (private, public IP, public DNS)
  TotalAI Azure model                        -> cloud  COGNITIVE_SERVICE whose name is the first label of the URL host
  TotalAI asset not matched                  -> "Added in TotalAI" (point-and-shoot URL; nothing to map it to)
  container                                  -> host   by the host IP / hostname Container Security reports
TotalAI MCP findings carry no server reference, so they are kept unattributed (shown per QID).
"""
from __future__ import annotations

from collections import Counter

RUNTIME = {"AWS_BEDROCK": "AWS Bedrock", "AZURE_AI": "Azure AI", "GOOGLE_VERTEX": "Google Vertex AI",
           "MCP_SERVER": "MCP server", "CHAT_COMPLETION": "Chat completion API", "HUGGINGFACE_TGI_SERVER": "Hugging Face TGI",
           "DATABRICKS_CHAT": "Databricks", "AWS_SAGEMAKER": "AWS SageMaker"}
LINK = {"host": "Inventory host", "cloud": "Cloud AI resource", "service": "Cloud AI service", "none": "Added in TotalAI"}


def _host_index(assets: list) -> dict:
    idx = {}
    for a in assets:
        for v in (a.get("address"), a.get("publicIp"), a.get("dns"), a.get("publicDns"), a.get("name")):
            if v:
                idx.setdefault(str(v).lower(), a["key"])
    return idx


def build(data: dict, assets: list, cloud: list, mcp_rows: list) -> dict:
    hosts = _host_index(assets)
    by_name = {}
    for c in cloud:
        if c.get("cloud") == "AZURE" and c.get("name"):
            by_name.setdefault(str(c["name"]).lower(), c)
    names = {a["key"]: a.get("name") for a in assets}

    ta = data.get("totalai") or {}
    models, by_id = [], {}
    for m in ta.get("models") or []:
        j = m.get("join") or {}
        match = j.get("match") or {}
        key = cloud_id = None
        link = "none"
        addr = str(match.get("address") or j.get("host") or "").lower()
        if addr and addr in hosts:
            key, link = hosts[addr], "host"
        elif j.get("cloud") == "AZURE" and str(match.get("accountName") or "").lower() in by_name:
            cloud_id, link = by_name[str(match["accountName"]).lower()]["id"], "cloud"
        elif m.get("runtime") in ("AWS_BEDROCK", "GOOGLE_VERTEX", "AZURE_AI", "DATABRICKS_CHAT"):
            link = "service"
        f = m.get("findings") or {}
        row = {"id": m.get("id"), "uuid": m.get("uuid"), "name": m.get("name"), "type": m.get("type") or "LLM",
               "runtime": RUNTIME.get(m.get("runtime"), m.get("runtime") or "Other"), "modelId": m.get("modelId"),
               "url": m.get("url"), "region": j.get("regionCode") or m.get("region"), "status": m.get("status"),
               "lastScan": m.get("lastScan"), "created": m.get("created"), "tags": m.get("tags") or [],
               "port": j.get("port"), "link": LINK[link], "assetKey": key, "asset": names.get(key), "cloudId": cloud_id,
               "scanned": bool(m.get("lastScan")), "total": f.get("total", 0), "fail": f.get("fail", 0),
               "pass": f.get("pass", 0), "error": f.get("error", 0), "jailbreaks": f.get("jailbreaks", 0),
               "failBySeverity": f.get("failBySeverity") or {},
               "topOwasp": [n for n, _ in f.get("topOwasp") or []], "topCategories": [n for n, _ in f.get("topCategories") or []]}
        row["worst"] = max((int(s) for s, n in row["failBySeverity"].items() if n), default=0)
        models.append(row)
        by_id[row["id"]] = row

    findings = []
    for i, d in enumerate(ta.get("findings") or []):
        m = by_id.get(d.get("assetId"))
        findings.append({"i": i, "id": d.get("id"), "qid": d.get("qid"), "name": d.get("name"), "attack": d.get("attack"),
                         "severity": d.get("severity"), "result": d.get("result"), "jailbreak": d.get("jailbreak"),
                         "failPct": d.get("failPct"), "questions": d.get("questions"), "failed": d.get("failed"),
                         "categories": d.get("categories") or [], "owasp": d.get("owasp") or [],
                         "lastTested": d.get("lastTested"), "modelId": d.get("assetId"),
                         "model": m["name"] if m else None, "modelType": m["type"] if m else "MCP",
                         "runtime": m["runtime"] if m else "MCP server", "assetKey": m["assetKey"] if m else None})

    # MCP rows TotalAI has onboarded (same host, same port)
    for m in models:
        if m["type"] != "MCP" or not m["assetKey"]:
            continue
        for r in mcp_rows:
            if r["assetKey"] == m["assetKey"] and (not m["port"] or m["port"] in r.get("ports", [])):
                r.setdefault("totalai", []).append({"id": m["id"], "name": m["name"], "lastScan": m["lastScan"]})

    cs = data.get("containers") or {}
    images, by_uuid = [], {}
    ctrs = cs.get("containers") or []
    running = Counter(c.get("imageUuid") for c in ctrs if c.get("state") == "RUNNING")
    for i in cs.get("images") or []:
        v = i.get("vulns") or {}
        row = {"uuid": i.get("uuid"), "repo": (i.get("repos") or [i.get("imageId") or i.get("sha", "")[:12]])[0],
               "repos": i.get("repos") or [], "imageId": i.get("imageId"), "sha": i.get("sha"),
               "families": i.get("families") or [], "via": i.get("via") or [], "qualysAi": i.get("qualysAi"),
               "packages": [{k: p.get(k) for k in ("name", "version", "ecosystem", "family", "path", "vulns")}
                            for p in i.get("aiPackages") or [] if p.get("family")][:200],
               "vulns": v, "sev45": int(v.get("4", 0)) + int(v.get("5", 0)), "riskScore": i.get("riskScore"),
               "containers": i.get("containers") or 0, "running": running.get(i.get("uuid"), 0), "hosts": i.get("hosts") or 0,
               "lastScanned": i.get("lastScanned") or i.get("updated"), "source": i.get("source")}
        images.append(row)
        by_uuid[row["uuid"]] = row
    containers = []
    for c in ctrs:
        img = by_uuid.get(c.get("imageUuid")) or {}
        key = hosts.get(str(c.get("ip") or "").lower()) or hosts.get(str(c.get("host") or "").lower())
        v = c.get("vulns") or {}
        containers.append({"uuid": c.get("uuid"), "name": c.get("name"), "containerId": c.get("containerId"),
                           "state": (c.get("state") or "UNKNOWN").title(), "image": img.get("repo"), "imageUuid": c.get("imageUuid"),
                           "families": img.get("families") or [], "host": c.get("host"), "ip": c.get("ip"),
                           "cluster": c.get("cluster"), "namespace": c.get("namespace"), "pod": c.get("pod"),
                           "isRoot": c.get("isRoot"), "exposed": c.get("exposed"), "vulns": v,
                           "sev45": int(v.get("4", 0)) + int(v.get("5", 0)), "assetKey": key, "asset": names.get(key),
                           "stateChanged": c.get("stateChanged") or c.get("updated")})
    return {"aiModels": models, "aiFindings": findings, "images": images, "containers": containers,
            "totalaiNote": ta.get("note"), "containersNote": cs.get("note")}
