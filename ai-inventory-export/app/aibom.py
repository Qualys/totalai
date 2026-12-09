"""AI bill of materials (AI-BOM) as CycloneDX 1.6 JSON, organised by asset, built from the same view the app shows.

Layout (an operations BOM: which AI is deployed where):

  metadata.component             the estate ("Qualys AI Inventory (<platform>)")
  components[]                   one entry per asset, holding what was found on it
    host                device       Qualys asset ID / host ID / asset UUID / agent ID
      operating system  operating-system
      AI software       application  Qualys software ID; the AI libraries it ships are nested inside it
      AI library        library      Qualys component ID, purl (libraries not inside an AI software title sit on the host)
      AI extension      application  browser extension / IDE plugin
      running AI        application  AI process / container seen running that is not installed software
      AI accelerator    device       GPU
      model file        machine-learning-model
    cloud account       platform     cloud provider + account ID
      AI agents         application  (Bedrock agents, AgentCore runtimes, OCI agents ...)
      models            machine-learning-model
      knowledge / memory data
      guardrails, identities, jobs, workspaces   platform
    LLM                 machine-learning-model   TotalAI model ID + UUID
    container image     container    Container Security image UUID + SHA-256; its containers nested inside
  services[]                     MCP servers on hosts and in TotalAI, and cloud MCP gateways
  dependencies[]                 "runs on": MCP server -> host, model -> host / cloud resource, host -> cloud account,
                                 container -> host; every bom-ref is listed (an empty list means none known)
  compositions[]                 hosts list their AI items only, so each is declared "incomplete"
  vulnerabilities[]              detected AI vulnerability QIDs, each pointing at the affected software (or the host)

Conventions (CycloneDX property taxonomy): standard fields first (version, publisher, manufacturer, purl, hashes,
tags, evidence.occurrences for install paths, endpoints, vulnerabilities); everything else is a property named
"qualys:<namespace>:<name>" - lower case, colon-separated namespaces, snake_case names. Every bom-ref is built from the
Qualys identifier (or the cloud resource ID), so it is stable between runs and can be matched back to Qualys.
Nothing is sent anywhere: the file is generated locally on request.
"""
from __future__ import annotations

import re
import time
import uuid
from collections import defaultdict
from urllib.parse import quote

SPEC = "1.6"
SEVERITY = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}
MCP_SEEN = {"net": "network_probe", "run": "running_process", "sdk": "mcp_sdk_qid", "comp": "software_component", "qid": "other_mcp_qid"}


def P(ns: str, **kw) -> list[dict]:
    """Properties "qualys:<ns>:<name>"; empty values are left out, lists are joined with ", "."""
    out = []
    for k, v in kw.items():
        if v is None or v == "" or v == [] or v is False:
            continue
        if v is True:
            v = "true"
        if isinstance(v, (list, tuple, set)):
            v = ", ".join(str(x) for x in v)
        out.append({"name": f"qualys:{ns}:{k}", "value": str(v)})
    return out


def item_type(t: str) -> list[dict]:
    return P("ai_inventory", item_type=t)


def _purl(name: str, version: str, technology: str) -> str | None:
    t = (technology or "").lower()
    if not name:
        return None
    if t == "python":
        n = re.sub(r"[-_.]+", "-", name).lower()
        return f"pkg:pypi/{n}" + (f"@{quote(version)}" if version else "")
    if t in ("node.js", "npm", "javascript"):
        n = quote(name, safe="/")  # scoped packages keep the slash, '@' is encoded
        return f"pkg:npm/{n}" + (f"@{quote(version)}" if version else "")
    if t == "go" and "/" in name:
        if version and re.match(r"^\d", version):
            version = "v" + version  # Go module versions carry a "v"
        return f"pkg:golang/{name}" + (f"@{quote(version)}" if version else "")
    return None


def _slug(s) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(s or "")).strip("-").lower() or "x"


def _occ(*paths) -> dict | None:
    locs = [p for p in dict.fromkeys(paths) if p]
    return {"occurrences": [{"location": p} for p in locs]} if locs else None


def _comp(ctype: str, ref: str, name, **extra) -> dict:
    c = {"type": ctype, "bom-ref": ref, "name": str(name or "(no name)")}
    for k, v in extra.items():
        if v not in (None, "", [], {}):
            c[k] = v
    return c


# cloud resource type name -> (CycloneDX type, item_type). First match wins; order matters.
CLOUD_KINDS = [
    (r"gateway", ("service", "mcp_gateway")),
    (r"knowledge base|memory", ("data", "knowledge_base")),
    (r"agent endpoint", ("application", "ai_agent_endpoint")),
    (r"\bagents?\b|agentcore runtime", ("application", "ai_agent")),
    (r"browser|code interpreter", ("application", "agent_tool")),
    (r"identity|oauth2|api key", ("platform", "agent_identity")),
    (r"guardrail|policy", ("platform", "guardrail")),
    (r"\bjob\b|transcription|customization", ("platform", "ai_job")),
    (r"\bmodels?\b|endpoint|deployment|foundation", ("machine-learning-model", "cloud_model")),
    (r"project|workspace|notebook|machine learning|cognitive|studio|domain", ("platform", "ai_workspace")),
]


def cloud_kind(type_name: str) -> tuple[str, str]:
    t = (type_name or "").lower()
    for rx, kind in CLOUD_KINDS:
        if re.search(rx, t):
            return kind
    return ("platform", "ai_service")


def is_vuln(q: dict) -> bool:
    return bool(q.get("detected")) and "vulnerability" in str(q.get("kind")).lower()


def product_names(product) -> list[str]:
    """"Scikit-learn / XGBoost / NLTK" or "Ray (Anyscale)" -> the single product names, lower case."""
    return [t.strip().lower() for t in re.split(r"/|\(|\)|,", str(product or "")) if t.strip()]


def affected(key: str, product, sw_ref: dict, lib_ref: dict) -> list[dict]:
    """The AI software / libraries on one host that a vulnerability's product names."""
    out = []
    for n in product_names(product):
        for c in (sw_ref.get((key, n)), lib_ref.get((key, n))):
            if c is not None and c not in out:
                out.append(c)
    return out


def build(v: dict, comps: dict | None, tool_version: str) -> dict:
    """v = model.build(...) output; comps = its per-asset component lists ("_assetComponents")."""
    comps = comps or {}
    refs: set[str] = set()
    deps: dict[str, set] = {}

    def uniq(ref: str) -> str:
        r, n = ref, 2
        while r in refs:  # bom-refs must be unique
            r, n = f"{ref}#{n}", n + 1
        refs.add(r)
        deps.setdefault(r, set())
        return r

    def add(parent: dict | None, c: dict) -> dict:
        c["bom-ref"] = uniq(c["bom-ref"])
        (parent.setdefault("components", []) if parent is not None else top).append(c)
        return c

    top: list[dict] = []
    services: list[dict] = []

    # ── hosts ────────────────────────────────────────────────────────────────
    ai_sw = {g["key"]: g for g in v.get("software") or [] if not g.get("adjacent")}
    ext_keys = {x["key"] for x in v.get("extensions") or []}
    run_by_host = defaultdict(list)
    for r in v.get("running") or []:
        for k in r.get("assetKeys") or []:
            run_by_host[k].append(r)
    host_ref, sw_ref, lib_ref = {}, {}, {}
    for a in v.get("assets") or []:
        if not a.get("aiAsset"):
            continue
        ident = f"asset:{a['assetId']}" if a.get("assetId") else f"host:{a.get('hostId') or a['key']}"
        dets = [d for d in a.get("detections") or [] if d.get("qid")]
        h = add(None, _comp("device", f"qualys:{ident}", a.get("name") or a.get("address"), tags=a.get("tags") or None,
                            properties=item_type("host")
                            + P("asset", id=a.get("assetId"), host_id=a.get("hostId"), uuid=a.get("assetUuid"),
                                agent_id=a.get("agentId"), agent_version=a.get("agentVersion"), type=a.get("type"),
                                inventory_source=a.get("inventory"), trurisk_score=a.get("trurisk"),
                                criticality_score=a.get("criticality"), last_seen=a.get("lastSeen"),
                                ai_evidence=a.get("evidence"),
                                ai_detection_qids=sorted({f"{d['qid']} {d.get('title') or ''}".strip() for d in dets}))
                            + P("network", ip_address=a.get("address"), dns_name=a.get("dns"), public_ip_address=a.get("publicIp"))
                            + P("cloud", provider=a.get("cloud"), account_id=a.get("account"), region=a.get("region"),
                                instance_id=a.get("instanceId"))))
        host_ref[a["key"]] = h["bom-ref"]
        if a.get("os"):
            add(h, _comp("operating-system", f"{h['bom-ref']}/os", a["os"], properties=P("asset", os_category=a.get("osCategory"))))
        sw_here = []
        for s in a.get("software") or []:  # installed AI software (CSAM), one per Qualys software ID
            if s.get("skey") not in ai_sw:
                continue
            c = add(h, _comp("application", f"{h['bom-ref']}/software:{s.get('id') or _slug(s.get('name'))}",
                             s.get("product") or s.get("name"), version=s.get("version") if s.get("version") not in ("-", "0") else None,
                             publisher=s.get("publisher"), evidence=_occ(s.get("installPath")),
                             properties=item_type("installed_software")
                             + P("software", id=s.get("id"), full_name=s.get("name"), category=s.get("category"),
                                 lifecycle_stage=s.get("lifecycle"), eol_date=s.get("eol"),
                                 discovery_sources=s.get("source"), last_updated=s.get("lastUpdated"))))
            sw_here.append((str(s.get("product") or s.get("name") or "").lower(), c))
            sw_ref[(a["key"], str(s.get("product") or "").lower())] = c
        seen = set()
        for x in comps.get(a["key"]) or []:  # AI libraries (SwCA), nested in the AI software that ships them
            if not x.get("ai") or x.get("id") in seen:
                continue
            seen.add(x.get("id"))
            pnames = [f"{p.get('name') or ''} {p.get('version') or ''}".strip() if isinstance(p, dict) else str(p) for p in x.get("parents") or []]
            parent = next((c for p in pnames for n, c in sw_here if n and p.lower().startswith(n)), h)
            lib = add(parent, _comp("library", f"{h['bom-ref']}/component:{x.get('id') or _slug(x.get('ckey'))}", x.get("name"),
                              version=x.get("version"), purl=_purl(x.get("name"), x.get("version") or "", x.get("technology")),
                              evidence=_occ(x.get("installPath")),
                              properties=item_type("ai_library")
                              + P("component", id=x.get("id"), technology=x.get("technology"), ai_family=x.get("family"),
                                  parent_software=pnames, last_found=x.get("lastFound"))))
            lib_ref.setdefault((a["key"], str(x.get("name") or "").lower()), lib)
        for x in a.get("extensions") or []:  # browser extensions / IDE plugins
            if f"{x.get('app')}|{x.get('product')}".lower() not in ext_keys:
                continue
            add(h, _comp("application", f"{h['bom-ref']}/extension:{_slug(x.get('app'))}:{_slug(x.get('id') or x.get('product'))}",
                         x.get("product"), version=x.get("version"),
                         properties=item_type("ide_plugin" if x.get("kind") == "IDE plugin" else "browser_extension")
                         + P("extension", id=x.get("id"), host_app=x.get("app"), display_name=x.get("name"),
                             category=x.get("category"), user=x.get("user"), qid=x.get("qid"), last_found=x.get("lastFound"))))
        for r in run_by_host.get(a["key"]) or []:  # AI seen running: flag the installed software, or list it on its own
            m = r.get("matches") or {}
            if m.get("software") or m.get("components"):
                for sk in m.get("software") or []:
                    c = sw_ref.get((a["key"], str((ai_sw.get(sk) or {}).get("product") or "").lower()))
                    if c is not None and not any(p["name"] == "qualys:software:running" for p in c["properties"]):
                        c["properties"] += P("software", running=True)
                continue
            cmds = [p.get("cmd") or p.get("exe") for p in a.get("processes") or []
                    if p.get("family") == r.get("family") and (p.get("cmd") or p.get("exe"))]
            add(h, _comp("application", f"{h['bom-ref']}/running:{_slug(r.get('key'))}", r.get("name"),
                         properties=item_type("running_container" if r.get("kind") == "container" else "running_process")
                         + P("process", ai_family=r.get("family"), group=r.get("group"),
                             commands=list(dict.fromkeys(cmds or r.get("commands") or []))[:3], qids=r.get("qids"),
                             last_found=r.get("lastFound"))))
        for g in a.get("gpus") or []:
            if g.get("ai"):
                add(h, _comp("device", f"{h['bom-ref']}/gpu:{_slug(g.get('name'))}", g.get("name"),
                             manufacturer={"name": g["vendor"]} if g.get("vendor") else None,
                             properties=item_type("ai_accelerator") + P("gpu", driver=g.get("driver"), memory=g.get("memory"), qid=45649)))
        for f in a.get("modelFiles") or []:
            add(h, _comp("machine-learning-model", f"{h['bom-ref']}/model-file:{_slug(f.get('path') or f.get('file'))}", f.get("file"),
                         evidence=_occ(f.get("path")),
                         properties=item_type("model_file")
                         + P("model_file", format=f.get("format"), size_bytes=f.get("size"), permissions=f.get("perms"),
                             insecure_permissions=bool(f.get("insecure")), qid=45680)))

    # ── cloud accounts and their AI resources ───────────────────────────────
    acct, cloud_ref = {}, {}
    alias = {x["key"]: x.get("alias") for x in v.get("accounts") or []}
    for c in v.get("cloud") or []:
        ak = c.get("acctKey") or f"{c.get('cloud')}|{c.get('account')}"
        if ak not in acct:
            acct[ak] = add(None, _comp("platform", f"qualys:cloud-account:{_slug(c.get('cloud'))}:{c.get('account')}",
                                       f"{c.get('cloud')} {c.get('account')}" + (f" ({alias[ak]})" if alias.get(ak) else ""),
                                       properties=item_type("cloud_account")
                                       + P("cloud", provider=c.get("cloud"), account_id=c.get("account"), account_alias=alias.get(ak))))
        ctype, kind = cloud_kind(c.get("typeName") or c.get("type"))
        fails = [x for x in (c.get("posture") or {}).get("controls") or [] if x.get("result") == "FAIL"]
        props = (item_type(kind)
                 + P("cloud", provider=c.get("cloud"), account_id=c.get("account"), region=c.get("region"),
                     resource_id=c.get("resourceId"), resource_type=c.get("typeName"), first_seen=c.get("firstSeen"),
                     last_updated=c.get("lastUpdated"), not_seen_last_7_days=bool(c.get("stale")),
                     on_attack_path=bool(c.get("hasAttackPath")))
                 + P("posture", failing_ai_controls=len(fails) or None,
                     failing_control_ids=[x.get("cid") for x in fails] or None, worst_criticality=(c.get("posture") or {}).get("worst")))
        ref = f"qualys:cloud-resource:{c.get('resourceId') or _slug(c.get('name'))}"
        if ctype == "service":
            s = {"bom-ref": uniq(ref), "name": c.get("name") or c.get("resourceId") or "(no name)", "properties": props}
            services.append(s)
            deps[s["bom-ref"]].add(acct[ak]["bom-ref"])
            cloud_ref[c.get("id")] = s["bom-ref"]
        else:
            cloud_ref[c.get("id")] = add(acct[ak], _comp(ctype, ref, c.get("name") or c.get("resourceId"), properties=props))["bom-ref"]
    for a in v.get("assets") or []:  # a cloud host runs on its account
        if a["key"] in host_ref and a.get("acctKey") in acct:
            deps[host_ref[a["key"]]].add(acct[a["acctKey"]]["bom-ref"])

    # ── MCP servers ──────────────────────────────────────────────────────────
    mcp_by_totalai = {}
    for s in v.get("mcp") or []:
        if s.get("confidence") not in ("Confirmed", "Likely"):
            continue
        ta = s.get("totalai") or []
        host = next((a for a in v.get("assets") or [] if a["key"] == s.get("assetKey")), {})
        svc = {"bom-ref": uniq(f"qualys:mcp:{s.get('assetKey') or _slug(s.get('address'))}:{_slug(s.get('name'))}"),
               "name": s.get("name") or "MCP server",
               **({"version": s["versions"][-1].rsplit(" ", 1)[-1]} if len(s.get("versions") or []) == 1 else {}),
               **({"endpoints": s["urls"][:10]} if s.get("urls") else {}),
               "properties": item_type("mcp_server")
               + P("mcp", confidence=str(s.get("confidence")).lower(), detected_by=[MCP_SEEN.get(k, k) for k in s.get("kinds") or []],
                   ports=s.get("ports"), transports=s.get("transports"), publicly_exposed=bool(s.get("public")),
                   packages=s.get("versions"), qids=s.get("qids"), last_found=s.get("lastFound"))
               + P("asset", id=host.get("assetId"), host_id=host.get("hostId"), name=s.get("asset"))
               + P("network", ip_address=s.get("address"))
               + P("totalai", model_ids=[t.get("id") for t in ta])}
        services.append(svc)
        if s.get("assetKey") in host_ref:
            deps[svc["bom-ref"]].add(host_ref[s["assetKey"]])
        for t in ta:
            mcp_by_totalai[t.get("id")] = svc

    # ── TotalAI models ───────────────────────────────────────────────────────
    models = 0
    for m in v.get("aiModels") or []:
        is_mcp = m.get("type") == "MCP"
        if is_mcp and m.get("id") in mcp_by_totalai:
            continue  # already listed from the host it runs on
        props = (item_type("mcp_server" if is_mcp else "llm")
                 + P("totalai", model_id=m.get("id"), model_uuid=m.get("uuid"), model_type=m.get("type"), runtime=m.get("runtime"),
                     model_identifier=m.get("modelId"), endpoint=m.get("url"), region=m.get("region"), status=m.get("status"),
                     linked_to=m.get("link"), host=m.get("asset"), last_scan=m.get("lastScan"), tests_failed=m.get("fail"),
                     tests_passed=m.get("pass"), jailbreaks=m.get("jailbreaks"), top_owasp=m.get("topOwasp")))
        if is_mcp:
            s = {"bom-ref": uniq(f"qualys:totalai:{m.get('id')}"), "name": m.get("name") or "MCP server",
                 **({"endpoints": [m["url"]]} if m.get("url") else {}), "properties": props}
            services.append(s)
            ref = s["bom-ref"]
        else:
            ref = add(None, _comp("machine-learning-model", f"qualys:totalai:{m.get('id')}", m.get("name") or m.get("modelId"),
                                  properties=props))["bom-ref"]
            models += 1
        if m.get("assetKey") in host_ref:
            deps[ref].add(host_ref[m["assetKey"]])
        if m.get("cloudId") in cloud_ref:
            deps[ref].add(cloud_ref[m["cloudId"]])

    # ── container images and their containers ────────────────────────────────
    image = {}
    for i in v.get("images") or []:
        sha = str(i.get("sha") or "").replace("sha256:", "")
        repo = (i.get("repo") or "").split("@", 1)[0]  # "repo@sha256:..." is a digest, not a tag
        name, _, tag = repo.rpartition(":") if ":" in repo.split("/")[-1] else (repo, "", "")
        image[i.get("uuid")] = add(None, _comp(
            "container", f"qualys:image:{i.get('uuid')}", name or repo, version=tag or None,
            hashes=[{"alg": "SHA-256", "content": sha}] if re.fullmatch(r"[0-9a-f]{64}", sha) else None,
            properties=item_type("container_image")
            + P("container_security", image_uuid=i.get("uuid"), image_id=i.get("imageId"),
                repositories=i.get("repos") if len(i.get("repos") or []) > 1 else None, ai_found=i.get("families"),
                found_by=i.get("via"), ai_packages=[f"{p.get('name')} {p.get('version') or ''}".strip() for p in i.get("packages") or []][:25],
                running_containers=i.get("running"), severity_4_5_vulns=i.get("sev45"), last_scanned=i.get("lastScanned"))))
    for c in v.get("containers") or []:
        r = add(image.get(c.get("imageUuid")), _comp(
            "container", f"qualys:container:{c.get('uuid')}", c.get("name") or c.get("containerId"),
            properties=item_type("container")
            + P("container_security", container_uuid=c.get("uuid"), container_id=c.get("containerId"), state=c.get("state"),
                image=c.get("image"), image_uuid=c.get("imageUuid"), cluster=c.get("cluster"), namespace=c.get("namespace"),
                pod=c.get("pod"), runs_as_root=bool(c.get("isRoot")), exposed=bool(c.get("exposed")), ai_found=c.get("families"),
                severity_4_5_vulns=c.get("sev45"))
            + P("asset", name=c.get("host")) + P("network", ip_address=c.get("ip"))))
        if c.get("assetKey") in host_ref:
            deps[r["bom-ref"]].add(host_ref[c["assetKey"]])

    # ── vulnerabilities: detected AI vulnerability QIDs ──────────────────────
    cves, affects = defaultdict(set), defaultdict(set)
    for a in v.get("assets") or []:
        if a["key"] not in host_ref:
            continue
        for x in a.get("vulns") or []:
            cves[x.get("qid")].update(x.get("cves") or [])
            hit = affected(a["key"], x.get("product") or x.get("aiProduct"), sw_ref, lib_ref)
            affects[x.get("qid")].update([c["bom-ref"] for c in hit] or [host_ref[a["key"]]])
    vulns = []
    for q in v.get("qids") or []:
        if not is_vuln(q) or not affects.get(q["qid"]):
            continue
        sev = SEVERITY.get(int(q.get("severity") or 0))
        vulns.append({
            "bom-ref": f"qualys:qid:{q['qid']}", "id": str(q["qid"]), "source": {"name": "Qualys"},
            **({"references": [{"id": c, "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{c}"}}
                               for c in sorted(cves[q["qid"]])]} if cves.get(q["qid"]) else {}),
            **({"ratings": [{"source": {"name": "Qualys"}, "severity": sev, "method": "other"}]} if sev else {}),
            "description": q.get("title") or "",
            **({"published": f"{q['published']}T00:00:00Z"} if re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(q.get("published") or "")) else {}),
            "affects": [{"ref": r} for r in sorted(affects[q["qid"]])],
            "properties": P("vuln", category=q.get("kind"), ai_product=q.get("group"), detection_type=q.get("detection"),
                            kb_category=q.get("category"), affected_assets=q.get("assets")),
        })

    root = "estate"
    deps[root] = {c["bom-ref"] for c in top} | {s["bom-ref"] for s in services}
    summ = v.get("summary") or {}
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": SPEC, "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "lifecycles": [{"phase": "operations"}],
            "tools": {"components": [{"type": "application", "name": "Qualys AI Inventory", "version": tool_version}]},
            "component": {"type": "application", "bom-ref": root, "name": f"Qualys AI Inventory ({str(v.get('platform') or '').upper()})",
                          "description": "AI found across the estate: hosts, cloud accounts, models, container images and MCP servers"},
            "properties": P("ai_inventory", platform=v.get("platform"), snapshot=v.get("snapshot"), collected_at=v.get("collected"),
                            window_days=v.get("windowDays"), ai_hosts=len(host_ref), cloud_accounts=len(acct),
                            cloud_resources=len(v.get("cloud") or []), llms=models, container_images=len(image),
                            mcp_servers=sum(1 for s in services if any(p["value"] == "mcp_server" for p in s["properties"])),
                            vulnerabilities=len(vulns), ai_assets_total=summ.get("aiAssets")),
        },
        "components": top,
        **({"services": services} if services else {}),
        "dependencies": [{"ref": r, "dependsOn": sorted(d)} for r, d in deps.items()],
        **({"compositions": [{"aggregate": "incomplete", "assemblies": list(host_ref.values())}]} if host_ref else {}),
        **({"vulnerabilities": vulns} if vulns else {}),
    }
