"""Exposed AI services (CSAM open ports) and vulnerabilities in AI products on AI hosts (VMDR detections).

Read-only calls only. Field names were checked against live payloads.
"""
from __future__ import annotations

import json
import re
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

from qualys import Qualys, QualysError

HERE = Path(__file__).resolve().parent

# ── Exposed AI services (CSAM openPort) ─────────────────────────────────────
# CSAM openPortListData.openPort[]: port, protocol, description, detectedService, firstFound, lastUpdated,
# authorization, detectionScore, discoverySources ("Cloud Agent" | "IP Scanner" | "Qualys CSAM" | combos).
# With Cloud Agent as source, detectedService is the LISTENING PROCESS NAME (ollama, ollama.exe, llama-server.exe,
# raylet, ray::dashboarda, gcs_server, koboldcpp-nocuda.exe, docker-proxy, uvicorn, ...). With IP Scanner it is a
# protocol guess ("http", "CSlistener"). There is no bind address, so "listening" != "reachable"; IP Scanner as a
# source means the port answered over the network.

# Process names that identify the AI service on their own (match on detectedService, case-insensitive).
AI_PROCESSES = [
    ("Ollama", r"^ollama(?:\.exe| app\.exe)?$"),
    ("llama.cpp server", r"^llama-server(?:\.exe)?$|^llamafile"),
    ("KoboldCpp", r"^koboldcpp"),
    ("LM Studio", r"^lm ?studio|^lms(?:\.exe)?$"),
    ("vLLM", r"^vllm|^python.*vllm"),
    ("NVIDIA Triton", r"^tritonserver"),
    ("TGI", r"^text-generation-(?:launcher|router|server)"),
    ("TorchServe", r"^torchserve"),
    ("Ray", r"^ray::|^raylet$|^gcs_server$|^ray$"),
    ("Jupyter", r"^jupyter"),
    ("MLflow", r"^mlflow"),
    ("TensorBoard", r"^tensorboard"),
    ("Streamlit", r"^streamlit"),
    ("LocalAI", r"^local-?ai"),
    ("Qdrant", r"^qdrant"),
    ("Milvus", r"^milvus"),
    ("Weaviate", r"^weaviate"),
    ("Chroma", r"^chroma"),
    ("LiteLLM", r"^litellm"),
    ("Open WebUI", r"^open-webui"),
    ("ComfyUI", r"^comfyui"),
    ("BentoML", r"^bentoml"),
]
AI_PROCESS_RX = [(n, re.compile(r, re.I)) for n, r in AI_PROCESSES]

# Default ports. distinctive=True: the port alone is a fair hint (confidence "medium").
# distinctive=False: shared with common non-AI software, reported only when the asset has a matching AI signal.
AI_PORTS = {
    11434: ("Ollama", True), 11435: ("Ollama", True),
    8265: ("Ray dashboard", True), 10001: ("Ray client", False),   # 10001-10005 = Qualys agentid-service!
    6379: ("Ray GCS / Redis", False),
    6333: ("Qdrant", True), 6334: ("Qdrant gRPC", True),
    19530: ("Milvus", True), 9091: ("Milvus metrics", False),
    8188: ("ComfyUI", True), 7860: ("Gradio", True), 8501: ("Streamlit", True),
    1234: ("LM Studio", False), 8888: ("Jupyter", False), 6006: ("TensorBoard", False),
    5000: ("MLflow", False), 4000: ("LiteLLM", False), 3000: ("Open WebUI / AnythingLLM", False),
    3001: ("AnythingLLM", False), 8000: ("vLLM / Triton HTTP / Chroma / FastAPI", False),
    8001: ("Triton gRPC", False), 8002: ("Triton metrics", False), 8080: ("Open WebUI / TGI / LocalAI / Weaviate / TorchServe", False),
    8081: ("TorchServe mgmt", False), 8082: ("TorchServe metrics", False), 9997: ("Xinference", True),
    5001: ("KoboldCpp", False),  # 5001 is also qualysp2pserver.exe on Windows agents
}
# Service names that rule a port OUT (it is something else). Note docker-proxy / wslrelay.exe / nginx are NOT
# excluded: they front a container / WSL / proxy and keep the port hint.
NOT_AI = re.compile(r"^(?:agentid-service|qualysp2pserver|qualys|rundll32|java|tomcat|splunkd|apache2|httpd|php-fpm|"
                    r"postgres|mysqld|redis-server|macmnsvc|ip helper|svchost|lsass|spoolsv|cribl|storagenode|vmbackupnode)", re.I)
# Product hints (from AI software / processes on the same asset) that confirm a non-distinctive port.
CONFIRM = {
    "Ray client": r"\bray\b", "Ray GCS / Redis": r"\bray\b", "Milvus metrics": r"milvus", "LM Studio": r"lm ?studio",
    "Jupyter": r"jupyter|notebook", "TensorBoard": r"tensorboard|tensorflow", "MLflow": r"mlflow", "LiteLLM": r"litellm",
    "Open WebUI / AnythingLLM": r"open[- ]?webui|anything ?llm", "AnythingLLM": r"anything ?llm",
    "vLLM / Triton HTTP / Chroma / FastAPI": r"vllm|triton|chroma", "Triton gRPC": r"triton", "Triton metrics": r"triton",
    "Open WebUI / TGI / LocalAI / Weaviate / TorchServe": r"open[- ]?webui|text-generation|localai|weaviate|torchserve",
    "TorchServe mgmt": r"torchserve", "TorchServe metrics": r"torchserve", "KoboldCpp": r"kobold",
}


def classify_port(p: dict, hints: str = "") -> tuple[str, str] | None:
    """(service, confidence high|medium|low) for one CSAM openPort row, or None if it is not an AI service."""
    svc = (p.get("detectedService") or "").strip()
    for name, rx in AI_PROCESS_RX:
        if svc and rx.search(svc):
            return name, "high"
    if svc and NOT_AI.search(svc):
        return None
    hit = AI_PORTS.get(p.get("port"))
    if not hit or (p.get("protocol") or "TCP").upper() != "TCP":
        return None
    name, distinctive = hit
    if distinctive:
        return name, "medium"
    rx = CONFIRM.get(name)
    if rx and hints and re.search(rx, hints, re.I):
        return name, "low"
    return None


def ai_hints(data: dict) -> dict:
    """assetId -> lower-case text of AI software / process names already in the snapshot (confirms shared ports)."""
    out: dict = {}
    for a in (data.get("assets") or {}).get("assets") or []:
        out.setdefault(a.get("assetId"), []).extend(f"{s.get('name')} {s.get('product')}" for s in a.get("software") or [])
    host_asset = {h["hostId"]: h.get("assetId") for h in (data.get("processes") or {}).get("hosts") or []}
    for p in (data.get("processes") or {}).get("processes") or []:
        out.setdefault(host_asset.get(p.get("hostId")), []).append(" ".join(str(v) for v in p.values() if isinstance(v, str)))
    return {k: " ".join(v).lower() for k, v in out.items() if k}


def collect_exposure(q: Qualys, progress, asset_ids: list, hints: dict | None = None) -> dict:
    """Listening ports on AI assets that look like AI services (CSAM openPort).

    CSAM search with asset.id IN (100 IDs per call). Assets known only from VM scans (no agent, IP-scanned) are
    not returned by the search even though GET /rest/2.0/get/am/asset?assetId= has them; they are listed in
    "notInCsamSearch" (fallback for those: VMDR IG QIDs 82023 open TCP / 82004 open UDP services)."""
    hints = hints or {}
    rows, seen, with_ports = [], set(), 0
    failed, unread = [], set()  # a failed chunk is recorded and skipped; its assets are not "not in CSAM search"
    for i in range(0, len(asset_ids), 100):
        chunk = asset_ids[i:i + 100]
        flt = {"filters": [{"field": "asset.id", "operator": "IN", "value": ",".join(map(str, chunk))}]}
        last = None
        while True:
            path = "/rest/2.0/search/am/asset?pageSize=100&includeFields=assetId,qwebHostId,openPort"
            if last:
                path += f"&lastSeenAssetId={last}"
            try:
                r = q.gw_call("POST", path, flt)  # no match -> empty body -> {}
            except QualysError as e:
                failed.append(f"assets {i + 1}-{i + len(chunk)}: {e}")
                unread.update(a for a in chunk if a not in seen)
                break
            for a in (r.get("assetListData") or {}).get("asset") or []:
                aid = a.get("assetId")
                seen.add(aid)
                ports = (a.get("openPortListData") or {}).get("openPort") or []
                with_ports += bool(ports)
                for p in ports:
                    c = classify_port(p, hints.get(aid, ""))
                    if not c:
                        continue
                    src = p.get("discoverySources") or ""
                    rows.append({
                        "assetId": aid, "hostId": a.get("qwebHostId"), "port": p.get("port"),
                        "protocol": p.get("protocol"), "service": c[0], "confidence": c[1],
                        "process": p.get("detectedService"), "description": p.get("description") or None,
                        "sources": src, "networkSeen": "IP Scanner" in src,
                        "firstFound": p.get("firstFound"), "lastUpdated": p.get("lastUpdated"),
                    })
            progress(f"{len(rows)} AI service ports on {len({x['assetId'] for x in rows})} of {len(seen)} AI assets")
            if not r.get("hasMore"):
                break
            last = r["lastSeenAssetId"]
    return {"ports": rows, "assetsChecked": len(seen), "assetsWithPorts": with_ports,
            "notInCsamSearch": [a for a in asset_ids if a not in seen and a not in unread], "failed": failed}


# ── Vulnerabilities on AI hosts (VMDR detection API) ────────────────────────
DETECTION = "/api/4.0/fo/asset/host/vm/detection/"


def ai_vuln_qids() -> dict:
    """qid -> {product, tier, title} from the shipped ai_vuln_qids.json (catalog.py)."""
    import catalog
    return catalog.load()


def _txt(el, tag):
    x = el.find(tag)
    return x.text.strip() if x is not None and x.text else None


def collect_vulns(q: Qualys, progress, host_ids: list, severities: str = "3-5", qids: list | None = None) -> dict:
    """Confirmed, open (New/Active/Re-Opened) detections of severity 3-5 on the AI hosts, with QDS.

    ids= batches of <=500 host IDs; truncation_limit counts HOSTS, so 100 keeps a page to 16-37 MB. qids= (e.g. the AI-product QIDs) shrinks the payload a lot when only those are wanted."""
    ai = ai_vuln_qids()
    base = {"action": "list", "include_vuln_type": "confirmed", "severities": severities,
            "status": "New,Active,Re-Opened", "show_qds": "1", "show_results": "0", "show_asset_id": "1",
            "truncation_limit": "100", "output_format": "XML"}
    if qids:
        base["qids"] = ",".join(map(str, qids))
    hosts, dets, page, failed = {}, [], 0, []
    for i in range(0, len(host_ids), 500):
        params = dict(base, ids=",".join(map(str, host_ids[i:i + 500])))
        while True:
            page += 1
            try:  # one failed batch is recorded; the other batches are still read
                root = ET.fromstring(q.api_call(DETECTION, params))
                if root.tag == "SIMPLE_RETURN":
                    raise QualysError(f"VM detection API: {root.findtext('RESPONSE/TEXT')}")
            except (QualysError, ET.ParseError) as e:
                failed.append(f"hosts {i + 1}-{min(i + 500, len(host_ids))}: {e}")
                break
            for h in root.iter("HOST"):
                hid = int(_txt(h, "ID") or 0)
                hosts[hid] = {"hostId": hid,
                              "assetId": int(_txt(h, "ASSET_ID")) if (_txt(h, "ASSET_ID") or "").isdigit() else None}
                for d in h.iter("DETECTION"):
                    qid = int(_txt(d, "QID") or 0)
                    qds = d.find("QDS")
                    k = ai.get(qid) or {}
                    dets.append({
                        "hostId": hid, "qid": qid, "severity": int(_txt(d, "SEVERITY") or 0),
                        "qds": int(qds.text) if qds is not None and qds.text else None,
                        "qdsSeverity": qds.get("severity") if qds is not None else None,
                        "status": _txt(d, "STATUS"), "firstFound": _txt(d, "FIRST_FOUND_DATETIME"),
                        "lastFound": _txt(d, "LAST_FOUND_DATETIME"), "timesFound": int(_txt(d, "TIMES_FOUND") or 0),
                        "port": _txt(d, "PORT"), "protocol": _txt(d, "PROTOCOL"), "source": _txt(d, "SOURCE"),
                        "aiProduct": k.get("product"), "aiTier": k.get("tier"),
                    })
            progress(f"{len(dets)} confirmed sev {severities} vulns on {len(hosts)} AI hosts (page {page})")
            w = root.find(".//WARNING/URL")
            if w is None or not w.text:
                break
            params = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(w.text.strip()).query).items()}
    return {"hosts": list(hosts.values()), "detections": dets, "hostsRequested": len(host_ids),
            "aiProductVulns": sum(1 for d in dets if d["aiProduct"]), "failed": failed}
