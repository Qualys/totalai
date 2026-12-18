"""Full data export: every table behind the app, as one Excel workbook (one sheet per table) or a zip of CSV files.

Layout: "Assets" has one row per AI asset with the main fields and a count / short list of each kind of evidence;
each detail sheet ("Asset software", "Asset vulnerabilities", ...) has one row per asset and item, and starts with the
same Asset / Address / Asset ID columns, so it can be filtered to one asset or joined back to "Assets" in Excel.
"""
from __future__ import annotations

import csv
import io
import re
import zipfile

import xlsx

SEV = {1: "Info", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}  # same names as the app
SOURCE = {"assets": "Asset inventory (CSAM)", "detections": "AI QID detections (VMDR)", "processes": "Running AI processes",
          "extensions": "Browser extensions and IDE plugins", "components": "Software components", "exposure": "Listening AI services",
          "vulns": "AI vulnerabilities (VMDR)", "cloud": "Cloud AI resources (TotalCloud)", "posture": "AI posture (TotalCloud)",
          "totalai": "TotalAI models and findings", "containers": "AI images and containers (Container Security)"}
SUMMARY = {"aiAssets": "AI assets", "weakOnly": "Assets with weak signals only", "withSoftware": "AI assets with AI software",
           "withComponents": "AI assets with software components", "withAiComponents": "AI assets with AI components",
           "aiComponents": "AI components", "withQids": "AI assets with AI QIDs", "withAiGpu": "AI assets with AI GPUs",
           "withProcesses": "AI assets with running AI", "processes": "Running AI processes", "runningProducts": "Running AI products",
           "softwareTitles": "AI software titles", "components": "Software components (all)", "qidDetections": "AI QID detections",
           "withPorts": "AI assets with listening AI services", "withVulns": "AI assets with AI vulnerabilities",
           "aiVulns": "AI vulnerabilities", "cloudResources": "Cloud AI resources", "cloudAccounts": "Cloud accounts"}
EVIDENCE = {"software": "AI software", "components": "AI components", "qid": "AI QIDs", "process": "Running AI",
            "extension": "AI extensions", "gpu": "AI GPU"}
POSTURE = {"fail": "Failing AI controls", "pass": "Passing", "notEvaluated": "Not evaluated yet",
           "accountNotEvaluated": "Account not in AI policy", "noControl": "No AI control for this type", "notCollected": "Not collected"}
MCP_SEEN = {"net": "Network probe", "run": "Running", "sdk": "MCP SDK QID", "comp": "Software component", "qid": "Other MCP QID"}
IMG_VIA = {"image-name": "Image name", "package": "AI package", "qualys-flag": "Qualys AI flag"}
CLOUD = {"AWS": "AWS", "AZURE": "Azure", "GCP": "Google Cloud", "OCI": "Oracle Cloud"}


def _cap(x):
    return str(x).capitalize() if isinstance(x, str) and x.isupper() else x


def _yn(x):
    return "" if x is None or x == "" else ("Yes" if x and str(x).lower() not in ("false", "no", "0") else "No")


def _j(xs, sep="; ") -> str:
    return sep.join(str(x) for x in (xs or []) if x not in (None, ""))


def _asset_cols(a):
    return [a.get("name") or "", a.get("address") or "", a.get("assetId") or a.get("hostId") or ""]


A = ["Asset", "Address", "Asset ID"]


def tables(v: dict, comps: dict, all_components: bool = False) -> list[tuple[str, list[str], list[list]]]:
    assets = [a for a in v.get("assets") or [] if a.get("aiAsset")]
    akey = {a["key"]: a for a in v.get("assets") or []}
    t = []

    s = v.get("summary") or {}
    t.append(("Summary", ["Item", "Value"], [
        ["Platform", str(v.get("platform") or "").upper()], ["Snapshot", v.get("snapshot")], ["Collected", v.get("collected")],
        ["Time window (days, 0 = all)", v.get("windowDays")], ["AI assets", len(assets)],
        *[["AI vulnerability QID list", f"{c.get('qids')} QIDs, KnowledgeBase up to {str(c.get('kbLastModified') or '')[:10]}"]
          for c in [v.get("catalog")] if c],
        *[[SUMMARY.get(k, k), val] for k, val in s.items() if isinstance(val, (int, float, str)) and k != "aiAssets"],  # counted above
        *[[f"Data source: {SOURCE.get(k, k)}", f"{x.get('status')} {x.get('message') or ''}".strip()]
          for k, x in sorted((v.get("sources") or {}).items(), key=lambda kv: list(SOURCE).index(kv[0]) if kv[0] in SOURCE else 99)],
        *[[f"Note: {SOURCE[k]}", n] for k, n in (("totalai", v.get("totalaiNote")), ("containers", v.get("containersNote"))) if n],
        *[[f"Partial: {SOURCE.get(k, k)}", f"{x['count']} failed: " + "; ".join(str(i) for i in (x.get("items") or [])[:3])
           + (" ..." if x["count"] > 3 else "")] for k, x in (v.get("sourceFailures") or {}).items()],
        *[["Listening AI services: AI assets not in the CSAM search (open ports not read)", n] for n in [v.get("notInCsamSearch")] if n],
        *[row for kind, label in UNCLASSIFIED for u in [(v.get("unclassified") or {}).get(kind)] if u
          for row in ([f"Unclassified {label} on AI assets (distinct names)", u.get("names")],
                      [f"Unclassified {label}: names that look AI-related", u.get("possibleAi")])],
    ]))

    t.append(("Assets", A + ["DNS", "OS", "Type", "Cloud", "Account", "Region", "Instance ID", "Public IP", "Cloud Agent", "Last seen",
                             "TruRisk", "Criticality", "AI evidence", "AI software", "AI components", "Running AI", "AI extensions",
                             "Qualys Secure Plugin", "AI QIDs", "AI GPUs", "Model files", "Headless browsers", "Listening AI services",
                             "AI vulnerabilities", "Critical AI vulnerabilities", "Tags"], [
        _asset_cols(a) + [a.get("dns"), a.get("os"), a.get("type"), CLOUD.get(a.get("cloud"), a.get("cloud")), a.get("account"), a.get("region"),
                          a.get("instanceId"), a.get("publicIp"), _yn(a.get("agent")), a.get("lastSeen"), a.get("trurisk"), a.get("criticality"),
                          _j((EVIDENCE.get(e, e) for e in a.get("evidence") or []), ", "),
                          _j(sorted({x.get("product") or x.get("name") for x in a.get("software") or [] if not x.get("adjacent")})),
                          a["signals"].get("aiComponents"),
                          _j(sorted({p.get("family") for p in a.get("processes") or []})),
                          _j(sorted({x["product"] for x in a.get("extensions") or []})),
                          "Yes" if a["signals"].get("qsp") else "No",
                          _j(sorted({d["qid"] for d in a.get("detections") or []}), ", "),
                          _j(g["name"] for g in a.get("gpus") or [] if g.get("ai")),
                          len(a.get("modelFiles") or []), _j(sorted({x["browser"] for x in a.get("headless") or []})),
                          _j(sorted({f"{p.get('service')}:{p.get('port')}" for p in a.get("ports") or []})),
                          a["signals"].get("vulns"), a["signals"].get("vulnsCritical"), _j(a.get("tags"))]
        for a in assets]))

    t.append(("Asset software", A + ["Product", "Publisher", "Version", "Category", "AI or adjacent", "Lifecycle", "End of life", "Install path", "Last updated"], [
        _asset_cols(a) + [x.get("product") or x.get("name"), x.get("publisher"), x.get("version"), x.get("category"),
                          "Adjacent" if x.get("adjacent") else "AI", x.get("lifecycle"), x.get("eol"), x.get("installPath"), x.get("lastUpdated")]
        for a in assets for x in a.get("software") or []]))

    rows = []
    for a in assets:
        for c in comps.get(a["key"]) or []:
            if all_components or c.get("ai") or c.get("family"):
                rows.append(_asset_cols(a) + [c.get("name"), c.get("version"), c.get("technology"), c.get("family"),
                                              "Yes" if c.get("ai") else "No", _j(c.get("parentNames") or c.get("parents")), c.get("installPath"), c.get("lastFound")])
    t.append(("Asset components", A + ["Component", "Version", "Technology", "AI family", "AI component", "Inside software", "Path", "Last found"], rows))

    t.append(("Running AI", A + ["Product", "Group", "Kind", "Executable", "Command line", "User", "PID", "Started"], [
        _asset_cols(a) + [p.get("family"), p.get("group"), p.get("kind"), p.get("exe"), p.get("cmd"), p.get("user"), p.get("pid"), p.get("started")]
        for a in assets for p in a.get("processes") or []]))

    t.append(("AI extensions", A + ["Product", "Category", "Browser / IDE", "Kind", "Name as reported", "Extension ID", "Version", "User", "QID", "Last found"], [
        _asset_cols(a) + [x.get("product"), x.get("category"), x.get("app"), x.get("kind"), x.get("name"), x.get("id"), x.get("version"),
                          x.get("user"), x.get("qid"), x.get("lastFound")]
        for a in assets for x in a.get("extensions") or []]))

    t.append(("AI QID detections", A + ["QID", "Title", "Category", "First found", "Last found", "Result"], [
        _asset_cols(a) + [d.get("qid"), d.get("title"), d.get("category"), d.get("firstFound"), d.get("lastFound"), (d.get("results") or "")[:2000]]
        for a in assets for d in a.get("detections") or []]))

    t.append(("AI vulnerabilities", A + ["QID", "Title", "Severity", "QDS", "Status", "AI product", "CVEs", "First found", "Last found", "Times found"], [
        _asset_cols(a) + [x.get("qid"), x.get("title"), SEV.get(x.get("severity"), x.get("severity")), x.get("qds"), x.get("status"),
                          x.get("product") or x.get("aiProduct"), _j(x.get("cves"), ", "), x.get("firstFound"), x.get("lastFound"), x.get("timesFound")]
        for a in assets for x in a.get("vulns") or []]))

    t.append(("Listening AI services", A + ["Port", "Protocol", "Service", "Confidence", "Process", "Seen on network", "Sources", "First found", "Last updated"], [
        _asset_cols(a) + [p.get("port"), p.get("protocol"), p.get("service"), p.get("confidence"), p.get("process"),
                          "Yes" if p.get("networkSeen") else "No", p.get("sources"), p.get("firstFound"), p.get("lastUpdated")]
        for a in assets for p in a.get("ports") or []]))

    t.append(("GPUs", A + ["GPU", "Vendor", "AI accelerator", "Driver", "Memory"], [
        _asset_cols(a) + [g.get("name"), g.get("vendor"), "Yes" if g.get("ai") else "No", g.get("driver"), g.get("memory")]
        for a in assets for g in a.get("gpus") or [] if not g.get("virtual")]))

    t.append(("Model files", A + ["File", "Format", "Path", "Size (bytes)", "Permissions", "Insecure permissions", "Last found"], [
        _asset_cols(a) + [f.get("file"), f.get("format"), f.get("path"), f.get("size"), f.get("perms"), "Yes" if f.get("insecure") else "No", f.get("lastFound")]
        for a in assets for f in a.get("modelFiles") or []]))

    t.append(("Headless browsers", A + ["Browser", "Version", "QID", "Last found"], [
        _asset_cols(a) + [x.get("browser"), x.get("version"), x.get("qid"), x.get("lastFound")]
        for a in assets for x in a.get("headless") or []]))

    t.append(("MCP servers", ["Name", "Confidence", "Type", "Asset", "Address", "Cloud", "Ports", "Transports", "Seen as", "Versions", "Paths",
                              "Commands", "URLs", "Last found"], [
        [m.get("name"), m.get("confidence"), m.get("type"), m.get("asset"), m.get("address"), m.get("cloud"), _j(m.get("ports"), ", "),
         _j(m.get("transports")), _j(MCP_SEEN.get(k, k) for k in m.get("kinds") or []), _j(m.get("versions")), _j(m.get("paths")), _j((m.get("commands") or [])[:3]),
         _j(m.get("urls")), m.get("lastFound")] for m in v.get("mcp") or []]))

    t.append(("Cloud AI resources", ["Cloud", "Resource type", "Name", "Resource ID", "Account", "Account alias", "Region", "Failing AI controls",
                                     "Posture", "First seen", "Last updated"], [
        [CLOUD.get(c.get("cloud"), c.get("cloud")), c.get("typeName") or c.get("type"), c.get("name"), c.get("resourceId"), c.get("account"), c.get("accountAlias"),
         c.get("region"), (c.get("posture") or {}).get("fail"), POSTURE.get(c.get("postureState"), c.get("postureState")), c.get("firstSeen"), c.get("lastUpdated")]
        for c in v.get("cloud") or []]))

    ctl = {(str(c.get("cloud")), str(c.get("cid"))): c for c in v.get("postureControls") or []}
    t.append(("AI posture findings", ["CID", "Control", "Criticality", "Result", "Cloud", "Service", "Account", "Region", "Resource type",
                                      "Resource", "Resource ID", "Evaluated", "Remediation"], [
        [f.get("cid"), f.get("title"), _cap(f.get("criticality")), _cap(f.get("result")), CLOUD.get(f.get("cloud"), f.get("cloud")), f.get("service"), f.get("account"), f.get("region"),
         f.get("resourceType"), f.get("resource"), f.get("resourceId"), f.get("evaluatedOn"),
         _strip(ctl.get((str(f.get("cloud")), str(f.get("cid"))), {}).get("remediation"))]
        for f in v.get("findings") or []]))

    t.append(("TotalAI models and MCP", ["Name", "Type", "Runtime", "Model ID", "Endpoint", "Region", "Status", "Location", "Asset", "Last scan",
                                 "Findings", "Failing findings", "Passing findings", "Jailbreaks", "Created"], [
        [m.get("name"), "MCP server" if m.get("type") == "MCP" else "LLM", m.get("runtime"), m.get("modelId"), m.get("url"), m.get("region"), m.get("status"), m.get("link"),
         m.get("asset"), m.get("lastScan"), m.get("total"), m.get("fail"), m.get("pass"), m.get("jailbreaks"), m.get("created")]
        for m in v.get("aiModels") or []]))

    t.append(("TotalAI findings", ["QID", "Name", "Attack", "Severity", "Result", "Jailbreak", "Fail %", "Categories", "OWASP", "Model",
                                   "Model type", "Runtime", "Last tested"], [
        [f.get("qid"), f.get("name"), f.get("attack"), SEV.get(f.get("severity"), f.get("severity")), _cap(f.get("result")),
         "Yes" if f.get("jailbreak") else "", f.get("failPct"), _j(f.get("categories")), _j(f.get("owasp")), f.get("model"),
         f.get("modelType"), f.get("runtime"), f.get("lastTested")] for f in v.get("aiFindings") or []]))

    t.append(("AI container images", ["Repository", "Image ID", "SHA", "AI found", "Found by", "AI packages", "Vulnerabilities", "Severity 4-5",
                                      "Risk score", "Containers", "Running", "Last scanned"], [
        [_j(i.get("repos") or [i.get("repo")]), i.get("imageId"), i.get("sha"), _j(i.get("families")), _j(IMG_VIA.get(x, x) for x in i.get("via") or []),
         _j((p.get("name") if isinstance(p, dict) else p) for p in (i.get("packages") or [])[:50]), i.get("vulns"), i.get("sev45"),
         i.get("riskScore"), i.get("containers"), i.get("running"), i.get("lastScanned")] for i in v.get("images") or []]))

    t.append(("AI containers", ["Name", "Container ID", "State", "Image", "AI found", "Host", "IP", "Cluster", "Namespace", "Pod", "Root",
                                "Vulnerabilities", "Severity 4-5", "State changed"], [
        [c.get("name"), c.get("containerId"), c.get("state"), c.get("image"), _j(c.get("families")), c.get("host") or c.get("asset"),
         c.get("ip"), c.get("cluster"), c.get("namespace"), c.get("pod"), "Yes" if c.get("isRoot") else "", c.get("vulns"), c.get("sev45"),
         c.get("stateChanged")] for c in v.get("containers") or []]))

    t.append(("QIDs used", ["QID", "Title", "Category", "Used for", "Group / product", "KB category", "Detection", "Severity", "Type",
                            "Published", "AI assets", "Note"], [
        [g.get("qid"), g.get("title"), g.get("kind"), g.get("use"), g.get("group"), g.get("category"), g.get("detection"),
         "IG" if str(g.get("kind", "")).startswith("IG") else SEV.get(g.get("severity"), g.get("severity")),
         g.get("type"), g.get("published"), g.get("assets"), g.get("note")] for g in v.get("qids") or []]))

    t.append(("Unclassified", ["Kind", "Name", "Detail", "AI assets", "Instances", "Looks AI-related"], [
        [r["kind"], r["name"], r.get("detail"), r["aiHosts"], r["instances"], "Yes" if r["possibleAi"] else ""]
        for kind, _ in UNCLASSIFIED for r in ((v.get("unclassified") or {}).get(kind) or {}).get("top") or []]))

    return t  # every table, in the fixed order of TABLES (empty ones are dropped when written, see csv_files)


def _keep(name: str, rows) -> bool:
    return bool(rows) or name in ("Summary", "Assets")


# fixed position of each table = the NN- prefix of its CSV file, the same in every run whether or not other tables are empty
TABLES = ("Summary", "Assets", "Asset software", "Asset components", "Running AI", "AI extensions", "AI QID detections",
          "AI vulnerabilities", "Listening AI services", "GPUs", "Model files", "Headless browsers", "MCP servers",
          "Cloud AI resources", "AI posture findings", "TotalAI models and MCP", "TotalAI findings", "AI container images",
          "AI containers", "QIDs used", "Unclassified")


def _slug(name: str) -> str:
    return name.lower().replace(" ", "-")


def csv_name(name: str) -> str:
    return f"{TABLES.index(name) + 1:02d}-{_slug(name)}.csv"


# any NN-<table>.csv this tool has written (also by older versions, whose numbers shifted): safe to replace
CSV_NAME_RX = re.compile(r"^\d{2}-(?:" + "|".join(re.escape(_slug(n)) for n in TABLES) + r")\.csv$")


# seen on AI assets but matched no AI pattern (model._unclassified): counted so new AI tools can be added to the catalogs
UNCLASSIFIED = (("process", "processes / containers"), ("extension", "extensions / IDE plugins"), ("component", "software components"))


def _strip(html_text) -> str:
    """Remediation HTML -> readable plain text for a cell."""
    import html as _h
    import re
    s = str(html_text or "")
    s = re.sub(r"<\s*(br|/p|/li|/pre|/ol|/ul)\s*/?>", "\n", s, flags=re.I)
    s = re.sub(r"<\s*li[^>]*>", "- ", s, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    return re.sub(r"\n\s*\n+", "\n", _h.unescape(s)).strip()


# a scoped package name ("@modelcontextprotocol/sdk", "@scope/pkg@1.2.0"): text to a spreadsheet, nothing to run
# one or a list of them, each with an optional version ("@a/b 1.2.0; @c/d"); no ( | ! = so nothing can run
_PKG = r"@[A-Za-z0-9][\w.-]*/[\w.-]+(?:@[\w.+-]+)?(?: [\w.+-]+)?"
_SCOPED_PKG = re.compile(rf"{_PKG}(?:[;,] ?(?:{_PKG}|[\w.+-]+(?: [\w.+-]+)?))*")  # later items may be plain names


def _safe(v):
    """CSV cell: neutralise values a spreadsheet would run as a formula (a ' prefix, which Excel shows as-is in a CSV,
    so it is added only when needed: numbers and scoped package names are left alone)."""
    s = xlsx._BAD.sub("", "" if v is None else str(v))  # lone surrogates cannot be encoded
    if s[:1] not in ("=", "+", "-", "@", "\t", "\r") or s.lstrip("-+").replace(".", "", 1).isdigit() or _SCOPED_PKG.fullmatch(s):
        return s
    return "'" + s


def to_xlsx(tabs) -> bytes:
    return xlsx.build([x for x in tabs if _keep(x[0], x[2])])


def csv_files(tabs):
    """-> [(file name, CSV text)] one per non-empty sheet: UTF-8 with BOM (Excel opens it correctly), CRLF, formulas
    neutralised. The NN- prefix is the table's fixed position in TABLES, so a file keeps its name across runs."""
    out = []
    for name, headers, rows in tabs:
        if not _keep(name, rows):
            continue
        s = io.StringIO()
        w = csv.writer(s, lineterminator="\r\n")
        w.writerow(headers)
        w.writerows([_safe(x) for x in r] for r in rows)
        out.append((csv_name(name), "\ufeff" + s.getvalue()))
    return out


def to_csv_zip(tabs) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for fname, text in csv_files(tabs):
            z.writestr(fname, text)
    return buf.getvalue()
