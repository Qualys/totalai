"""MCP (Model Context Protocol) servers: one row per MCP server per asset, merged from every signal on that asset.

  net   QID 48288  an MCP endpoint answered on a port (network scan)
  sdk   QID 5004519 the MCP SDK is installed (the install path usually names the server, e.g. mcp-server-fetch)
  run   a running process / container in an MCP family (command line, published ports)
  comp  an MCP package found by Software Composition Analysis
  other MCP QIDs (e.g. MCP Inspector) are kept as extra evidence on the asset's rows.
"""
from __future__ import annotations

import html
import re

NET_QID, SDK_QID = 48288, 5004519
MCP_QIDS = {48288, 48301, 5004519, 6330148}

# generic SDK / framework package names: they say "MCP is here", not which server
SDK_NAMES = {"mcp", "fastmcp", "@modelcontextprotocol/sdk", "modelcontextprotocol", "mcp-python-sdk", "mcp-go",
             "github.com/mark3labs/mcp-go", "github.com/modelcontextprotocol/go-sdk", "io.modelcontextprotocol.sdk:mcp",
             "modelcontextprotocol.sdk", "rmcp", "mcp-sdk", "@mcp-ui/server", "mcp-proxy", "mcp-remote",
             # MCP SDK v2 is split into packages; they are the SDK, not servers
             "@modelcontextprotocol/client", "@modelcontextprotocol/core", "@modelcontextprotocol/node",
             "@modelcontextprotocol/server", "@modelcontextprotocol/express", "@modelcontextprotocol/hono",
             "@modelcontextprotocol/ext-apps", "mcp-types", "mcp-server", "mcp-client"}
_MCP_PKG = re.compile(r"(^|[/@_.-])mcp($|[/_.-])|modelcontextprotocol", re.I)
_SKIP_SEG = re.compile(r"^(mcp|mcp-\d[\w.]*|.*\.dist-info|.*\.egg-info|site-packages|dist-packages|node_modules|lib|"
                       r"python\d[\d.]*|\.cache|cache|archive-v\d|bin|tools|share|\.local|uv|_npx|npx|pipx|venvs?|"
                       r"\.venv|sdk|@modelcontextprotocol|v\d.*)$", re.I)
_LAUNCH = re.compile(r"(?:^|\s)(?:npx|uvx|bunx|pnpm\s+dlx|pipx\s+run)\s+(?:(?:-y|--yes|--from\s+\S+)\s+)*"
                     r"((?:@[\w.-]+/)?[\w.-]+)", re.I)
_PY_MOD = re.compile(r"(?:^|\s)-m\s+([\w.]+)")
_PORT_ARG = re.compile(r"(?:--port[= ]|-p\s+|PORT=|:)(\d{2,5})\b")
_PUBLISHED = re.compile(r"(?:(\d+\.\d+\.\d+\.\d+|\[::\]):)?(\d+)->(\d+)/tcp")


# ── from mcp-to-totalai (mcp_scan_prep.classify_probe / mcp_evidence.mcp_name, transport_of) ───────────────
def split_probe(r: str):
    """QID 48288 result -> (method, path, host_header, response_text)."""
    m = re.search(r"^(GET|POST|PUT|OPTIONS|HEAD) (\S+) HTTP/[\d.]+$", r, re.M)
    if not m:
        return "", "/", "", r
    rest = r[m.end():]
    hdr_end = re.search(r"\n[ \t]*\n", rest)
    headers = rest[:hdr_end.start()] if hdr_end else rest
    after = rest[hdr_end.end():] if hdr_end else ""
    host = (re.search(r"^Host:\s*(\S+)", headers, re.M | re.I) or [None, ""])[1]
    clen = re.search(r"^Content-Length:\s*(\d+)", headers, re.M | re.I)
    if clen:  # skip the scanner's own request body so it is never mistaken for a reply
        after = after[int(clen.group(1)):]
    return m.group(1), m.group(2), host, after


def classify_probe(r: str, port) -> dict:
    """What the MCP network probe (QID 48288) actually got back on that port."""
    r = html.unescape(html.unescape(r or ""))
    method, path, host, resp = split_probe(r)
    scheme = "https" if str(port) == "443" else "http"
    host = host or ""
    if host and port and not re.search(r":\d+$", host):
        host = f"{host}:{port}"
    url = f"{scheme}://{host}{path}" if host else ""
    first = next((ln.strip() for ln in resp.splitlines() if ln.strip()), "")[:160]
    if re.search(r"^event:\s*endpoint\s*$", resp, re.M) or re.search(r"^data:\s*(\S*/messages\S*)", resp, re.M):
        ep = re.search(r"^data:\s*(\S+)", resp, re.M)
        return dict(verdict="handshake", transport="SSE", url=url, evidence=f"SSE endpoint event ({ep.group(1) if ep else '?'})")
    if re.search(r'"jsonrpc"\s*:', resp) and re.search(r'"result"\s*:', resp) and \
            re.search(r'"(serverInfo|capabilities|protocolVersion)"', resp):
        nm = re.search(r'"serverInfo"\s*:\s*\{[^}]*"name"\s*:\s*"([^"]+)"', resp)
        ver = re.search(r'"serverInfo"\s*:\s*\{[^}]*"version"\s*:\s*"([^"]+)"', resp)
        return dict(verdict="handshake", transport="Streamable HTTP", url=url, server=nm.group(1) if nm else "",
                    serverVersion=ver.group(1) if ver else "", evidence="answered the MCP initialize request")
    sid = re.search(r"^Mcp-Session-Id:\s*(\S+)", resp, re.M | re.I)
    if sid:
        return dict(verdict="handshake", transport="Streamable HTTP", url=url, evidence="returned an Mcp-Session-Id header")
    if re.search(r'"mcp-protocol-version"\s*:|qualys-scan', resp, re.I):
        return dict(verdict="echo", url=url, evidence="echoed the scanner's own request back (not MCP)")
    status = (re.search(r"^HTTP/[\d.]+ (\d{3})", resp, re.M) or [None, ""])[1]
    if status in ("401", "403") and re.search(r"resource_metadata|oauth-protected-resource|WWW-Authenticate:\s*Bearer", resp, re.I):
        return dict(verdict="auth", transport="Streamable HTTP", url=url, evidence=f"HTTP {status} with an OAuth challenge (MCP authorization)")
    if re.search(r'"jsonrpc"\s*:\s*"2\.0"', resp) and re.search(r'"error"\s*:\s*\{', resp):
        msg = (re.search(r'"message"\s*:\s*"([^"]{0,120})', resp) or [None, ""])[1]
        return dict(verdict="jsonrpc", transport="Streamable HTTP", url=url, evidence=f"JSON-RPC error: {msg}" if msg else "JSON-RPC error reply")
    if not re.search(r"<!DOCTYPE|<html", resp, re.I) and (
            re.search(r'"mcp"\s*:\s*true|"mcp_endpoints"\s*:', resp, re.I) or
            re.search(r'"endpoints"\s*:\s*\[[^\]]*"/mcp', resp, re.I) or
            re.search(r"^\s*\{.*Model Context Protocol", resp, re.I | re.S)):
        nm = (re.search(r'"(?:server|name)"\s*:\s*"([^"]+)"', resp) or [None, ""])[1]
        return dict(verdict="self", url=url, server=nm, evidence="JSON describes itself as MCP, no handshake")
    kind = "an HTML page" if re.search(r"<!DOCTYPE|<html", resp, re.I) else "a non-MCP reply"
    return dict(verdict="weak", url=url, evidence=f"port answered with {kind}" + (f": {first[:80]}" if first and kind != "an HTML page" else ""))


# verdict -> confidence shown to the customer
VERDICT = {"handshake": "Confirmed", "auth": "Likely", "jsonrpc": "Likely", "self": "Likely",
           "weak": "Unverified", "echo": "Not MCP"}


def probe_port(d: dict):
    """The port a QID 48288 detection is about (from its result text, else the detection port)."""
    m = re.search(r"detected on (\d+) port", d.get("results") or "")
    return int(m.group(1)) if m else (int(d["port"]) if str(d.get("port") or "").isdigit() else None)


def probe_confidence(d: dict) -> str:
    """Confirmed / Likely / Unverified / Not MCP for one QID 48288 detection."""
    return VERDICT[classify_probe(d.get("results") or "", probe_port(d))["verdict"]]


def mcp_name(cmd: str) -> str:
    for rx in (r"(@modelcontextprotocol/server-[\w.-]+)", r"\b(mcp-server-[\w.-]+)", r"\b([\w.-]+-mcp)\b",
               r"\b(\w+_mcp):app", r"\b(mcpserver):app", r"supergateway\S*\s+--stdio\s+['\"^]*([\w@/.-]+)"):
        m = re.search(rx, cmd or "", re.I)
        if m and m.group(1).lower() not in ("npx", "node", "uvx", "python", "python3"):
            return m.group(1)
    return ""


def transport_of(cmd: str) -> str:
    tr = (re.search(r"--outputTransport[ =]['\"]?(\w+)", cmd or "") or [None, ""])[1].lower()
    if tr.startswith("streamable"):
        return "Streamable HTTP"
    if re.search(r"supergateway", cmd or "", re.I) or re.search(r"--transport[ =](sse)\b", cmd or "", re.I):
        return "SSE"
    if re.search(r"--transport[ =](streamable[-_]?http|http)\b", cmd or "", re.I):
        return "Streamable HTTP"
    if re.search(r"--transport[ =]stdio\b|--stdio\b", cmd or "", re.I):
        return "stdio"
    return ""


def _clean(name: str) -> str:
    """'mcp-3000.cmd' -> 'mcp-3000'; 'mcp-go@v0.32.0' -> 'mcp-go'."""
    name = re.sub(r"\.(cmd|bat|ps1|sh|exe|py|js|mjs)$", "", name or "", flags=re.I)
    return re.sub(r"@v?\d[\w.-]*$", "", name)


def _is_mcp_name(s: str) -> bool:
    return bool(s) and bool(_MCP_PKG.search(s))


def name_from_path(path: str) -> str | None:
    """'/root/.local/share/uv/tools/mcp-server-fetch/lib/...' -> 'mcp-server-fetch';
    '.../node_modules/@modelcontextprotocol/server-filesystem/...' -> '@modelcontextprotocol/server-filesystem'."""
    if not path:
        return None
    segs = [s for s in re.split(r"[\\/]+", path) if s]
    for i, s in enumerate(segs):
        if s == "@modelcontextprotocol" and i + 1 < len(segs) and f"@modelcontextprotocol/{segs[i + 1]}" not in SDK_NAMES:
            return f"@modelcontextprotocol/{segs[i + 1]}"
    for s in segs:
        if _SKIP_SEG.match(s):
            continue
        if _is_mcp_name(s) and s.lower() not in SDK_NAMES:
            return re.sub(r"-\d[\w.]*$", "", s)  # drop a trailing -<version>
    return None


def name_from_command(cmd: str, fallback: str | None = None) -> str | None:
    if not cmd:
        return fallback
    nm = mcp_name(cmd)
    if nm:
        return _clean(nm)
    m = _LAUNCH.search(cmd)
    if m and m.group(1).lower() not in SDK_NAMES:
        return m.group(1)
    m = _PY_MOD.search(cmd)
    if m and _is_mcp_name(m.group(1)):
        return m.group(1)
    for tok in re.split(r"\s+", cmd):
        base = re.split(r"[\\/]", tok.strip("\"'"))[-1]
        base = re.sub(r"\.(py|js|mjs|ts|exe)$", "", base)
        stem = base.split(":")[0]
        if _is_mcp_name(stem) and stem.lower() not in SDK_NAMES:
            return stem
    return fallback


def _ports_of(p: dict) -> tuple[set, bool]:
    """Ports a process / container listens on, and whether one is published on all interfaces."""
    ports, public = set(), False
    for m in _PUBLISHED.finditer(p.get("ports") or ""):
        ports.add(int(m.group(2)))
        if (m.group(1) or "0.0.0.0") in ("0.0.0.0", "[::]"):
            public = True
    for m in _PORT_ARG.finditer(p.get("cmd") or ""):
        n = int(m.group(1))
        if 1 <= n <= 65535 and n not in (0,):
            ports.add(n)
    if "--host 0.0.0.0" in (p.get("cmd") or "") or "--host=0.0.0.0" in (p.get("cmd") or ""):
        public = True
    return ports, public


def _sdk_lines(results: str):
    """QID 5004519 results: tab table Package / Installed Version / Required Version / Language / Install Path."""
    for line in (results or "").splitlines()[1:]:
        f = line.split("\t")
        if len(f) >= 5:
            yield {"package": f[0].strip(), "version": f[1].strip(), "language": f[3].strip(), "path": f[4].strip()}


def build(assets: list, components_by_asset: dict) -> list:
    rows: dict = {}

    def row(a, name, generic=False):
        name = _clean(name)
        k = f"{a['key']}|{name.lower()}"
        r = rows.get(k)
        if not r:
            r = rows[k] = {"key": k, "name": name, "generic": generic, "assetKey": a["key"], "asset": a.get("name"),
                           "address": a.get("address"), "os": a.get("os"), "cloud": a.get("cloud"),
                           "kinds": set(), "ports": set(), "public": False, "versions": set(), "languages": set(),
                           "paths": [], "commands": [], "qids": set(), "lastFound": None, "images": set(),
                           "transports": set(), "urls": [], "probe": [], "rank": 0}
        return r

    def seen(r, when):
        if when and (not r["lastFound"] or when > r["lastFound"]):
            r["lastFound"] = when

    for a in assets:
        mine = []
        # running processes / containers
        for p in a.get("processes") or []:
            if "MCP" not in f"{p.get('group', '')} {p.get('family', '')}":
                continue
            nm = name_from_command(p.get("cmd") or "") or (p.get("name") if p.get("kind") == "container" else None) \
                or p.get("match") or p.get("family")
            r = row(a, nm)
            r["kinds"].add("run")
            ports, public = _ports_of(p)
            r["ports"] |= ports
            r["public"] |= public
            if p.get("cmd") and p["cmd"] not in r["commands"]:
                r["commands"].append(p["cmd"])
            if p.get("image"):
                r["images"].add(p["image"])
            tr = transport_of(p.get("cmd") or "")
            if tr:
                r["transports"].add(tr)
            r["rank"] = max(r["rank"], 3)  # running on the host
            r["qids"].add(p.get("qid"))
            seen(r, p.get("lastFound"))
            mine.append(r)
        # SDK QID: one row per server named in an install path, else one generic "MCP SDK" row
        for d in a.get("detections") or []:
            if d["qid"] != SDK_QID:
                continue
            for ln in _sdk_lines(d.get("results")):
                nm = name_from_path(ln["path"])
                r = row(a, nm or "MCP SDK", generic=not nm)
                r["kinds"].add("sdk")
                if ln["version"]:
                    r["versions"].add(f"{ln['package']} {ln['version']}")
                if ln["language"]:
                    r["languages"].add(ln["language"])
                if ln["path"] and ln["path"] not in r["paths"]:
                    r["paths"].append(ln["path"])
                r["qids"].add(SDK_QID)
                r["rank"] = max(r["rank"], 2)
                seen(r, d.get("lastFound"))
                mine.append(r)
        # SCA components
        for c in components_by_asset.get(a["key"]) or []:
            nm0 = c.get("name") or ""
            if not _is_mcp_name(nm0):
                continue
            nm = (nm0 if nm0.lower() not in SDK_NAMES else None) or name_from_path(c.get("installPath") or "")
            r = row(a, nm or "MCP SDK", generic=not nm)
            r["kinds"].add("comp")
            if c.get("version"):
                r["versions"].add(f"{nm0} {c['version']}")
            if c.get("technology"):
                r["languages"].add(c["technology"])
            if c.get("installPath") and c["installPath"] not in r["paths"]:
                r["paths"].append(c["installPath"])
            r["rank"] = max(r["rank"], 2)
            seen(r, c.get("lastFound"))
            mine.append(r)
        # network-detected endpoints (classified like mcp-to-totalai): attach to the row already listening on
        # that port, or to the server the handshake named, else a row of their own
        for d in a.get("detections") or []:
            if d["qid"] != NET_QID:
                continue
            port = probe_port(d)
            pr = classify_probe(d.get("results") or "", port)
            conf = VERDICT[pr["verdict"]]
            hit = next((r for r in mine if port and port in r["ports"]), None)
            if not hit and pr.get("server"):
                hit = row(a, pr["server"])
            r = hit or row(a, f"MCP endpoint on port {port}" if port else "MCP endpoint", generic=True)
            r["kinds"].add("net")
            r["public"] = True  # the scanner reached it over the network
            if port:
                r["ports"].add(port)
            if pr.get("transport"):
                r["transports"].add(pr["transport"])
            if pr.get("url") and pr["url"] not in r["urls"]:
                r["urls"].append(pr["url"])
            if pr.get("serverVersion"):
                r["versions"].add(f"{pr.get('server') or 'server'} {pr['serverVersion']}")
            r["probe"].append({"port": port, "confidence": conf, "evidence": pr["evidence"]})
            r["rank"] = max(r["rank"], {"Confirmed": 4, "Likely": 2, "Unverified": 1, "Not MCP": 0}[conf])
            r["qids"].add(NET_QID)
            seen(r, d.get("lastFound"))
            mine.append(r)
        # other MCP QIDs (e.g. MCP Inspector) as evidence on this asset's rows
        for d in a.get("detections") or []:
            if d["qid"] in MCP_QIDS and d["qid"] not in (NET_QID, SDK_QID):
                r = row(a, "MCP Inspector" if d["qid"] == 48301 else d.get("title") or f"QID {d['qid']}", generic=True)
                r["kinds"].add("qid")
                r["qids"].add(d["qid"])
                r["rank"] = max(r["rank"], 2)  # Qualys detected an MCP tool / endpoint remotely: Likely
                seen(r, d.get("lastFound"))

    # a generic "MCP SDK" row adds nothing when the same asset already has a named server from the same evidence
    named = {r["assetKey"] for r in rows.values() if not r["generic"]}
    out = []
    for r in rows.values():
        if r["name"] == "MCP SDK" and r["assetKey"] in named and r["kinds"] <= {"sdk", "comp"}:
            continue
        # Confirmed: answered the MCP handshake or is running on the host; Likely: installed, or an MCP-style
        # reply (OAuth challenge, JSON-RPC error, self-described); Unverified: the probe got a non-MCP reply
        conf = {4: "Confirmed", 3: "Confirmed", 2: "Likely", 1: "Unverified"}.get(r["rank"], "Not MCP")
        nl = r["name"].lower()
        kind = ("SDK" if r["name"] == "MCP SDK" or nl in SDK_NAMES or nl.endswith(".core")
                else "Gateway / proxy" if re.search(r"gateway|proxy|supergateway|inspector|bridge|remote", nl)
                else "Client / library" if re.search(r"adapter|instrumentation|client|toolkit|-sdk\b|_sdk\b", nl)
                else "Server")
        out.append(dict(r, type=kind, confidence=conf, transports=sorted(r["transports"]), kinds=sorted(r["kinds"]), ports=sorted(r["ports"]), versions=sorted(r["versions"]),
                        languages=sorted(r["languages"]), qids=sorted(q for q in r["qids"] if q),
                        images=sorted(r["images"]), paths=r["paths"][:10], commands=r["commands"][:10]))
    order = {"Confirmed": 0, "Likely": 1, "Unverified": 2, "Not MCP": 3}
    return sorted(out, key=lambda r: (order[r["confidence"]], r["generic"], r["name"].lower(), str(r["asset"] or "")))
