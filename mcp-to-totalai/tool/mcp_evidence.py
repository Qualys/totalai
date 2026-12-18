"""
mcp_evidence.py - per-host evidence for MCP servers, from Qualys data, used by mcp_detect_to_scan.py.

Sources (all VM host detection API, IG QIDs, one call per host batch):
  processes    45517 Windows / 45551 RPM / 45565 Debian / 45594 macOS running processes
  containers   45367 / 48206 / 370440 Docker container lists (image, command, PORTS host->container, name)
  listening    45472 Windows netstat (LISTENING), 45388 / 45374 Linux listening TCP sockets
  network      82023 Open TCP Services (scanner saw the port open), and the address the scanner used,
               from "Host: <addr>:<port>" in 12230 / 13910 / 48118 / 45266 / 86565 web replies
plus, optionally, CSAM (openPortListData, cloudProvider instance state / public IP) and the
scanner appliance list (VM API /api/2.0/fo/appliance/) to pick a scanner for internal assets.

Confidence per MCP server (host + port):
  confirmed  QID 48288 got an MCP protocol reply (initialize / SSE endpoint) on that port
  likely     an MCP process or MCP container serves that host port AND the port is seen
             listening (agent netstat / CSAM) or open (network scan)
  potential  MCP process/container with a port but no listening/open evidence, a front port
             (container publishes a different port than the MCP process uses), an unknown MCP path,
             or a weaker QID 48288 verdict
Exposure:
  external             public address and a network scan reached the port on that public address
  external-unverified  public address, but no scan has reached this port on it (may be firewalled)
  internal             private address only
"""
import html, ipaddress, json, logging, re, urllib.parse, urllib.request, xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

PROCESS_QIDS = ("45517", "45551", "45565", "45594")
CONTAINER_QIDS = ("45367", "48206", "370440")
LISTEN_QIDS = ("45472", "45388", "45374")
NET_OPEN_QIDS = ("82023",)
HOST_HEADER_QIDS = ("12230", "13910", "48118", "45266", "86565")
SCAN_TIME_QID, ROUTE_QID = "45038", "45006"          # Host Scan Time - Scanner, Traceroute
EVIDENCE_QIDS = ",".join(PROCESS_QIDS + CONTAINER_QIDS + LISTEN_QIDS + NET_OPEN_QIDS + HOST_HEADER_QIDS +
                         (SCAN_TIME_QID, ROUTE_QID))
RANK = {"confirmed": 3, "likely": 2, "potential": 1, "": 0}
MAX_PAGES = 10000                                    # hard stop for scroll paging
warn = lambda msg: logging.getLogger("mcp_detect_to_scan").warning(msg)

# '_' and '-' are separators here ('ecs_mcp_server:app' must match), so no \b next to them
_B, _E = r"(?<![A-Za-z0-9])", r"(?![A-Za-z0-9])"
MCP_CMD = re.compile(_B + r"mcp[-_]server|[-_]mcp" + _E + "|" + _B + r"mcp[-_][\w.-]+|\w*mcp\w*:app\b|"
                     r"@modelcontextprotocol/|@[\w.-]+/mcp" + _E + r"|\bmcpserver\b|\bfastmcp\b|\bsupergateway\b|"
                     r"\bmcp-proxy\b|\bvulnmcp\b", re.I)
# commands that only touch MCP-named things but are not servers. Matched on the executable (first token of the
# command, after the ps columns): 'docker-entrypoint.sh node ...' is NOT 'docker'
NOT_SERVER = re.compile(r"^\s*\"?(\S*[/\\])?(tee|tail|grep|less|cat|docker(-buildx|-proxy)?|containerd-shim\S*|"
                        r"cmd\.exe\"?\s+/c\s+\S+\.cmd|gitlab-runner|gitlab-\w+|journalctl|logger|rsyslogd)"
                        r"(?![\w.-])", re.I)
# 'ps aux' columns in front of the command: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME
PS_PREFIX = re.compile(r"^\S+\s+\d+\s+[\d.]+\s+[\d.]+\s+\d+\s+\d+\s+\S+\s+\S+\s+\S+(?:\s+\S+){0,4}?\s+\d+:\d\d(?::\d\d)?\s+")
# Process lines from 'ps auxwwe' carry the environment after the command (VAR=value ...). The MCP match must look at
# the command only: an env value (a secret ARN, a GitLab feature flag 'mcp_server') is not an MCP server
# (CRM-165108, CRM-164822). Ports may still come from the environment (MCP_PORT=...). (?<!\S) keeps it linear.
ENV_PAIR = re.compile(r"(?<!\S)[A-Za-z_][A-Za-z0-9_]*=\S*")
# a file argument that merely contains 'mcp' (log files, configs) is not an MCP server: 'tee vulnerable-mcp.log'
MCP_FILE_ONLY = re.compile(r"\S*mcp\S*\.(log|txt|out|err|json|ya?ml|toml|md|pid|lock|csv)\b", re.I)
# Secrets in command lines must never reach the CSV or the log (CRM-161223, CRM-161833, VULN-514754).
# Keys are matched only in key shape - a --flag, VAR=, key: or a JSON key - so 'mcp-server-auth' or 'auth_mcp:app'
# are left alone; a value that is itself the next --flag is never taken.
_KEY = (r"(?:api[_-]?key|apikey|token|secret|passw(?:or)?d|pass|pwd|auth(?:orization)?|bearer|credentials?|"
        r"private[_-]?key|access[_-]?key|client[_-]?secret|session[_-]?id)")
_VAL = r"(\"[^\"]*\"|'[^']*'|(?!-)[^\s\"',;}]+)"
_SECRET_RX = (
    (re.compile(r"(\"[\w-]*" + _KEY + r"[\w-]*\"\s*:\s*)\"[^\"]*\"", re.I), r'\1"<redacted>"'),           # JSON
    (re.compile(r"((?<!\S)--?[\w-]*" + _KEY + r"[\w-]*)(=|:\s*|\s+)" + _VAL, re.I), r"\1\2<redacted>"),  # --flag
    (re.compile(r"((?<![\w./-])[A-Za-z_]?\w*" + _KEY + r"\w*)(=)" + _VAL, re.I), r"\1\2<redacted>"),     # VAR=
    (re.compile(r"(://)[^/@\s:]+:[^/@\s]+@"), r"\1<redacted>@"),
    (re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.I), r"\1 <redacted>"),
    (re.compile(r"\b(?:sk|pk|ghp|gho|ghs|xox[abp]|AKIA|ASIA|glpat|eyJ)[A-Za-z0-9._-]{12,}"), "<redacted>"),
)


def redact(text):
    """Command line / evidence with credential-looking values replaced by <redacted>."""
    text = text or ""
    for rx, rep in _SECRET_RX:
        text = rx.sub(rep, text)
    return text


def command_of(line):
    """A ps-style process line -> the command and its arguments (ps columns and trailing VAR=value env removed).
    NOT redacted: ports and names are read from it; redact() before writing it anywhere."""
    return ENV_PAIR.sub("", PS_PREFIX.sub("", line)).strip()


def command_only(line):
    """command_of(), redacted - safe for the CSV and the log."""
    return redact(command_of(line))


def is_mcp_command(cmd):
    """MCP-named command (argv only, env already removed), not a log/tail/grep/runner, not just an mcp-named file."""
    if NOT_SERVER.search(cmd):
        return False
    return bool(MCP_CMD.search(MCP_FILE_ONLY.sub(" ", cmd)))


def process_rows(text):
    """Process-list RESULTS -> [(command, whole row)]. The IG process QIDs are tab-separated tables (Windows 45517:
    Name, CommandLine, ...; Linux 45551/45565: User, PID, ..., COMMAND, RealPath, PackageName, Version, Arguments;
    macOS 45594: ..., COMMAND, InstallPath, ...). The command is CommandLine, or COMMAND + Arguments. Anything else
    (ps auxwwe text) is one process per line."""
    lines = text.splitlines()
    if lines and "\t" in lines[0]:
        hdr = [h.strip().lower() for h in lines[0].split("\t")]
        ix = {n: hdr.index(n) for n in ("commandline", "command", "arguments", "executablepath", "name") if n in hdr}
        if "commandline" in ix or "command" in ix:
            out = []
            for l in lines[1:]:
                f = l.split("\t")
                g = lambda n: f[ix[n]].strip() if n in ix and ix[n] < len(f) and f[ix[n]].strip() not in ("N/A", "") \
                    else ""
                cmd = g("commandline") or " ".join(x for x in (g("command"), g("arguments")) if x) or \
                    g("executablepath") or g("name")
                if cmd:
                    out.append((ENV_PAIR.sub("", cmd).strip(), l))
            return out
    return [(command_of(l), l) for l in lines if l.strip()]


# Listen port in a command line, best first: --port, then an MCP-named variable (MCP_PORT=, FASTMCP_PORT=),
# then PORT= / SERVER_PORT= / HTTP_PORT= ... - but never another service's port (DB_PORT=5432, REDIS_PORT=6379)
_V = r"(?:\$\{\w+:-)?(\d{2,5})\b"
_OTHER = (r"DB|DATABASE|PG|POSTGRES|POSTGRESQL|MYSQL|MARIADB|MSSQL|ORACLE|REDIS|MONGO|MONGODB|CASSANDRA|SMTP|MAIL|"
          r"IMAP|POP3?|LDAP|AMQP|RABBITMQ|KAFKA|ZOOKEEPER|NATS|ES|ELASTIC|ELASTICSEARCH|OPENSEARCH|MEMCACHED?|"
          r"METRICS|PROMETHEUS|STATSD|DEBUG|DEBUGGER|INSPECTOR|ADMIN|MANAGEMENT|HEALTH|GRPC|SSH|FTP|PROXY|DNS")
PORT_FLAG = re.compile(r"--port[ =]" + _V)
PORT_MCP = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9_]*MCP[A-Za-z0-9]*_PORT=" + _V, re.I)
PORT_RX = re.compile(r"(?:(?<![A-Za-z0-9_])(?!(?:" + _OTHER + r")_PORT=)(?:[A-Za-z][A-Za-z0-9]*_)?PORT=|"
                     r"--baseUrl[ =]\S*?:)" + _V, re.I)


def port_in(cmd):
    """MCP listen port in a command line: --port, then MCP_PORT= / FASTMCP_PORT=, then PORT= / SERVER_PORT= /
    --baseUrl (DB_PORT= and other services' ports never count). '' if none."""
    m = PORT_FLAG.search(cmd) or PORT_MCP.search(cmd) or PORT_RX.search(cmd)
    return m.group(1) if m else ""


def _txt(d):
    return html.unescape(html.unescape(d.findtext("RESULTS") or ""))


def mcp_name(cmd):
    for rx in (r"@modelcontextprotocol/(server-[\w.-]+)", r"\b(mcp-server-[\w.-]+)", r"\b([\w.-]+-mcp)\b",
               r"\b(\w+_mcp):app", r"\b(mcpserver):app", r"supergateway\S*\s+--stdio\s+['\"^]*([\w@/.-]+)"):
        m = re.search(rx, cmd, re.I)
        if m and m.group(1).lower() not in ("npx", "node", "uvx", "python", "python3"):
            return m.group(1)
    return ""


def transport_of(cmd):
    """-> (transport, path, path_known)"""
    tr = (re.search(r"--outputTransport[ =]['\"]?(\w+)", cmd) or [None, ""])[1].lower()
    if tr.startswith("streamable"):
        return "streamable-http", "/mcp", True
    if re.search(r"supergateway", cmd, re.I):
        return "sse", "/sse", True
    if re.search(r"--transport[ =](sse)\b", cmd, re.I):
        return "sse", "/sse", True
    return "unknown", "/mcp", False


# ---------------------------------------------------------------- parsers
def parse_processes(text):
    """Running-process RESULTS -> {port: dict(server, cmd, transport, path, path_known)} (listeners only)."""
    out = {}
    for cmd, full in process_rows(re.sub(r"\^+", "", text)):
        if not is_mcp_command(cmd):                             # argv only: env values never match
            continue
        port = port_in(cmd) or port_in(full)                    # --port first, then MCP_PORT= etc. in the env
        if not port:
            continue                                            # stdio / no listener -> not scannable
        bind = (re.search(r"--host[ =]([^\s'\"]+)", cmd) or [None, ""])[1]
        if bind in ("127.0.0.1", "localhost", "::1"):
            continue
        transport, path, known = transport_of(cmd)
        safe = redact(cmd)[:300]                                # what reaches the CSV / log
        e = out.setdefault(port, dict(server="", cmd=safe, transport=transport, path=path, path_known=known))
        e["server"] = e["server"] or mcp_name(cmd)
        if known and not e["path_known"]:
            e.update(cmd=safe, transport=transport, path=path, path_known=True)
    return out


def _ports(spec):
    """'0.0.0.0:3000-3001->3000-3001/tcp, [::]:8000->8000/tcp, 3334/tcp' -> (published[(host,cont)], unpublished[cont])"""
    pub, unpub = set(), set()
    for part in re.split(r",\s*", spec or ""):
        m = re.search(r":(\d+)(?:-(\d+))?->(\d+)(?:-(\d+))?/tcp", part)
        if m:
            h1, h2 = int(m.group(1)), int(m.group(2) or m.group(1))
            c1 = int(m.group(3))
            for i in range(h2 - h1 + 1):
                pub.add((str(h1 + i), str(c1 + i)))
            continue
        m = re.match(r"\s*(\d+)(?:-(\d+))?/tcp", part)
        if m:
            for p in range(int(m.group(1)), int(m.group(2) or m.group(1)) + 1):
                unpub.add(str(p))
    return sorted(pub), sorted(unpub - {c for _, c in pub})


def parse_containers(text):
    """45367 / 48206 ('_-_' separated) or 370440 (docker ps table) -> [dict(name, image, command, status, pub, unpub)]"""
    out = []
    lines = [l for l in text.splitlines() if l.strip()]
    if lines and "_-_" in lines[0]:
        hdr = [h.strip().upper() for h in lines[0].split("_-_")]
        ix = lambda n: hdr.index(n) if n in hdr else None
        for l in lines[1:]:
            f = l.split("_-_")
            g = lambda n: f[ix(n)].strip() if ix(n) is not None and ix(n) < len(f) else ""
            pub, unpub = _ports(g("PORTS"))
            out.append(dict(name=g("NAMES"), image=g("IMAGE"), command=g("COMMAND").strip('"'),
                            status=g("STATUS"), pub=pub, unpub=unpub))
    elif lines and lines[0].startswith("CONTAINER ID"):
        cols = [m.start() for m in re.finditer(r"\S+(?: \S+)*", lines[0])]
        names = re.findall(r"\S+(?: \S+)*", lines[0])
        for l in lines[1:]:
            f = {n: l[s:(cols[i + 1] if i + 1 < len(cols) else None)].strip() for i, (n, s) in enumerate(zip(names, cols))}
            pub, unpub = _ports(f.get("PORTS"))
            out.append(dict(name=f.get("NAMES", ""), image=f.get("IMAGE", ""),
                            command=f.get("COMMAND", "").strip('"'), status=f.get("STATUS", ""),
                            pub=pub, unpub=unpub))
    return out


def parse_listening(text):
    """netstat / ss output -> {tcp ports listening on a non-loopback address}"""
    ports = set()
    for l in text.splitlines():
        if not re.search(r"\bLISTEN(ING)?\b", l):
            continue
        m = re.search(r"(?:^|\s)(\[?[\d.:a-fA-F*]*\]?):(\d+)\s", l)
        if m and not re.match(r"\[?(127\.|::1\]?$|localhost)", m.group(1)):
            ports.add(m.group(2))
    return ports


def parse_open_tcp(text):
    return {m.group(1) for m in re.finditer(r"^(\d+)\t", text, re.M)}


def parse_reached(text):
    """'Host: ec2-1-2-3-4...:3001' -> {(addr, port)} the network scanner actually reached"""
    return {(m.group(1).lower(), m.group(2)) for m in re.finditer(r"Host:\s*([\w.-]+):(\d+)", text)}


def parse_scan_time(text):
    """QID 45038 -> dict(start, end, seconds) as ISO strings ('Start time: Wed, Dec 02 2026, 00:03:26 GMT')."""
    from datetime import datetime
    out = {}
    for k in ("Start", "End"):
        m = re.search(rf"{k} time:\s*\w+,\s*(\w+ \d+ \d+, [\d:]+)\s*GMT", text)
        if m:
            try:
                out[k.lower()] = datetime.strptime(m.group(1), "%b %d %Y, %H:%M:%S").strftime("%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                pass
    m = re.search(r"Scan duration:\s*(\d+)", text)
    out["seconds"] = m.group(1) if m else ""
    return out


def parse_route(text):
    """QID 45006 traceroute -> [hop IPs] (unknown hops dropped)."""
    return [m.group(1) for m in re.finditer(r"^\s*\d+\t(\d+\.\d+\.\d+\.\d+)\t", text, re.M)]


def scan_covers(target, addrs):
    """VM scan TARGET string ('1.2.3.4,10.0.0.1-10.0.0.9,10.1.0.0/16,host.dns') covers one of addrs?"""
    names = {a.lower() for a in addrs if a and not re.match(r"^\d+\.\d+\.\d+\.\d+$", a)}
    ips = []
    for a in addrs:
        try:
            ips.append(ipaddress.ip_address(a))
        except (ValueError, TypeError):
            pass
    for t in (target or "").split(","):
        t = t.strip()
        if not t:
            continue
        if t.lower() in names:
            return t
        try:
            if "-" in t:
                lo, hi = (ipaddress.ip_address(x.strip()) for x in t.split("-", 1))
                hit = next((i for i in ips if lo <= i <= hi), None)
            elif "/" in t:
                net = ipaddress.ip_network(t, strict=False)
                hit = next((i for i in ips if i in net), None)
            else:
                hit = next((i for i in ips if i == ipaddress.ip_address(t)), None)
            if hit:
                return str(hit)
        except ValueError:
            continue
    return None


def parse_scanner_appliance(text):
    """'RDLAB_USA_Scanner-PC-1 (Scanner 15.5.7-1, ...)' / '139.87.112.108 (Scanner ...)' -> [names or IPs]"""
    return [m.group(1).strip() for m in re.finditer(r"([^,()]+?)\s*\(Scanner [^)]*\)", text or "")] or \
        ([text.strip()] if text else [])


def collect(pages):
    """Evidence XML pages -> {host_id: evidence}"""
    ev = {}
    for body in pages:
        for h in ET.fromstring(body).iter("HOST"):
            hid = (h.findtext("ID") or "").strip()
            e = ev.setdefault(hid, dict(processes={}, containers=[], listening=set(), net_open=set(),
                                        reached=set(), last={}, has_listen_data=False, scanner_scan={},
                                        route=[]))
            for d in h.iter("DETECTION"):
                q, t, last = d.findtext("QID"), _txt(d), (d.findtext("LAST_FOUND_DATETIME") or "").strip()
                if q in PROCESS_QIDS:
                    for port, p in parse_processes(t).items():
                        p.update(qid=q, last=last)
                        old = e["processes"].get(port)
                        if not old or (p["path_known"] and not old["path_known"]) or last > old["last"]:
                            e["processes"][port] = dict(old or {}, **{k: v for k, v in p.items() if v or k not in (old or {})})
                elif q in CONTAINER_QIDS:
                    if not e["containers"] or q != "370440":            # prefer the '_-_' formats
                        for c in parse_containers(t):
                            if not any(x["name"] == c["name"] for x in e["containers"]):
                                e["containers"].append(dict(c, qid=q, last=last))
                elif q in LISTEN_QIDS:
                    e["listening"] |= parse_listening(t)
                    e["has_listen_data"] = True
                elif q in NET_OPEN_QIDS:
                    e["net_open"] |= parse_open_tcp(t)
                elif q in HOST_HEADER_QIDS:
                    e["reached"] |= parse_reached(t)
                elif q == SCAN_TIME_QID:
                    e["scanner_scan"] = dict(parse_scan_time(t), last=last)
                elif q == ROUTE_QID:
                    e["route"] = parse_route(t)
                e["last"][q] = max(e["last"].get(q, ""), last)
    return ev


# ---------------------------------------------------------------- candidates
def is_mcp_container(c):
    if NOT_SERVER.search(c["command"]) or re.search(r"gitlab", c["image"], re.I):
        return False
    return bool(MCP_CMD.search(f"{c['image']} {MCP_FILE_ONLY.sub(' ', c['command'])}") or
                re.search(r"mcp", c["name"] + c["image"], re.I))


def host_candidates(ev, csam_ports=frozenset()):
    """One host's evidence -> {host_port: candidate} from containers and processes."""
    out, notes = {}, []
    up = lambda port: port in ev["listening"] or port in ev["net_open"] or port in csam_ports
    for c in ev["containers"]:
        if not is_mcp_container(c) or not c["status"].lower().startswith("up"):
            continue
        transport, path, known = transport_of(c["command"])
        inner = port_in(c["command"])
        if not c["pub"]:
            notes.append(f"container {c['name']} serves {','.join(c['unpub']) or '?'} only inside Docker "
                         f"(not published on the host)")
            continue
        for hp, cp in c["pub"]:
            front = bool(inner) and cp != inner
            conf = "potential" if (front or not known) else ("likely" if up(hp) else "potential")
            why = []
            if front:
                why.append(f"MCP listens on {inner} inside the container; host {hp} -> container {cp} is a front "
                           f"(e.g. nginx) - path may differ")
            if not known:
                why.append("MCP path not in the command - /mcp assumed")
            out[hp] = dict(port=hp, path=path, transport=transport, server=c["name"] or mcp_name(c["command"]),
                           image=c["image"], cport=cp, front=front,
                           source=f"container QID {c['qid']}", confidence=conf, last_found=c["last"],
                           evidence=f"container {c['name']} ({c['image']}) {hp}->{cp}: {redact(c['command'])[:200]}",
                           note="; ".join(why))
    covered = {cp for c in ev["containers"] if is_mcp_container(c) for _, cp in c["pub"]} | \
              {u for c in ev["containers"] if is_mcp_container(c) for u in c["unpub"]}
    in_container = lambda port, cmd: any(
        is_mcp_container(c) and (re.search(rf"\b{port}\b", c["command"]) or
                                 (mcp_name(cmd) and mcp_name(cmd) in c["command"]))
        for c in ev["containers"])
    for port, p in ev["processes"].items():
        if port in out or port in covered or in_container(port, p["cmd"]):
            continue                                   # served from a container: the container row is the truth
        if ev["has_listen_data"] and port not in ev["listening"] and port not in csam_ports \
                and port not in ev["net_open"]:
            conf, note = "potential", "agent does not see this port listening on the host"
        else:
            conf, note = ("likely" if up(port) else "potential"), ""
        if not p["path_known"]:
            conf, note = "potential", (note + "; " if note else "") + "MCP path not in the command - /mcp assumed"
        out[port] = dict(port=port, path=p["path"], transport=p["transport"], server=p["server"],
                         source=f"process QID {p['qid']}", confidence=conf, last_found=p["last"],
                         evidence=p["cmd"], note=note)
    return out, notes


def is_public_ip(addr):
    """Globally routable IP (not private, loopback, link-local, CGNAT, reserved). Host names -> False."""
    try:
        ip = ipaddress.ip_address((addr or "").strip())
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def exposure(host, port, reached):
    pub = {x.lower() for x in (host.get("public_dns"), host.get("public_ip")) if x}
    if not pub and is_public_ip(host.get("ip")):      # no cloud metadata, but the host's own address is public
        pub = {x.lower() for x in (host.get("ip"), host.get("dns")) if x}
    if not pub:
        return "internal"
    return "external" if any((a, port) in reached for a in pub) else "external-unverified"


# ---------------------------------------------------------------- CSAM
def csam_assets(gw, tok, asset_ids, search, state_fn=None):
    """asset id -> dict(open_ports, port_seen{port: lastUpdated}, instance_state, public_ip, public_dns, + dates).
    search = csam_fetch.search, state_fn = csam_fetch.asset_state (instance state + last-updated dates)."""
    out = {}
    ids = sorted({a for a in asset_ids if a}, key=int)
    for k in range(0, len(ids), 50):
        for a in search(gw, tok, [{"field": "asset.id", "operator": "IN", "value": ",".join(ids[k:k + 50])}],
                        page_size=50, what="CSAM ports/state"):
            ops = [p for p in ((a.get("openPortListData") or {}).get("openPort") or [])
                   if str(p.get("protocol")).upper() == "TCP"]
            state, pip, pdns, cloud = "", "", "", ""
            cp = a.get("cloudProvider") or {}
            for pname, prov in (cp.items() if isinstance(cp, dict) else []):
                for svc in (prov or {}).values() if isinstance(prov, dict) else []:
                    if isinstance(svc, dict):
                        st_ = str(svc.get("instanceState") or svc.get("state") or svc.get("powerState") or "")
                        if st_ and not state:
                            state, cloud = st_, str(pname).upper()
                        pip = pip or svc.get("publicIpAddress") or ""
                        pdns = pdns or svc.get("publicDNS") or ""
            st = state_fn(a) if state_fn else {}
            out[str(a.get("assetId"))] = dict(
                open_ports={str(p.get("port")) for p in ops},
                port_seen={str(p.get("port")): p.get("lastUpdated") or "" for p in ops},
                instance_state=(state or st.get("instance_state") or "").upper(), public_ip=pip, public_dns=pdns,
                cloud_provider=cloud or st.get("provider", ""),
                agent_last_checked_in=st.get("agent_last_checked_in", ""),
                agent_last_activity=st.get("agent_last_activity", ""),
                inventory_last_updated=st.get("inventory_last_updated", ""),
                last_vm_scan=st.get("last_vm_scan", ""), asset_last_modified=st.get("last_modified", ""))
    return out


# ---------------------------------------------------------------- scanner appliances
def appliances(api, auth, opener):
    """VM API appliance list -> [dict(id, name, online, nets[ip_network], ip, account, provider)]"""
    req = urllib.request.Request(api.rstrip("/") + "/api/2.0/fo/appliance/?action=list&output_mode=full"
                                 "&include_cloud_info=1", headers={"Authorization": f"Basic {auth}",
                                                                   "X-Requested-With": "mcp_detect_to_scan"})
    root = ET.fromstring(opener(req, 300, "scanner appliance list"))
    out = []
    for a in root.iter("APPLIANCE"):
        nets, ips = [], []
        for i in a.iter("INTERFACE_SETTINGS"):
            ip, mask = i.findtext("IP_ADDRESS"), i.findtext("NETMASK")
            if ip:
                ips.append(ip)
                try:
                    nets.append(ipaddress.ip_network(f"{ip}/{mask or '255.255.255.0'}", strict=False))
                except ValueError:
                    pass
        ci = {c.tag: (c.text or "").strip() for c in a.iter() if c.tag in ("ACCOUNT_ID", "PLATFORM_PROVIDER")}
        out.append(dict(id=a.findtext("ID"), name=a.findtext("NAME"), online=(a.findtext("STATUS") or "") == "Online",
                        nets=nets, ip=ips[0] if ips else "", account=ci.get("ACCOUNT_ID", ""),
                        provider=ci.get("PLATFORM_PROVIDER", "")))
    return out


def pick_appliance(host, apps):
    """Internal asset -> (appliance, how) - online only: same subnet, then same cloud account, then same /16."""
    try:
        ip = ipaddress.ip_address(host.get("ip") or "")
    except ValueError:
        ip = None
    online = sorted((a for a in apps if a["online"]), key=lambda a: not a.get("id"))   # TotalAI-launchable first
    if ip:
        for a in online:
            if any(ip in n for n in a["nets"]):
                return a, "same subnet"
    if host.get("account"):
        for a in online:
            if a["account"] and a["account"] == host["account"]:
                return a, "same cloud account (check VPC routing)"
    if ip and not host.get("account"):
        for a in online:
            try:
                if ip in ipaddress.ip_network(f"{a['ip']}/16", strict=False):
                    return a, "same /16 network (check routing)"
            except ValueError:
                pass
    return None, ("no online scanner appliance in this subnet/account - deploy one, or set scanner_appliance_id "
                  "in the plan CSV")


# ================================================================ which scanner scanned the host
SCAN_LIST_RETENTION_DAYS = 90      # VM scan list returns ~3 months; older scans cannot be looked up


def scanner_history(api, auth, opener, hosts, apps, before=timedelta(days=3), after=timedelta(minutes=30),
                    max_fetch=3, max_total_fetch=40, workers=4):
    """hosts {host_id: dict(start=ISO (QID 45038), addrs=[ip, public_ip, dns, ...])}
    -> {host_id: dict(scanner_used, scanner_used_type, scanner_used_id, scanner_used_online, scan_ref, scan_title,
                      scan_launched, last_scanner_scan, scanner_note)}

    QID 45038 gives the time the scanner reached the host. VM scans launched in [start-3d, start+30m] whose TARGET
    covers one of the host addresses are fetched (brief, ips=<host>); the first one that returns rows for the host
    is the scan, and its header names the scanner appliance ('name (Scanner x)' = internal, 'IP (Scanner x)' =
    Qualys external scanner)."""
    H = {"Authorization": f"Basic {auth}", "X-Requested-With": "mcp_detect_to_scan"}
    get = lambda params, t, what: opener(urllib.request.Request(
        api.rstrip("/") + "/api/2.0/fo/scan/?" + urllib.parse.urlencode(params), headers=H), t, what)
    iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
    parse = lambda s: datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    by_name = {(a.get("name") or "").lower(): a for a in apps}
    now = datetime.now(timezone.utc)
    out, want = {}, {}
    for hid, h in hosts.items():
        if not h.get("start"):
            out[hid] = dict(scanner_note="no QID 45038 - host not scanned by a scanner appliance (agent-only?)")
            continue
        st = parse(h["start"])
        if st < now - timedelta(days=SCAN_LIST_RETENTION_DAYS):
            out[hid] = dict(last_scanner_scan=h["start"],
                            scanner_note=f"last scanner scan {h['start'][:10]} is older than the scan-list "
                                         f"retention (~{SCAN_LIST_RETENTION_DAYS} days) - scanner unknown")
            continue
        want[hid] = st
    if not want:
        return out
    lo, hi = min(want.values()) - before, max(want.values()) + after
    try:
        root = ET.fromstring(get({"action": "list", "launched_after_datetime": iso(lo),
                                  "launched_before_datetime": iso(min(hi, now)), "show_status": "1"}, 600,
                                 "VM scan list"))
    except (SystemExit, ET.ParseError) as e:
        for hid in want:
            out[hid] = dict(last_scanner_scan=hosts[hid]["start"], scanner_note=f"VM scan list failed: {e}")
        return out
    scans = [dict(ref=s.findtext("REF"), title=s.findtext("TITLE") or "", target=s.findtext("TARGET") or "",
                  launched=s.findtext("LAUNCH_DATETIME") or "", state=s.findtext("STATUS/STATE") or "")
             for s in root.iter("SCAN")]
    # candidate scans per host, closest launch time first
    cands = {}
    for hid, st in want.items():
        h, cs = hosts[hid], []
        for s in scans:
            try:
                ld = parse(s["launched"])
            except ValueError:
                continue
            if st - before <= ld <= st + after and scan_covers(s["target"], h["addrs"]):
                cs.append((abs((st - ld).total_seconds()), s))
        cands[hid] = [s for _, s in sorted(cs, key=lambda x: x[0])][:max_fetch]

    def ips_of(hid):
        return [a for a in hosts[hid]["addrs"] if a and re.match(r"^\d+\.\d+\.\d+\.\d+$", a)]

    def fetch(ref, ips):
        """one brief fetch of a scan for several hosts -> (scanner header, {ip with result rows})"""
        try:
            d = json.loads(get({"action": "fetch", "scan_ref": ref, "mode": "brief", "ips": ",".join(sorted(ips)),
                                "output_format": "json_extended"}, 900, "VM scan fetch"))
        except (ValueError, SystemExit):
            return {}, set()
        hdr = d[1] if len(d) > 1 and isinstance(d[1], dict) else {}
        return hdr, {x.get("ip") for x in d if isinstance(x, dict) and x.get("ip")}

    from concurrent.futures import ThreadPoolExecutor
    res = {hid: dict(last_scanner_scan=hosts[hid]["start"]) for hid in want}
    open_ = {hid for hid in want if cands[hid]}
    budget = max_total_fetch
    for rnd in range(max_fetch):                     # round k: every unresolved host tries its k-th closest scan
        groups = {}
        for hid in open_:
            if rnd < len(cands[hid]):
                s = cands[hid][rnd]
                groups.setdefault(s["ref"], (s, set()))[1].update(ips_of(hid))
        if not groups:
            break
        refs = list(groups)[:max(budget, 0)]
        budget -= len(refs)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            got = dict(zip(refs, ex.map(lambda r: fetch(r, groups[r][1]), refs)))
        for hid in list(open_):
            if rnd >= len(cands[hid]) or cands[hid][rnd]["ref"] not in got:
                continue
            s = cands[hid][rnd]
            hdr, seen = got[s["ref"]]
            if not (seen & set(ips_of(hid))):
                continue
            names = parse_scanner_appliance(hdr.get("scanner_appliance") or "")
            kinds, ids, online = [], [], []
            for n in names:
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", n) and n.lower() not in by_name:
                    kinds.append("EXTERNAL")
                else:
                    app = by_name.get(n.lower(), {})
                    kinds.append("INTERNAL")
                    ids.append(app.get("id", ""))
                    online.append("yes" if app.get("online") else ("no" if app else "unknown"))
            res[hid].update(scanner_used=" | ".join(names), scanner_used_type=" | ".join(dict.fromkeys(kinds)),
                            scanner_used_id=" | ".join(i for i in ids if i),
                            scanner_used_online=" | ".join(online), scan_ref=s["ref"], scan_title=s["title"],
                            scan_launched=s["launched"])
            open_.discard(hid)
        if budget <= 0:
            break
    for hid in want:
        if not res[hid].get("scan_ref"):
            res[hid]["scanner_note"] = (
                f"no VM scan in the scan list covers this host around {hosts[hid]['start']}" if not cands[hid] else
                f"stopped after {max_total_fetch} scan fetches - scanner unknown" if budget <= 0 and hid in open_ else
                f"host not in the results of {len(cands[hid])} candidate scan(s)")
        out[hid] = res[hid]
    return out


def tas_appliances(gw, tok, call):
    """TotalAI / TotalAppSec scanner appliances - the IDs TotalAI scan/launch expects in selectedScannerAppliance
    (the VM API /api/2.0/fo/appliance/ IDs are different and are rejected with 404).
    POST {gateway}/tas/rest/appliance/1.0/search {"filter": {}} -> [dict(tas_id, name, connected, lan_ip, version)]"""
    out, scroll, seen = [], None, set()
    for _ in range(MAX_PAGES):
        body = {"filter": {}, "size": 1000,
                "fields": "id,name,type,connectivityStatus,version,lanIpAddress,lastConnectedDate,tags"}
        if scroll:
            body["scrollInfo"] = scroll
        d = call(gw, tok, "POST", "/tas/rest/appliance/1.0/search", body)
        for a in d.get("content") or []:
            out.append(dict(tas_id=str(a.get("id") or ""), name=a.get("name") or "",
                            connected=(a.get("connectivityStatus") or "") == "CONNECTED",
                            lan_ip=a.get("lanIpAddress") or "", version=a.get("version") or "",
                            tags=[dict(id=str(t.get("id")), name=t.get("name") or "") for t in a.get("tags") or []
                                  if t.get("id")]))
        scroll = d.get("scrollInfo")
        if not scroll or not d.get("content") or not _scroll_new(scroll, d["content"], seen, "TotalAI appliance list"):
            return out
    warn(f"TotalAI appliance list: stopped after {MAX_PAGES} pages")
    return out


def _scroll_new(scroll, items, seen, what):
    """False (and a warning) when the API repeats a scroll token with the same page - paging would loop."""
    k = json.dumps([scroll, [str(x.get("id")) for x in items if isinstance(x, dict)]], sort_keys=True, default=str)
    if k in seen:
        warn(f"{what}: the API repeated its scroll token - stopped paging (results may be incomplete)")
        return False
    seen.add(k)
    return True


def merge_appliances(vm_apps, tas_apps):
    """VM appliance list (subnet/cloud-account data) + TotalAI appliance list (the launchable ID), joined by name.
    'id' becomes the TotalAI ID ('' if TotalAI does not know the appliance); 'vm_id' keeps the VM API ID."""
    by_name = {t["name"].lower(): t for t in tas_apps}
    out, seen = [], set()
    for a in vm_apps:
        t = by_name.get((a.get("name") or "").lower())
        a = dict(a, vm_id=a.get("id", ""), id=t["tas_id"] if t else "", tags=(t or {}).get("tags", []),
                 lan_ip=(t or {}).get("lan_ip", ""),
                 online=t["connected"] if t and t["connected"] is not None else a.get("online", False))
        out.append(a)
        if t:
            seen.add(t["name"].lower())
    for t in tas_apps:                                   # in TotalAI but not in the VM list
        if t["name"].lower() in seen:
            continue
        nets = []
        try:
            nets = [ipaddress.ip_network(f"{t['lan_ip']}/24", strict=False)] if t["lan_ip"] else []
        except ValueError:
            pass
        out.append(dict(id=t["tas_id"], vm_id="", name=t["name"], online=bool(t["connected"]), nets=nets,
                        ip=t["lan_ip"], lan_ip=t["lan_ip"], account="", provider="", tags=t.get("tags", [])))
    return out


def totalai_scanner_ids(gw, tok, call):
    """Fallback when the /tas appliance list is not available: appliances TotalAI already knows, taken from
    MCP / model assets whose default scanner was set in the TotalAI UI -> [dict(tas_id, name, connected=None)]"""
    out, seen, scroll, pages = [], set(), None, set()
    for _ in range(MAX_PAGES):
        body = {"filter": {"assetQql": "asset.type: MCP"}, "size": 200, "fields": "id,defaultScanner"}
        if scroll:
            body["scrollInfo"] = scroll
        d = call(gw, tok, "POST", "/tai/api/1.1/asset/search", body)
        for a in d.get("content") or []:
            sc = a.get("defaultScanner") or {}
            if sc.get("id") and sc.get("name") and sc["name"].lower() not in seen:
                seen.add(sc["name"].lower())
                out.append(dict(tas_id=str(sc["id"]), name=sc["name"], connected=None, lan_ip="", version="",
                                tags=[]))
        scroll = d.get("scrollInfo")
        if not scroll or not d.get("content") or not _scroll_new(scroll, d["content"], pages, "TotalAI asset scanners"):
            return out
    warn(f"TotalAI asset scanners: stopped after {MAX_PAGES} pages")
    return out


def resolve_scanner(p, known):
    """Resolve one INTERNAL plan row against the TotalAI appliance list `known` ([tas_appliances rows]).
    The row may name a tag pool (scanner_tags: tag names or IDs, ',' or ';' separated) or one appliance
    (scanner_appliance_id = TotalAI ID or name, or scanner_appliance_name). Updates p in place.
    -> None if launchable, else the reason the row cannot be launched."""
    by_id = {t["tas_id"]: t for t in known}
    by_name = {t["name"].lower(): t for t in known}
    tag_ix = {}
    for t in known:
        for g in t.get("tags") or []:
            tag_ix.setdefault(g["id"], dict(name=g["name"], apps=[]))["apps"].append(t)
    tag_by_name = {v["name"].lower(): k for k, v in tag_ix.items()}

    raw = [x.strip() for x in re.split(r"[,;]", str(p.get("scanner_tags") or "")) if x.strip()]
    if raw:
        ids, bad = [], []
        for x in raw:
            tid = x if x in tag_ix else tag_by_name.get(x.lower())
            (ids.append(tid) if tid else bad.append(x))
        if bad:
            return f"scanner tag(s) {', '.join(bad)} not found on any TotalAI scanner appliance"
        apps = {a["tas_id"]: a for i in ids for a in tag_ix[i]["apps"]}
        up = [a["name"] for a in apps.values() if a.get("connected")]
        p.update(scanner_tag_ids=",".join(dict.fromkeys(ids)),
                 scanner_tags=", ".join(dict.fromkeys(tag_ix[i]["name"] for i in ids)),
                 scanner_appliance_id="", scanner_appliance_name="",
                 scanner_match=f"tag pool: {len(apps)} appliance(s) with the tag, {len(up)} connected"
                               + (f" ({', '.join(up[:3])})" if up else ""))
        if not up:
            p["warning"] = ((p.get("warning") or "") + "; no connected appliance has this tag - the scan will "
                            "wait").strip("; ")
        return None

    aid = str(p.get("scanner_appliance_id") or "").strip()
    name = str(p.get("scanner_appliance_name") or "").strip()
    t_id = by_id.get(aid) or (by_name.get(aid.lower()) if aid else None)
    t_nm = by_name.get(name.lower()) if name else None
    if aid and not t_id:
        return (f"scanner_appliance_id {aid} is not a TotalAI appliance ID or name (VM appliance IDs do not work) "
                "- see the appliances CSV")
    if t_id and t_nm and t_id is not t_nm:
        return (f"scanner_appliance_id {aid} ({t_id['name']}) and scanner_appliance_name {name} disagree - "
                "clear one of them")
    t = t_id or t_nm
    if not t:
        return (f"scanner appliance {name} not in the TotalAI appliance list" if name else
                "no scanner appliance or scanner tag for this internal MCP server - set scanner_appliance_name, "
                "scanner_appliance_id or scanner_tags")
    p.update(scanner_appliance_id=t["tas_id"], scanner_appliance_name=t["name"], scanner_tag_ids="")
    if t.get("connected") is False:
        p["warning"] = ((p.get("warning") or "") + f"; appliance {t['name']} is disconnected - the scan will "
                        "wait for it").strip("; ")
    return None
