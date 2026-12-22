"""
mcp_evidence.py - per-host evidence for MCP servers, from Qualys data, used by mcp_detect_to_scan.py.

Sources (all VM host detection API, IG QIDs, one call per host batch):
  processes    45517 Windows / 45551 RPM / 45565 Debian / 45594 macOS running processes
  containers   45367 / 48206 / 370440 Docker container lists (image, command, PORTS host->container, name)
  listening    45472 Windows netstat (LISTENING), 45388 / 45374 Linux listening TCP sockets
  network      82023 Open TCP Services (scanner saw the port open), and the address the scanner used,
               from "Host: <addr>:<port>" in 12230 / 13910 / 48118 / 45266 / 86565 web replies
  agent 48288  QID 48288 without a port: the 'ps auxwwe' lines of the processes the agent flagged as MCP servers,
               read like the process lists (the environment part is cut off and never kept)
  supporting   45460 systemd units / 90065 Windows services, 48207 / 123782 Docker images, 993308 installed
               software: evidence only (column 'supporting'); the one exception is a running MCP-named service
               whose name holds a port seen listening (a potential candidate)
plus, optionally, CSAM (openPortListData, cloudProvider instance state / public IP) and the
scanner appliance list (VM API /api/3.0/fo/appliance/) to pick a scanner for internal assets.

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
import csv, html, ipaddress, json, logging, re, urllib.parse, urllib.request, xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

PROCESS_QIDS = ("45517", "45551", "45565", "45594")
CONTAINER_QIDS = ("45367", "48206", "370440")
LISTEN_QIDS = ("45472", "45388", "45374")
NET_OPEN_QIDS = ("82023",)
HOST_HEADER_QIDS = ("12230", "13910", "48118", "45266", "86565")
SCAN_TIME_QID, ROUTE_QID = "45038", "45006"          # Host Scan Time - Scanner, Traceroute
MCP_QID = "48288"                                    # without a port: the agent's 'ps auxwwe' lines of MCP processes
SERVICE_QIDS = ("45460", "90065")                    # systemd units (Linux), Windows services
IMAGE_QIDS = ("48207", "123782")                     # Docker images on the host, running or not
SOFTWARE_QIDS = ("993308",)                          # installed software found by software composition analysis
SUPPORT_QIDS = SERVICE_QIDS + IMAGE_QIDS + SOFTWARE_QIDS
# read for the hosts step 1 selected (never used to select hosts: that is the AI QID list, ai_ig_qids.json)
EVIDENCE_QIDS = ",".join(PROCESS_QIDS + CONTAINER_QIDS + LISTEN_QIDS + NET_OPEN_QIDS + HOST_HEADER_QIDS +
                         (SCAN_TIME_QID, ROUTE_QID))
# supporting evidence is read in a second call, only for the hosts that need it: all of SUPPORT_QIDS for hosts with
# an MCP candidate, the service lists only (for the service rule) for the other hosts with listening ports
MAX_CMD = 4096                                       # command lines are cut to this length before any pattern runs
MAX_LINE = 16384                                     # a whole process line (with its environment): linear patterns only
RANK = {"confirmed": 3, "likely": 2, "potential": 1, "": 0}
MAX_PAGES = 10000                                    # hard stop for scroll paging
warn = lambda msg: logging.getLogger("mcp_detect_to_scan").warning(msg)

# '_' and '-' are separators here ('ecs_mcp_server:app' must match), so no \b next to them
_B, _E = r"(?<![A-Za-z0-9])", r"(?![A-Za-z0-9])"
MCP_CMD = re.compile(_B + r"mcp[-_]server|[-_]mcp" + _E + "|" + _B + r"mcp[-_][\w.-]+|"
                     r"@modelcontextprotocol/|@[\w.-]+/mcp" + _E + r"|\bmcpserver\b|\bfastmcp\b|\bsupergateway\b|"
                     r"\bmcp-proxy\b|\bvulnmcp\b", re.I)
_APP = re.compile(r"(?<!\w)(\w+):app\b")          # 'module:app' (uvicorn); starts only at word starts: linear


def mcp_cmd(s):
    """MCP_CMD, or an MCP-named 'module:app' word ('ecs_mcp_server:app')."""
    return bool(MCP_CMD.search(s) or any("mcp" in m.group(1).lower() for m in _APP.finditer(s)))
# commands that only touch MCP-named things but are not servers. Matched on the executable (first token of the
# command, after the ps columns): 'docker-entrypoint.sh node ...' is NOT 'docker'
NOT_SERVER = re.compile(r"^\s*\"?(\S*[/\\])?(tee|tail|grep|less|cat|docker(-buildx|-proxy)?|containerd-shim\S*|"
                        r"cmd\.exe\"?\s+/c\s+\S+\.cmd|gitlab-runner|gitlab-\w+|journalctl|logger|rsyslogd)"
                        r"(?![\w.-])", re.I)
# 'ps aux' columns in front of the command: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME
PS_PREFIX = re.compile(r"^\S+\s+\d+\s+[\d.]+\s+[\d.]+\s+\d+\s+\d+\s+\S+\s+\S+\s+\S+(?:\s+\S+){0,4}?\s+\d+:\d\d(?::\d\d)?\s+")
# Process lines from 'ps auxwwe' carry the environment after the command (VAR=value ...). The MCP match must look at
# the command only: an env value (a secret ARN, a GitLab feature flag 'mcp_server') is not an MCP server
# Ports may still come from the environment (MCP_PORT=...). (?<!\S) keeps it linear.
ENV_PAIR = re.compile(r"(?<!\S)[A-Za-z_][A-Za-z0-9_]*=\S*")
# a file argument that merely contains 'mcp' (log files, configs) is not an MCP server: 'tee vulnerable-mcp.log'
_FILE_EXT = re.compile(r"\.(?:log|txt|out|err|json|ya?ml|toml|md|pid|lock|csv)\b", re.I)


def drop_mcp_files(s):
    """Words that are only an mcp-named file (log, config, ...) -> ' '. A walk over the words (no backtracking)."""
    def one(m):
        t = m.group()
        i = t.lower().find("mcp")
        if i < 0:
            return t
        last = None
        for last in _FILE_EXT.finditer(t, i + 3):
            pass
        return " " + t[last.end():] if last else t
    return re.sub(r"\S+", one, s or "")
# Secrets in command lines must never reach the CSV or the log.
# Keys are matched only in key shape - a --flag, VAR=, key: or a JSON key - so 'mcp-server-auth' or 'auth_mcp:app'
# are left alone; a value that is itself the next --flag is never taken.
_KEY = (r"(?:api[_-]?key|apikey|token|secret|passw(?:or)?d|pass|pwd|auth(?:orization)?|bearer|credentials?|"
        r"private[_-]?key|access[_-]?key|client[_-]?secret|session[_-]?id)")
_VAL = r"(\"[^\"]*\"|'[^']*'|(?!-)[^\s\"',;}]+)"
_KEY_RX = re.compile(_KEY, re.I)


def _if_key(rep):
    """re.sub replacement: redact only when the matched name (group 2) holds a credential word. The name is matched
    as a whole word and checked here, so long words cost linear time (no backtracking over the key words)."""
    return lambda m: m.expand(rep) if _KEY_RX.search(m.group(2)) else m.group(0)


_SECRET_RX = (
    (re.compile(r"(\"([\w-]+)\"\s*:\s*)\"[^\"]*\""), _if_key(r'\1"<redacted>"')),                         # JSON
    (re.compile(r"((?<!\S)--?([\w-]+))(=|:\s*|\s+)" + _VAL), _if_key(r"\1\3<redacted>")),                   # --flag
    (re.compile(r"((?<![\w./-])(\w+))(=)" + _VAL), _if_key(r"\1\3<redacted>")),                               # VAR=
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


# an environment entry: an upper-case variable name (PATH=, MCP_PORT=), a lower-case one with '_' (npm_config_x=,
# http_proxy=), or an exported bash function (BASH_FUNC_x%%=). 'type=bind,...' or 'mcp==1.6' never start it.
_ENV_START = re.compile(r"(?:[A-Z_][A-Z0-9_]*|[a-z][a-z0-9]*(?:_[a-z0-9]+)+|BASH_FUNC_[^\s=]+%%)=")


def split_env(cmd):
    """'command args VAR=value VAR=value ...' ('ps e' output) -> (command, environment).
    The environment starts at the first word VAR=value where VAR looks like a variable name (upper case, or lower case
    with '_') and
      - the word before it is not a -flag (docker run -e A=b, --label K=V, --set K=V, --build-arg K=V),
      - it is not an argument of a leading 'env' (env A=b prog), and
      - no --flag follows it before the next VAR=value word (make PORT=1 --jobs 2: an argument).
    Lower-case name=value words (--with pkg==1, --mount type=bind,...) never start it. Everything after the start is
    environment, also the words of a value that has spaces."""
    cmd = cmd or ""
    words = [(w.start(), w.group()) for w in re.finditer(r"\S+", cmd)]
    env = [bool(_ENV_START.match(t)) for _, t in words]
    flag_next, nxt = [False] * len(words), False      # the next env-or-flag word after i is a --flag
    for i in range(len(words) - 1, -1, -1):
        flag_next[i] = nxt
        if env[i]:
            nxt = False
        elif re.match(r"--[A-Za-z]", words[i][1]):
            nxt = True
    lead = bool(words) and re.split(r"[\\/]", words[0][1])[-1] == "env"
    for i, (start, t) in enumerate(words):
        if not env[i]:
            if i:
                lead = False
            continue
        func = t.startswith("BASH_FUNC_")              # an exported function's body may hold any words
        if lead or i == 0 or words[i - 1][1].startswith("-") or (flag_next[i] and not func):
            continue
        return cmd[:start].rstrip(), cmd[start:]
    return cmd, ""


def command_of(line):
    """A ps-style process line -> the command and its arguments (ps columns and the trailing environment removed).
    The line is cut to MAX_LINE and the command to MAX_CMD characters first.
    NOT redacted: ports and names are read from it; redact() before writing it anywhere."""
    return ENV_PAIR.sub("", split_env(PS_PREFIX.sub("", (line or "")[:MAX_LINE]))[0][:MAX_CMD]).strip()


def command_only(line):
    """command_of(), redacted - safe for the CSV and the log."""
    return redact(command_of(line))


# directory part of a path argument ('/opt/mcp-tools/venvs/x/bin/python' -> 'python', 'C:\\a\\mcp-x\\b.exe' -> 'b.exe').
# npm scopes ('@modelcontextprotocol/server-x') are kept: they are package names, not folders.
DIR_PART = re.compile(r"(?<![\w@.-])(?:[A-Za-z]:\\|\.{0,2}/|~/|\\\\)(?:[^\s\\/'\"]*[\\/])+")


def strip_dirs(cmd):
    return DIR_PART.sub("", cmd or "")


def is_mcp_command(cmd):
    """MCP-named command (argv only, env already removed), not a log/tail/grep/runner, not just an mcp-named file.
    True also when 'mcp' is only in a folder name - mcp_strength() tells the two apart."""
    return bool(mcp_strength(cmd))


_INTERP = re.compile(r"^(python[\d.]*|pythonw|py|node|nodejs|bun|deno|java|javaw|ruby|php|dotnet|perl|uv|uvx|npx|npm|"
                     r"pnpm|yarn|pipx|bash|sh|dash|zsh|cmd|pwsh|powershell|env|nohup|sudo|tsx|ts-node)(\.exe|\.cmd)?$", re.I)
_SUBCMD = {"exec", "run", "dlx", "x", "tool", "start", "--", "-y", "--yes", "/c", "-c"}


def _tokens(cmd):
    return [t.strip("'\"") for t in re.findall(r'"[^"]*"|\'[^\']*\'|\S+', cmd or "")]


def _ident(tok):
    """the name a path / package token stands for: node_modules/<pkg>, pipx venvs/<pkg>, uv tools/<pkg>,
    site-packages/<pkg>, <pkg>/dist/index.js, else the file name."""
    m = re.search(r"node_modules[\\/]((?:@[\w.-]+[\\/])?[\w.-]+)", tok) or \
        re.search(r"(?:pipx[\\/]venvs|uv[\\/]tools|site-packages|dist-packages)[\\/]([\w.-]+)", tok)
    if m and m.group(1) not in (".bin",):
        return m.group(1).replace("\\", "/")
    # a package's generic entry point: the package folder above dist / build / src / lib names it
    # ('/srv/weather-mcp/dist/index.js' -> 'weather-mcp')
    parts = re.split(r"[\\/]", tok)
    if len(parts) >= 3 and re.fullmatch(r"(?:index|main|server|cli|app)\.[cm]?[jt]s", parts[-1]) and \
            parts[-2] in ("dist", "build", "src", "lib", "out") and re.fullmatch(r"[\w.@-]+", parts[-3]):
        return parts[-3]
    return parts[-1]


def run_image(args):
    """The image of 'docker run <args>': the first repo/name word, or an MCP-named one when there are several (a
    User-Agent value such as 'AppleWebKit/537.36' in an -e argument is not the image)."""
    imgs = [t for t in args.split() if not t.startswith("-") and "=" not in t and
            re.fullmatch(r"[\w.-]+(?::\d+)?/[\w./-]+(?::[\w.-]+|@sha256:\w+)?", t)]
    return next((t for t in imgs if re.search(r"mcp", t, re.I)), imgs[0] if imgs else "")


def _is_proxy(word):
    """the word runs mcp-proxy ('/usr/local/bin/mcp-proxy', '"mcp-proxy.exe"')"""
    return re.split(r"[\\/]", word.strip("'\""))[-1].lower().startswith("mcp-proxy")


def bridge_child(cmd):
    """The command an MCP bridge runs: 'supergateway --stdio <cmd>' or 'mcp-proxy [options] -- <cmd>' -> '<cmd>'
    ('' if none). A walk over the words: no backtracking on long command lines."""
    m = re.search(r"supergateway\S*\s+--stdio\s+(.+)", cmd)
    if m:
        return m.group(1)
    words = list(re.finditer(r"\S+", cmd))
    for i, w in enumerate(words):
        if _is_proxy(w.group()):
            sep = next((x for x in words[i + 1:] if x.group() == "--"), None)
            return cmd[sep.end():].strip() if sep else ""
    return ""


def proxy_server_mode(cmd):
    """mcp-proxy started with --port among its own options (before '--' or its first positional word): server mode,
    which serves /mcp (and /sse). A walk over the words."""
    words = cmd.split()
    for i, w in enumerate(words):
        if not _is_proxy(w):
            continue
        value_next = False
        for t in words[i + 1:]:
            if t == "--port" or t.startswith("--port="):
                return True
            if t == "--":
                break
            if t.startswith("-"):
                value_next = "=" not in t                  # '--host 0.0.0.0' takes the next word as its value
            elif value_next:
                value_next = False
            else:
                break                                      # first positional word: the child command
    return False


def identity(cmd, depth=0):
    """Names the command line runs as: program, script, module (-m), jar (-jar), npx / uvx package, docker image,
    and the child of an MCP bridge. Folders and flag values are NOT identities."""
    cmd = (cmd or "")[:MAX_CMD]
    toks = _tokens(cmd)
    if not toks or depth > 3:
        return []
    ids = [_ident(toks[0])]
    i = 1
    while _INTERP.match(re.split(r"[\\/]", toks[0])[-1]) and i < len(toks):
        t = toks[i]
        if t in ("-m", "-jar") and i + 1 < len(toks):
            ids.append(_ident(toks[i + 1]))
            break
        if t in ("-c", "/c") and i + 1 < len(toks):          # sh -c '...': the last command of the string
            ids += identity(re.split(r"&&|;|\|", " ".join(toks[i + 1:]))[-1], depth + 1)
            break
        if t.startswith("-") or t.lower() in _SUBCMD or "=" in t:
            i += 1
            continue
        ids.append(_ident(t))
        if _INTERP.match(re.split(r"[\\/]", t)[-1]):        # 'env python x.py', 'npm exec ...'
            ids += identity(" ".join(toks[i:]), depth + 1)
        break
    m = re.search(r"(?<!\S)--(?:name|server-name)[ =]['\"]?([\w@./-]+)", cmd)
    if m:
        ids.append(m.group(1))                                  # the name the server is started under
    m = re.search(r"\b(?:docker|podman)(?:\.exe)?\s+run\s+(.*)", cmd)
    if m:
        img = run_image(m.group(1))
        if img:
            ids.append(img)
    for t in toks:
        if re.search(r"supergateway|mcp-proxy|@modelcontextprotocol/", t, re.I):
            ids.append(_ident(t) if not t.startswith("@") else t)
    child = bridge_child(cmd)
    if child:
        ids += identity(child, depth + 1)
    return ids


# MCP transport flags of servers and bridges ('--transport sse', '--outputTransport', '--spring.ai.mcp.server.*')
MCP_FLAG = re.compile(r"(?<!\S)--?transport[ =]['\"]?(sse|stdio|streamable[\w-]*|http|both)\b|(?<!\S)--outputTransport\b|"
                      r"--spring\.ai\.mcp\.server\.(?!enabled=false)", re.I)
# 'mcp' as a word or a word part (not inside another word: 'numcpus'), or a bridge / SDK name
MCP_WORD = re.compile(r"(?<![a-z0-9])mcp|mcp(?![a-z0-9])|supergateway|modelcontextprotocol", re.I)
STRENGTH_RANK = {"name": 3, "flag": 2, "folder": 1, "transport": 1, "": 0}


def mcp_strength(cmd, flagged=False):
    """'name': the program, script, module, package, image or bridge child is named for MCP; 'flag': an MCP transport
    flag in a command that also has an MCP word (in a folder, a flag value ...); 'folder': 'mcp' only in a folder or a
    flag value (an install folder such as /opt/mcp-tools/ holds non-MCP programs too); 'transport': only a transport
    flag (--transport http / sse / stdio / both), no MCP word at all - many non-MCP programs have such a flag;
    '': no MCP name at all. 'folder' and 'transport' rows stay potential.
    flagged=True (a QID 48288 agent line: Qualys flagged the process as an MCP server): a transport flag is 'flag'."""
    cmd = (cmd or "")[:MAX_CMD]
    if NOT_SERVER.search(cmd) or re.search(r"--spring\.ai\.mcp\.server\.enabled=false", cmd):
        return ""
    body = drop_mcp_files(cmd)
    some = re.search(r"mcp|supergateway|modelcontextprotocol", body, re.I)
    if not some and not MCP_FLAG.search(body):
        return ""                                   # fast path: nothing MCP-like at all
    if some:
        ids = " ".join(drop_mcp_files(x) for x in identity(body))
        if mcp_cmd(ids) or MCP_EXE.search(ids) or re.search(r"(?<![\w.-])mcp(?![\w.-])", ids, re.I):
            return "name"
    if MCP_FLAG.search(body):
        return "flag" if MCP_WORD.search(body) or flagged else "transport"
    return "folder" if mcp_cmd(body) else ""


# an executable / script / jar whose own file name has 'mcp' in it, also joined to other words ('mcpgo-x',
# 'McpServerApp.exe', 'spring-mcp-app.jar', 'rmcp-server')
MCP_EXE = re.compile(r"(?<![\w.-])[\w.-]*mcp[\w.-]*(?:\.(?:exe|jar|py|js|mjs|cjs|dll|rb|php))?(?![\w.-])", re.I)


def process_rows(text):
    """Process-list RESULTS -> [(command, whole row)], the command cut to MAX_CMD and the row to MAX_LINE characters
    (ports may come from the rest of the row: only linear patterns read it). The IG process QIDs are tab-separated tables (Windows 45517:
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
                    out.append((ENV_PAIR.sub("", cmd[:MAX_CMD]).strip(), l[:MAX_LINE]))
            return out
    return [(command_of(l), l[:MAX_LINE]) for l in lines if l.strip()]


# Listen port in a command line, best first: --port, then an MCP-named variable (MCP_PORT=, FASTMCP_PORT=),
# then PORT= / SERVER_PORT= / HTTP_PORT= ... - but never another service's port (DB_PORT=5432, REDIS_PORT=6379)
_V = r"(?:\$\{\w+:-)?(\d{2,5})\b"
_OTHER = (r"DB|DATABASE|PG|POSTGRES|POSTGRESQL|MYSQL|MARIADB|MSSQL|ORACLE|REDIS|MONGO|MONGODB|CASSANDRA|SMTP|MAIL|"
          r"IMAP|POP3?|LDAP|AMQP|RABBITMQ|KAFKA|ZOOKEEPER|NATS|ES|ELASTIC|ELASTICSEARCH|OPENSEARCH|MEMCACHED?|"
          r"METRICS|PROMETHEUS|STATSD|DEBUG|DEBUGGER|INSPECTOR|ADMIN|MANAGEMENT|HEALTH|GRPC|SSH|FTP|PROXY|DNS")
PORT_FLAG = re.compile(r"--port[ =]" + _V)
# NAME_PORT=: the last part of NAME (after its last '_') must hold MCP (MCP_PORT=, FASTMCP_PORT=, X_MCP_PORT=). The
# name is matched lazily from a word start and checked in code, so a long word costs linear time.
_PORT_VAR = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z0-9_]*?)_PORT=" + _V, re.I)


def _mcp_port_var(cmd):
    return next((m.group(2) for m in _PORT_VAR.finditer(cmd) if "MCP" in m.group(1).rsplit("_", 1)[-1].upper()), "")
PORT_RX = re.compile(r"(?:(?<![A-Za-z0-9_])(?!(?:" + _OTHER + r")_PORT=)(?:[A-Za-z][A-Za-z0-9]*_)?PORT=|"
                     r"--baseUrl[ =]\S*?:)" + _V, re.I)


# listen address flags: -addr 0.0.0.0:8080, --listen [::]:9000, --bind host:port, --urls http://0.0.0.0:5000,
# --server.port=8080 (Spring), --http-port 8000
ADDR_FLAG = re.compile(r"(?<!\S)(?:--?(?:addr|address|listen|bind|host-port|http-addr|http\.addr))[ =]['\"]?"
                       r"(?:https?://)?(\[[0-9a-fA-F:]*\]|[\w.-]*):(\d{2,5})\b|"
                       r"(?<!\S)--urls[ =]['\"]?https?://(\[[0-9a-fA-F:]*\]|[^\s:/;'\"]+):(\d{2,5})\b|"
                       r"(?<!\S)--(?:server\.port|http-port|http\.port|listen-port)[ =](\d{2,5})\b", re.I)


def addr_in(cmd):
    """(bind host, port) from a listen-address flag, ('', '') if none."""
    m = ADDR_FLAG.search(cmd or "")
    if not m:
        return "", ""
    g = m.groups()
    return (g[0] or g[2] or "").strip("[]"), g[1] or g[3] or g[4]


def port_in(cmd):
    """MCP listen port in a command line: --port, then a listen address (-addr host:port, --urls, --server.port=),
    then MCP_PORT= / FASTMCP_PORT=, then PORT= / SERVER_PORT= / --baseUrl (DB_PORT= and other services' ports never
    count). '' if none."""
    m = PORT_FLAG.search(cmd)
    if m:
        return m.group(1)
    a = addr_in(cmd)[1]
    if a:
        return a
    m = PORT_RX.search(cmd)
    return _mcp_port_var(cmd) or (m.group(1) if m else "")


_BIND = re.compile(r"(?<!\S)--?(?:host|bind|bind-address|listen|listen-address|addr|address|http-host|"
                   r"server\.address)[ =]['\"]?([^\s'\"]+)", re.I)
LOOPBACK_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


def host_part(addr):
    """'http://[::1]:8000/x' -> '::1', 'localhost:8000' -> 'localhost', '127.0.0.53%lo' -> '127.0.0.53' (lower case)."""
    h = re.sub(r"^[a-z][a-z0-9+.-]*://", "", (addr or "").strip().strip("'\"").lower()).split("/", 1)[0]
    m = re.match(r"\[([^\]]*)\](?::\d*)?$", h)
    if m:
        h = m.group(1)
    elif h.count(":") == 1:                            # host:port (IPv4 address or name); IPv6 has 2+ colons
        h = h.split(":")[0]
    return h.split("%")[0]


def is_loopback(addr):
    """127.0.0.0/8, ::1 in any spelling (0:0:0:0:0:0:0:1, [::1], ::ffff:127.0.0.1), localhost - also with a :port."""
    h = host_part(addr)
    if h in LOOPBACK_NAMES:
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or bool(getattr(ip, "ipv4_mapped", None) and ip.ipv4_mapped.is_loopback)


def bind_of(cmd):
    """Bind host from --host / --bind / --listen / --addr (with or without :port) or a listen address ('' if none)."""
    cmd = (cmd or "")[:MAX_CMD]
    m = _BIND.search(cmd)
    return host_part(m.group(1)) if m else host_part(addr_in(cmd)[0])


def _txt(d):
    return html.unescape(html.unescape(d.findtext("RESULTS") or ""))


def _dash_mcp(cmd):
    """'<name>-mcp' (as r'\b([\w.-]+-mcp)\b' would find it) by a walk over the [\w.-] runs: linear."""
    for run in re.findall(r"[\w.-]+", cmd):
        run = run.lstrip(".-")
        best = ""
        for m in re.finditer(r"-mcp(?!\w)", run, re.I):
            if m.start() > 0:
                best = run[:m.end()]
        if best:
            return best
    return ""


_SCRIPT_EXT = re.compile(r"\.(?:py|js|mjs|jar|exe|dll|rb|php)\b", re.I)


def _mcp_script(cmd):
    """an MCP-named script / program file ('weather_mcp.py' -> 'weather_mcp'), by a walk over the words: linear."""
    for run in re.findall(r"(?<![\w.-])[\w.-]+", cmd):
        i = run.lower().find("mcp")
        if i < 0:
            continue
        last = None
        for last in _SCRIPT_EXT.finditer(run, i + 3):
            pass
        if last:
            return run[:last.start()]
    return ""


def mcp_name(cmd, depth=0):
    """A readable server name from a command line: --name, the image of 'docker run', the npx / uvx package, the
    supergateway / mcp-proxy child, an MCP-named package or script."""
    cmd = (cmd or "")[:MAX_CMD]
    m = re.search(r"(?<!\S)--(?:name|server-name)[ =]['\"]?([\w@./-]+)", cmd)
    if m:
        return m.group(1)
    m = re.search(r"\bdocker(?:\.exe)?\s+run\s+(.*)", cmd)
    if m:
        img = run_image(m.group(1))
        if img:
            return re.sub(r"[:@].*$", "", img.rsplit("/", 1)[-1])
    m = re.search(r"(?:\bnpx(?:\.cmd)?(?:\s+-y|\s+--yes)?|\bnpm\s+exec|\buvx|\bpipx\s+run)\s+(@?[\w.-]+(?:/[\w.-]+)?)", cmd)
    if m and not re.match(r"(supergateway|mcp-proxy)(@|$)", m.group(1)):
        return re.sub(r"(?<=.)@.*$", "", m.group(1)).rsplit("/", 1)[-1]
    m = re.search(r"(?<!\S)-m\s+([\w.]*mcp[\w.]*)", cmd, re.I)       # python -m mcp_server_fetch
    if m:
        return m.group(1)
    child = bridge_child(cmd).lstrip("'\"") if depth < 3 else ""
    if child:
        inner = mcp_name(child, depth + 1)
        if inner:
            return inner
    for rx in (r"@modelcontextprotocol/(server-[\w.-]+)", r"\b(mcp-server-[\w.-]+)", _dash_mcp,
               r"\b(\w+_mcp):app", r"\b(mcpserver):app", r"supergateway\S*\s+--stdio\s+['\"^]*(?:[\w@.:-]*[\\/])*([\w@.-]+)"):
        n = rx(cmd) if callable(rx) else (re.search(rx, cmd, re.I) or [None, ""])[1]
        if n and n.lower() not in ("npx", "node", "uvx", "python", "python3"):
            return n
    n = _mcp_script(strip_dirs(cmd))
    if n:
        return n
    # the program itself is MCP-named ('/usr/local/bin/mcpgo-server', 'McpServer.exe')
    return next((re.sub(r"\.(exe|jar|py|js|mjs)$", "", x, flags=re.I) for x in identity(cmd)[:3]
                 if re.search(r"mcp", x, re.I) and x.lower() not in ("mcp", "mcp-proxy")), "")


def _flag(cmd, *names):
    for n in names:
        m = re.search(r"(?<!\S)--?" + n + r"[ =]['\"]?(/[^\s'\"]*)", cmd)
        if m:
            return m.group(1)
    return ""


def transport_of(cmd):
    """-> (transport, path, path_known). The path comes from the command line (--path, --streamableHttpPath,
    --ssePath, ...) or from a bridge's fixed default (supergateway, mcp-proxy); otherwise /mcp is assumed."""
    cmd = (cmd or "")[:MAX_CMD]
    sg = re.search(r"supergateway", cmd, re.I)
    tr = (re.search(r"--outputTransport[ =]['\"]?(\w+)", cmd) or [None, ""])[1].lower()
    if sg and re.search(r"(?<!\S)--stdio\b", cmd):
        if tr.startswith("streamable"):
            return "streamable-http", _flag(cmd, "streamableHttpPath") or "/mcp", True
        if tr == "ws":
            return "websocket", _flag(cmd, "messagePath") or "/message", True
        return "sse", _flag(cmd, "ssePath") or "/sse", True
    explicit = _flag(cmd, "path", "mount-path", "http-path", "streamable-http-path", "endpoint", "sse-path",
                     "ssePath", "streamableHttpPath", "base-path")
    t = (re.search(r"(?<!\S)--?transport[ =]['\"]?([\w-]+)", cmd) or [None, ""])[1].lower()
    transport = "sse" if t == "sse" else ("streamable-http" if t in ("http", "streamable", "streamable-http",
                                                                     "streamablehttp", "both") else "unknown")
    if explicit:
        return transport if transport != "unknown" else "streamable-http", explicit, True
    if proxy_server_mode(cmd):
        return "streamable-http", "/mcp", True            # mcp-proxy server mode: /mcp (and /sse)
    m = re.search(r"(?:@modelcontextprotocol/server-everything|(?<![\w.-])mcp-server-everything)\S*\s+"
                  r"(streamableHttp|sse)\b", cmd)
    if m:
        return ("sse", "/sse", True) if m.group(1) == "sse" else ("streamable-http", "/mcp", True)
    if transport == "sse":
        return "sse", "/sse", True
    return transport, "/mcp", False


# auth required, from the command line (read BEFORE redaction). Only a kind from AUTH_VOCAB is ever kept: the flag
# value is mapped to it and never copied ('--auth-mode jwt_<key>' -> 'jwt').
AUTH_VOCAB = ("bearer", "basic", "oauth", "api-key", "jwt", "mtls", "digest", "cookie", "sigv4", "sso", "token",
              "unknown")
AUTH_KINDS = r"(bearer|api[-_]?key|oauth|jwt|basic|digest|cookie|sigv4|xauth|mtls|sso|token)"


def auth_kind(text):
    """any auth label -> one word of AUTH_VOCAB ('unknown' when it is none of them)."""
    m = re.match(AUTH_KINDS, (text or "").strip().lower())
    k = m.group(1) if m else "unknown"
    if k.startswith("api"):
        return "api-key"                               # apikey / api_key / api-key
    return "token" if k == "xauth" else k              # an X-Auth header carries a token


def auth_of(cmd):
    """'bearer' / 'api-key' / 'oauth' / ... (AUTH_VOCAB) when the command line says the server needs auth, ''
    otherwise."""
    cmd = (cmd or "")[:MAX_CMD]
    if re.search(r"(?<!\S)--no-auth\b|(?<!\S)--auth[ =](none|off|disabled|false)\b", cmd, re.I):
        return ""
    m = re.search(r"(?<!\S)--auth(?:-type|-mode)?[ =]['\"]?(oauth[\w-]*|jwt[\w-]*|(?:bearer|api[-_]?key(?:-query)?|basic|"
                  r"digest|cookie|sigv4|xauth|mtls|sso|token)\b)", cmd, re.I)
    if m:
        return auth_kind(m.group(1))
    if re.search(r"(?<!\S)--(?:apiKey|api-key|api_key)\b", cmd):
        return "api-key"
    if re.search(r"(?<!\S)--(?:oauth[\w-]*|jwt-public-key|jwks[\w-]*)\b", cmd, re.I):
        return "oauth"
    if re.search(r"(?<!\S)--(?:token-file|auth-token|bearer-token)\b", cmd, re.I):
        return "token"
    return ""


# ---------------------------------------------------------------- parsers
def parse_processes(text, flagged=False):
    """Running-process RESULTS -> {port: dict(server, cmd, transport, path, path_known, strength, auth)} for MCP
    processes with a port, plus 'portless' (MCP-named processes with no port on the command line: they may still own a
    listener) and 'loopback' (MCP processes bound to a loopback address: left out, noted in the run log).
    Only redacted command lines are kept. flagged: QID 48288 agent lines (see mcp_strength)."""
    out = {}
    for cmd, full in process_rows(re.sub(r"\^+", "", text)):
        strength = mcp_strength(cmd, flagged)                   # argv only: env values never match
        if not strength:
            continue
        port = port_in(cmd) or port_in(full)                    # --port first, then MCP_PORT= etc. in the env
        transport, path, known = transport_of(cmd)
        if not port:
            if strength in ("name", "flag"):                    # may still own a listener (Windows netstat -b)
                out.setdefault("portless", []).append(dict(cmd=redact(cmd)[:300], exe=_exe(cmd), server=mcp_name(cmd),
                                                           transport=transport, path=path, path_known=known,
                                                           auth=auth_of(cmd)))
            continue                                            # stdio / no listener -> not scannable
        bind = bind_of(cmd)
        if is_loopback(bind):
            out.setdefault("loopback", []).append(dict(port=port, server=mcp_name(cmd) or _exe(cmd), bind=bind))
            continue
        new = dict(server=mcp_name(cmd), cmd=redact(cmd)[:300], transport=transport, path=path, path_known=known,
                   strength=strength, auth=auth_of(cmd))       # cmd: what reaches the CSV / log
        e = out.get(port)
        if e is None:
            out[port] = new
            continue
        if STRENGTH_RANK[strength] > STRENGTH_RANK[e["strength"]]:
            # the stronger process is the evidence; a path only the other process on this port names is kept
            keep = dict(transport=e["transport"], path=e["path"], path_known=True) if e["path_known"] and not known \
                else {}
            out[port] = dict(new, server=new["server"] or e["server"], auth=new["auth"] or e["auth"], **keep)
            continue
        e["server"] = e["server"] or new["server"]
        e["auth"] = e["auth"] or new["auth"]
        if known and not e["path_known"]:
            e.update(cmd=new["cmd"], transport=transport, path=path, path_known=True)
    return out


def _exe(cmd):
    """basename of the program of a command line (quotes removed), lower case."""
    first = (re.match(r"\s*\"([^\"]+)\"|\s*(\S+)", cmd or "") or [None, "", ""])
    tok = first.group(1) or first.group(2) or ""
    return re.split(r"[\\/]", tok)[-1].lower()


def parse_listen_owners(text):
    """Windows 'netstat -abn' (45472): the line after a LISTENING socket names its program ([node.exe]).
    -> {port: exe} for non-loopback listeners whose owner is known."""
    out, last = {}, None
    for l in text.splitlines():
        m = re.match(r"\s*TCP\s+(\[?[\d.:a-fA-F*]*\]?):(\d+)\s+\S+\s+LISTENING", l)
        if m:
            last = None if is_loopback(m.group(1)) else m.group(2)
            continue
        m = re.match(r"\s*\[([^\]]+)\]\s*$", l)
        if m and last:
            out.setdefault(last, m.group(1).lower())
            last = None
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
            out.append(dict(name=g("NAMES"), image=g("IMAGE"), command=g("COMMAND").strip('"')[:MAX_CMD],
                            status=g("STATUS"), pub=pub, unpub=unpub))
    elif lines and lines[0].startswith("CONTAINER ID"):
        cols = [m.start() for m in re.finditer(r"\S+(?: \S+)*", lines[0])]
        names = re.findall(r"\S+(?: \S+)*", lines[0])
        for l in lines[1:]:
            f = {n: l[s:(cols[i + 1] if i + 1 < len(cols) else None)].strip() for i, (n, s) in enumerate(zip(names, cols))}
            pub, unpub = _ports(f.get("PORTS"))
            out.append(dict(name=f.get("NAMES", ""), image=f.get("IMAGE", ""),
                            command=f.get("COMMAND", "").strip('"')[:MAX_CMD], status=f.get("STATUS", ""),
                            pub=pub, unpub=unpub))
    return out


def parse_listening(text, loopback=None):
    """netstat / ss output -> {tcp ports listening on a non-loopback address}; loopback (a set) collects the ports
    seen on a loopback address."""
    ports = set()
    for l in text.splitlines():
        if not re.search(r"\bLISTEN(ING)?\b", l):
            continue
        m = re.search(r"(?:^|\s)(\[?[\d.:a-fA-F*%\w]*?\]?):(\d+)\s", l)
        if not m:
            continue
        if is_loopback(m.group(1)):
            if loopback is not None:
                loopback.add(m.group(2))
        else:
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


_COLLECT_QIDS = set(PROCESS_QIDS + CONTAINER_QIDS + LISTEN_QIDS + NET_OPEN_QIDS + HOST_HEADER_QIDS +
                    (SCAN_TIME_QID, ROUTE_QID))


def collect(pages):
    """Evidence XML pages -> {host_id: evidence}"""
    ev = {}
    for body in pages:
        for h in ET.fromstring(body).iter("HOST"):
            hid = (h.findtext("ID") or "").strip()
            e = ev.setdefault(hid, dict(processes={}, containers=[], listening=set(), net_open=set(),
                                        reached=set(), last={}, has_listen_data=False, scanner_scan={},
                                        route=[], portless=[], listen_owner={}, loopback_procs=[]))
            for d in h.iter("DETECTION"):
                q, last = d.findtext("QID"), (d.findtext("LAST_FOUND_DATETIME") or "").strip()
                agent48 = q == MCP_QID and (d.findtext("PORT") or "").strip() in ("", "0")
                t = _txt(d) if q in _COLLECT_QIDS or agent48 else ""   # supporting / other QIDs: text not read here
                if q in PROCESS_QIDS or agent48:
                    if agent48:                                         # Qualys flagged these processes as MCP
                        t = "\n".join(l for l in t.splitlines() if l.strip() and l.strip() != "MCP Server detected")
                    procs = parse_processes(t, flagged=agent48)
                    for p in procs.pop("portless", []):
                        e["portless"].append(dict(p, qid=q, last=last))
                    for p in procs.pop("loopback", []):
                        e["loopback_procs"].append(dict(p, qid=q, last=last))
                    for port, p in procs.items():
                        p.update(qid=q, last=last)
                        old = e["processes"].get(port)
                        if not old or (p["path_known"] and not old["path_known"]) or last > old["last"]:
                            e["processes"][port] = dict(old or {}, **{k: v for k, v in p.items() if v or k not in (old or {})})
                            if old and STRENGTH_RANK[old["strength"]] > STRENGTH_RANK[p["strength"]]:
                                e["processes"][port]["strength"] = old["strength"]     # the strongest line counts
                elif q in CONTAINER_QIDS:
                    if not e["containers"] or q != "370440":            # prefer the '_-_' formats
                        for c in parse_containers(t):
                            if not any(x["name"] == c["name"] for x in e["containers"]):
                                e["containers"].append(dict(c, qid=q, last=last))
                elif q in LISTEN_QIDS:
                    e["listening"] |= parse_listening(t, e.setdefault("loopback", set()))
                    e["listen_owner"].update(parse_listen_owners(t))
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
    return bool(mcp_cmd(f"{c['image']} {drop_mcp_files(c['command'])}") or
                re.search(r"mcp", c["name"] + c["image"], re.I))


GENERIC_NAMES = {"mcp", "mcpserver", "mcp-server", "mcp_server", "server", "app", "main", "index"}


def container_server(c):
    """Server name of an MCP container: from its command, unless that is a generic module name ('uvicorn
    mcpserver:app'), then the container name."""
    n = mcp_name(c["command"])
    return n if n and n.lower() not in GENERIC_NAMES else (c["name"] or n)


def host_candidates(ev, csam_ports=frozenset()):
    """One host's evidence -> {host_port: candidate} from containers, processes and (Windows) listener owners."""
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
            out[hp] = dict(port=hp, path=path, transport=transport, server=container_server(c),
                           image=c["image"], cport=cp, front=front, auth_hint=auth_of(c["command"]),
                           source=f"container QID {c['qid']}", confidence=conf, last_found=c["last"],
                           evidence=f"container {c['name']} ({c['image']}) {hp}->{cp}: {redact(c['command'])[:200]}",
                           note="; ".join(why))
    # inner ports of MCP containers: a process with that port runs INSIDE the container (its host row is above)
    covered = {cp for c in ev["containers"] if is_mcp_container(c) for hp, cp in c["pub"] if hp != cp} | \
              {u for c in ev["containers"] if is_mcp_container(c) for u in c["unpub"]}
    procs = dict(ev["processes"])
    # Windows: a listener whose owner program is MCP-named, for a process with no port on its command line
    for port, exe in ev.get("listen_owner", {}).items():
        if port in procs or port in out or not MCP_EXE.search(exe) or NOT_SERVER.search(exe):
            continue
        p = next((x for x in ev.get("portless", []) if x["exe"] == exe), None)
        if p and "path" in p:                          # read from the full command line by parse_processes
            transport, path, known, server, auth = p["transport"], p["path"], p["path_known"], p["server"], p["auth"]
        else:
            transport, path, known = transport_of(p["cmd"] if p else exe)
            server, auth = mcp_name(p["cmd"] if p else exe), auth_of(p["cmd"] if p else exe)
        procs[port] = dict(server=server or re.sub(r"\.exe$", "", exe), cmd=redact(p["cmd"] if p else exe)[:300],
                           transport=transport, path=path, path_known=known, strength="name",
                           auth=auth, qid=(p or {}).get("qid", "45472"), last=(p or {}).get("last", ""),
                           owner=f"listener owner [{exe}] (netstat -b)")
        if not procs[port]["last"]:
            procs[port]["last"] = ev["last"].get("45472", "")
    loop_only = ev.get("loopback", set()) - ev["listening"] - ev["net_open"] - set(csam_ports)
    for port, p in procs.items():
        if port in out or port in covered:
            continue                                   # served from a container: the container row is the truth
        if port in loop_only:
            notes.append(f"{p['server'] or 'MCP process'} listens on {port} on loopback only (not scannable)")
            continue
        notes_p = [p["owner"]] if p.get("owner") else []
        if ev["has_listen_data"] and port not in ev["listening"] and port not in csam_ports \
                and port not in ev["net_open"]:
            conf = "potential"
            notes_p.append("agent does not see this port listening on the host")
        else:
            conf = "likely" if up(port) else "potential"
        if not p["path_known"]:
            conf = "potential"
            notes_p.append("MCP path not in the command - /mcp assumed")
        if p.get("strength") == "folder":
            conf = "potential"
            notes_p.append("'mcp' only in a folder name or a flag value of the command - may not be an MCP server")
        if p.get("strength") == "transport":
            conf = "potential"
            notes_p.append("only a --transport flag, no MCP name in the command - may not be an MCP server")
        out[port] = dict(port=port, path=p["path"], transport=p["transport"], server=p["server"],
                         auth_hint=p.get("auth", ""), source=f"process QID {p['qid']}", confidence=conf,
                         last_found=p["last"], evidence=p["cmd"], note="; ".join(notes_p),
                         folder_only=p.get("strength") in ("folder", "transport"))
    seen = set()
    for p in ev.get("loopback_procs", []):             # --host 127.0.0.1 / localhost / ::1: not scannable
        if p["port"] in out or p["port"] in seen:
            continue
        seen.add(p["port"])
        notes.append(f"{p['server'] or 'MCP process'} listens on {p['port']} on loopback only ({p['bind']}) - "
                     f"not scannable, left out")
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


# ---------------------------------------------------------------- supporting evidence
# Services, Docker images and installed software support a server found by the evidence above, and may give it a
# name. Images and software never make a server on their own; a service does only when its own name is MCP-named and
# holds a port the host is seen listening on (service_candidates).
_MCP_WORDS = {"mcp", "fastmcp", "mcpserver", "supergateway", "modelcontextprotocol"}
_FILLER = {"mcp", "server", "servers", "service", "svc", "the", "for", "and", "via", "fastmcp", "modelcontextprotocol",
           "latest", "app", "daemon"}
WINDOWS_BUILTIN_SERVICES = {"mcpmanagementservice"}      # part of Windows itself, not an MCP server
_DESC_MCP = re.compile(r"\bModel Context Protocol\b|\bMCP[- ](?:server|gateway|proxy|bridge)\b", re.I)


def mcp_words(s):
    """'McpFetchService' / 'github-mcp-server' / '@modelcontextprotocol/server-x' -> lower-case words. 'numcpus' stays
    one word, so 'mcp' inside another word never counts."""
    return re.findall(r"[a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s or "").lower())


def mcp_named(s):
    return bool(_MCP_WORDS & set(mcp_words(s)))


def parse_services(text):
    """45460 ('"unit.service","description","loaded/active/running"') or 90065 ('Name Status Description', the status
    may be empty) -> [dict(name, desc, state)]"""
    out = []
    for l in (text or "").splitlines():
        l = l.strip()
        if not l or l.lower().startswith("name status description"):
            continue
        if l.startswith('"'):
            f = next(csv.reader([l]), [])
            if len(f) < 3:
                continue
            if f[0].strip() in ("\u25cf", "*"):              # failed unit: "\u25cf","failed <description>","<unit>/..."
                unit, _, state = f[2].partition("/")
                out.append(dict(name=unit.strip(), desc=re.sub(r"^failed\s+", "", f[1]).strip(), state=state))
            else:
                out.append(dict(name=f[0].strip(), desc=f[1].strip(), state=f[2].strip()))
            continue
        m = re.match(r"(.+?)(?: (started|stopped|running|paused|start_pending|stop_pending) |\s{2,})(.*)$", l)
        if m:
            out.append(dict(name=m.group(1).strip(), desc=m.group(3).strip(), state=m.group(2) or ""))
    return out


def is_mcp_service(s):
    """The unit / service name is MCP-named, or the description says Model Context Protocol / MCP server. A bare 'MCP'
    in the description alone does not count (another product may use the letters)."""
    name = re.sub(r"\.service$", "", s.get("name") or "", flags=re.I)
    if name.lower() in WINDOWS_BUILTIN_SERVICES:
        return False
    return mcp_named(name) or bool(_DESC_MCP.search(s.get("desc") or ""))


def parse_images(text):
    """48207 / 123782 ('REPOSITORY_-_TAG_-_...') -> [dict(repo, tag)]"""
    lines = [l for l in (text or "").splitlines() if l.strip()]
    if not lines or "_-_" not in lines[0]:
        return []
    hdr = [h.strip().upper() for h in lines[0].split("_-_")]
    if "REPOSITORY" not in hdr:
        return []
    ir, it = hdr.index("REPOSITORY"), hdr.index("TAG") if "TAG" in hdr else None
    out = []
    for l in lines[1:]:
        f = l.split("_-_")
        repo = f[ir].strip() if ir < len(f) else ""
        tag = f[it].strip() if it is not None and it < len(f) else ""
        if repo and repo != "<none>":
            out.append(dict(repo=repo, tag="" if tag == "<none>" else tag))
    return out


def parse_software(text):
    """993308 (SoftwareName, SoftwareVersion, TechnologyName, tab-separated) -> [dict(name, version, tech)]"""
    out = []
    for l in (text or "").splitlines():
        f = [x.strip() for x in l.split("\t")]
        if len(f) < 2 or not f[0] or f[0] == "SoftwareName":
            continue
        out.append(dict(name=f[0], version=f[1], tech=f[2] if len(f) > 2 else ""))
    return out


_SDK_PKG = re.compile(r"mcp|mcp-types|mcp-core|mcp-sdk|fastmcp(?:-slim)?|mcp-go|go-sdk|rmcp|sdk|core|node|client|server|"
                      r"express|hono|[\w.-]*-sdk|[\w.-]*instrumentation[\w.-]*|[\w.-]*adapters?|[\w.-]*-client", re.I)


def software_kind(name):
    """'server' (an MCP server package), 'bridge' (stdio-to-HTTP bridge), 'sdk' (an MCP library) or '' (not MCP)."""
    if not mcp_named(name):
        return ""
    last = re.split(r"[/:]", re.sub(r"/v\d+$", "", name.lower()))[-1]      # Go module major version: .../v2
    if last in ("supergateway", "mcp-proxy"):
        return "bridge"
    if last == "mcp" and name.startswith("@") and not name.lower().startswith("@modelcontextprotocol/"):
        return "server"                                   # '@vendor/mcp' npm packages are servers
    return "sdk" if _SDK_PKG.fullmatch(last) else "server"


def collect_support(pages):
    """Supporting-evidence XML pages -> {host_id: dict(services=[...], images=[...], software=[...])}, MCP items only."""
    out = {}
    for body in pages:
        for h in ET.fromstring(body).iter("HOST"):
            e = out.setdefault((h.findtext("ID") or "").strip(), dict(services=[], images=[], software=[]))
            for d in h.iter("DETECTION"):
                q = d.findtext("QID")
                if q not in SUPPORT_QIDS:
                    continue
                t, last = _txt(d), (d.findtext("LAST_FOUND_DATETIME") or "").strip()
                if q in SERVICE_QIDS:
                    e["services"] += [x for x in (dict(x, qid=q, last=last) for x in parse_services(t)
                                                  if is_mcp_service(x)) if x not in e["services"]]
                elif q in IMAGE_QIDS:
                    e["images"] += [x for x in parse_images(t) if mcp_named(x["repo"]) and x not in e["images"]]
                elif q in SOFTWARE_QIDS:
                    for x in parse_software(t):
                        k = software_kind(x["name"])
                        if k and dict(x, kind=k) not in e["software"]:
                            e["software"].append(dict(x, kind=k))
    return {k: v for k, v in out.items() if any(v.values())}


def _core(name):
    """'@modelcontextprotocol/server-memory@1' -> 'memory', 'mcp/neo4j:latest' -> 'neo4j', 'github-mcp.service' ->
    'github': the words that tell one MCP server from another."""
    n = re.sub(r"\.service$", "", re.sub(r"(?<=.)[:@][\w.-]*$", "", (name or "").strip()), flags=re.I)
    return "-".join(w for w in mcp_words(n.split("/")[-1]) if w not in _FILLER and not w.isdigit())


def _mentions(text, name):
    """name (lower case, no tag / version) appears in text as a whole word."""
    n = re.sub(r"(?<=.)[:@][\w.-]*$", "", (name or "").lower())
    return len(n) >= 4 and bool(re.search(r"(?<![\w.@-])" + re.escape(n) + r"(?![\w-])", text))


def _service_ports(sup):
    """(service, unit, port) for each running MCP-named service with a port (1024-65535) in its own name."""
    for s in (sup or {}).get("services", []):
        unit = re.sub(r"\.service$", "", s["name"], flags=re.I)
        if not mcp_named(unit) or not re.search(r"running|started", s["state"], re.I):
            continue
        for port in re.findall(r"(?<!\d)(\d{4,5})(?!\d)", unit):
            if 1024 <= int(port) <= 65535:
                yield s, unit, port


def service_ports(sup):
    """ports named by running MCP-named services of one host (the service rule may make candidates of them)"""
    return {port for _, _, port in _service_ports(sup)}


def service_candidates(hc, sup, listening):
    """A running service whose own name is MCP-named and holds a port the host is seen listening on (not loopback),
    with no other evidence for that port -> a potential candidate (the MCP path is not known). The port must be in
    the unit / service name; a description never gives a port."""
    for s, unit, port in _service_ports(sup):
        if port in listening and port not in hc:
            kind = "systemd unit" if s["qid"] == "45460" else "Windows service"
            hc[port] = dict(port=port, path="/mcp", transport="unknown", server=unit if _core(unit) else "",
                            source=f"service QID {s['qid']}", confidence="potential", last_found=s.get("last", ""),
                            evidence=f"{kind} {s['name']} ({s['state']}); port {port} listening",
                            note="port from the service name only; MCP path not known - /mcp assumed")


def attach_support(hc, sup):
    """Add services, images and packages of one host to its MCP candidates as supporting evidence (column
    'supporting'): a service whose name has the candidate's port in it or appears in its command, an image or a
    package named in its command or image. MCP libraries (SDKs) are listed on potential process rows only. Confidence
    does not change. A candidate with no server name takes the name of a service that names its port.
    -> notes for MCP items that support no candidate."""
    if not sup:
        return []
    used = set()
    for port, c in hc.items():
        text = " ".join(str(c.get(k) or "") for k in ("evidence", "image", "server")).lower()
        items = []
        for s in sup.get("services", []):
            unit = re.sub(r"\.service$", "", s["name"], flags=re.I)
            by_port = port in re.findall(r"\d+", unit)
            if by_port or _mentions(text, unit):
                kind = "systemd unit" if s["qid"] == "45460" else "Windows service"
                items.append(f"runs as a service: {kind} {s['name']}" + (f" ({s['state']})" if s["state"] else ""))
                used.add(("service", s["name"]))
                if by_port and not c.get("server") and _core(unit):
                    c["server"] = unit
                    c["note"] = "; ".join(x for x in (c.get("note"), f"name from service {s['name']}") if x)
        for i in sup.get("images", []):
            img = i["repo"] + (f":{i['tag']}" if i["tag"] else "")
            if _mentions(text, i["repo"]):
                items.append(f"image {img} on the host")
                used.add(("image", i["repo"]))
        sdks = {}
        for p in sup.get("software", []):
            if p["kind"] == "sdk":
                sdks.setdefault(p["name"], []).append(p)
                continue
            if _mentions(text, p["name"]):
                items.append(f"{'bridge' if p['kind'] == 'bridge' else 'package'} {p['name']} {p['version']}"
                             + (f" ({p['tech']})" if p["tech"] else ""))
                used.add(("software", p["name"]))
        if sdks and str(c.get("source", "")).startswith("process") and c.get("confidence") == "potential":
            libs = [f"{n} {v[0]['version']}" if len(v) == 1 else f"{n} ({len(v)} versions)"
                    for n, v in sorted(sdks.items())]
            items.append("MCP libraries on the host: " + ", ".join(libs[:3]) + (" ..." if len(libs) > 3 else ""))
        if items:
            c["supporting"] = redact("; ".join(dict.fromkeys(items)))[:400]
    notes = []
    for kind, tag, label, key in (("services", "service", "service", "name"), ("images", "image", "image", "repo"),
                                  ("software", "software", "server package", "name")):
        left = sorted({x[key] for x in sup.get(kind, []) if (tag, x[key]) not in used
                       and x.get("kind", "server") == "server"})
        if left:
            notes.append(f"MCP {label}(s) with no MCP server found listening: {', '.join(left[:5])}"
                         + (f" (+{len(left) - 5} more)" if len(left) > 5 else ""))
    return notes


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
    req = urllib.request.Request(api.rstrip("/") + "/api/3.0/fo/appliance/?action=list&output_mode=full"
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
        api.rstrip("/") + "/api/4.0/fo/scan/?" + urllib.parse.urlencode(params), headers=H), t, what)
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
    (the VM API /api/3.0/fo/appliance/ IDs are different and are rejected with 404).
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
