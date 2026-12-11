"""Running AI processes and containers, parsed from the VMDR information-gathered QIDs that list them.

  processes   45517 Windows / 45551 RPM-based Linux / 45565 Debian-based Linux / 45594 macOS
  containers  45367 / 48206 Docker container lists ('_-_' separated), 370440 (docker ps table)

Each row is checked against ai_catalog.classify(): the executable name, the package that owns it and, for
interpreters (python, node, java, uvx, npx, ...), the script or module being run.
"""
from __future__ import annotations

import html
import re

from ai_catalog import classify, classify_image, classify_process, classify_software

PROCESS_QIDS = (45517, 45551, 45565, 45594)
CONTAINER_QIDS = (45367, 48206, 370440)
ALL_QIDS = PROCESS_QIDS + CONTAINER_QIDS

INTERPRETERS = re.compile(r"^(python[\d.]*w?|pythonw|py|node|nodejs|bun|deno|java|javaw|uv|uvx|npx|npm|pnpm|yarn|"
                          r"pipx|ruby|perl|php|dotnet|sh|bash|zsh|cmd|powershell|pwsh|conda|docker|podman|sudo|"
                          r"nohup|env|tini|dumb-init|gunicorn|uvicorn|celery)$", re.I)
EXT = re.compile(r"\.(exe|py|pyw|js|mjs|cjs|ts|jar|sh|bat|cmd|ps1|app|AppImage)$", re.I)
TOKEN = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')
MAX_TOKENS = 12  # only the start of a command line names what runs; later arguments are data


def _base(tok: str) -> str:
    tok = tok.strip("\"'")
    tok = re.split(r"[\\/]", tok.rstrip("\\/"))[-1]
    return EXT.sub("", tok)


def classify_command(exe: str, package: str = "", args: str = "") -> tuple[str, str, str] | None:
    """-> (family, group, matched name) or None."""
    name = _base(exe or "")
    for cand, fn in ((name, classify_process), (package, classify_software)):
        hit = cand and fn(cand)
        if hit:
            return hit[0], hit[1], cand
    if not name or INTERPRETERS.match(name) or not exe:
        toks = TOKEN.findall(args or "")[:MAX_TOKENS]
        for i, t in enumerate(toks):
            t = t.strip("\"'")
            if t in ("-m", "-jar", "run", "exec", "x", "dlx") and i + 1 < len(toks):
                t = toks[i + 1].strip("\"'").split(".")[0] if t == "-m" else toks[i + 1]
            elif t.startswith("-"):
                continue
            b = _base(t)
            if not b or INTERPRETERS.match(b):
                continue
            hit = classify_process(b)
            if hit:
                return hit[0], hit[1], b
    return None


def _table(text: str) -> tuple[list[str], list[list[str]]]:
    lines = [l for l in html.unescape(text or "").splitlines() if l.strip()]
    if not lines:
        return [], []
    hdr = [h.strip() for h in lines[0].split("\t")]
    return hdr, [l.split("\t") for l in lines[1:]]


def unclassified_name(exe: str, args: str = "") -> str:
    """A short, stable name for a process no AI pattern matched: the executable's base name, plus the script or module
    for interpreters ("python3 -m foo" -> "python3: foo"). Never the full command line (it can hold secrets)."""
    name = re.sub(r"\.exe$", "", _base(exe or "") or "", flags=re.I).lower()
    if not name or INTERPRETERS.match(name):
        toks = [t.strip("\"'") for t in TOKEN.findall(args or "")[:MAX_TOKENS]]
        for i, t in enumerate(toks):
            if t in ("-m", "-jar", "run", "exec", "x", "dlx") and i + 1 < len(toks):
                return f"{name or 'interpreter'}: {_base(toks[i + 1]).lower()[:60]}"
            b = _base(t).lower()
            if b and not t.startswith("-") and not INTERPRETERS.match(b) and b != name:
                return f"{name or 'interpreter'}: {b[:60]}"
    return name[:80]


def parse_processes(qid: int, text: str, miss=None) -> list[dict]:
    """Process-list RESULTS -> AI processes only: [{family, group, match, exe, cmd, user, pid, started}].
    miss(name): called for each process no AI pattern matched (for the "unclassified" counts)."""
    hdr, rows = _table(text)
    if not hdr:
        return []
    ix = {h.lower(): i for i, h in enumerate(hdr)}
    g = lambda r, *names: next((r[ix[n]].strip() for n in names if n in ix and ix[n] < len(r) and r[ix[n]].strip()
                                not in ("", "null", "_")), "")
    out, seen = [], set()
    for r in rows:
        if qid == 45517:  # Windows: Name, CommandLine, ExecutablePath, ProcessId, CreationDate
            exe = g(r, "executablepath", "name")
            cmd = g(r, "commandline") or exe
            hit = classify_command(exe, "", cmd)
            user, pid, started = "", g(r, "processid"), g(r, "creationdate")[:14]
        else:  # Linux / macOS ps: COMMAND, RealPath, PackageName, Arguments, User, PID, START
            exe = g(r, "realpath", "command")
            args = g(r, "arguments")
            cmd = (g(r, "command") + (" " + args if args else "")).strip()
            hit = classify_command(exe, g(r, "packagename"), g(r, "command") + " " + args)
            user, pid, started = g(r, "user"), g(r, "pid"), g(r, "start")
        if not hit:
            if miss:
                miss(unclassified_name(exe, cmd if qid == 45517 else g(r, "command") + " " + g(r, "arguments")))
            continue
        key = (hit[0], exe.lower(), cmd[:200].lower())
        if key in seen:
            continue
        seen.add(key)
        out.append({"family": hit[0], "group": hit[1], "match": hit[2], "exe": exe, "cmd": cmd[:400],
                    "user": user, "pid": pid, "started": started, "kind": "process"})
    return out


def _image_name(image: str) -> str:
    """'ghcr.io/open-webui/open-webui:main' -> 'open-webui'; 'ollama/ollama@sha256:..' -> 'ollama'."""
    img = re.split(r"[@]", image or "")[0]
    last = img.split("/")[-1]
    return last.split(":")[0]


def parse_containers(text: str, miss=None) -> list[dict]:
    """Container-list RESULTS -> AI containers only: [{family, group, match, image, name, cmd, status, ports}]."""
    lines = [l for l in html.unescape(text or "").splitlines() if l.strip()]
    rows = []
    if lines and "_-_" in lines[0]:
        hdr = [h.strip().upper() for h in lines[0].split("_-_")]
        for l in lines[1:]:
            f = l.split("_-_")
            rows.append({h: (f[i].strip() if i < len(f) else "") for i, h in enumerate(hdr)})
    elif lines and lines[0].startswith("CONTAINER ID"):
        cols = [m.start() for m in re.finditer(r"\S+(?: \S+)*", lines[0])]
        names = re.findall(r"\S+(?: \S+)*", lines[0])
        for l in lines[1:]:
            rows.append({n: l[s:(cols[i + 1] if i + 1 < len(cols) else None)].strip() for i, (n, s) in enumerate(zip(names, cols))})
    out = []
    for r in rows:
        image, name, cmd = r.get("IMAGE", ""), r.get("NAMES", ""), r.get("COMMAND", "").strip('"')
        hit = None
        for cand, fn in ((image, classify_image), (name, classify_process)):
            c = cand and fn(cand)
            if c:
                hit = (c[0], c[1], _image_name(cand) if fn is classify_image else cand)
                break
        if not hit:
            hit = classify_command("", "", cmd)
        if not hit:
            if miss and (image or name):
                label = _image_name(image)
                if not label or re.fullmatch(r"sha256|(sha256:)?[0-9a-f]{12,64}", label, re.I):
                    label = name or label
                miss("container: " + label.lower()[:80])
            continue
        out.append({"family": hit[0], "group": hit[1], "match": hit[2], "image": image, "name": name,
                    "cmd": cmd[:400], "status": r.get("STATUS", ""), "ports": r.get("PORTS", ""), "kind": "container"})
    return out


def parse(qid: int, text: str, miss=None) -> list[dict]:
    if qid in PROCESS_QIDS:
        return parse_processes(qid, text, miss)
    if qid in CONTAINER_QIDS:
        return parse_containers(text, miss)
    return []
