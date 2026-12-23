#!/usr/bin/env python3
"""
mcp_detect_to_scan.py - Qualys MCP evidence -> TotalAI MCP assets -> TotalAI scans.

Flow:
  1. Detect     QID 48288 "MCP Server Detected" (network probe) with RESULTS and cloud metadata
                (host_metadata=all: EC2 public IP/DNS, instance id, account, region).
  2. Evidence   for those hosts plus every host with QID 5004519 (MCP SDK) or 48301 (MCP Inspector), one call
                for (see mcp_evidence.py):
                  running processes  45517 / 45551 / 45565 / 45594
                  Docker containers  45367   (image, command, host->container ports)
                  listening ports    45472 Windows netstat, 45388 Linux
                  network scan       82023 open TCP ports + the address the scanner reached (Host: headers)
  3. CSAM       (default on, --no-csam) open ports, cloud instance state, public IP per asset.
     Scanner history (default on, --no-scanner-history): QID 45038 start time -> VM scan list -> scan header
     names the scanner that last scanned the host (Qualys external IP or internal appliance); an online internal
     appliance that already scanned the host is preferred for INTERNAL MCP assets. Scan list keeps ~90 days.
  4. Classify   one MCP server per host + HOST port:
                  confidence  confirmed / likely / potential  (see mcp_evidence.py)
                  exposure    external / external-unverified / internal
                Container-aware: a process inside a container is mapped to the port the container
                publishes on the host; container-only ports are not scannable and are dropped.
                Old QID 48288 handshakes (any age) give the MCP path when the command does not.
  5. Scope      only evidence Qualys found in the last --days days (default 30). Terminated cloud
                instances are dropped; stopped ones are listed as SKIP (they can be started again).
  6. Scanner    external* -> EXTERNAL scanner on the public address.
                internal  -> INTERNAL, on the private address, with an ONLINE scanner appliance
                             picked from the appliance list: same subnet, else same cloud account,
                             else same /16 (on-prem). No match -> listed, not launched; set
                             scanner_appliance_id in the plan CSV (or --appliance) to launch it.
  7. plan       table + one CSV with all asset details. Rows below --min-confidence (default likely)
                or already in TotalAI are skip. The CSV may be edited (action, name, url, endpoints,
                scanner_appliance_name, scanner_tags) before apply.
  8. apply      confirm, create assets, launch one scan per asset with its own scanner; results are
                written back into the same CSV. status refreshes scan status later.

plan and check are read-only: only apply writes to TotalAI.

Credentials: QUALYS_USER / QUALYS_PASS (or QUALYS_USERNAME / QUALYS_PASSWORD), optionally from
--env-file. Needs VM API, CSAM (optional) and TotalAI access.

Usage (see --help):
  python3 mcp_detect_to_scan.py check  --pod us02 --env-file .env
  python3 mcp_detect_to_scan.py plan   --pod us02 --env-file .env out/us02.csv
  python3 mcp_detect_to_scan.py apply  --env-file .env out/us02.csv
  python3 mcp_detect_to_scan.py status --env-file .env out/us02.csv
"""
import argparse, base64, csv, io, json, logging, os, re, sys, time, urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mcp_scan_prep as prep                      # noqa: E402  VM detection paging + 48288 classify
import mcp_evidence as mev                        # noqa: E402  processes/containers/ports/CSAM/appliances
from server import totalai                        # noqa: E402  TotalAI asset create + scan launch
import checkpoint                                 # noqa: E402  plan checkpoint/resume, apply journal

__version__ = "1.6.0"                             # semver; every change gets a CHANGELOG.md entry

# step 1 selects hosts with an MCP QID: MCP Server Detected, MCP SDK Detected, MCP Inspector Detected
MCP_SELECT_QIDS = ("48288", "5004519", "48301")
DONE = {"FINISHED", "COMPLETED", "ERROR", "FAILED", "CANCELED", "CANCELLED", "NO_HOST_ALIVE"}
STRONG_48288 = {"definitive"}
WEAK_48288 = {"likely_network", "auth_required", "self_described"}
GONE_STATES = {"TERMINATED", "SHUTTING-DOWN", "DELETED"}      # never scannable again -> dropped from scope
STOPPED_STATES = {"STOPPED", "STOPPING"}                      # + any "...deallocated" (Azure) and GCP TERMINATED
DEFAULT_VERDICTS = STRONG_48288 | WEAK_48288                 # plan --verdicts default
LOG = logging.getLogger("mcp_detect_to_scan")
log = lambda *a: LOG.info(" ".join(str(x) for x in a))
err = lambda *a: LOG.error(" ".join(str(x) for x in a))
prep.log = log                                    # VM API paging / retry messages go to the same log

# The run's clock. plan pins it to the run's start time, and a resumed plan to the start time of the run it resumes, so
# time-based filters (--days, scan-date windows, scan-list ranges) give the same requests and the same results.
RUN_NOW = None


def now_ts():
    return RUN_NOW if RUN_NOW is not None else time.time()


def utcnow():
    return datetime.fromtimestamp(now_ts(), timezone.utc)


prep.clock = now_ts
mev.clock = now_ts


_REAL_URLOPEN = urllib.request.urlopen


def install_api_logging():
    """Log every HTTP call made by this script and its modules (VM API, gateway auth, CSAM, TotalAI):
    method, URL (long query strings shortened), status, duration. Never headers or bodies (credentials)."""
    import urllib.error

    def short(url):
        base, _, q = url.partition("?")
        if q:
            q = urllib.parse.unquote(q)
            q = re.sub(r"\b(ids|qids)=([^&]{60})[^&]*", lambda m: f"{m.group(1)}={m.group(2)}...", q)
            base += "?" + q[:240] + ("..." if len(q) > 240 else "")
        return base

    def logged(req, *args, **kw):
        method = req.get_method() if hasattr(req, "get_method") else "GET"
        url = req.full_url if hasattr(req, "full_url") else str(req)
        t = time.time()
        try:
            r = _REAL_URLOPEN(req, *args, **kw)
        except urllib.error.HTTPError as e:
            err(f"API {method} {short(url)} -> HTTP {e.code} ({time.time() - t:.1f}s)")
            raise
        except Exception as e:
            err(f"API {method} {short(url)} -> {type(e).__name__}: {getattr(e, 'reason', e)} ({time.time() - t:.1f}s)")
            raise
        log(f"API {method} {short(url)} -> {getattr(r, 'status', '?')} ({time.time() - t:.1f}s)")
        return r
    urllib.request.urlopen = logged


def setup_logging(prefix):
    """console + one log file, <prefix>_run.log (prefix None: console only), timestamped INFO and ERROR lines."""
    if prefix:
        os.makedirs(os.path.dirname(os.path.abspath(prefix)) or ".", exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-5s %(message)s", "%Y-%m-%d %H:%M:%S")
    LOG.setLevel(logging.INFO)
    LOG.handlers.clear()
    try:                                          # a Windows console code page cannot show every character
        sys.stderr.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError):
        pass
    handlers = [logging.StreamHandler(sys.stderr)]
    if prefix:
        handlers.append(logging.FileHandler(f"{prefix}_run.log", mode="a", encoding="utf-8"))
    for h, lvl in ((h, logging.INFO) for h in handlers):
        h.setFormatter(fmt)
        h.setLevel(lvl)
        LOG.addHandler(h)
    install_api_logging()
    log(f"mcp-to-totalai {__version__} - run: {' '.join(sys.argv)}")
    if prefix:
        log(f"log file: {prefix}_run.log (INFO + ERROR; grep ' ERROR ' for failures)")

# One CSV per run, edited between plan and apply. Editable columns first.
COLS = ["result", "action", "name", "url", "endpoints", "scanner_type", "scanner_appliance_name",
        "scanner_appliance_id", "scanner_tags", "confidence", "exposure", "warning", "auth",
        "totalai_asset_id", "totalai_scan_id", "scan_status", "scan_date", "totalai_scanner", "error",
        "scanner_match", "source", "server", "note", "evidence", "supporting", "host_id", "qualys_asset_id", "ip", "dns",
        "public_ip", "public_dns", "os", "cloud", "account", "region", "instance_id", "instance_state",
        "agent_last_checked_in", "agent_last_activity", "inventory_last_updated", "last_vm_scan",
        "asset_last_modified", "port_last_seen_csam", "port_listening", "port_open_by_scan", "last_found",
        "last_scanner_scan", "scanner_used", "scanner_used_type", "scanner_used_id", "scanner_used_online",
        "scan_ref", "scan_title", "scan_launched", "scanner_note", "scanner_appliance_vm_id",
        "platform", "api_url", "gateway_url"]
ACTIONS = ("create", "rescan", "skip")


# ================================================================ Qualys calls
def mint_jwt(gateway, user, pw):
    req = urllib.request.Request(gateway.rstrip("/") + "/auth", method="POST",
                                 data=urllib.parse.urlencode({"username": user, "password": pw,
                                                              "token": "true"}).encode(),
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "User-Agent": prep.UA})
    return prep._open(req, 60, "gateway auth").decode().strip()


FAILED = []                                       # host batches whose evidence could not be read (plan is incomplete)


def vm_scope(a):
    """VM detection API filters from the command line: --tags (asset tags by name, any of them)."""
    tags = ",".join(t.strip() for t in (getattr(a, "tags", None) or "").split(",") if t.strip())
    return {"use_tags": "1", "tag_set_by": "name", "tag_include_selector": "any", "tag_set_include": tags} if tags else {}


def detections(api, auth, qids, what, save_dir=None, ids=None, ips=None, scope=None, fatal=True):
    """VM host detection API with RESULTS + cloud metadata. ids are sent in batches of 300, one page each (the page
    limit equals the batch, so it is bounded but costs no extra call); otherwise prep.PAGE hosts per page.
    fatal=False: a batch that fails is logged and added to FAILED, and the other batches are still read."""
    base = {"action": "list", "qids": qids, "show_results": "1", "show_igs": "1", "show_asset_id": "1",
            "host_metadata": "all", "status": "New,Active,Re-Opened", "output_format": "XML",
            "truncation_limit": str(prep.PAGE), **(scope or {})}
    def read(params, label, hosts):
        try:
            with checkpoint.batch():                 # a failed batch is not saved: the next run asks for it again
                return prep.vm_detections(api, auth, params, label, save_dir, fatal=fatal)
        except prep.VMApiError as e:
            FAILED.append(f"{label} ({hosts}): {e}")
            err(f"  {label} FAILED, skipped - its hosts have no evidence in this plan: {e}")
            return []
    if ips:
        return read(dict(base, ips=ips), what, f"IPs {ips}")
    if ids:
        pages, n = [], -(-len(ids) // 300)
        for k in range(0, len(ids), 300):
            pages += read(dict(base, ids=",".join(ids[k:k + 300]), truncation_limit="300"), f"{what} {k // 300 + 1}/{n}",
                          f"hosts {k + 1}-{min(k + 300, len(ids))}")
        return pages
    return prep.vm_detections(api, auth, base, what, save_dir)


def select_qids():
    """QIDs that put a host in scope: the MCP QIDs."""
    return sorted(MCP_SELECT_QIDS, key=int)


def select_label():
    return "an MCP QID (" + ", ".join(MCP_SELECT_QIDS) + ")"


def host_ids(pages):
    return {h.findtext("ID") for b in pages for h in ET.fromstring(b).iter("HOST") if h.findtext("ID")}


def host_details(pages):
    """HOST ID -> asset details incl. cloud metadata (public IP/DNS, instance, account, region)."""
    out = {}
    for body in pages:
        for h in ET.fromstring(body).iter("HOST"):
            t = lambda tag: (h.findtext(tag) or "").strip()
            md = {}
            for a in h.iter("ATTRIBUTE"):
                n, v = (a.findtext("NAME") or "").strip(), (a.findtext("VALUE") or "").strip()
                if n and v:
                    md[n.rsplit("/", 1)[-1]] = v          # latest/meta-data/public-ipv4 -> public-ipv4
            d = out.setdefault(t("ID"), {})
            for k, v in dict(host_id=t("ID"), asset_id=t("ASSET_ID"), ip=t("IP"), dns=t("DNS") or t("NETBIOS"),
                             os=t("OS"),
                             cloud=" ".join(filter(None, (t("CLOUD_PROVIDER"), t("CLOUD_SERVICE")))),
                             instance_id=t("CLOUD_RESOURCE_ID") or t("EC2_INSTANCE_ID") or md.get("instanceId", ""),
                             public_ip=md.get("public-ipv4") or md.get("publicIpv4") or md.get("publicIpAddress", ""),
                             public_dns=md.get("public-hostname") or md.get("publicDnsName", ""),
                             account=md.get("accountId") or md.get("subscriptionId") or md.get("projectId", ""),
                             region=md.get("region") or md.get("location") or md.get("availabilityZone", "")).items():
                if v and not d.get(k):
                    d[k] = v
    return out


# ================================================================ helpers
def _gcp(c):
    return bool(re.match(r"\s*(gcp|google)", c.get("cloud") or "", re.I))


def machine_gone(c):
    """Instance no longer exists. GCP TERMINATED is a stopped VM (it can be started again), so it is not gone."""
    st = (c.get("instance_state") or "").upper()
    return st in GONE_STATES and not (st == "TERMINATED" and _gcp(c))


def machine_stopped(c):
    st = (c.get("instance_state") or "").upper()
    return st in STOPPED_STATES or "DEALLOCATED" in st or (st == "TERMINATED" and _gcp(c))


def scan_date(v):
    """TotalAI scanDate (epoch ms, or already a date string) -> ISO string; never raises."""
    if v in (None, ""):
        return ""
    if isinstance(v, (int, float)) or re.fullmatch(r"\d+(\.\d+)?", str(v).strip()):
        try:
            return datetime.fromtimestamp(float(v) / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OverflowError, OSError):
            pass
    return str(v)


def recent(iso, cutoff):
    if not cutoff:
        return True
    if not iso:
        return False
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")) >= cutoff
    except ValueError:
        return True


def url_parts(url):
    m = re.match(r"^(https?)://([^/:]+)(?::(\d+))?(/[^?#]*)?", url or "", re.I)
    return (m.group(1).lower(), m.group(2), m.group(3) or "", m.group(4) or "") if m else ("", "", "", "")


def save(path, rows, cols=None):
    if not rows:
        return
    keys = cols or list(dict.fromkeys(k for r in rows for k in r))
    buf = io.StringIO(newline="")
    w = csv.DictWriter(buf, fieldnames=keys, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({k: ",".join(v) if isinstance(v, list) else
                    (json.dumps(v) if isinstance(v, dict) else v) for k, v in r.items()})
    try:                                          # temporary file + os.replace: a kill never leaves half a CSV
        checkpoint.atomic_write(path, buf.getvalue().encode("utf-8"))
    except PermissionError as e:
        sys.exit(f"cannot write {path}: {e.strerror or e} - is it open in another program (Excel)? Close it and "
                 "run again")
    log(f"-> {path}")


ACTION_LABEL = {"create": "CREATE + SCAN", "reuse": "RESCAN", "skip": "SKIP"}


def show_assets(planned, scan=True):
    """Print the TotalAI MCP assets this run would create / scan / skip."""
    hdr = ("#", "ACTION", "CONFIDENCE", "EXPOSURE", "STATE", "ASSET NAME", "URL", "SCANNER", "HOST", "LAST FOUND",
           "AGENT SEEN", "NOTE")
    rows = []
    for i, p in enumerate(planned, 1):
        label = ACTION_LABEL[p["action"]]
        if not scan and p["action"] != "skip":
            label = "CREATE" if p["action"] == "create" else "SKIP"
        sc = p.get("scanner_type") or "-"
        if sc == "INTERNAL":
            sc = f"TAG:{p['scanner_tags']}" if p.get("scanner_tags") else \
                f"INT:{p.get('scanner_appliance_name') or 'none'}"
        url = p["url"] + (p["endpoints"][0] if p.get("endpoints") else "")
        rows.append((str(i), label, p.get("confidence") or "-", p.get("exposure") or "-",
                     p.get("instance_state") or "-", p["name"], url, sc,
                     p.get("dns") or p.get("ip") or "-", (p.get("last_found") or "-")[:10],
                     (p.get("agent_last_checked_in") or "-")[:10],
                     "; ".join(x for x in ((p.get("warning") or "").strip(), (p.get("note") or "").strip()) if x)))
    cap = (4, 13, 10, 19, 10, 36, 72, 22, 30, 10, 10)
    w = [min(max(len(r[c]) for r in rows + [hdr]), cap[c]) for c in range(len(hdr) - 1)]
    line = lambda r: "  ".join(v[:w[c]].ljust(w[c]) for c, v in enumerate(r[:-1])) + ("  " + r[-1][:160] if r[-1] else "")
    log(f"TotalAI MCP assets ({len(planned)}):")
    log(line(hdr))
    log("  ".join("-" * x for x in w))
    for r in rows:
        log(line(r))
    counts = {}
    for r in rows:
        counts[r[1]] = counts.get(r[1], 0) + 1
    log("  ".join(f"{k}: {v}" for k, v in counts.items()) + "   |   " +
          "  ".join(f"{c}: {sum(r[2] == c for r in rows)}" for c in ("confirmed", "likely", "potential")) + "   |   " +
          "  ".join(f"{s}: {n}" for s, n in sorted({r[4]: sum(x[4] == r[4] for x in rows) for r in rows}.items())) + "   |   " +
          "  ".join(f"{x}: {sum(r[3] == x for r in rows)}" for x in ("external", "external-unverified", "internal")))


def totalai_appliances(gw, tok):
    """TotalAI-launchable scanner appliances: the /tas appliance list, else appliances TotalAI already uses as an
    asset default scanner. Never raises - internal rows without an ID are skipped with a note instead."""
    try:
        tas = mev.tas_appliances(gw, tok, totalai._call)
        if tas:
            return tas
        err("      TotalAI appliance list (/tas/rest/appliance/1.0/search) is empty")
    except Exception as e:                                   # noqa: BLE001
        err(f"      TotalAI appliance list (/tas/rest/appliance/1.0/search) failed: {e}")
    try:
        tas = mev.totalai_scanner_ids(gw, tok, totalai._call)
        log(f"      fallback: {len(tas)} appliance ID(s) from TotalAI assets' default scanner"
            + ("" if tas else " - pass --appliance <TotalAI appliance ID> for internal MCP servers"))
        return tas
    except Exception as e:                                   # noqa: BLE001
        err(f"      fallback appliance lookup failed: {e} - pass --appliance <TotalAI appliance ID>")
        return []


def refresh_status(gw, tok, rows):
    """Update scan_status / scan_date / scanner_used_by_totalai on result rows that have a scan_id."""
    n = 0
    for r in rows:
        sid = str(r.get("totalai_scan_id") or r.get("scan_id") or "").strip()
        if not sid:
            continue
        try:
            st = totalai.scan_status(gw, tok, sid)
        except totalai.TotalAIError as e:
            err(f"  scan {sid}: {e}")
            continue
        r["scan_status"] = str(st.get("status") or st.get("scanStatus") or "").upper()
        if st.get("scanDate"):
            r["scan_date"] = scan_date(st["scanDate"])
        r["totalai_scanner"] = (st.get("scanner") or {}).get("name") or ("Qualys external" if r.get(
            "scanner_type") == "EXTERNAL" else r.get("totalai_scanner", ""))
        n += 1
    return n


def finalize_scanners(gw, tok, planned, merged, appliances_csv, appliance=None, scanner_tag=None):
    """Apply --appliance / --scanner-tag, resolve every INTERNAL row to a TotalAI appliance ID or tag pool
    (by ID or name), skip rows that cannot be launched, and write the appliances CSV to choose from."""
    ints = [p for p in planned if p["scanner_type"] == "INTERNAL"]
    for p in ints:
        if scanner_tag:
            p["scanner_tags"] = scanner_tag
        elif appliance:
            p.update(scanner_appliance_id=appliance, scanner_appliance_name="", scanner_tags="",
                     scanner_match="--appliance")
    if not ints:
        return
    known = [dict(tas_id=x["id"], name=x["name"], connected=x.get("online"), lan_ip=x.get("lan_ip") or x.get("ip", ""),
                  tags=x.get("tags", []), vm_id=x.get("vm_id", ""), account=x.get("account", ""),
                  nets=x.get("nets", [])) for x in (merged or []) if x.get("id")] or totalai_appliances(gw, tok)
    if known:
        save(appliances_csv, [dict(
            totalai_appliance_id=t["tas_id"], name=t["name"],
            connected={True: "yes", False: "no"}.get(t.get("connected"), "unknown"), lan_ip=t.get("lan_ip", ""),
            tags="; ".join(f"{g['name']} ({g['id']})" for g in t.get("tags") or []),
            vm_appliance_id=t.get("vm_id", ""), cloud_account=t.get("account", ""),
            subnets="; ".join(str(n) for n in t.get("nets") or [])) for t in
            sorted(known, key=lambda t: (t.get("connected") is not True, t["name"].lower()))],
            ["totalai_appliance_id", "name", "connected", "lan_ip", "tags", "vm_appliance_id", "cloud_account",
             "subnets"])
    else:
        err("no TotalAI appliance list - internal MCP servers cannot be checked or launched")
    if known and (appliance or scanner_tag):             # a wrong flag value is a typo: stop, show the choices
        probe = dict(scanner_type="INTERNAL", scanner_tags=scanner_tag or "", scanner_appliance_id=appliance or "",
                     scanner_appliance_name="", warning="")
        why = mev.resolve_scanner(probe, known)
        if why:
            tags = sorted({g["name"] for t in known for g in t.get("tags") or []})
            sys.exit(f"{'--scanner-tag ' + scanner_tag if scanner_tag else '--appliance ' + appliance}: {why}.\n"
                     f"  appliances: {', '.join(t['name'] for t in known)}\n  tags: {', '.join(tags) or 'none'}")
    for p in ints:                                       # skip rows are checked too, so an edit to rescan is safe
        why = mev.resolve_scanner(p, known) if known else "no TotalAI appliance list"
        if why:
            if p["action"] != "skip":
                p["action"] = "skip"
            p["warning"] = ((p.get("warning") or "") + "; " + why).strip("; ")


def wait_scans(gw, tok, results, timeout, every=60):
    end = time.time() + timeout
    pending = [r for r in results if r.get("scan_id")]
    while pending and time.time() < end:
        time.sleep(every)
        refresh_status(gw, tok, pending)
        for r in [r for r in pending if r.get("scan_status") in DONE]:
            log(f"  scan {r['scan_id']} ({r['name']}): {r['scan_status']}")
            pending.remove(r)
        if pending:
            log(f"  {len(pending)} scan(s) still running ...")
    for r in pending:
        log(f"  scan {r['scan_id']}: still {r.get('scan_status')} after {timeout}s - re-check later with --status")


# ================================================================ candidates
def found_since(a):
    """--days N (default 30) -> 'YYYY-MM-DDTHH:MM:SSZ' N days ago: Qualys returns only detections found since then
    (classic detection_processed_after / new detectionUpdatedDateTime.after). --days 0 -> None (no limit)."""
    days = getattr(a, "days", 0) or 0
    return (utcnow() - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ") if days > 0 else None


def found_label(a):
    return f"detected in the last {a.days} day(s)" if found_since(a) else "detected at any time"


def hld_target(a, ids=None):
    """The new API's hostTarget for this run: host IDs, IPs, tags (any of them), or every host (asset group All)."""
    t = {}
    if ids:
        t["hostIds"] = [int(i) for i in ids]
    elif a.ips:
        t["ip"] = {"addresses": a.ips}
    tags = [x.strip() for x in (getattr(a, "tags", None) or "").split(",") if x.strip()]
    if tags:
        t["tag"] = {"selectBy": "NAME", "includedNames": tags, "includedJoin": "ANY"}
    return t or {"assetGroup": {"agTitles": ["All"]}}


def scan_years(a):
    """12-month scan-date windows the new API reads: --scan-years, raised to cover --days (--days 0 = all: 5 years)."""
    days = getattr(a, "days", 0) or 0
    need = -(-days // (prep.HLD_WINDOW_DAYS - 1)) if days else 5
    return max(getattr(a, "scan_years", 1) or 1, need)


def fetch_hld(a, gw, tok, ids):
    """fetch() through the new host detection API -> (48288 pages, evidence pages) in the classic XML layout, or
    raises prep.HLDUnavailable."""
    qids = [prep.QID_SERVER] + [int(q) for q in mev.EVIDENCE_QIDS.split(",")]
    years = scan_years(a)
    if a.ips or ids:
        scope_ids = ids
    else:
        log(f"[1/6] hosts with {select_label()} ({'tags ' + a.tags if a.tags else 'all hosts'}"
            f", scanned in the last {years * 12} months, {found_label(a)}) - new host detection API, IDs only")
        scope_ids = sorted(host_ids(prep.hld_detections(gw, tok, {
            "hostTarget": hld_target(a),
            "qidFilter": {"selectBy": "QIDS", "includeQids": [int(q) for q in select_qids()]},
            "showIgs": True, "showResults": False}, "ai-hosts", a.save_xml, years,
            found_since=found_since(a))), key=int)
        log(f"      {len(scope_ids)} host(s)")
        if not scope_ids:
            return [], []
    log(f"[2/6] QID {prep.QID_SERVER} results, processes, containers, listening ports and network-scan ports" +
        (f" for {len(scope_ids)} host(s)" if scope_ids else f" (IPs {a.ips})"))
    body = {"qidFilter": {"selectBy": "QIDS", "includeQids": qids}, "showIgs": True, "showResults": True,
            "showAssetId": True, "hostMetadata": "all"}
    if not scope_ids:
        pages = prep.hld_detections(gw, tok, dict(body, hostTarget=hld_target(a)), "detections", a.save_xml, years,
                                    found_since=found_since(a))
        return hints_hld(a, gw, tok, ids, body, years, pages), pages
    pages, step = [], 1000
    n = -(-len(scope_ids) // step)
    for k in range(0, len(scope_ids), step):
        label = f"detections {k // step + 1}/{n}"
        try:
            with checkpoint.batch():
                pages += prep.hld_detections(gw, tok, dict(body, hostTarget={"hostIds": [int(i) for i in
                                                                                         scope_ids[k:k + step]]},
                                                           assetsPerPage=step), label, a.save_xml, years,
                                             found_since=found_since(a))
        except (prep.VMApiError, prep.HLDUnavailable) as e:
            FAILED.append(f"{label} (hosts {k + 1}-{min(k + step, len(scope_ids))}): {e}")
            err(f"  {label} FAILED, skipped - its hosts have no evidence in this plan: {e}")
    return hints_hld(a, gw, tok, ids, body, years, pages), pages


def hints_hld(a, gw, tok, ids, body, years, pages):
    """QID 48288 at any date (new API), for MCP paths only. Without --days the evidence pages already have it."""
    if not found_since(a):
        return pages
    log(f"      QID {prep.QID_SERVER} at any date, for MCP paths only (confirmed still needs one in the last "
        f"{a.days} day(s))")
    try:
        with checkpoint.batch():
            return _hints_hld(a, gw, tok, ids, body, years)
    except (prep.VMApiError, prep.HLDUnavailable) as e:
        FAILED.append(f"mcp-path-hints: {e}")
        err(f"  mcp-path-hints FAILED - using QID {prep.QID_SERVER} from the last {a.days} day(s) only: {e}")
        return pages


def _hints_hld(a, gw, tok, ids, body, years):
    """QID 48288 at any date for the MCP paths, then the container QIDs of those hosts (new API)."""
    q = prep.hld_detections(gw, tok, dict(body, hostTarget=hld_target(a, ids),
                                          qidFilter={"selectBy": "QIDS", "includeQids": [prep.QID_SERVER]}),
                            "mcp-path-hints", a.save_xml, years)
    hids = sorted(host_ids(q), key=int)
    if not hids:
        return q
    evq = [int(x) for x in mev.CONTAINER_QIDS]
    return q + prep.hld_detections(gw, tok, dict(body, hostTarget={"hostIds": [int(h) for h in hids]},
                                                 qidFilter={"selectBy": "QIDS", "includeQids": evq}),
                                   "mcp-path-hints-containers", a.save_xml, years)


def fetch(a, api, auth, gw=None, tok=None):
    """-> (48288 pages, evidence pages)"""
    if a.from_xml:
        pages = []
        for x in a.from_xml:
            with open(x, "rb") as f:
                pages.append(f.read())
        return pages, pages                       # parsers pick the QIDs they need
    ids = [i.strip() for i in a.ids.split(",") if i.strip()] if a.ids else None
    if ids and not all(i.isdigit() for i in ids):
        sys.exit(f"--ids takes numeric VM host IDs, comma-separated: {', '.join(i for i in ids if not i.isdigit())}")
    use_new = getattr(a, "vm_api", "auto") != "classic" and gw and tok
    if use_new and (ids or a.ips) and getattr(a, "tags", None):
        # the new API's host target is "any of" (host IDs OR tags); the classic API narrows IDs/IPs BY the tags
        if a.vm_api == "new":
            sys.exit("--vm-api new cannot combine --ids / --ips with --tags (the new API would return hosts matching "
                     "either); drop one of them, or use --vm-api classic")
        log("      --ids / --ips with --tags: using the classic VM API (the new API cannot narrow IDs by tag)")
        use_new = False
    a.vm_api_used = "new" if use_new else "classic"
    if use_new:
        try:
            return fetch_hld(a, gw, tok, ids)
        except prep.HLDUnavailable as e:
            if a.vm_api == "new":
                sys.exit(f"new host detection API not usable on this platform / subscription: {e}\n"
                         f"run again without --vm-api new (or with --vm-api classic)")
            log(f"      new host detection API not available here ({e}) - using the classic VM API")
        except prep.VMApiError as e:
            if a.vm_api == "new":
                sys.exit(f"new host detection API failed: {e}\nrun again, or use --vm-api classic")
            err(f"      new host detection API failed ({e}) - using the classic VM API instead")
        a.vm_api_used = "classic"
    scope = f"IPs {a.ips}" if a.ips else (f"{len(ids)} host id(s)" if ids else "whole subscription")
    vs = vm_scope(a)
    if vs:
        scope += f", tags {vs['tag_set_include']}"
    scope += f", {found_label(a)}"
    tag_scope = vs
    if found_since(a):                            # only detections found in the --days window
        vs = dict(vs, detection_processed_after=found_since(a))
    # The detection API reads every host in scope on each call, however few match (a whole large subscription can take
    # hours per call). So the whole subscription is read ONCE, for host IDs only (no RESULTS, ~20x less data); QID
    # 48288 results and the evidence are then read together, limited to those host IDs.
    qids = f"{prep.QID_SERVER},{mev.EVIDENCE_QIDS}"
    if a.ips or ids:
        scope_ids = ids
    else:
        log(f"[1/6] hosts with {select_label()} on {api} ({scope}) - one pass, IDs only")
        scope_ids = sorted(host_ids(prep.vm_detections(api, auth, {
            "action": "list", "qids": ",".join(select_qids()), "show_results": "0", "show_igs": "1",
            "status": "New,Active,Re-Opened", "truncation_limit": "1000", "output_format": "XML", **vs},
            "ai-hosts", a.save_xml)), key=int)
        log(f"      {len(scope_ids)} host(s)")
        if not scope_ids:
            return [], []
    log(f"[2/6] QID {prep.QID_SERVER} results, processes, containers, listening ports and network-scan ports" +
        (f" for {len(scope_ids)} host(s)" if scope_ids else f" ({scope})"))
    pages = detections(api, auth, qids, "detections", a.save_xml, ids=scope_ids,
                       ips=a.ips if not scope_ids else None, scope=vs, fatal=False)
    if not found_since(a):
        return pages, pages                       # parsers pick the QIDs they need
    # QID 48288 at any date, for MCP paths only (a confirmed server still needs one in the --days window)
    log(f"      QID {prep.QID_SERVER} at any date, for MCP paths only (confirmed still needs one in the last "
        f"{a.days} day(s))")
    hints = detections(api, auth, str(prep.QID_SERVER), "mcp-path-hints", a.save_xml, ids=ids, ips=a.ips,
                       scope=tag_scope, fatal=False)
    hids = sorted(host_ids(hints), key=int)
    if hids:
        hints += detections(api, auth, ",".join(mev.CONTAINER_QIDS), "mcp-path-hints-containers", a.save_xml, ids=hids,
                            fatal=False)
    return (hints or pages), pages


def fetch_support(a, api, auth, gw, tok, ids, qids, what):
    """Supporting-evidence QIDs (services, images, installed software) for the given host IDs only, through the same
    VM API as the evidence (new host detection API or classic). A batch that fails is logged and added to FAILED."""
    if not ids:
        return []
    if getattr(a, "vm_api_used", "classic") == "new":
        body = {"qidFilter": {"selectBy": "QIDS", "includeQids": [int(q) for q in qids]}, "showIgs": True,
                "showResults": True, "showAssetId": True}
        pages, step = [], 1000
        n = -(-len(ids) // step)
        for k in range(0, len(ids), step):
            label = f"{what} {k // step + 1}/{n}"
            try:
                with checkpoint.batch():
                    pages += prep.hld_detections(gw, tok, dict(body, hostTarget={"hostIds": [int(i) for i in
                                                                                             ids[k:k + step]]},
                                                               assetsPerPage=step), label, a.save_xml, scan_years(a),
                                                 found_since=found_since(a))
            except (prep.VMApiError, prep.HLDUnavailable) as e:
                FAILED.append(f"{label} (hosts {k + 1}-{min(k + step, len(ids))}): {e}")
                err(f"  {label} FAILED, skipped - its hosts have no supporting evidence in this plan: {e}")
        return pages
    vs = vm_scope(a)
    if found_since(a):
        vs = dict(vs, detection_processed_after=found_since(a))
    return detections(api, auth, ",".join(qids), what, a.save_xml, ids=list(ids), scope=vs, fatal=False)


def build(a, det_pages, ev_pages, verdicts, cutoff, csam_lookup, appliance_list, scanner_lookup=None,
          support_lookup=None):
    """-> (candidates, det_rows). csam_lookup(asset_ids) -> {asset_id: csam}; appliance_list() -> [...];
    scanner_lookup(hosts, apps) -> {host_id: which scanner last scanned it};
    support_lookup(host_ids, service_host_ids) -> supporting-evidence pages (all SUPPORT_QIDS for host_ids, the
    service lists only for service_host_ids); None: the supporting QIDs are read from ev_pages (--from-xml, tests)."""
    hosts = host_details(ev_pages if det_pages is ev_pages else det_pages + ev_pages)
    ev = mev.collect(ev_pages)
    # with --days, det_pages = QID 48288 at any date + the containers of those hosts (for MCP paths only)
    ev_paths = ev if det_pages is ev_pages else mev.collect(det_pages)
    det_rows = prep.parse(det_pages, qids={prep.QID_SERVER}) if det_pages else []
    d48 = {}
    for r in det_rows:
        if r.get("port"):
            d48.setdefault((r["host_id"], str(r["port"])), []).append(r)

    empty = dict(processes={}, containers=[], listening=set(), net_open=set(), reached=set(), last={},
                 has_listen_data=False, scanner_scan={}, portless=[], listen_owner={}, loopback_procs=[])
    pre, pre_notes = {}, {}
    for hid in set(ev) | {k[0] for k in d48}:
        pre[hid], pre_notes[hid] = mev.host_candidates(ev.get(hid, empty))
    mcp_hosts = {h for h, c in pre.items() if c} | {k[0] for k in d48}
    # scanner-only host records (IP-tracked, network scan only) that are the public address of an agent host
    agent_hosts = {h for h in set(ev) | mcp_hosts if ev.get(h, empty)["processes"] or ev.get(h, empty)["has_listen_data"]
                   or ev.get(h, empty)["containers"]}
    asked = set()                                     # CSAM: only for hosts with (possible) MCP servers

    def csam_for(hids):
        ids = sorted({hosts.get(h, {}).get("asset_id") for h in hids} - asked - {None, ""}, key=int)
        asked.update(ids)
        return csam_lookup(ids) if csam_lookup and ids else {}
    csam = csam_for(mcp_hosts)
    merged = merge_scanner_records(hosts, csam, ev, d48, agent_hosts, empty, cutoff)
    mcp_hosts = {merged.get(h, h) for h in mcp_hosts}
    # services, images, installed software: evidence only - read for the hosts that need it
    if support_lookup:
        svc_only = sorted({h for h in agent_hosts if ev.get(h, empty)["listening"]} - mcp_hosts, key=int)
        sup_pages = support_lookup(sorted((h for h in mcp_hosts if h.isdigit()), key=int), svc_only)
    else:
        sup_pages = ev_pages
    support = mev.collect_support(sup_pages)
    svc_hosts = {hid for hid, sup in support.items() if mev.service_ports(sup)} - mcp_hosts
    csam.update(csam_for(mcp_hosts | svc_hosts))      # hosts merged in or found by the service rule
    for hid in svc_hosts:                             # a running MCP service with a listening port in its name
        probe = {}
        ports = ev.get(hid, empty)["listening"] | set(csam.get(hosts.get(hid, {}).get("asset_id"), {})
                                                      .get("open_ports", ()))
        mev.service_candidates(probe, support[hid], ports)
        if probe:
            mcp_hosts.add(merged.get(hid, hid))

    # MCP path per (image, container port), learned from QID 48288 handshakes on ANY host running that image
    image_path = {}
    for (dh, port), rows in d48.items():
        best = next((r for r in sorted(rows, key=lambda r: r.get("last_found") or "", reverse=True)
                     if r["verdict"] in STRONG_48288), None)
        rpath = url_parts(best.get("url"))[3] if best else ""
        if not rpath or rpath == "/":
            continue
        for c in ev_paths.get(dh, empty)["containers"]:
            for hp, cp in c["pub"]:
                if hp == port:
                    image_path.setdefault((c["image"], cp), (rpath, (best.get("last_found") or "")[:10], dh))

    cands, notes = [], {}
    for hid in sorted(mcp_hosts, key=lambda x: int(x) if x.isdigit() else 0):
        h = dict(hosts.get(hid, {}))
        cs = csam.get(h.get("asset_id"), {})
        h["public_ip"] = h.get("public_ip") or cs.get("public_ip", "")
        h["public_dns"] = h.get("public_dns") or cs.get("public_dns", "")
        h["cloud"] = h.get("cloud") or cs.get("cloud_provider", "")
        for k in ("instance_state", "agent_last_checked_in", "agent_last_activity", "inventory_last_updated",
                  "last_vm_scan", "asset_last_modified"):
            h[k] = cs.get(k, "")
        e = ev.get(hid, empty)
        hc, hn = mev.host_candidates(e, frozenset(cs.get("open_ports", ())))
        notes[hid] = hn
        up = lambda p: p in e["listening"] or p in cs.get("open_ports", ()) or p in e["net_open"]
        # QID 48288: confirms, or adds, servers; old handshakes supply the MCP path
        for (dh, port), rows in d48.items():
            if dh != hid:
                continue
            best = max(rows, key=lambda r: (r["verdict"] in STRONG_48288, r.get("last_found") or ""))
            _, rhost, _, rpath = url_parts(best.get("url"))
            fresh = recent(best.get("last_found"), cutoff)
            c = hc.get(port)
            if c and best["verdict"] in STRONG_48288:
                if rpath and rpath != "/" and ("path" in (c.get("note") or "") or c["path"] != rpath):
                    c["path"] = rpath
                    c["note"] = re.sub(r";?\s*MCP path not in the command - /mcp assumed", "", c["note"]).strip("; ")
                    c["note"] = (c["note"] + "; " if c["note"] else "") + \
                        f"path from QID 48288 handshake ({(best.get('last_found') or '')[:10]})"
                    if c["confidence"] == "potential" and up(port) and "front" not in c["note"]:
                        c["confidence"] = "likely"
                elif rpath == "/" and "/mcp assumed" in (c.get("note") or ""):
                    c["path"] = "/"                   # the handshake answered at /, not at the assumed /mcp
                    c["note"] = re.sub(r";?\s*MCP path not in the command - /mcp assumed", "", c["note"]).strip("; ")
                    c["note"] = (c["note"] + "; " if c["note"] else "") + \
                        f"MCP answered at / in QID 48288 handshake ({(best.get('last_found') or '')[:10]})"
                if fresh:
                    if best.get("server"):
                        c["server"] = best["server"]      # the server's own name (serverInfo), confirmed rows only
                    c.update(confidence="confirmed", source=c["source"] + " + QID 48288")
                    c["last_found"] = max(c["last_found"] or "", best.get("last_found") or "")
                c["probe_host"] = rhost
            elif c and best["verdict"] == "auth_required":
                c["auth_hint"] = c.get("auth_hint") or AUTH_48288
            elif not c and best["verdict"] in verdicts | STRONG_48288 and fresh:
                hc[port] = dict(port=port, path=rpath if rpath and (rpath != "/" or best["verdict"] in STRONG_48288) else "/mcp",
                                transport=best.get("transport") or "", server=best.get("server") or "",
                                source=f"QID {prep.QID_SERVER}",
                                confidence="confirmed" if best["verdict"] in STRONG_48288 else "potential",
                                last_found=best.get("last_found") or "", evidence=best.get("evidence") or "",
                                note="" if best["verdict"] in STRONG_48288 else f"QID 48288 verdict {best['verdict']}",
                                probe_host=rhost)
        for port, c in hc.items():
            hint = image_path.get((c.get("image"), c.get("cport")))
            if hint and "MCP path not in the command" in (c.get("note") or ""):
                c["path"] = hint[0]
                c["note"] = re.sub(r";?\s*MCP path not in the command - /mcp assumed", "", c["note"]).strip("; ")
                c["note"] = (c["note"] + "; " if c["note"] else "") + \
                    f"path {hint[0]} from a QID 48288 handshake with image {c['image']} ({hint[1]})"
                if c["confidence"] == "potential" and not c.get("front") and up(port):
                    c["confidence"] = "likely"
        mev.service_candidates(hc, support.get(hid), e["listening"] | set(cs.get("open_ports", ())))
        notes[hid] = notes[hid] + mev.attach_support(hc, support.get(hid))
        for port, c in hc.items():
            if not recent(c.get("last_found"), cutoff):
                continue
            row = dict(c, **{k: h.get(k, "") for k in ("host_id", "asset_id", "ip", "dns", "public_ip", "public_dns",
                                                       "os", "cloud", "account", "region", "instance_id",
                                                       "instance_state", "agent_last_checked_in",
                                                       "agent_last_activity", "inventory_last_updated",
                                                       "last_vm_scan", "asset_last_modified")})
            row["port_last_seen_csam"] = cs.get("port_seen", {}).get(port, "")
            reached = set(e["reached"])
            if c.get("probe_host") and not totalai.is_private_host(c["probe_host"]):
                reached.add((c["probe_host"].lower(), port))
            row["exposure"] = mev.exposure(h, port, reached)
            row["port_listening"] = "yes" if (port in e["listening"] or port in cs.get("open_ports", ())) else \
                ("no" if e["has_listen_data"] or cs.get("open_ports") else "unknown")
            row["port_open_by_scan"] = "yes" if port in e["net_open"] or any(p == port for _, p in reached) else "no"
            cands.append(row)
    if cutoff:
        log(f"      {len(cands)} MCP server(s) with evidence from the last {a.days} day(s)")
    # out of scope: cloud instances that no longer exist (they can never be scanned again)
    gone = [c for c in cands if machine_gone(c)]
    if gone:
        hosts_gone = sorted({f"{c.get('dns') or c.get('ip')} ({c['instance_state'].lower()})" for c in gone})
        log(f"      out of scope: {len(gone)} MCP server(s) on {len(hosts_gone)} terminated instance(s): "
            + ", ".join(hosts_gone))
        cands = [c for c in cands if c not in gone]

    # which scanner last scanned each MCP host (QID 45038 time -> VM scan list -> scan header)
    apps = None
    sh = {}
    if scanner_lookup and cands:
        want = {}
        for c in cands:
            internal = c["exposure"] == "internal" or a.scanner == "INTERNAL"     # the same rule as the scanner choice
            if a.scanner == "EXTERNAL" or not internal:
                continue                              # external scans need no appliance: skip the slow scan fetches
            e = ev.get(c["host_id"], empty)
            want[c["host_id"]] = dict(start=e["scanner_scan"].get("start", ""),
                                      addrs=[x for x in (c.get("ip"), c.get("public_ip"), c.get("dns"),
                                                         c.get("public_dns")) if x])
        if any(w["start"] for w in want.values()):
            apps = appliance_list() if appliance_list else []
        sh = scanner_lookup(want, apps or []) if want else {}
    for c in cands:
        e = ev.get(c["host_id"], empty)
        c.update({k: "" for k in ("scanner_used", "scanner_used_type", "scanner_used_id", "scanner_used_online",
                                  "scan_ref", "scan_title", "scan_launched", "scanner_note")})
        c["last_scanner_scan"] = e["scanner_scan"].get("start", "")
        c.update(sh.get(c["host_id"], {}))

    # scanner per candidate
    for c in cands:
        st = (c.get("instance_state") or "").upper()
        if machine_stopped(c):
            c["warning"] = f"cloud instance is {st.lower()}{' (GCP: stopped)' if st == 'TERMINATED' else ''} - " \
                           "start it, then re-run"
        internal = c["exposure"] == "internal" or a.scanner == "INTERNAL"
        if a.scanner == "EXTERNAL" or (a.scanner == "auto" and not internal):
            addr = c.get("public_dns") or c.get("public_ip") or c.get("probe_host") or c.get("ip")
            c.update(scanner_type="EXTERNAL", scanner_appliance_id="", scanner_appliance_name="", scanner_match="")
            if totalai.is_private_host(addr or ""):
                c["warning"] = (c.get("warning", "") + "; private address - EXTERNAL scanner cannot reach it").strip("; ")
        else:
            addr = c.get("ip") or c.get("probe_host")
            used = next((x for x in (apps or []) if c.get("scanner_used_type") == "INTERNAL" and
                         x.get("id") and x["id"] in (c.get("scanner_used_id") or "").split(" | ")), None)
            if a.appliance:
                app, how = dict(id=a.appliance, name=a.appliance), "--appliance"
            elif used and used.get("online"):
                app, how = used, f"scanned this host on {c['scan_launched'][:10]} ({c['scan_ref']})"
            else:
                if apps is None:
                    apps = appliance_list() if appliance_list else []
                app, how = mev.pick_appliance(c, apps)
                if used:
                    how = f"{how}; {used['name']} scanned this host before but is offline"
            if app and not app.get("id"):
                how = f"{how}; {app['name']} is not in the TotalAI appliance list - set scanner_appliance_id"
            c.update(scanner_type="INTERNAL", scanner_appliance_id=(app or {}).get("id", ""),
                     scanner_appliance_vm_id=(app or {}).get("vm_id", ""),
                     scanner_appliance_name=(app or {}).get("name", ""), scanner_match=how)
        scheme = "https" if c["port"] == "443" else "http"
        c["url"] = f"{scheme}://{addr}:{c['port']}"
        c["endpoints"] = [c["path"]] if c.get("path") and c["path"] != "/" else []
        c["name"] = totalai.default_name(addr, c["port"], c.get("server") or c.get("image", "").split("/")[-1]
                                         .split(":")[0] or (f"mcp-{c['transport']}" if c.get("transport") else ""))
    for hid, hn in pre_notes.items():                 # hosts with no MCP server left: their notes (loopback, ...)
        if hid not in notes and hid not in merged and hn:
            notes[hid] = hn
    for hid, hn in notes.items():
        for n in hn:
            log(f"      note {hosts.get(hid, {}).get('dns') or hid}: {n}")
    return cands, det_rows


SUPPORT_ONE_CALL = 300              # up to this many hosts, all supporting QIDs are read in one call (one batch)
SCANNER_RECORD_WINDOW_DAYS = 30      # without --days: scanner-record data this much older than the agent's is stale
_AGENT_QIDS = mev.PROCESS_QIDS + mev.CONTAINER_QIDS + mev.LISTEN_QIDS + (mev.MCP_QID,)


def _iso_minus(iso, days):
    try:
        t = datetime.fromisoformat(iso.replace("Z", "+00:00")) - timedelta(days=days)
    except ValueError:
        return ""
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def merge_scanner_records(hosts, csam, ev, d48, agent_hosts, empty, cutoff=None):
    """An agent host and the network scanner often keep two VM host records for one machine: the agent record (private
    IP, processes, listeners) and an IP-tracked record of its public address (82023 open ports, web replies, QID 48288
    network results). Fold each scanner-only record into the agent record with the same public IP / DNS, so the
    evidence of both is judged together and each MCP server is listed once. -> {scanner host id: agent host id}
      - every record's own 82023 ports are first paired with its OWN addresses ('reached'): a port an internal scan saw
        on the private address never counts as reached on the public one
      - one public-address key per host: CSAM's current public IP / DNS when CSAM has one, else the VM host record's
        cloud metadata (an old public IP no longer belongs to the host)
      - the address must be the public address of exactly one host record known in this run (any record with cloud
        metadata, not only the selected agent hosts), and that record must be an agent host
      - scanner-record ports and web replies last found before the agent host's evidence window are not used: the
        --days window, or without --days, more than SCANNER_RECORD_WINDOW_DAYS days before the agent host's newest
        evidence; a scanner record with nothing newer than that is not merged at all"""
    for h, d in hosts.items():                        # a record's own address, for its own 82023 ports
        e = ev.get(h)
        if e is not None:
            own = [x.lower() for x in (d.get("ip"), d.get("dns")) if x]
            e["reached"] = set(e["reached"]) | {(addr, p) for p in e["net_open"] for addr in own}

    def pub_of(h):
        d = hosts.get(h, {})
        cs = csam.get(d.get("asset_id"), {})
        src = cs if (cs.get("public_ip") or cs.get("public_dns")) else d
        return {x.lower() for x in (src.get("public_ip"), src.get("public_dns")) if x}
    pub = {}
    for h in hosts:
        for x in pub_of(h):
            pub.setdefault(x, set()).add(h)
    out, stale = {}, 0
    for h, d in hosts.items():
        if h in agent_hosts:
            continue
        owners = set().union(*(pub.get((x or "").lower(), set()) for x in (d.get("ip"), d.get("dns")) if x)) - {h}
        if len(owners) != 1:
            continue                                  # unknown or ambiguous (shared NAT address): keep it separate
        a = owners.pop()
        if a not in agent_hosts:
            continue                                  # the address belongs to a host with no agent evidence
        es, ea = ev.get(h, empty), ev.setdefault(a, dict(empty, listening=set(), net_open=set(), reached=set(),
                                                         last={}, portless=[], listen_owner={}, loopback_procs=[]))
        newest_agent = max((ea["last"].get(q, "") for q in _AGENT_QIDS), default="")
        since = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ") if cutoff else \
            (_iso_minus(newest_agent, SCANNER_RECORD_WINDOW_DAYS) if newest_agent else "")
        rows48 = [k for k in d48 if k[0] == h]
        last_net = es["last"].get(mev.NET_OPEN_QIDS[0], "")
        last_web = max((es["last"].get(q, "") for q in mev.HOST_HEADER_QIDS), default="")
        last_48 = max((r.get("last_found") or "" for k in rows48 for r in d48[k]), default="")
        if since and max(last_net, last_web, last_48) < since:
            stale += 1
            continue                                  # nothing in the agent's window: keep it separate
        out[h] = a
        net_pairs = {(x.lower(), p) for p in es["net_open"] for x in (d.get("ip"), d.get("dns")) if x}
        if last_net >= since:                         # 82023 ports seen on the scanner record's own address
            ea["net_open"] = set(ea["net_open"]) | es["net_open"]
            ea["reached"] = set(ea["reached"]) | net_pairs
        if last_web >= since:                         # 'Host: <addr>:<port>' in web replies
            ea["reached"] = set(ea["reached"]) | (es["reached"] - net_pairs)
        if es["scanner_scan"].get("start", "") > ea["scanner_scan"].get("start", ""):
            ea["scanner_scan"] = es["scanner_scan"]
        for q, t in es["last"].items():
            ea["last"][q] = max(ea["last"].get(q, ""), t)
        for (dh, port) in rows48:
            rows = d48.pop((dh, port))
            d48.setdefault((a, port), []).extend(dict(r, host_id=a) for r in rows)
        hosts.setdefault(a, {}).setdefault("merged_from", []).append(h)
    if out:
        log(f"      {len(out)} scanner-only host record(s) merged into the agent host with the same public address")
    if stale:
        log(f"      {stale} scanner-only host record(s) with the public address of an agent host not merged: their data "
            f"is older than the agent host's evidence window")
    return out


def existing_lookup(have, c):
    """TotalAI asset for this candidate, matching any of its addresses."""
    for addr in (url_parts(c["url"])[1], c.get("public_dns"), c.get("public_ip"), c.get("ip")):
        if addr:
            ex = have.get(f"http://{addr.lower()}:{c['port']}") or have.get(f"https://{addr.lower()}:{c['port']}")
            if ex:
                return ex
    return None


def plan(gw, tok, cands, min_conf):
    have = totalai.existing_mcp_assets(gw, tok)
    planned = []
    for c in cands:
        ex = existing_lookup(have, c)
        p = dict(c, existing=dict(id=str(ex.get("id")), name=ex.get("name")) if ex else None,
                 totalai_asset_id=str(ex.get("id")) if ex else "", totalai_name=(ex or {}).get("name", ""),
                 action="skip" if ex else "create")
        reasons = [p.get("warning")] if p.get("warning") else []
        if ex:
            reasons.append(f"already in TotalAI (asset {ex.get('id')}) - set action to rescan to scan it again")
        if mev.RANK[p["confidence"]] < mev.RANK[min_conf]:
            p["action"] = "skip"
            reasons.append(f"{p['confidence']} - below --min-confidence {min_conf}")
        if "instance is" in (p.get("warning") or ""):
            p["action"] = "skip"
        if p["scanner_type"] == "INTERNAL" and not p["scanner_appliance_id"] and not p.get("scanner_tags"):
            p["action"] = "skip"
            reasons.append(p["scanner_match"])
        p["warning"] = "; ".join(dict.fromkeys(r for r in reasons if r))
        planned.append(p)
    order = {"create": 0, "rescan": 1, "skip": 2}
    key = lambda p: (order[p["action"]], -mev.RANK[p["confidence"]], p.get("dns") or "", int(p["port"]))
    planned.sort(key=key)
    dedupe(planned)                                   # best row per URL wins (sorted first)
    planned.sort(key=key)
    return planned


def dedupe(planned, label=lambda i, p: p["url"]):
    """One TotalAI asset per URL per run: a later create / rescan row for a URL already planned becomes skip."""
    seen = {}
    for i, p in enumerate(planned):
        if p["action"] == "skip":
            continue
        k = totalai.base_url(p["url"])[0]
        if k in seen:
            p["action"] = "skip"
            p["warning"] = "; ".join(x for x in (p.get("warning"), f"duplicate of {seen[k]} in this plan") if x)
        else:
            seen[k] = label(i, p)


def plan_from_csv(gw, tok, rows):
    """(Edited) CSV rows -> plan, re-checked against TotalAI so nothing is created twice.
    action: create (new asset + scan), rescan (scan the existing TotalAI asset), skip."""
    have = totalai.existing_mcp_assets(gw, tok)
    planned = []
    for n, r in enumerate(rows, 2):
        scheme, host, port, upath = url_parts((r.get("url") or "").strip())
        if not host:
            continue
        port = port or ("443" if scheme == "https" else "80")
        eps = [e.strip() for e in re.split(r"[,;]", (r.get("endpoints") or "").strip("[]").replace('"', "").replace("'", ""))
               if e.strip()]
        if upath and upath != "/" and upath not in eps:
            eps.append(upath)
        c = dict(r, url=f"{scheme}://{host}:{port}", port=port, endpoints=eps, warning="",   # recomputed below
                 name=(r.get("name") or "").strip() or totalai.default_name(host, port, ""),
                 scanner_type=(r.get("scanner_type") or "EXTERNAL").strip().upper())
        ex = existing_lookup(have, c)
        action = (r.get("action") or "create").strip().lower()
        if action not in ACTIONS:
            action, c["warning"] = "skip", f"row {n}: action '{action}' is not one of {', '.join(ACTIONS)}"
        elif action == "create" and ex and (r.get("result") or "").strip().upper() == "FAILED":
            action = "reuse"                          # an earlier create failed but the asset exists: scan it
            c["warning"] = f"already in TotalAI (asset {ex.get('id')}) after a failed apply - scanning it"
        elif action == "create" and ex:
            action = "skip"
            c["warning"] = f"already in TotalAI (asset {ex.get('id')}) - set action to rescan to scan it again"
        elif action == "rescan" and not ex and str(r.get("totalai_asset_id") or "").strip().isdigit():
            tid = str(r["totalai_asset_id"]).strip()  # URL not found (e.g. edited) but the asset ID is known
            ex = dict(id=tid, name=c["name"])
            action, c["warning"] = "reuse", f"URL not found in TotalAI - rescanning asset {tid} by its ID"
        elif action == "rescan":
            action = "reuse" if ex else "create"
        if c["scanner_type"] not in ("EXTERNAL", "INTERNAL"):
            action, c["warning"] = "skip", f"scanner_type must be EXTERNAL or INTERNAL, not {c['scanner_type']}"
        c.update(action=action, existing=dict(id=str(ex.get("id")), name=ex.get("name")) if ex else None,
                 totalai_asset_id=str(ex.get("id")) if ex else (r.get("totalai_asset_id") or ""), csv_row=n)
        planned.append(c)
    dedupe(planned, lambda i, p: f"row {p['csv_row']} ({p['url']})")
    return planned

AUTH_48288 = "QID 48288 auth challenge"
AUTH_NOTE = ("none - scan runs WITHOUT auth; if this MCP server needs auth, update the auth on the TotalAI "
             "asset and rescan")


def auth_note(p, auth_type=None):
    if auth_type and p.get("action") == "create":
        return f"{auth_type} set on the asset at create"
    if p.get("auth") and not str(p["auth"]).startswith(("none", "AUTH REQUIRED")):
        return p["auth"]                          # value edited in the plan CSV is kept
    if p.get("auth_hint"):
        kind = p["auth_hint"] if p["auth_hint"] == AUTH_48288 else mev.auth_kind(p["auth_hint"])
        return f"AUTH REQUIRED ({kind}, from the command line or QID 48288) - " + AUTH_NOTE
    hint = " ".join(str(p.get(k) or "") for k in ("note", "evidence", "verdict"))
    if re.search(r"auth_required|OAuth challenge|HTTP 40[13]", hint, re.I):
        return "AUTH REQUIRED (401/OAuth seen) - " + AUTH_NOTE
    return AUTH_NOTE


def csv_rows(planned, todo=(), results=(), source=None):
    """Every MCP server in the plan, in plan order, with what happened to it (this run or an earlier one)."""
    done = {id(p): r for p, r in zip(todo, results)}
    out = []
    for p in planned:
        row = {k: p.get(k, "") for k in COLS}
        row["qualys_asset_id"] = p.get("qualys_asset_id") or p.get("asset_id", "")
        row["endpoints"] = ", ".join(p.get("endpoints") or []) if isinstance(p.get("endpoints"), list) \
            else p.get("endpoints", "")
        row["action"] = {"reuse": "rescan"}.get(p["action"], p["action"])
        if source:
            row.update(platform=source[0], api_url=source[1], gateway_url=source[2])
        r = done.get(id(p))
        if r is not None:
            row.update(totalai_asset_id=r.get("asset_id") or "", totalai_scan_id=r.get("scan_id") or "",
                       scan_status=r.get("scan_status") or "", scan_date=r.get("scan_date") or "",
                       error=r.get("error") or "",
                       totalai_scanner=r.get("totalai_scanner") or (
                           "" if not r.get("scan_id") else ("tag " + p["scanner_tags"]) if p.get("scanner_tags")
                           else p.get("scanner_appliance_name") if p["scanner_type"] == "INTERNAL"
                           else "Qualys external"),
                       result="FAILED" if r.get("error") else
                       ("SCANNED" if p["action"] == "reuse" else "CREATED + SCANNED") if r.get("scan_id") else
                       "NOT SCANNED (--no-scan)" if p["action"] == "reuse" else "CREATED")
            if r.get("error"):                        # FAILED: keep it planned so the next apply retries it
                row["action"] = "rescan" if r.get("asset_id") else {"reuse": "rescan"}.get(p["action"], p["action"])
            elif row["result"].startswith("NOT SCANNED"):
                row["action"] = "rescan"              # nothing happened: a later apply scans it
            else:
                row["action"] = "skip"                # done - a second apply does not repeat it
        elif p.get("result") in ("CREATED + SCANNED", "SCANNED", "CREATED") and p["action"] == "skip":
            row["result"] = p["result"]               # done in an earlier apply - keep its IDs and status
        elif p.get("result") == "FAILED" and p["action"] != "skip":
            row["result"] = "FAILED"                  # not retried yet in this run - keep the error
        else:
            row.update(result="SKIPPED" if p["action"] == "skip" else "PLANNED", error="")
        out.append(row)
    return out


def write_csv(path, rows):
    """Write the run CSV; the previous version is kept as <file>.bak."""
    if os.path.exists(path):
        import shutil
        shutil.copyfile(path, path + ".bak")
    save(path, rows, COLS)


def read_csv(path):
    if not os.path.exists(path):
        sys.exit(f"{path} not found - create it with: plan --pod <platform> {path}")
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    if not rows or "url" not in rows[0] or "action" not in rows[0]:
        sys.exit(f"{path}: not a CSV from this script's plan command")
    for r in rows:
        r["asset_id"] = r.get("qualys_asset_id", "")
    return rows


def platform_of(rows, path):
    srcs = {(r.get("platform") or "", r.get("api_url") or "", r.get("gateway_url") or "") for r in rows}
    srcs.discard(("", "", ""))
    if len(srcs) != 1:
        sys.exit(f"{path}: rows must all come from one platform (found {len(srcs) or 'no'} platform values) - "
                 "re-run plan")
    return srcs.pop()

def _main_logged():
    try:
        main()
    except SystemExit as e:
        if e.code not in (0, None, 2):                 # 2 = argparse usage error, already printed
            err(e.code if isinstance(e.code, str) else f"exit code {e.code}")
        raise
    except KeyboardInterrupt:
        err("interrupted")
        raise
    except Exception:
        LOG.exception("unexpected error")
        raise



USAGE = """Find MCP servers in your Qualys VMDR data, onboard them as TotalAI MCP assets and scan them.

  0. check   read-only: test the credentials and API access (run once first)
               python3 mcp_detect_to_scan.py check --pod us02 --env-file .env

  1. plan    read-only: find MCP servers and write one CSV
               python3 mcp_detect_to_scan.py plan --pod us02 --env-file .env out/us02.csv

  2. review  (optional) out/us02.csv is ready to apply as planned. To change a row, edit:
               action                  create | rescan (scan an existing TotalAI asset again) | skip
               name
               scanner_appliance_name  one internal appliance (choices: out/us02_appliances.csv)
               scanner_tags            or: any internal appliance with this tag

  3. apply   create the TotalAI assets + launch the scans; results are written back into the CSV
               python3 mcp_detect_to_scan.py apply --env-file .env out/us02.csv

  4. status  refresh scan status in the CSV
               python3 mcp_detect_to_scan.py status --env-file .env out/us02.csv

The CSV path is optional: plan then writes out/mcp-<date-time>.csv, and apply / status use the newest CSV in out/.

Public MCP servers are scanned with the Qualys external scanner, private ones with an internal scanner appliance
picked automatically (the one that last scanned the host, else same subnet / cloud account). Scans run without
MCP auth unless apply --auth-type is given. Every plan / apply / status run appends to <CSV name>_run.log
(for out/us02.csv: out/us02_run.log).
Help per command: check -h, plan -h, apply -h, status -h (add --help-all for advanced options).
The platform can also be set once as QUALYS_POD=us02 in the env file."""


def build_parser():
    full = "--help-all" in sys.argv
    adv = (lambda h: h) if full else (lambda h: argparse.SUPPRESS)
    fmt = argparse.RawDescriptionHelpFormatter
    ap = argparse.ArgumentParser(prog="mcp_detect_to_scan.py", description=USAGE, formatter_class=fmt)
    ap.add_argument("--version", action="version", version=f"mcp-to-totalai {__version__}")
    sub = ap.add_subparsers(dest="cmd", metavar="{check,plan,apply,status}")

    def common(sp):
        sp.add_argument("csv", metavar="CSV", nargs="?",
                        help="the run CSV (default: plan writes out/mcp-<date-time>.csv, apply / status use the "
                             "newest CSV in out/)")
        sp.add_argument("--env-file", help="file with QUALYS_USER / QUALYS_PASS lines (or set them in the environment)")
        sp.add_argument("--help-all", action="help", help=adv("show advanced options too"))

    sp = sub.add_parser("check", formatter_class=fmt, help="read-only: test credentials and API access",
                        description="Test the credentials and every Qualys API the tool uses (VMDR, CSAM, TotalAI, "
                                    "scanner appliances). Read-only. Exit code 1 if something required fails.",
                        epilog=None if full else "Advanced options: check --help-all")
    sp.add_argument("--env-file", help="file with QUALYS_USER / QUALYS_PASS lines (or set them in the environment)")
    sp.add_argument("--help-all", action="help", help=adv("show advanced options too"))
    sp.add_argument("--pod", choices=sorted(prep.PODS), help="your Qualys platform (or QUALYS_POD in the env file or environment)")
    sp.add_argument("--api", help=adv("VM API server URL (private cloud platform, with --gateway)"))
    sp.add_argument("--gateway", help=adv("gateway URL (private cloud platform, with --api)"))

    sp = sub.add_parser("plan", formatter_class=fmt, help="read-only: find MCP servers, write the CSV",
                        description="Find MCP servers in VMDR data and write the CSV. Nothing is written to TotalAI.",
                        epilog=None if full else "Advanced / troubleshooting options: plan --help-all")
    common(sp)
    sp.add_argument("--pod", choices=sorted(prep.PODS),
                    help="your Qualys platform (required, or QUALYS_POD in the env file)")
    tgt = sp.add_mutually_exclusive_group()
    tgt.add_argument("--ids", help="only these VM host IDs, comma-separated (default: whole subscription)")
    tgt.add_argument("--ips", help="only these IPs/ranges, e.g. 10.0.1.5,10.0.2.0-10.0.2.50")
    tgt.add_argument("--from-xml", nargs="+", metavar="FILE", help=adv("troubleshooting: saved detection XML"))
    sp.add_argument("--tags", metavar="TAG[,TAG]",
                    help="only hosts with any of these Qualys asset tags (names, comma-separated); combines with "
                         "--ids / --ips. Use it to split a large subscription into smaller runs")
    sp.add_argument("--vm-api", choices=["auto", "new", "classic"], default="auto",
                    help=adv("VMDR host detection API: auto (default) uses the new JSON API when the subscription has "
                             "it and falls back to the classic XML API; new = fail if it is missing; classic = always "
                             "the classic API"))
    sp.add_argument("--scan-years", type=int, default=1, choices=range(1, 6), metavar="N",
                    help=adv("new API only: read hosts last scanned in the past N years, one 12-month window per "
                             "call (default 1; raised automatically to cover --days)"))
    sp.add_argument("--min-confidence", choices=["confirmed", "likely", "potential"], default="likely",
                    help="lowest confidence to plan as create (default likely); lower ones are listed as skip")
    sc = sp.add_mutually_exclusive_group()
    sc.add_argument("--appliance", metavar="NAME|ID",
                    help="one scanner appliance for every internal MCP server (default: picked per server)")
    sc.add_argument("--scanner-tag", metavar="TAG", help="any appliance with this tag, for every internal MCP server")
    sp.add_argument("--api", help=adv("VM API server URL (private cloud platform, with --gateway)"))
    sp.add_argument("--gateway", help=adv("gateway URL (private cloud platform, with --api)"))
    sp.add_argument("--days", type=int, default=30,
                    help=adv("only detections found in the last N days, filtered by Qualys (default 30, 0 = all)"))
    sp.add_argument("--scanner", choices=["auto", "EXTERNAL", "INTERNAL"], default="auto",
                    help=adv("auto (default): EXTERNAL for public hosts, INTERNAL for private ones"))
    sp.add_argument("--no-csam", action="store_true", help=adv("troubleshooting: skip the CSAM lookup"))
    sp.add_argument("--no-scanner-history", action="store_true", help=adv("troubleshooting: skip scanner history"))
    sp.add_argument("--fresh", action="store_true",
                    help="start over: ignore and delete the checkpoint of an interrupted plan (default: resume it)")
    sp.add_argument("--save-xml", metavar="DIR", help=adv("troubleshooting: keep raw XML + detections CSV"))
    sp.add_argument("--verdicts", default=None,
                    help=adv("troubleshooting: QID 48288 verdicts that add a server without process evidence "
                             f"(default {','.join(sorted(DEFAULT_VERDICTS))}; definitive is always used; "
                             f"choices {','.join(prep.ORDER)})"))

    sp = sub.add_parser("apply", formatter_class=fmt, help="create assets + launch scans for the rows in the CSV",
                        description="Create TotalAI MCP assets and launch scans for the rows with action create or "
                                    "rescan. Results are written back into the CSV (previous version: CSV.bak).",
                        epilog=None if full else "Advanced options: apply --help-all")
    common(sp)
    sp.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    sp.add_argument("--wait", action="store_true", help="wait for the scans to finish")
    sp.add_argument("--auth-type", choices=totalai.AUTH_TYPES,
                    help="MCP auth for new assets, from MCP_BEARER_TOKEN / MCP_API_KEY / MCP_USERNAME + MCP_PASSWORD")
    sp.add_argument("--wait-timeout", type=int, default=3600, help=adv("seconds for --wait (default 3600)"))
    sp.add_argument("--no-scan", action="store_true", help=adv("create the assets but do not launch scans"))
    sp.add_argument("--fresh", action="store_true",
                    help=adv("ignore and delete the record of an apply that was killed before it wrote the CSV"))

    sp = sub.add_parser("status", formatter_class=fmt, help="refresh scan status in the CSV",
                        description="Refresh scan status, date and scanner for the scans launched by apply.")
    common(sp)
    return ap


OUT_DIR = "out"


def default_csv(cmd):
    """plan -> a new out/mcp-<date-time>.csv; apply / status -> the newest CSV in out/ (not *_appliances.csv)."""
    if cmd == "plan":
        return os.path.join(OUT_DIR, f"mcp-{datetime.now():%Y%m%d-%H%M%S}.csv")
    try:
        cands = [os.path.join(OUT_DIR, f) for f in os.listdir(OUT_DIR)
                 if f.lower().endswith(".csv") and not f.lower().endswith("_appliances.csv")]
    except OSError:
        cands = []
    if not cands:
        sys.exit(f"no CSV in {OUT_DIR}/ - run plan first, or give the CSV path")
    return max(cands, key=os.path.getmtime)


def credentials(env_file):
    if env_file:
        if not os.path.exists(env_file):
            sys.exit(f"--env-file {env_file} not found")
        prep.load_env(env_file)
    user = os.environ.get("QUALYS_USER") or os.environ.get("QUALYS_USERNAME")
    pw = os.environ.get("QUALYS_PASS") or os.environ.get("QUALYS_PASSWORD")
    if not (user and pw):
        sys.exit("Set QUALYS_USER and QUALYS_PASS (or pass --env-file)")
    return user, pw


def env_first(*names):
    """First non-empty environment variable of names (the env file is already loaded into the environment)."""
    return next((os.environ[n].strip() for n in names if (os.environ.get(n) or "").strip()), "")


def pod_from_url(url):
    """A known platform's VM API or gateway URL -> its name ('https://gateway.qg1.apps.qualys.ca' -> 'ca01')."""
    u = (url or "").strip().rstrip("/").lower()
    return next((p for p, urls in prep.PODS.items() if u and u in urls), None)


def platform(a, cmd):
    """--pod / --api + --gateway, else the env file or environment -> (name, api, gateway):
    QUALYS_POD (or QUALYS_PLATFORM), else QUALYS_API_URL + QUALYS_GATEWAY_URL (or QUALYS_API_BASE / QUALYS_GATEWAY);
    one URL of a known platform is enough. Call after credentials() so the env file is loaded."""
    if not a.pod and not (a.api and a.gateway):
        pod = env_first("QUALYS_POD", "QUALYS_PLATFORM").lower()
        api = a.api or env_first("QUALYS_API_URL", "QUALYS_API_BASE", "QUALYS_API_SERVER")
        gw = a.gateway or env_first("QUALYS_GATEWAY_URL", "QUALYS_GATEWAY")
        if pod:
            if pod not in prep.PODS:
                sys.exit(f"QUALYS_POD={pod} is not a known platform - use one of: {', '.join(sorted(prep.PODS))}")
            a.pod = pod
        elif api and gw:
            a.api, a.gateway = api, gw
            a.pod = pod_from_url(api) if pod_from_url(api) == pod_from_url(gw) else None
        else:
            a.pod = pod_from_url(api) or pod_from_url(gw)
    for name, u in (("--api / QUALYS_API_URL", a.api), ("--gateway / QUALYS_GATEWAY_URL", a.gateway)):
        if u and not u.lower().startswith("https://"):
            sys.exit(f"{name} must start with https:// (got {u[:80]})")
    if not a.pod and not (a.api and a.gateway):
        sys.exit(f"{cmd} needs --pod (your Qualys platform, e.g. --pod us02), or QUALYS_POD (or QUALYS_API_URL + "
                 "QUALYS_GATEWAY_URL) in the env file or environment")
    return (a.pod or "custom", (a.api or prep.PODS[a.pod][0]).rstrip("/"), (a.gateway or prep.PODS[a.pod][1]).rstrip("/"))


def scanner_summary(todo):
    by = {}
    for p in todo:
        k = p["scanner_type"] + ((f" (tag {p['scanner_tags']})" if p.get("scanner_tags") else
                                  f" ({p.get('scanner_appliance_name') or p.get('scanner_appliance_id')})")
                                 if p["scanner_type"] == "INTERNAL" else "")
        by[k] = by.get(k, 0) + 1
    return ", ".join(f"{v} {k}" for k, v in by.items()) or "none"


# ================================================================ commands
def cmd_plan(a, stem):
    user, pw = credentials(a.env_file)
    pod, api, gw = platform(a, "plan")
    if a.csv and os.path.exists(a.csv):
        old = read_csv(a.csv) if os.path.getsize(a.csv) else []
        if any(r.get("totalai_scan_id") for r in old):
            sys.exit(f"{a.csv} already has applied scans - plan into a new file (or use status / apply on it)")
    verdicts = {v.strip() for v in a.verdicts.split(",") if v.strip()} if a.verdicts else set(DEFAULT_VERDICTS)
    if verdicts - set(prep.ORDER):
        sys.exit(f"unknown verdict(s): {', '.join(sorted(verdicts - set(prep.ORDER)))}")
    global RUN_NOW
    cp = checkpoint.PlanCheckpoint(os.path.dirname(a.csv) or ".", __version__, plan_options(a, pod, api, gw, user),
                                   log, err)
    RUN_NOW = cp.start(getattr(a, "fresh", False))
    cp.install()
    try:
        _plan(a, stem, user, pw, (pod, api, gw), verdicts, cp)
    finally:
        cp.uninstall()
        RUN_NOW = None


def plan_options(a, pod, api, gw, user):
    """What a plan's API reads and result depend on: the checkpoint fingerprint. No credentials (the user name only as
    a one-way hash, so another user's run does not resume it)."""
    g = lambda k: getattr(a, k, None)
    return dict(pod=pod, api=api, gateway=gw, user=checkpoint.user_tag(user), ids=g("ids"), ips=g("ips"),
                tags=g("tags"), from_xml=g("from_xml"), vm_api=g("vm_api"), scan_years=g("scan_years"),
                days=g("days"), min_confidence=g("min_confidence"), appliance=g("appliance"),
                scanner_tag=g("scanner_tag"), scanner=g("scanner"), no_csam=bool(g("no_csam")),
                no_scanner_history=bool(g("no_scanner_history")), verdicts=g("verdicts"))


def _plan(a, stem, user, pw, source, verdicts, cp):
    pod, api, gw = source
    basic = base64.b64encode(f"{user}:{pw}".encode()).decode()
    cutoff = utcnow() - timedelta(days=a.days) if a.days else None
    tok = mint_jwt(gw, user, pw)
    if a.appliance or a.scanner_tag:                  # check the flag before the (slow) VMDR fetch
        finalize_scanners(gw, tok, [dict(action="skip", scanner_type="INTERNAL", warning="")], None,
                          f"{stem}_appliances.csv", appliance=a.appliance, scanner_tag=a.scanner_tag)
    # the VMDR reads can run for hours on a large subscription: the token renews itself (before 4 hours, and on 401)
    det_pages, ev_pages = fetch(a, api, basic, gw, prep.GatewayToken(lambda: mint_jwt(gw, user, pw), tok))
    tok = mint_jwt(gw, user, pw)                      # fresh token after the fetch
    csam_lookup = None
    if not a.no_csam:
        import csam_fetch
        csam_fetch.log = log
        def csam_lookup(ids):
            ids = [i for i in ids if i]
            log(f"[3/6] CSAM open ports + instance state for {len(ids)} asset(s)")
            return mev.csam_assets(gw, tok, ids, csam_fetch.search, csam_fetch.asset_state) if ids else {}
    apps = []
    def appliance_list():
        if not apps:
            log("      scanner appliance list (VM API: subnets/accounts + TotalAI: launchable IDs)")
            try:
                vm = mev.appliances(api, basic, prep._open)
            except (SystemExit, ET.ParseError) as e:
                err(f"      VM appliance list failed ({e}) - matching by TotalAI appliance IP only")
                vm = []
            tas = totalai_appliances(gw, tok)
            merged = mev.merge_appliances(vm, tas)
            log(f"      {len(vm)} VM appliance(s), {len(tas)} TotalAI appliance(s), "
                f"{sum(1 for x in merged if x['id'] and x['online'])} online with a TotalAI ID")
            apps.append(merged)
        return apps[0]
    scanner_lookup = None
    if not a.no_scanner_history:
        def scanner_lookup(want, apps_):
            n = sum(1 for w in want.values() if w["start"])
            log(f"      which scanner last scanned {n} of {len(want)} MCP host(s) (QID 45038 -> VM scan list)")
            return mev.scanner_history(api, basic, prep._open, want, apps_)
    support_lookup = None
    if not a.from_xml:
        sup_tok = prep.GatewayToken(lambda: mint_jwt(gw, user, pw), tok)

        def support_lookup(ids, svc_ids):
            if len(ids) + len(svc_ids) <= SUPPORT_ONE_CALL:   # small scope: one call for all (each call has a floor)
                log(f"      supporting evidence: services, images and installed software for {len(ids) + len(svc_ids)} "
                    f"host(s) with MCP candidates or listening ports")
                return fetch_support(a, api, basic, gw, sup_tok, sorted(set(ids) | set(svc_ids), key=int),
                                     mev.SUPPORT_QIDS, "supporting")
            log(f"      supporting evidence: services, images and installed software for {len(ids)} host(s) with MCP "
                f"candidates, services only for {len(svc_ids)} other host(s) with listening ports")
            return fetch_support(a, api, basic, gw, sup_tok, ids, mev.SUPPORT_QIDS, "supporting") + \
                fetch_support(a, api, basic, gw, sup_tok, svc_ids, mev.SERVICE_QIDS, "supporting-services")
    log("[4/6] classify")
    cands, det_rows = build(a, det_pages, ev_pages, verdicts, cutoff, csam_lookup, appliance_list, scanner_lookup,
                            support_lookup)
    if a.save_xml:
        save(os.path.join(a.save_xml, "detections_48288.csv"), det_rows)
    if not cands:
        if FAILED:
            incomplete(cp)
            sys.exit("No MCP servers with recent evidence in what could be read - the plan is INCOMPLETE (see above)")
        cp.complete()
        sys.exit("No MCP servers with recent evidence - nothing to plan")
    log(f"[5/6] check against TotalAI MCP assets on {gw}")
    if a.scanner_tag:
        for c in cands:
            if c["scanner_type"] == "INTERNAL":
                c["scanner_tags"] = a.scanner_tag
    planned = plan(gw, tok, cands, a.min_confidence)
    finalize_scanners(gw, tok, planned, apps[0] if apps else None, f"{stem}_appliances.csv",
                      appliance=a.appliance, scanner_tag=a.scanner_tag)
    for p in planned:
        p["auth"] = auth_note(p)
    show_assets(planned)
    write_csv(a.csv, csv_rows(planned, source=source))
    todo = [p for p in planned if p["action"] != "skip"]
    log("NOTE auth: scans run WITHOUT MCP auth unless apply --auth-type is used - see the 'auth' column.")
    log(f"PLAN only, nothing was written to TotalAI: {len(todo)} to create + scan [{scanner_summary(todo)}], "
        f"{len(planned) - len(todo)} skip. Review {a.csv}, then: apply {a.csv}")
    if FAILED:
        incomplete(cp)
        sys.exit(1)
    cp.complete()


def incomplete(cp):
    """The INCOMPLETE warning; the checkpoint is kept so the next run asks again only for the failed batches."""
    err(f"WARNING: the plan is INCOMPLETE - {len(FAILED)} evidence batch(es) could not be read, so MCP servers on "
        f"those hosts may be missing:")
    for f in FAILED:
        err(f"  {f}")
    err("Re-run plan (a later run often succeeds), or split the run with --tags / --ids.")
    cp.keep("the next plan with the same options reuses what was read and asks again only for the failed batches")


def cmd_apply(a, stem):
    rows = read_csv(a.csv)
    platform, api, gw = platform_of(rows, a.csv)
    user, pw = credentials(a.env_file)
    auth = None
    if a.auth_type:
        need = {"BEARER_TOKEN": ["MCP_BEARER_TOKEN"], "API_KEY": ["MCP_API_KEY"],
                "BASIC": ["MCP_USERNAME", "MCP_PASSWORD"]}[a.auth_type]
        if not all(os.environ.get(n) for n in need):
            sys.exit(f"--auth-type {a.auth_type} needs env {' + '.join(need)}")
        auth = {"type": a.auth_type, "token": os.environ.get("MCP_BEARER_TOKEN", ""),
                "api_key": os.environ.get("MCP_API_KEY", ""), "username": os.environ.get("MCP_USERNAME", ""),
                "password": os.environ.get("MCP_PASSWORD", "")}
    log(f"apply {a.csv} on {platform} ({gw})")
    tok = mint_jwt(gw, user, pw)
    source = (platform, api, gw)
    journal = checkpoint.ApplyJournal(stem + ".apply.checkpoint.json", __version__,
                                      dict(csv=os.path.normcase(os.path.abspath(a.csv)), gateway=gw,
                                           user=checkpoint.user_tag(user)), log, err)
    done_before = journal.start(getattr(a, "fresh", False))
    if done_before:                                  # killed before the CSV was written: record those changes first
        rows = merge_journal(gw, tok, rows, done_before, source)
        write_csv(a.csv, rows)
        journal.clear()
    planned = plan_from_csv(gw, tok, rows)
    finalize_scanners(gw, tok, planned, None, f"{stem}_appliances.csv")
    for p in planned:
        p["auth"] = auth_note(p, a.auth_type)
    show_assets(planned, scan=not a.no_scan)
    todo = [p for p in planned if p["action"] != "skip"]
    n_create = sum(p["action"] == "create" for p in todo)
    n_scan = 0 if a.no_scan else len(todo)
    auth_warn = ""
    if a.auth_type and n_create > 1:                 # one credential goes to EVERY new asset
        hosts = [url_parts(p["url"])[1] + ":" + p["port"] for p in todo if p["action"] == "create"]
        auth_warn = (f"WARNING --auth-type {a.auth_type}: the SAME MCP credential will be set on all {n_create} new "
                     f"assets: {', '.join(hosts)}. If they do not share one credential, set action skip on the "
                     "others (or run apply once per server).")
        err(auth_warn)
    if not todo:
        write_csv(a.csv, csv_rows(planned, source=source))
        log("Nothing to create or scan (no row with action create or rescan that can be launched).")
        return
    if not a.yes:
        if not sys.stdin.isatty():
            sys.exit("Not a terminal - review the rows above and re-run apply with -y to proceed")
        ans = input((f"\n{auth_warn}" if auth_warn else "") +
                    f"\nCreate {n_create} asset(s) and launch {n_scan} scan(s) [{scanner_summary(todo)}] "
                    f"in TotalAI ({gw})? [y/N] ")
        if ans.strip().lower() not in ("y", "yes"):
            sys.exit("Aborted - nothing was written to TotalAI")
    log(f"[6/6] creating assets{'' if a.no_scan else ' + launching scans'}")
    results, ran, made = [], [], {}
    try:
        for p in todo:                               # one call per asset: each has its own scanner
            k = totalai.base_url(p["url"])[0]
            if p["action"] == "create" and k in made:    # never create the same URL twice in one run
                p.update(action="skip", warning="; ".join(x for x in (p.get("warning"),
                                                                      f"asset {made[k]} created for this URL in this run") if x))
                log(f"  {p['url']} ({p['name']}): skipped - asset {made[k]} already created for this URL in this run")
                continue
            r = totalai.execute(gw, tok, [p], launch_scan=not a.no_scan, scanner_type=p["scanner_type"],
                                scanner_appliance=p.get("scanner_appliance_id") or None, auth=auth,
                                scanner_tags=[t for t in (p.get("scanner_tag_ids") or "").split(",") if t])[0]
            msg = f"  {p['url']}{p['endpoints'][0] if p.get('endpoints') else ''} ({p['name']}): " \
                  f"asset={r.get('asset_id') or '-'} scan={r.get('scan_id') or '-'} {p['scanner_type']}"
            (err(f"{msg} FAILED: {r['error']}") if r.get("error") else log(f"{msg} OK"))
            if r.get("asset_id") or r.get("scan_id"):  # a change in TotalAI: recorded before anything else
                journal.record(dict(r, csv_row=p.get("csv_row"), url=p["url"], action=p["action"]))
            if p["action"] == "create" and r.get("asset_id"):
                made[k] = r["asset_id"]
            ran.append(p)
            results.append(r)
    finally:                                         # always record what was written, even if interrupted
        write_csv(a.csv, csv_rows(planned, ran, results, source=source))
        journal.clear()                              # the CSV has it all now
    if a.wait and any(r.get("scan_id") for r in results):
        log(f"waiting for scans (up to {a.wait_timeout}s)")
        wait_scans(gw, mint_jwt(gw, user, pw), results, a.wait_timeout)
        write_csv(a.csv, csv_rows(planned, ran, results, source=source))
    errs = [r for r in results if r.get("error")]
    if not a.auth_type:
        log("NOTE auth: scans were launched WITHOUT MCP auth - where a server needs auth, set it on the TotalAI "
            "asset and rescan. See the 'auth' column.")
    log(f"done: {sum(bool(r.get('asset_id')) for r in results)} asset(s), "
        f"{sum(bool(r.get('scan_id')) for r in results)} scan(s), {len(errs)} error(s). "
        f"Check progress later: status {a.csv}")
    sys.exit(1 if errs else 0)


def merge_journal(gw, tok, rows, done, source):
    """CSV rows + changes an interrupted apply made but could not write to the CSV -> the rows as that apply would
    have written them (done rows become skip and keep their IDs; a failed scan on a created asset becomes rescan)."""
    planned = plan_from_csv(gw, tok, rows)
    by = {(str(p.get("csv_row")), p["url"]): p for p in planned}
    ran, results = [], []
    for e in done:
        p = by.get((str(e.get("csv_row")), e.get("url")))
        if p is None or any(p is q for q in ran):
            log(f"  checkpoint: row {e.get('csv_row')} ({e.get('url')}) is not in the CSV any more - not merged")
            continue
        p["action"] = e.get("action") or p["action"]
        ran.append(p)
        results.append({k: e.get(k) or None for k in ("asset_id", "scan_id", "scan_status", "scan_date", "error",
                                                       "totalai_scanner")})
        log(f"  row {e.get('csv_row')} {e.get('url')}: done by the interrupted apply (asset {e.get('asset_id') or '-'}, "
            f"scan {e.get('scan_id') or '-'}) - not repeated")
    out = csv_rows(planned, ran, results, source=source)
    for r in out:
        r["asset_id"] = r.get("qualys_asset_id", "")
    return out


def _probe(req, timeout=120):
    """One read-only request, no retries -> (True, body bytes) or (False, reason)."""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        raw = e.read()[:2000].decode(errors="replace")
        e.close()
        m = re.search(r"<TEXT>(.*?)</TEXT>", raw, re.S) or re.search(r'"message"\s*:\s*"([^"]+)"', raw)
        why = {401: "wrong username/password, or no API access", 403: "this user has no access to it"}.get(e.code, "")
        return False, f"HTTP {e.code}" + (f" - {why}" if why else "") + (f" ({m.group(1).strip()[:200]})" if m else "")
    except (urllib.error.URLError, OSError) as e:
        return False, f"cannot reach {urllib.parse.urlsplit(req.full_url).netloc}: {getattr(e, 'reason', e)}"
    if b"<SIMPLE_RETURN>" in body[:400]:
        m = re.search(rb"<CODE>(.*?)</CODE>.*?<TEXT>(.*?)</TEXT>", body, re.S)
        if m:
            return False, f"API error {m.group(1).decode()}: {m.group(2).decode(errors='replace').strip()[:200]}"
    return True, body


def cmd_check(a, stem=None):
    """Read-only: credentials + every API plan / apply use. OK / WARN / FAIL per line; exit 1 on any FAIL."""
    user, pw = credentials(a.env_file)
    pod, api, gw = platform(a, "check")
    basic = base64.b64encode(f"{user}:{pw}".encode()).decode()
    vm = lambda path, params: urllib.request.Request(
        api.rstrip("/") + path + "?" + urllib.parse.urlencode(params),
        headers={"Authorization": f"Basic {basic}", "X-Requested-With": prep.UA, "User-Agent": prep.UA})
    res = []

    def report(status, what, detail, fix=""):
        res.append(status)
        line = f"  {status:<4}  {what:<28} {detail}" + (f"\n{'':34} -> {fix}" if fix and status != "OK" else "")
        (err if status == "FAIL" else log)(line)

    log(f"check on {pod}: VM API {api}, gateway {gw} (read-only)")
    log("  (the VMDR detection check can take a minute on a large subscription)")

    ok, r = _probe(vm("/api/6.0/fo/asset/host/vm/detection/",
                      {"action": "list", "qids": str(prep.QID_SERVER), "show_results": "0", "show_igs": "1",
                       "truncation_limit": "1"}),
                   300)
    if ok:
        report("OK", "VMDR host detections", "readable - " + ("hosts with QID 48288 found" if b"<HOST>" in r else
                                                               "no host has QID 48288 yet (5004519 / 48301 still used)"))
    else:
        report("FAIL", "VMDR host detections", r, "the user needs VMDR API access (plan reads host detections)")

    since = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ok, r = _probe(vm("/api/4.0/fo/scan/", {"action": "list", "launched_after_datetime": since}))
    report("OK" if ok else "WARN", "VMDR scan list", "readable" if ok else r,
           "optional: without it plan cannot tell which scanner last scanned a host")
    ok, r = _probe(vm("/api/3.0/fo/appliance/", {"action": "list"}))
    report("OK" if ok else "WARN", "VMDR scanner appliances",
           f"readable - {r.count(b'<APPLIANCE>')} appliance(s)" if ok else r,
           "optional: without it internal scanners are matched by TotalAI appliance IP only")

    ok, r = _probe(urllib.request.Request(
        gw.rstrip("/") + "/auth", method="POST",
        data=urllib.parse.urlencode({"username": user, "password": pw, "token": "true"}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": prep.UA}), 60)
    if not ok:
        report("FAIL", "gateway login", r, "check the platform (--pod) and that the user has API access")
        for what in ("CSAM", "TotalAI MCP assets", "TotalAI scanner appliances"):
            report("FAIL", what, "not checked - gateway login failed")
    else:
        tok = r.decode().strip()
        report("OK", "gateway login", "token issued")
        try:
            prep.hld_detections(gw, tok, {"hostTarget": {"assetGroup": {"agTitles": ["All"]}}, "assetsPerPage": 1,
                                          "qidFilter": {"selectBy": "QIDS", "includeQids": [prep.QID_SERVER]},
                                          "showIgs": True}, "new host detection API", max_pages=1)
            report("OK", "VMDR new detection API", "available - plan uses it (faster)")
        except (prep.HLDUnavailable, prep.VMApiError) as e:
            report("WARN", "VMDR new detection API", f"not available ({str(e)[:120]})",
                   "optional: plan falls back to the classic VMDR API (slower on large subscriptions)")
        ok, r = _probe(urllib.request.Request(
            gw.rstrip("/") + "/rest/2.0/search/am/asset?pageSize=1", method="POST",
            data=json.dumps({"filters": [{"field": "asset.id", "operator": "EQUALS", "value": "0"}]}).encode(),
            headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json",
                     "Accept": "application/json", "User-Agent": prep.UA}))
        report("OK" if ok else "FAIL", "CSAM asset search", "readable" if ok else r,
               "the user needs CSAM / Asset Inventory API access")
        try:
            d = totalai._call(gw, tok, "POST", "/tai/api/1.1/asset/search",
                              {"filter": {"assetQql": "asset.type: MCP"}, "size": 1, "fields": "id"})
            report("OK", "TotalAI MCP assets", "readable" + ("" if d.get("content") else " - no MCP assets yet"))
        except totalai.TotalAIError as e:
            report("FAIL", "TotalAI MCP assets", str(e), "the user needs TotalAI access (assets and scans)")
        try:
            apps = mev.tas_appliances(gw, tok, totalai._call)
            on = [x for x in apps if x["connected"]]
            tags = sorted({t["name"] for x in apps for t in x["tags"]})
            report("OK" if on else "WARN", "TotalAI scanner appliances",
                   f"{len(apps)} appliance(s), {len(on)} connected"
                   + (f", tags: {', '.join(tags[:6])}" + (f" (+{len(tags) - 6} more)" if len(tags) > 6 else "")
                      if tags else ""),
                   "needed only for MCP servers on private addresses: register an internal scanner appliance "
                   "for TotalAI")
        except totalai.TotalAIError as e:
            report("WARN", "TotalAI scanner appliances", str(e),
                   "needed only for MCP servers on private addresses (or pass plan --appliance <TotalAI ID>)")

    fails, warns = res.count("FAIL"), res.count("WARN")
    log("TotalAI create / scan permissions are confirmed by apply (check never writes).")
    if fails:
        sys.exit(f"check: {fails} required check(s) failed - fix them before plan")
    log(f"check passed{f' with {warns} warning(s)' if warns else ''} - next: plan")


def cmd_status(a, stem):
    rows = read_csv(a.csv)
    platform, api, gw = platform_of(rows, a.csv)
    user, pw = credentials(a.env_file)
    n = sum(1 for r in rows if r.get("totalai_scan_id"))
    if not n:
        sys.exit(f"{a.csv} has no launched scans yet - run apply first")
    log(f"status of {n} scan(s) in {a.csv} on {platform} ({gw})")
    refresh_status(gw, mint_jwt(gw, user, pw), rows)
    write_csv(a.csv, rows)
    from collections import Counter
    log("scan status: " + ", ".join(f"{k}: {v}" for k, v in
                                     Counter(r["scan_status"] for r in rows if r.get("totalai_scan_id")).most_common()))
    log("findings: open the assets in TotalAI (the detections API cannot be filtered by MCP asset yet)")


def main():
    ap = build_parser()
    a = ap.parse_args()
    if not a.cmd:
        ap.print_help()
        sys.exit(2)
    if a.cmd == "check":
        setup_logging(None)
        cmd_check(a)
        return
    picked = not a.csv
    a.csv = a.csv or default_csv(a.cmd)
    if not a.csv.lower().endswith(".csv"):
        ap.error(f"CSV must end in .csv: {a.csv}")
    stem = a.csv[:-4]
    setup_logging(stem)
    LOG.info("=" * 20 + f" {a.cmd} " + "=" * 20)
    if picked:
        log(f"CSV: {a.csv} ({'new file' if a.cmd == 'plan' else 'newest in ' + OUT_DIR + '/'})")
    {"plan": cmd_plan, "apply": cmd_apply, "status": cmd_status}[a.cmd](a, stem)

if __name__ == "__main__":
    _main_logged()
