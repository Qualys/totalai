#!/usr/bin/env python3
"""ai-inventory-export: the Qualys AI inventory as CSV and JSON files.

Collects from Qualys (read-only: CSAM, VMDR, TotalCloud, TotalAI, Container Security), works out which assets run
AI, and writes every table as a CSV file: one row per AI asset in 02-assets.csv, plus one file per kind of detail
(software, components, running AI, extensions, QIDs, vulnerabilities, listening services, GPUs, model files, MCP servers,
cloud AI resources, posture findings, TotalAI, container images, QIDs used). Detail files start with the same Asset /
Address / Asset ID columns, so they join back to 02-assets.csv. 01-summary.csv lists the counts and whether each data
source succeeded.

  python3 ai_inventory_export.py                          collect with ai-inventory.conf (or .env), write ./ai-inventory-<pod>-<time>/
  python3 ai_inventory_export.py --config /etc/ai.conf    platform, credentials and output options from a config file
  python3 ai_inventory_export.py --out /data/ai --zip     write the folder and a .zip next to it
  python3 ai_inventory_export.py --aibom                  also write ai-bom.cdx.json (CycloneDX 1.6 AI bill of materials)
  python3 ai_inventory_export.py --json                   also write ai-assets.json (flat: one record per asset with its findings)
  python3 ai_inventory_export.py --json-unclassified      ai-assets.json with an "unclassified" section (seen on AI assets, no AI match)
  python3 ai_inventory_export.py --snapshot snap.json     no API calls: export a saved snapshot (from --save-snapshot or the app)

Platform and credentials: the [qualys] section of the config file (ai-inventory.conf, see ai-inventory.conf.example), or
QUALYS_POD plus QUALYS_CLIENT_ID / QUALYS_CLIENT_SECRET (or QUALYS_USER / QUALYS_PASS) in .env or the environment.
Precedence: command line > config file > environment > .env. Credentials are used only for the Qualys API calls and are
never written or printed.
Exit code: 0 all sources ok, 1 one or more sources failed or are partial (the CSVs are still written; see
01-summary.csv), 2 error (the run could not start, or the output could not be written).
"""
from __future__ import annotations

import argparse
import configparser
import json
import os
import sys
import time
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL_DIR = HERE.parent  # the folder with ai_inventory_export.py
sys.path.insert(0, str(HERE))
import aibom  # noqa: E402
import ai_assets_json  # noqa: E402
import catalog  # noqa: E402
import collect as collect_mod  # noqa: E402
import export as export_mod  # noqa: E402
import model  # noqa: E402
from qualys import PLATFORMS, Qualys, QualysError, endpoints, load_env, normalize_pod, pod_from_url  # noqa: E402
from version import __version__  # noqa: E402


def _log(msg: str) -> None:
    print(f"{time.strftime('%H:%M:%S')}  {msg}", file=sys.stderr, flush=True)


CONFIG_NAME = "ai-inventory.conf"
# config file [qualys] key -> the environment name the client reads
CONFIG_KEYS = dict([("platform", "QUALYS_POD"), ("client_id", "QUALYS_CLIENT_ID"), ("client_secret", "QUALYS_CLIENT_SECRET"),
                    ("username", "QUALYS_USER"), ("password", "QUALYS_PASS"), ("api_url", "QUALYS_API_URL"),
                    ("gateway_url", "QUALYS_GATEWAY_URL")])
OUTPUT_KEYS = {"folder": str, "zip": bool, "aibom": bool, "json": bool, "json_unclassified": bool, "window_days": int,
               "all_components": bool, "save_snapshot": bool, "tags": str}


def load_config(path: str | None, output_keys: dict | None = None) -> tuple[dict, dict]:
    """INI config -> ({QUALYS_* env values}, {output options}). Missing file: ({}, {}) unless it was asked for by name."""
    if not path:
        return {}, {}
    p = Path(path)
    if not p.exists():
        raise ValueError(f"config file not found: {p}")
    cp = configparser.ConfigParser(interpolation=None)  # passwords may contain '%'
    cp.read(p, encoding="utf-8-sig")
    unknown = [s for s in cp.sections() if s not in ("qualys", "output")]
    if unknown:
        raise ValueError(f"{p}: unknown section(s) {', '.join(unknown)} (expected [qualys] and [output])")
    env = {}
    if cp.has_section("qualys"):
        for k, v in cp.items("qualys"):
            if k not in CONFIG_KEYS:
                raise ValueError(f"{p}: unknown key '{k}' in [qualys] (expected {', '.join(CONFIG_KEYS)})")
            if v.strip():
                env[CONFIG_KEYS[k]] = v.strip().strip('"').strip("'")
    keys = output_keys or OUTPUT_KEYS
    out = {}
    if cp.has_section("output"):
        for k in cp.options("output"):
            if k not in keys:
                raise ValueError(f"{p}: unknown key '{k}' in [output] (expected {', '.join(keys)})")
            if not cp.get("output", k).strip():
                continue
            t = keys[k]
            out[k] = cp.getboolean("output", k) if t is bool else cp.getint("output", k) if t is int else cp.get("output", k).strip()
    if env.get("QUALYS_CLIENT_SECRET") or env.get("QUALYS_PASS"):
        try:
            if os.name == "posix" and p.stat().st_mode & 0o077:
                _log(f"WARNING: {p} holds credentials and is readable by other users; run: chmod 600 {p}")
        except OSError:
            pass
    return env, out


def _client(env_file: str, pod: str | None, conf_env: dict | None = None) -> tuple[Qualys, str]:
    env = load_env(env_file)  # .env, then the environment
    if (conf_env or {}).get("QUALYS_POD") and not ({"QUALYS_API_URL", "QUALYS_GATEWAY_URL"} & set(conf_env)):
        env.pop("QUALYS_API_URL", None), env.pop("QUALYS_GATEWAY_URL", None)  # config platform beats env / .env URLs
    env.update(conf_env or {})  # then the config file
    if pod:
        env["QUALYS_POD"] = pod  # then the command line; --pod also wins over URLs from the environment / .env
        env.pop("QUALYS_API_URL", None), env.pop("QUALYS_GATEWAY_URL", None)
    if not (env.get("QUALYS_CLIENT_ID") and env.get("QUALYS_CLIENT_SECRET")) and not (env.get("QUALYS_USER") and env.get("QUALYS_PASS")):
        raise QualysError("set client_id + client_secret (or username + password) in the [qualys] section of the config file, "
                          "or QUALYS_CLIENT_ID + QUALYS_CLIENT_SECRET (or QUALYS_USER + QUALYS_PASS) in .env or the environment")
    api, gw = endpoints(env)
    plat = (normalize_pod(env.get("QUALYS_POD")) if env.get("QUALYS_POD")
            else pod_from_url(api) or pod_from_url(gw) or "custom")
    return Qualys(env.get("QUALYS_USER"), env.get("QUALYS_PASS"), api, gw,
                  client_id=env.get("QUALYS_CLIENT_ID"), client_secret=env.get("QUALYS_CLIENT_SECRET")), plat


def write_csvs(snap: dict, out: Path, window: int = 0, all_components: bool = False, name: str = "", bom: bool = False,
               assets_json: bool = False, unclassified: bool = False) -> list[Path]:
    """Snapshot -> the app's export tables -> one CSV per table in `out` (+ the AI-BOM, + the flat AI asset JSON)."""
    v = model.build(model.apply_window(snap, window))
    v["snapshot"], v["windowDays"] = name, window
    comps = v.pop("_assetComponents", {})
    out.mkdir(parents=True, exist_ok=True)
    files = []
    csvs = export_mod.csv_files(export_mod.tables(v, comps, all_components=all_components))
    written = {f for f, _ in csvs}
    for old in out.iterdir():  # this tool's CSVs from an earlier run that this run has no rows for (only NN-<table>.csv names)
        if old.is_file() and old.name not in written and export_mod.CSV_NAME_RX.match(old.name):
            old.unlink()
    for fname, text in csvs:
        p = out / fname
        with open(p, "w", encoding="utf-8", newline="") as f:  # newline="": keep the CRLFs (Path.write_text has no newline= before 3.10)
            f.write(text)
        files.append(p)
    if bom:
        p = out / "ai-bom.cdx.json"
        p.write_text(json.dumps(aibom.build(v, comps, __version__), indent=1), encoding="utf-8")
        files.append(p)
    if assets_json:
        p = out / "ai-assets.json"
        p.write_text(json.dumps(ai_assets_json.build(v, comps, __version__, include_unclassified=unclassified), indent=1), encoding="utf-8")
        files.append(p)
    return files


def write_zip(out: Path, files: list) -> Path:
    """<out>.zip with only the files this run wrote (never credentials or anything else in the folder)."""
    zp = out.parent / (out.name + ".zip")
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files:
            z.write(p, f"{out.name}/{p.name}")
    return zp


def find_config() -> str | None:
    """./ai-inventory.conf, else ai-inventory.conf next to ai_inventory_export.py."""
    for p in (Path(CONFIG_NAME), TOOL_DIR / CONFIG_NAME):
        if p.exists():
            return str(p)
    return None


def check_out(out: Path) -> None:
    """Refuse an output folder that holds the tool or its credentials (old CSVs there would be replaced)."""
    if out in (TOOL_DIR, HERE):
        raise ValueError(f"--out {out} is the tool's own folder; choose another output folder")
    if out == Path.cwd().resolve() and any((out / n).exists() for n in (CONFIG_NAME, ".env")):
        raise ValueError(f"--out {out} is the current folder, which holds {CONFIG_NAME} / .env; choose another output folder")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ai-inventory-export", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"ai-inventory-export {__version__}")
    ap.add_argument("--config", metavar="FILE", help=f"config file with the platform, credentials and output options "
                    f"(default $AI_INVENTORY_CONFIG, else ./{CONFIG_NAME}, else {CONFIG_NAME} next to this script); "
                    f"see {CONFIG_NAME}.example")
    ap.add_argument("--env-file", default=os.environ.get("ENV_FILE") or str(Path.cwd() / ".env"), help="credentials file (default ./.env)")
    ap.add_argument("--pod", choices=sorted(PLATFORMS), help="Qualys platform (default: platform in the config file, or QUALYS_POD)")
    ap.add_argument("--out", help="output folder (default ./ai-inventory-<pod>-<YYYYMMDD-HHMMSS>)")
    ap.add_argument("--zip", action="store_true", help="also write <out>.zip")
    ap.add_argument("--window", type=int, metavar="DAYS", help="only assets seen in the last DAYS days (default 0 = all); "
                    "VM detections older than that are not fetched either")
    ap.add_argument("--tags", metavar="TAG[,TAG]", help="only assets with any of these Qualys asset tags (names, "
                    "comma-separated): AI assets and every VM detection call. Use it to split a large subscription")
    ap.add_argument("--all-components", action="store_true", help="list every software component on AI assets, not only AI ones")
    ap.add_argument("--aibom", action=argparse.BooleanOptionalAction, default=None,
                    help="also write ai-bom.cdx.json, a CycloneDX 1.6 AI bill of materials (--no-aibom: not even if the config says so)")
    ap.add_argument("--json", action=argparse.BooleanOptionalAction, default=None,
                    help="also write ai-assets.json, one record per AI asset with its findings (--no-json: not even if the config says so)")
    ap.add_argument("--json-unclassified", action="store_true",
                    help="ai-assets.json with an 'unclassified' section: processes, extensions and components on AI assets that "
                         "matched no AI pattern (implies --json)")
    ap.add_argument("--snapshot", metavar="FILE", help="export a saved snapshot JSON instead of collecting (no API calls)")
    ap.add_argument("--save-snapshot", action="store_true", help="also save the raw snapshot as <out>/snapshot.json")
    a = ap.parse_args(argv)

    try:
        cfg_path = a.config or os.environ.get("AI_INVENTORY_CONFIG") or find_config()
        conf_env, conf = load_config(cfg_path)
    except (ValueError, configparser.Error) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    # command line > config file > defaults
    a.out = a.out or conf.get("folder")
    a.window = a.window if a.window is not None else conf.get("window_days", 0)
    a.tags = [t.strip() for t in (a.tags if a.tags is not None else conf.get("tags", "")).split(",") if t.strip()]
    for k in ("zip", "json_unclassified", "all_components", "save_snapshot"):
        setattr(a, k, getattr(a, k) or conf.get(k, False))
    no_json = a.json is False  # --no-json
    for k in ("aibom", "json"):  # --x / --no-x win over the config file
        setattr(a, k, getattr(a, k) if getattr(a, k) is not None else conf.get(k, False))
    a.json = not no_json and (a.json or a.json_unclassified)  # --json-unclassified implies --json
    a.json_unclassified = a.json_unclassified and a.json
    try:
        if a.out:  # before collecting, so a refused folder does not waste the run
            check_out(Path(a.out).resolve())
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    try:
        if a.snapshot:
            snap = json.loads(Path(a.snapshot).read_text())
            name, calls = Path(a.snapshot).name, 0
        else:
            q, plat = _client(a.env_file, a.pod, conf_env)
            scope = (f", tags {', '.join(a.tags)}" if a.tags else "") + (f", last {a.window} days" if a.window else "")
            _log(f"ai-inventory-export {__version__}: collecting from {plat} (read-only{scope})")
            snap = collect_mod.collect(q, plat, lambda s, m: _log(f"{s:<11} {m}"), tags=a.tags, days=a.window)
            snap["version"] = __version__
            snap["catalog"] = catalog.info()
            name, calls = f"{plat}-{time.strftime('%Y%m%d-%H%M%S')}", q.calls
    except (QualysError, OSError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    out = Path(a.out or f"ai-inventory-{snap.get('platform') or 'qualys'}-{time.strftime('%Y%m%d-%H%M%S')}").resolve()
    try:
        check_out(out)
        extra = []
        if a.save_snapshot and not a.snapshot:  # first, so the collected data is kept even if writing the files fails
            out.mkdir(parents=True, exist_ok=True)
            (out / "snapshot.json").write_text(json.dumps(snap))
            extra.append(out / "snapshot.json")
        files = write_csvs(snap, out, a.window, a.all_components, name, bom=a.aibom, assets_json=a.json, unclassified=a.json_unclassified)
        if a.zip:
            write_zip(out, files + extra)
    except (OSError, KeyError, ValueError) as e:
        print(f"ERROR: writing the output to {out} failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    bad = [f"{s} ({x.get('status')})" for s, x in (snap.get("sources") or {}).items() if x.get("status") != "ok"]
    _log(f"wrote {sum(p.suffix == '.csv' for p in files)} CSV files" + (" and the AI-BOM" if a.aibom else "") + (" and ai-assets.json" if a.json else "") + f" to {out}" + (f" and {out}.zip" if a.zip else "") + (f"  ({calls} API calls)" if calls else ""))
    if bad:
        _log(f"WARNING: these sources failed or are partial, their files are empty or incomplete: {', '.join(bad)} (see 01-summary.csv)")
    print(out)  # stdout: just the folder, for scripts
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
