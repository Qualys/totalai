# Changelog: mcp-to-totalai

Check your version with `./run.sh --version`. Every run log (`out/*_run.log`) also starts with the version.

Versions follow [semantic versioning](https://semver.org/):

| Change | Bump | Meaning for you |
|---|---|---|
| **MAJOR** (2.0.0) | Incompatible | The CSV format, a command or an option changed. Re-run `plan`; CSVs from older versions may not work with `apply` |
| **MINOR** (1.1.0) | New feature | Something added. Existing CSVs and commands keep working |
| **PATCH** (1.0.1) | Fix | Bug fixes only |

To upgrade, replace the whole folder but keep your `.env` and `out/`.

---

## 1.0.1 (2026-12-07)

Documentation only. No change to commands, options or the CSV format.
- README: new Requirements, Security, Version and Author sections.

## 1.0.0 (2026-12-03)

First release.

**Commands**
- `check`: read-only test of the credentials and every Qualys API the tool uses (VMDR, CSAM, TotalAI, scanner
  appliances). Shows OK, WARN or FAIL per line.
- `plan`: read-only. Finds MCP servers in VMDR data and writes one CSV.
  - **Evidence:** QID 48288, plus AI / MCP information-gathering QIDs (processes, Docker containers, listening ports,
    network-scan ports), CSAM open ports and instance state, and which scanner last scanned each host.
  - **Each server gets:** a confidence (`confirmed` / `likely` / `potential`), an exposure (`external` /
    `external-unverified` / `internal`) and a scanner.
  - **Not planned:** terminated instances and MCP servers already in TotalAI.
- `apply`: creates TotalAI MCP assets and launches scans for rows with action `create` or `rescan`, after
  confirmation. Results are written back into the same CSV. Running it again is safe.
- `status`: refreshes scan status, date and scanner in the CSV.

**Scanners**
- Public MCP servers use the Qualys external scanner.
- Private ones use an internal scanner appliance, picked automatically (last used, then same subnet, then same
  cloud account) or chosen per row by appliance name or by tag.
- `plan --appliance` / `--scanner-tag` set it for all rows. The choices are listed in `out/<csv>_appliances.csv`.

**Other**
- **Optional MCP auth** for new assets: `apply --auth-type BEARER_TOKEN | API_KEY | BASIC`.
- **Platforms:** us01–us04, eu01, eu02, in01, ca01, or private cloud via `--api` / `--gateway`.
  Set it once with `QUALYS_POD` in `.env`.
- **Files:** one CSV per run (`out/mcp-<date-time>.csv`), a `.bak` of the previous version, and an appended run log
  with every API call (no credentials).
- **Requirements:** Python 3.9+ standard library only. Linux and macOS.
