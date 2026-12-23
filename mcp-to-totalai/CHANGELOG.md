# Changelog: mcp-to-totalai

Check your version with `./run.sh --version`. Every run log (`out/*_run.log`) also starts with the version.

Versions follow [semantic versioning](https://semver.org/): MAJOR.MINOR.PATCH. The number that goes up tells you
what kind of change a release is:

| Number that goes up | Kind of change | Meaning for you |
|---|---|---|
| **MAJOR**.minor.patch | Incompatible | The CSV format, a command or an option changed. Re-run `plan`; CSVs from older versions may not work with `apply` |
| major.**MINOR**.patch | New feature | Something added. Existing CSVs and commands keep working |
| major.minor.**PATCH** | Fix | Bug fixes only |

Every release so far is 1.x: the CSV format and the commands have stayed compatible since 1.0.0.

To upgrade, replace the whole folder but keep your `.env` and `out/`.

---

## 1.6.0 (2026-12-22)

Windows support, and a `plan` that carries on where it stopped. Existing CSVs, commands and options keep working, and
`plan` gives the same rows as before.

- **Windows launcher: `run.ps1`.** It sits next to `run.sh` and does the same: the same commands, options,
  environment variables, `.env` file and exit codes, and results in `out/`. It works in Windows PowerShell 5.1 and
  PowerShell 7, finds Python as `py -3`, `python` or `python3` (or `$env:PYTHON`), handles paths with spaces, keeps
  an unquoted comma list such as `--ips 10.0.0.1,10.0.0.2` as one value, and warns when other users can read `.env`.
  It never prints credentials. Both launchers run the same Python code.
- **Checkpoint and resume for `plan`.** `plan` saves each Qualys API answer in `out/` as it arrives. If it is
  stopped part way, the next `plan` with the same options resumes: it reads the saved answers instead of asking
  Qualys again and logs `resuming from checkpoint of a plan started <time>, <n> pages done`. The first run's start
  time is kept, so the result is the same as one uninterrupted run. Each option set has its own checkpoint, so two
  plans in one `out/` do not overwrite each other. A checkpoint from another version or another user is ignored
  with a log line, and so is one whose first run started more than 7 days ago (resuming does not extend this); an
  unreadable one is reported and `plan` starts over. The checkpoint is deleted when `plan` completes. A plan that
  ends INCOMPLETE keeps it, also when it found no MCP servers, so the next run asks again only for the batches that
  failed. New option `plan --fresh` starts over.
  - Only good answers are saved: HTTP 2xx, XML or JSON that reads, and no error code. A batch that fails with an
    error is not saved, so the next run asks Qualys for it again; an interrupted run keeps the pages it had read. A cut-off or garbled detection page is a failed batch (listed
    in the INCOMPLETE warning) instead of an error trace.
  - Paging that follows a server-side cursor (the new detection API's next page, TotalAI lists) is saved only once
    all of its pages have been read, up to the empty or last page. Paging by host ID (the classic detection API, CSAM) resumes page by page.
  - Saved answers are listed in a file that grows by one line per answer, instead of rewriting an index each time.
  - A checkpoint that cannot be written is a warning, and `plan` carries on. Moving a file into place is retried
    for a moment when Windows reports it in use. Temporary files a killed run left behind are removed, and git
    ignores them.
  - Scanner appliance lists are never saved.
- **`apply` records each change as it happens.** Every asset created and scan launched is written to a checkpoint
  as soon as TotalAI answers. If `apply` is killed before it can write the CSV, the next `apply` puts those results
  into the CSV first and does not repeat them. The record belongs to the CSV (it sits next to it, so moving `out/`
  is fine), the platform and the Qualys user: it never expires, and another tool version or other `apply` options
  still pick it up. An `apply` by another user on that CSV stops with a message instead of ignoring the record.
  `apply --fresh` discards it.
- **Checkpoints hold no credentials or tokens.** The gateway login and request headers are never saved, and the
  user name is kept only as a one-way hash. Checkpoint files are ignored by git.
- **Safer files on every platform.** The CSV and checkpoints are written to a temporary file and then moved into
  place, so a kill never leaves half a file. Files are read and written as UTF-8 on every platform (the Windows
  default code page could fail on some host names). A CSV that is open in Excel gives a clear message instead of an
  error trace.

## 1.5.1 (2026-12-22)

Cleanup. The tool is an interim bridge until the Qualys platform supports MCP servers natively, so it stays lean.

- **Removed `plan --wide-host-selection` and `tool/ai_ig_qids.json`.** Hosts are always selected by the MCP QIDs
  48288 (MCP Server Detected), 5004519 (MCP SDK Detected) and 48301 (MCP Inspector Detected). These alone select
  the same MCP hosts, so the wider AI QID list only added hosts without an MCP server. `plan` output is otherwise
  unchanged. Passing `--wide-host-selection` now fails with a usage error; drop it from any saved commands.

## 1.5.0 (2026-12-22)

More MCP servers rated `likely`, one row per server, better names, paths, exposure and auth hints, all from data
Qualys already collects, and fewer QIDs read. The tool is an interim bridge until the Qualys platform supports MCP
servers natively, so it reads only the QIDs that help find or describe MCP servers. The CSV gains one column
(`supporting`) and loses the read-only `scan_route_last_hop` column; existing CSVs and commands keep working.

- **Hosts are selected by the MCP QIDs only.** Step 1 now reads hosts with QID 48288 (MCP Server Detected), 5004519
  (MCP SDK Detected) or 48301 (MCP Inspector Detected), instead of every AI QID (GPU, AI apps, AI libraries). The AI
  QIDs selected many hosts with no MCP server, whose evidence was then downloaded for nothing. The full AI list is
  still in `tool/ai_ig_qids.json`: `plan --wide-host-selection` reads those hosts too.
- **Fewer evidence QIDs.** QIDs that only repeated what another QID already gives are no longer read: containers
  48206 and 370440 (45367 has the same list), listening sockets 45374 (45388 has the same ports), web replies 12230,
  13910, 45266 and 86565 (48118 has the same scanned addresses; 45266 has none), Docker images 123782 (48207 has the
  same images) and traceroute 45006, which only filled the `scan_route_last_hop` column. That column is removed;
  `apply` never read it.

- **One row per server.** When the network scanner keeps a separate host record for a machine's public address, it
  is joined to the agent's host record with the same public IP or DNS name. The scanner's open ports (QID 82023),
  web replies and QID 48288 results then count for the agent's processes: the same server is no longer listed twice,
  and most `external-unverified` rows become `external`. Guards: the agent host's current public address is used
  (CSAM first, then the host record's cloud metadata); the address must belong to exactly one host record in the
  run; ports the scanner saw on one address never count as reached on another (an internally scanned port does not
  become `external`); and scanner-record data older than the agent's evidence window is not used (see README →
  Good to know).
- **Paths.** Read from the command line (`--path`, `--ssePath`, `--streamableHttpPath`, `--mount-path`, ...) and from
  the fixed defaults of supergateway, mcp-proxy (server mode) and server-everything, so far fewer rows say
  "/mcp assumed" and more servers are `likely`.
- **Names.** From `--name`, the `docker run` image, the npx / uvx package, the program a bridge starts, `-m module`
  an MCP-named program file, or the package folder above `dist` / `build` / `src` / `lib`. On a confirmed row (a
  QID 48288 handshake in the `--days` window) the server's own name from QID 48288 wins.
- **Ports.** More listen-address forms: `-addr host:port`, `--listen`, `--bind`, `--urls http://host:port`,
  `--server.port=`. A process bound to loopback (`127.0.0.0/8`, `::1` in any spelling, `localhost`, also with a
  `:port`, from `--host`, `--bind`, `--listen` or `--addr`), or whose port is seen listening on loopback only, is
  left out with a note in the run log (it cannot be scanned).
- **Fewer missed servers.** A process on the host is no longer hidden because an unrelated container shares its name
  or a number in its command. On Windows, a listener whose owner program (`netstat -abn`) is MCP-named is a
  candidate even without a port on its command line.
- **QID 48288 process lines.** QID 48288 results from the Cloud Agent list the processes it flagged as MCP servers,
  with their environment. These are now read like the process lists, which finds servers missing from a long
  process list or whose port is set only in the environment. The environment part is cut off and never kept; only a
  listen port may be read from it. It starts at the trailing `NAME=value` words; `name=value` arguments of the
  command (`--with pkg==1`, `--mount type=...`, `--label k=v`, `--set k=v`, `-e K=V`) stay part of the command.
- **MCP naming judged on what runs.** `mcp` only in a folder name or a flag value of a command is labelled and kept
  at `potential`, and so is a command whose only MCP sign is a `--transport` flag (many other programs have one),
  unless QID 48288 flagged the process. `--spring.ai.mcp.server.enabled=false` is not an MCP server.
- **Supporting evidence** (new `supporting` column): systemd units (QID 45460), Windows services (90065), container
  images (48207) and installed software (993308), read in a second call: all of them for the hosts with an
  MCP server candidate, and the service lists only for the other hosts with listening ports (for the service rule;
  up to 300 hosts in all, one call reads everything for them).
  They never change the confidence, and images and installed software never add a server. A server with no
  name can take the name of a service that has its port in its name. A running MCP-named service whose name holds a
  port the agent sees listening, with no other evidence for that port, is listed as `potential` (for example a
  server whose port is a bare argument such as `server.mjs 8123`). Windows' own `McpManagementService`, `mcp` inside another word
  and `MCP` only in a service description do not count.
- **Auth column.** Says `AUTH REQUIRED (<kind>)` when the command line asks for auth (`--auth bearer`, `--apiKey`,
  `--oauth...`, `--token-file`, ...) or QID 48288 saw an auth challenge. The kind is one of a fixed list (bearer,
  basic, oauth, api-key, jwt, mtls, digest, cookie, sigv4, sso, token, unknown); a flag value is never copied.
- **Long command lines.** Command lines are cut to 4 KB before any pattern runs, and the patterns that could
  backtrack on long or crafted command lines are now walks over the words, so a process started with unusual
  arguments cannot slow `plan` down.
- **Faster.** Scanner history (the VMDR scan list) is looked up only for MCP servers scanned with an internal
  appliance; external servers need no appliance. This saves several large scan fetches and avoids HTTP 409
  (API concurrency limit) retries.
- README: a table of the QIDs used to select hosts and the QIDs read as evidence, and what each one is used for.
  Evidence QIDs are read only for the hosts already selected, never to select hosts.

## 1.4.0 (2026-12-21)

Uses the new VMDR host detection API when your subscription has it: several times faster. The CSV and the commands
are unchanged; existing CSVs keep working.

- `plan` reads host detections through the new JSON host detection API (`/vmrs/api/1.0/host/list/detections` on the
  gateway, up to 10,000 hosts per page) and falls back to the classic API automatically when it is not available.
  New options: `--vm-api auto|new|classic` and `--scan-years N`. See README → VMDR detection API.
- `--days` (default 30) is now applied by Qualys, on both APIs: only detections found in the last N days are
  downloaded (classic `detection_processed_after`, new API `detectionUpdatedDateTime`), so `plan` reads far less
  data. QID 48288 at any date, plus the containers of the hosts that have it, is still read for MCP paths only, so
  the CSV is the same as before. `--days 0` reads everything.
- `check` reports whether the new API is available.
- `--ids` / `--ips` combined with `--tags` use the classic API (the new API would widen the scope to hosts matching
  either). `--ids` must be numeric host IDs.
- New-API client hardening: next pages are followed only on the same gateway over https, a slow later page ends with
  a clear timeout message, control characters in probe replies no longer break parsing, and a failure is reported as
  a failure (not as "not available") before falling back.
- The gateway login token renews itself during the VMDR reads (after 3 hours, or on HTTP 401), so a read that runs
  longer than the token's 4-hour life no longer fails.
- MCP probe results are read the same way whether or not the results text keeps its blank lines (the new API drops
  them), so both APIs give the same confidence for every MCP server.
- `--save-xml` / `--from-xml` keep working: pages from the new API are saved in the classic XML layout.

## 1.3.1 (2026-12-18)

Faster on large subscriptions. The CSV, commands and options are unchanged.

- `plan` reads the whole subscription once instead of twice. The VMDR detection API reads every host in scope on
  each call, however few match, so on a subscription with hundreds of thousands of hosts each whole-subscription call
  can take hours. The one remaining call asks for host IDs only (no results, about 20x less data); QID 48288 results
  and the evidence are then read together for just those hosts, 300 hosts per call.
- README: how to narrow the first call with `--tags` (for example a dynamic "Vuln (QID) Exist" tag).
- Latest VM API versions: host detection `/api/6.0` (was 4.0), scan list `/api/4.0` (was 2.0), scanner appliance
  list `/api/3.0` (was 2.0). Qualys supports an older major version for six months after a newer one is released.
  The newer versions accept the same parameters and return the same output (appliance 3.0 only adds hardware
  fields).
- The plan is the same as with 1.3.0.

## 1.3.0 (2026-12-17)

Stricter MCP detection rules and no secrets in the output. No change to commands or the CSV format; existing CSVs
keep working. Re-run `plan` to apply the new rules.

**QID 48288 results (network)**
- An SSE `data: /messages...` line without the `event: endpoint` line is now `likely`, not `confirmed`. The MCP SDK
  clients wait for the endpoint event and reject such a stream, so a TotalAI scan of it would fail. These rows are
  planned as `skip` by default; set `action` to `create` if you know the server is real.
- An initialize reply counts only when `protocolVersion` is a date (or a 2026 `server/discover` reply lists
  `supportedVersions`). `capabilities` alone is no longer enough.
- New `confirmed` signals: the MCP SDK replies "Not Acceptable: Client must accept ... text/event-stream",
  "Unsupported Media Type: Content-Type must be application/json" and "No valid session ID provided", and the 2026
  spec errors -32020 / -32022.
- A 401 counts as an MCP server behind auth when the challenge, its metadata URL, the realm or the error text names
  MCP, or when OAuth protected-resource metadata (RFC 9728) answers on an `/mcp` or `/sse` probe. A plain Bearer
  challenge is any protected API (`weak`), whatever the path.
- A JSON-RPC error counts only when it is about sessions / MCP (or is the SDK's "Method not allowed." reply). A bare
  "method not found" is any JSON-RPC server.
- Echo pages are recognised in the reply body, including IIS header dumps (`HTTP_MCP_PROTOCOL_VERSION`) and error
  pages that repeat the requested path (`Cannot GET /mcp-server/mcp`).
- `Mcp-Session-Id` counts only as a response header, not as text in a page.

**Processes and containers (agent data)**
- The MCP match looks at the command only. Environment variables after the command (`ps auxwwe`) no longer match:
  an `mcp` inside a secret ARN or a feature flag is not a server. Ports may still come from the environment
  (`MCP_PORT=`).
- The process QIDs are read as the tables they are (Windows `CommandLine`; Linux / macOS `COMMAND` + `Arguments`),
  so only the command is matched, not the user, package or path columns.
- GitLab Runner and log/config file arguments that merely contain `mcp` (`tee vulnerable-mcp.log`, `--config mcp.json`)
  are not MCP servers. A process line that Qualys flagged for QID 48288 is kept unless it is one of these, or `mcp`
  was only in its environment.
- `@scope/mcp` packages (`npx @playwright/mcp`) are recognised as MCP servers.
- Fixed: `docker-entrypoint.sh node ...` was treated like a `docker` CLI command and skipped.
- Fixed: Python modules such as `ecs_mcp_server:app` are matched (an underscore now counts as a separator).

**Secrets**
- Command lines, container commands and all evidence text are redacted before they reach the CSV or the run log:
  values of `--api-key` / `--token` / `--password` style flags (quoted or not), `VAR=` variables and JSON keys with
  such names, `user:pass@` in URLs, Bearer/Basic values and token-shaped strings become `<redacted>`. Ports and server
  names are read before redaction, so `mcp-server-auth --port 8000` keeps its port.
- MCP session ids (SSE `session_id=`, `Mcp-Session-Id`) are not copied into the evidence.

**Tests**
- `tests/test_detection_rules.py`: 40 cases, including slow-regex guards (`python3 -m unittest discover -s tests`).

---

## 1.2.0 (2026-12-17)

Large subscriptions: bounded pages, timeouts that recover, a `--tags` filter. No change to the CSV format; existing
CSVs keep working.

- **`plan --tags "Tag A,Tag B"`**: only hosts with any of these Qualys asset tags. It applies to every VMDR call and
  combines with `--ids` / `--ips`. Use it to split a large subscription into smaller runs.
- **Paging is always on.** `--ids`, `--ips` and the evidence step asked for all hosts in one response
  (`truncation_limit=0`), with no upper bound. Every detection call now has one: 300 hosts in the evidence step (the
  batch size, so still one call per batch) and 500 elsewhere. Pages are not made smaller than that up front, because
  every page costs about as much Qualys time as the first; a page that times out is cut in half instead.
- **Timeouts recover instead of hanging.** A VMDR request may take up to 900 s (was 1800 s; `QUALYS_API_TIMEOUT` sets
  it). A page that times out is asked for again with half as many hosts, instead of the same request up to 5 times
  (which could block one page for 2.5 hours).
- **A failed evidence batch no longer ends the run.** The other batches are read, the CSV is written, and `plan` ends
  with a WARNING listing the failed batches and exit code 1.
- `--days` stays a client-side filter on purpose: QID 48288 handshakes older than the window still supply the MCP path.

---

## 1.1.0 (2026-12-15)

Environment variables, and bug fixes. No change to commands or the CSV format; existing CSVs keep working.

**Environment variables**
- Everything the `.env` file holds can now come from the environment instead, with no `.env` at all
  (`QUALYS_USER=your_api_user QUALYS_PASS=your_password QUALYS_POD=ca01 ./run.sh check`). Environment variables win over `.env`.
- Other common names are accepted: `QUALYS_USERNAME` / `QUALYS_PASSWORD`, `QUALYS_PLATFORM` for the platform.
- A private or custom platform can be set with `QUALYS_API_URL` + `QUALYS_GATEWAY_URL` (or `QUALYS_API_BASE` /
  `QUALYS_GATEWAY`) instead of `--api` / `--gateway`. Only https URLs are accepted.
- Without `QUALYS_POD`, the platform is worked out from a known API or gateway URL (`gateway.qg1.apps.qualys.ca` is ca01).

**Docs**
- REQUIREMENTS.md lists the Qualys permissions each command needs (by their Qualys names) and the APIs they allow:
  a reader user is enough for `check`, `plan` and `status`; `apply` needs TotalAI asset create and Scan Launch.

**Detection**
- The listen port is read from `--port`, then an MCP-named variable (`MCP_PORT=`, `FASTMCP_PORT=`), then `PORT=`,
  `SERVER_PORT=`, `HTTP_PORT=` and similar. Another service's port (`DB_PORT=5432`, `REDIS_PORT=6379`) never counts.
- When the QID 48288 handshake answered at `/` and the command line had no MCP path, the asset now uses `/` instead
  of the assumed `/mcp`, so the scan does not hit a missing path.

**apply**
- Running `apply` again is now really safe. A `FAILED` row keeps its action (`create`, or `rescan` when the asset
  was created but the scan failed) and its error, so the next `apply` retries it instead of skipping it.
- The same MCP server URL is never created twice in one run: a second row with the same URL is set to `skip`
  with a "duplicate" warning.
- A `rescan` row whose URL is no longer found in TotalAI, but which has a `totalai_asset_id`, is rescanned by that
  ID instead of creating a new asset.
- With `--auth-type`, when more than one asset will be created, `apply` lists the hosts and warns before asking
  that the same credential will be set on all of them.
- `rescan` with `--no-scan` is reported as `NOT SCANNED (--no-scan)` instead of `CREATED`.
- TotalAI calls are retried on HTTP 429, on 5xx for read-only calls, and on network errors (2, 4 and 8 seconds,
  or the server's Retry-After). A create or scan launch is never sent twice.
- A non-numeric scanner appliance or tag ID now gives a clear error on that row.

**plan**
- A fresh QID 48288 MCP handshake on `/` now marks the server `confirmed`.
- MCP servers on a public address without cloud metadata (for example on-prem) are `external` /
  `external-unverified` instead of `internal`.
- More private addresses are recognised: 100.64.0.0/10, link-local, IPv6 private and link-local, `*.internal`,
  `*.local` and `ip-10-…` host names.
- `DB_PORT=5432` and similar variables are no longer taken as the MCP port; an explicit `--port` wins.
- Internal scanner choice prefers appliances that TotalAI can launch.
- GCP instances in state `TERMINATED` (stopped) are listed as stopped instead of dropped; any Azure
  "deallocated" state is treated as stopped.
- `--verdicts` now narrows the QID 48288 verdicts used (the default is unchanged).

**General**
- `.env` values may carry a comment (`QUALYS_POD=us02   # my platform`) and may be quoted.
- More network errors (timeouts, connection resets, cut-off replies) are retried.
- Paging stops with a warning if an API keeps returning the same page, instead of looping.
- `status` no longer stops on an unexpected scan date format.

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
