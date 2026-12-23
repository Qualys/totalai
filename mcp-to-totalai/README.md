# mcp-to-totalai: scan your MCP servers with Qualys TotalAI

This tool finds MCP (Model Context Protocol) servers in your Qualys VMDR data, onboards them as TotalAI MCP assets
and launches TotalAI scans against them. It is an interim bridge until the Qualys platform supports MCP servers
natively, so it is kept small: it reads only the QIDs that help find MCP servers or describe them.

```
check  ──►  plan  ──►  review the CSV (optional)  ──►  apply  ──►  status
read-only   read-only                                  writes to TotalAI   refresh scan status
```

Only `apply` writes anything, and it only creates TotalAI MCP assets and launches TotalAI scans. Nothing is changed on
your hosts, in VMDR or in CSAM.

## Requirements

Linux, macOS or Windows with Python 3 (3.9 or later), HTTPS access to your Qualys platform, and a Qualys user with API
access to VMDR, CSAM and TotalAI. On Linux and macOS run `./run.sh`; on Windows run `.\run.ps1` (see
[Windows quick start](#windows-quick-start)). Both run the same Python code with the same commands and options. Full details (network and proxy, permissions per module, scanners) are in
**[REQUIREMENTS.md](REQUIREMENTS.md)**.

---

## Contents

```
mcp-to-totalai/
├── README.md          this file
├── REQUIREMENTS.md    what you need before you start
├── .env.example       credentials template: copy to .env
├── run.sh             the script to run (Linux, macOS)
├── run.ps1            the same for Windows (PowerShell)
├── CHANGELOG.md       versions and what changed
├── VERSION
├── tool/              the Python code (standard library only, nothing to install)
└── tests/             offline tests of the detection rules: python3 -m unittest discover -s tests
```

Results go to `out/` in the folder you run from.

---

## Windows quick start

Needs Python 3.9 or later from https://www.python.org/downloads/ (tick **Add python.exe to PATH**) and Windows
PowerShell 5.1 (built into Windows 10 and 11) or PowerShell 7. Nothing else is installed.

```powershell
cd C:\path\to\mcp-to-totalai
Copy-Item .env.example .env
notepad .env                      # fill in QUALYS_USER, QUALYS_PASS, QUALYS_POD
.\run.ps1 check
.\run.ps1 plan
.\run.ps1 apply
.\run.ps1 status
```

- `run.ps1` takes the same commands, options and environment variables as `run.sh`, and returns the same exit
  codes. Every `./run.sh ...` example in this README works as `.\run.ps1 ...`.
- It finds Python as `py -3` (the Python launcher), then `python`, then `python3`. To use another one, set
  `$env:PYTHON = 'C:\Path\To\python.exe'`.
- If PowerShell blocks the script ("running scripts is disabled"), run it as
  `powershell -ExecutionPolicy Bypass -File .\run.ps1 check`, or unblock it once with `Unblock-File .\run.ps1`.
- Keep `.env` private: `run.ps1` warns when other users can read it and prints the `icacls` command that fixes it.
- Environment variables instead of `.env`: `$env:QUALYS_USER = 'your_api_user'; $env:QUALYS_PASS = 'your_password'`.
- Close the CSV in Excel before `apply` or `status`: Windows does not let a program replace a file that is open.

---

## Steps

### 1. Set up credentials (once)

```bash
cp .env.example .env
chmod 600 .env          # Linux / macOS  (Windows: Copy-Item .env.example .env)
```

Edit `.env`:

```
QUALYS_USER=your_api_user
QUALYS_PASS=your_password
QUALYS_POD=us02         # your platform: us01 us02 us03 us04 eu01 eu02 in01 ca01
```

Comments after a value (`  # ...`) are ignored; quote a value that itself contains ` #`.

**Or use environment variables** (no `.env` needed; they win over `.env`):

| Variable | Also accepted | Meaning |
|---|---|---|
| `QUALYS_USER` | `QUALYS_USERNAME` | API user |
| `QUALYS_PASS` | `QUALYS_PASSWORD` | Password |
| `QUALYS_POD` | `QUALYS_PLATFORM` | Platform: us01 us02 us03 us04 eu01 eu02 in01 ca01 ... |
| `QUALYS_API_URL` | `QUALYS_API_BASE` | VM API URL, for a private platform (with `QUALYS_GATEWAY_URL`) |
| `QUALYS_GATEWAY_URL` | `QUALYS_GATEWAY` | Gateway URL, for a private platform (with `QUALYS_API_URL`) |
| `ENV_FILE` | | Another credentials file for `run.sh` / `run.ps1` |
| `QUALYS_API_TIMEOUT` | | Seconds one VMDR API request may take (default 900) |
| `MCP_BEARER_TOKEN`, `MCP_API_KEY`, `MCP_USERNAME`, `MCP_PASSWORD` | | Auth for the MCP servers, used only by `apply --auth-type` |

```bash
export QUALYS_USER=your_api_user QUALYS_PASS='your_password' QUALYS_POD=us02
./run.sh check
```

Without `QUALYS_POD`, a known platform's API or gateway URL is enough: the platform is worked out from it.

Not sure of your platform? See https://www.qualys.com/platform-identification/.

### 2. check: test access (read-only, about a minute)

```bash
./run.sh check
```

```
OK    VMDR host detections         readable - hosts with QID 48288 found
OK    VMDR scan list               readable
OK    VMDR scanner appliances      readable - 4 appliance(s)
OK    gateway login                token issued
OK    VMDR new detection API       available - plan uses it (faster)
OK    CSAM asset search            readable
OK    TotalAI MCP assets           readable
OK    TotalAI scanner appliances   3 appliance(s), 2 connected, tags: dc-east, aws-prod
check passed - next: plan
```

A `FAIL` line says what is missing. Fix it before you go on. A `WARN` line is optional: see REQUIREMENTS.md.

### 3. plan: find the MCP servers (read-only)

```bash
./run.sh plan
```

This writes `out/mcp-<date-time>.csv`, one row per MCP server, and prints a summary table.

| Option | |
|---|---|
| `--ids 123,456` / `--ips 10.0.1.5,10.0.2.0-10.0.2.50` | Only these VM host IDs, or IPs / ranges. Default: everything your user can see |
| `--tags "Tag A,Tag B"` | Only hosts with any of these Qualys asset tags (names). Combines with `--ids` / `--ips` |
| `--min-confidence` | `confirmed`, `likely` (default) or `potential`. Rows below it are planned as `skip` |
| `--appliance NAME` | Use this internal scanner appliance for every private MCP server |
| `--scanner-tag TAG` | Use any internal appliance with this tag for every private MCP server |
| `--vm-api` | `auto` (default), `new` or `classic`: which VMDR host detection API to read. See [VMDR detection API](#vmdr-detection-api) |
| `--scan-years N` | New API only: read hosts last scanned in the past N years (default 1, up to 5) |
| `--days N` | Only detections found in the last N days, filtered by Qualys (default 30; `0` = all) |
| `--fresh` | Start over instead of resuming an interrupted plan. See [Checkpoint and resume](#checkpoint-and-resume) |

What `plan` does:

1. **Finds hosts.** These are hosts with an MCP QID: 48288 (MCP Server Detected), 5004519 (MCP SDK Detected) or
   48301 (MCP Inspector Detected).
2. **Collects evidence** for those hosts (see [QIDs plan reads](#qids-plan-reads)):
   - running processes, including the MCP processes the Cloud Agent lists in QID 48288, Docker containers (image and
     published ports), listening ports and open TCP services;
   - supporting evidence, in a second call only for the hosts that need it: services (systemd units, Windows
     services), container images and installed software for hosts with an MCP server candidate, and the service lists
     only for the other hosts with listening ports (up to 300 hosts in all, one call reads everything for them);
   - CSAM open ports and cloud instance state;
   - for private MCP servers, which scanner last scanned the host.

   When the network scanner keeps a separate host record for a machine's public address, that record is joined to
   the agent's host record with the same public IP or DNS name, so each MCP server is listed once. See
   [Good to know](#good-to-know) for the rules.
3. **Rates each MCP server.**
   - **Confidence:**
     - `confirmed`: an MCP handshake (QID 48288) in the last 30 days.
     - `likely`: an MCP process or container, the port is up and the path is known (from the command line, or the
       fixed default of a bridge such as supergateway or mcp-proxy).
     - `potential`: weaker evidence, for example the path is not known, `mcp` appears only in a folder name or a
       flag value of the command (an MCP-named install folder can hold other programs too), or the only MCP sign is
       a `--transport` flag with no MCP name in the command (unless QID 48288 flagged the process).
     - Supporting evidence never changes the confidence: it is listed in the `supporting` column. Images and
       installed software never add a server. The one service rule: a running service whose own name is MCP-named
       and holds a port the agent sees listening (for example `mcp-8123.service`), with no other evidence for that
       port, is listed as `potential` (the path is not known).
   - **Exposure:**
     - `external`: reached on a public address.
     - `external-unverified`: has a public address, but the port was not reached from outside.
     - `internal`: private address only.
4. **Picks the scanner.**
   - Public MCP servers use the Qualys external scanner.
   - Private ones use an internal scanner appliance: the one that last scanned the host if it is connected,
     otherwise one in the same subnet, otherwise one in the same cloud account.
5. **Checks TotalAI.** MCP servers already in TotalAI are planned as `skip`, so nothing is created twice.

Out of scope:
- **Terminated cloud instances** are dropped.
- **Stopped instances** are listed as `skip` with a warning.
- **Old evidence:** only detections found in the last 30 days count (`--days N` to change it, `--days 0` for all).
  Qualys filters them, so older detections are not downloaded at all. The one exception: QID 48288 at any date, and
  the containers of the hosts that have it, are read for MCP paths only (which path a container image serves). A
  server is `confirmed` only by a QID 48288 found within the window.

### QIDs plan reads

Only the first step selects hosts, and it reads host IDs only. Everything else is read just for the hosts it
selected, so the evidence QIDs add no subscription-wide read. The supporting-evidence QIDs are read in a second call,
only for hosts with an MCP server candidate (the service lists also for hosts with listening ports). Each QID below
either finds MCP servers or sets a column of the plan; QIDs that only repeated what another QID already gives are
not read.

| Use | QIDs |
|---|---|
| Select hosts (step 1, host IDs only) | 48288 MCP Server Detected, 5004519 MCP SDK Detected, 48301 MCP Inspector Detected |
| MCP handshake, and MCP processes seen by the agent | 48288 (with a port: network handshake; without a port: the agent's process lines) |
| Processes | 45517 (Windows), 45551, 45565 (Linux), 45594 (macOS) |
| Docker containers | 45367 |
| Listening ports | 45472 (Windows), 45388 (Linux) |
| Network scan | 82023 open TCP services (exposure); 48118 address the scanner reached (exposure); 45038 scan time (which scanner last scanned the host) |
| Supporting evidence only | 45460 systemd units, 90065 Windows services (both also feed the service rule), 48207 container images, 993308 installed software |

### 4. Review the CSV (optional)

The CSV is ready to apply as planned. To change a row, open it in Excel or any editor and change these columns
(they are the first ones):

| Column | Values |
|---|---|
| `action` | `create`: new TotalAI asset + scan. `rescan`: scan the existing TotalAI asset again. `skip`: leave it out |
| `name` | TotalAI asset name |
| `scanner_appliance_name` | One internal appliance; the choices are in `out/<csv name>_appliances.csv` |
| `scanner_tags` | Or: any internal appliance with this tag (name or ID; several: `tag1,tag2`) |

Common edits:
- **Scan an asset that is already in TotalAI:** set `action` to `rescan`.
- **Include a `potential` server:** set `action` to `create`.
- **Private server with no scanner** (see its `warning`): set `scanner_appliance_name` or `scanner_tags`.

Save it as CSV, with the same name. The other columns are evidence and context, for reading only.

### 5. apply: create the assets and launch the scans

```bash
./run.sh apply
```

`apply` uses the newest CSV in `out/` (or name one: `./run.sh apply out/mcp-20261203-101500.csv`).

It lists what it will do and asks before writing anything.

| Option | |
|---|---|
| `-y` | Do not ask (for scheduled or scripted runs) |
| `--wait` | Wait for the scans to finish |
| `--auth-type` | MCP auth for new assets: `BEARER_TOKEN` (`MCP_BEARER_TOKEN` in `.env`), `API_KEY` (`MCP_API_KEY`) or `BASIC` (`MCP_USERNAME` + `MCP_PASSWORD`) |

For every row with action `create` or `rescan`, `apply` creates the TotalAI MCP asset if needed and launches a scan
with that row's scanner. It then writes the results into the same CSV:

- **`result`:** `CREATED + SCANNED`, `SCANNED` (rescan), `CREATED`, `FAILED`, `SKIPPED` or `PLANNED`.
- **IDs and status:** `totalai_asset_id`, `totalai_scan_id`, `scan_status`, `totalai_scanner`.
- **Errors:** `error` and `warning`.

Running `apply` again is safe. Rows already done are set to `skip` and keep their IDs. `FAILED` rows keep their
action and error, so the next `apply` retries them (a row whose asset was created but whose scan failed becomes
`rescan`). If `apply` is interrupted, the CSV still records what was created. Each asset created and scan launched is also
recorded in a checkpoint as soon as TotalAI answers, so even an `apply` that is killed before it can write the CSV
never creates the same asset twice: see [Checkpoint and resume](#checkpoint-and-resume).

Before any write to TotalAI, `apply` re-checks every row:
- an unknown appliance or tag, or a missing scanner → `skip`, with the reason in `warning`;
- an MCP server already in TotalAI with `action` set to `create` → `skip` (set `rescan` to scan it);
- two rows with the same URL → the second is `skip` (one asset per URL);
- a `rescan` row whose URL is not found but has a `totalai_asset_id` → rescanned by that ID.

With `--auth-type`, the same credential is set on every asset created in that run. When more than one asset will be
created, `apply` lists them and warns first; set `action` to `skip` on servers that use a different credential.

### 6. status: follow the scans

```bash
./run.sh status
```

This refreshes `scan_status`, `scan_date` and `totalai_scanner` in the CSV. To see findings, open the assets in
TotalAI.

---

## Files in `out/`

| File | |
|---|---|
| `mcp-<date-time>.csv` | The only file you edit. One row per MCP server, from plan through apply and status |
| `mcp-<date-time>.csv.bak` | The previous version, saved each time the CSV is rewritten |
| `mcp-<date-time>_appliances.csv` | Internal scanner choices: name, TotalAI ID, connected, LAN IP, tags, cloud account, subnets. Written only when there are private MCP servers |
| `mcp-<date-time>_run.log` | Every run appended: steps, warnings, errors (`grep ' ERROR '`) and every API call. Credentials are never logged |

Each `plan` writes a new CSV, so earlier runs are kept.

While a run is in progress, `out/` may also hold a checkpoint (see below). These files start with a dot or end in
`.checkpoint.json` and are deleted when the run completes:

| File | |
|---|---|
| `.mcp-to-totalai-plan-<id>.checkpoint.json` and `.mcp-to-totalai-plan-<id>.checkpoint.d/` | An interrupted `plan`: its options, start time and the Qualys API answers read so far. `<id>` comes from the options, so plans with different options in the same `out/` keep separate checkpoints |
| `mcp-<date-time>.apply.checkpoint.json` | An `apply` that was killed before it could write the CSV: the assets it created and the scans it launched |

---

## Checkpoint and resume

A `plan` on a large subscription can run for hours. If it stops part way (Ctrl+C, a closed terminal, a lost
connection, a reboot), run the same command again: it carries on where it stopped.

- **How.** `plan` saves the Qualys API answers it reads (detection pages, CSAM pages, scanner history and TotalAI
  lists) in `out/` as they arrive. The next `plan` with the same options reads those answers from
  `out/` instead of asking Qualys again, and asks Qualys only from the first page it had not read yet. The log says
  `resuming from checkpoint of a plan started <time>, <n> pages done`. The result is the same as one uninterrupted
  run: the first run's start time is kept, so `--days` and the scan-date windows cover the same dates.
- **Only good answers are saved.** An answer is saved only if it is complete and not an error (HTTP 2xx, XML or JSON
  that reads, no error code). A batch of hosts that fails with an error is not saved at all, so the next run asks
  Qualys for it again instead of reusing a bad answer. A run that is interrupted (Ctrl+C, a kill) keeps the pages
  it had read, also in the middle of a batch. Paging that follows a server-side cursor (the new detection API's next
  page, TotalAI lists) is saved only once every page of it has been read, so a resumed run never continues it with
  an old cursor.
- **Same options only.** A checkpoint is used only by the same tool version, the same command and platform, the same
  Qualys user and the same options that change what is read (`--ids`, `--ips`, `--tags`, `--days`, `--vm-api`,
  `--scan-years`, `--min-confidence`, scanner options, ...), and only within 7 days of the first run's start
  (resuming does not extend this). Otherwise the log says why it was ignored, and `plan` starts over.
- **`--fresh`** deletes the checkpoint and starts over, for example to read the latest data after a long pause.
- **On success** the checkpoint is deleted. A plan that ends with `the plan is INCOMPLETE` keeps it: the next run
  reuses what was read and asks again only for the batches that failed.
- **A damaged checkpoint** (for example a disk that filled up) is reported with a warning and `plan` starts over.
- **A checkpoint that cannot be written** (a full disk, a file held by another program) is a warning; `plan`
  carries on without it. Temporary files (`.tmp-*.part`) that a killed run left in `out/` are removed by the next
  run.
- **`apply`** records every asset it creates and every scan it launches, as soon as TotalAI answers. An `apply`
  that is stopped normally (Ctrl+C or an error) writes the CSV and deletes this record. If it is killed before it
  can write the CSV, the next `apply` on that CSV first writes those results into it and does not repeat them. A row
  whose asset was created but whose scan did not start becomes `rescan`. Rows not yet done are applied as usual,
  and an asset that already exists in TotalAI is never created again. This record belongs to the CSV (it sits next
  to it, so moving `out/` is fine), the platform and the Qualys user: it never expires, and another tool version or
  other `apply` options (`--auth-type`, `--no-scan`) still pick it up. An `apply` by another user on that CSV stops
  and says so. `apply --fresh` discards the record.
- **`check` and `status`** always ask Qualys directly: they are quick, and they must show the current state.
- **No secrets.** Checkpoints never hold credentials, login tokens or request headers, and never the gateway login
  or its answer, and never the scanner appliance lists. The Qualys user name is kept only as a one-way hash. The saved answers hold the same kind of host
  data as the CSV: treat them like the rest of `out/`.

---

## Good to know

- **No secrets in the output.** Command lines in the `evidence` column and the run log are redacted: API keys,
  tokens, passwords, `user:pass@` in URLs and Bearer values become `<redacted>`, and environment variables are left out.
  The process lines in QID 48288 carry each process's environment after its command: that part is cut off and never
  kept. Only a listen port may be read from it (`PORT=`, `MCP_PORT=`).
- **Supporting evidence** (`supporting` column): a service whose name holds the server's port or appears in its
  command (`runs as a service: ...`), a Docker image or an installed package named in its command or image, and on
  `potential` process rows the MCP libraries installed on the host. A server with no name takes the name of a service
  that names its port. Windows' own `McpManagementService`, `mcp` inside another word, and `MCP` only in a service
  description do not count. MCP services, images and server packages that match no server are listed in the run log.
- **What counts as confirmed.** A QID 48288 reply that only MCP servers give: an initialize result, the SSE
  `endpoint` event, an MCP SDK error message or an `Mcp-Session-Id` header. Pages that merely mention MCP, echo the
  request, or answer with a generic 401 / JSON-RPC error do not count.
- **MCP auth.** Scans run without MCP auth unless `apply --auth-type` is used. The `auth` column says
  `AUTH REQUIRED (<kind>)` when the command line asks for auth (`--auth bearer`, `--apiKey`, `--oauth...`, ...) or a
  401 / OAuth challenge was seen. The kind is one of bearer, basic, oauth, api-key, jwt, mtls, digest, cookie, sigv4,
  sso, token or unknown; a value from the command line is never shown. For those, set the auth on the TotalAI asset
  in the UI and rescan.
- **Internal scanner IDs.** TotalAI uses its own appliance IDs. The ID shown in the VMDR appliance list does not work.
  Use the appliance name, or the ID from `_appliances.csv`.
- **Scanner history** is looked up only for MCP servers scanned with an internal appliance, and looks back about
  90 days (the VMDR scan list). For older scans the `scanner_note` column says so, and the appliance is matched by
  subnet or cloud account instead.
- **Loopback.** A process bound to a loopback address (`127.0.0.0/8`, `::1` in any spelling, `localhost`, also
  written with a `:port`, from `--host`, `--bind`, `--listen` or `--addr`), or whose port the agent sees listening on
  loopback only, is not scannable: it is left out and the run log has a note for it.
- **Scanner host records.** The network scanner may keep its own host record for a machine's public address. It is
  joined to the agent's host record only when:
  - the address is the agent host's current public IP or DNS name: CSAM's, or the host record's cloud metadata when
    CSAM has none (an address the machine had before does not count);
  - exactly one host record in the run has that public address, and it has agent evidence (a shared NAT address is
    never joined);
  - the scanner record has data from the agent's evidence window: the `--days` window, or with `--days 0`, no more
    than 30 days older than the agent host's newest process / container / listening-port evidence. Older open ports
    and web replies on the scanner record are not used.

  Ports the scanner saw on one address count as reached only on that address: a port seen by an internal scan of the
  private address never makes a row `external`.
- **Long command lines** are cut to 4 KB before they are read.
- **`NO_HOST_ALIVE`** on an internal scan means that appliance cannot reach the host. Check routing and firewall /
  security groups, or choose another appliance or tag, set `action` to `rescan` and apply again.
- **Run time.** `plan` uses the new VMDR host detection API when your subscription has it, which is several times
  faster: see [VMDR detection API](#vmdr-detection-api). With the classic API, each VMDR detection call reads every host in its scope before it answers, however few hosts match:
  a minute or more on any subscription, and hours on one with hundreds of thousands of hosts. So `plan` reads the
  whole subscription only once, for host IDs only (hosts with an MCP QID), and then reads the
  QID 48288 results and the evidence for just those hosts, one call per 300 hosts. On a very large subscription,
  narrow even that first call with `--tags`: for example a dynamic tag with a "Vuln (QID) Exist" rule for QIDs
  48288, 5004519 and 48301, or one tag per business unit or cloud account. Try it on a few hosts first with `--ips` / `--ids`.
- **Timeouts.** One VMDR request may take up to 900 seconds (`QUALYS_API_TIMEOUT` to change it). A page that times
  out is asked for again with half as many hosts (pages are otherwise up to 500 hosts, 300 in the evidence step).
- **A failed evidence batch** no longer stops `plan`: the other batches are read, the CSV is written, and `plan`
  ends with a WARNING that lists the failed batches and exit code 1. Run it again, or narrow it with `--tags`.
- **Scheduled runs.** `./run.sh plan && ./run.sh apply -y` creates and scans only MCP servers that are new since the
  last run.
- **Without the wrappers:** `python3 tool/mcp_detect_to_scan.py <command> --env-file .env ...` (Windows:
  `py -3 tool\mcp_detect_to_scan.py ...`) works the same way.
- **More options:** `./run.sh plan --help-all` and `./run.sh apply --help-all`.

## VMDR detection API

`plan` can read VMDR host detections through either of two Qualys APIs. Both give the same results.

| | New host detection API | Classic host detection API |
|---|---|---|
| Endpoint | `POST <gateway>/vmrs/api/1.0/host/list/detections` (JSON) | `<VM API>/api/6.0/fo/asset/host/vm/detection/` (XML) |
| Login | Gateway token (the same user and password) | Basic auth |
| Hosts per page | Up to 10,000 | 500 (this tool's setting) |
| Speed | Several times faster: a whole subscription is usually one page | Each call reads every host in scope, however few match |
| Availability | Newer: not yet enabled on every platform or subscription | Every subscription |
| Hosts returned | Hosts last scanned in a 12-month window per call | All hosts |

With `--vm-api auto` (the default), `plan` tries the new API first. If it is not available (for example the
platform answers 404 or 403), `plan` says so in the log and uses the classic API. Nothing needs to change on your
side. `./run.sh check` shows which one `plan` will use (`VMDR new detection API`: `OK` or `WARN`).

Things to know about the new API:

- **Scan-date window.** It returns only hosts whose last scan falls in a date window of at most 12 months. `plan`
  reads the last 12 months by default; `--scan-years N` reads N windows back, one call each. `--days` above 365
  raises it to match, and `--days 0` (all evidence) reads 5 years. With the default `--days 30`, a host last scanned
  more than 12 months ago has no recent evidence, so the window loses nothing.
- **Results text.** It returns QID 48288 results without blank lines. `plan` reads both formats and rates each MCP
  server the same way.
- **`--save-xml` and `--from-xml`** keep working: pages from the new API are saved in the classic XML layout.
- **`--ids` / `--ips` together with `--tags`** use the classic API: the new API returns hosts that match *either*
  the IDs or the tags, while the classic API narrows the IDs by the tags.
- **If the new API fails mid-run**, `plan` logs the error and reads everything again through the classic API.
- **Long runs.** Gateway login tokens last 4 hours. `plan` logs in again by itself after 3 hours, or at once if the
  gateway refuses the token, so a long read on a large subscription does not stop half way.
- **`--vm-api new`** stops with an error instead of falling back, for testing. **`--vm-api classic`** always uses
  the classic API.

## Troubleshooting

| Message | Fix |
|---|---|
| `no credentials` / `Set QUALYS_USER and QUALYS_PASS` | Create `.env` from `.env.example`, or export `QUALYS_USER` / `QUALYS_PASS` |
| `needs --pod` | Set `QUALYS_POD` in `.env` or the environment, or add `--pod us02` |
| `HTTP 401 - wrong username/password, or no API access` | Check the credentials and that the user has API access |
| `HTTP 403 - this user has no access to it` | The user lacks that module or permission: see REQUIREMENTS.md |
| `cannot reach …` | Network / proxy: see REQUIREMENTS.md → Network |
| `… is not a TotalAI appliance ID or name` | Use a name or ID from `_appliances.csv` |
| `--scanner-tag …: … not found` | The message lists the tags that exist; tag an appliance in Qualys or pick one of those |
| `already has applied scans` | Run `plan` again; it writes a new CSV |
| `Not a terminal` | Add `-y` when running `apply` from a script |
| `No MCP servers with recent evidence` | Nothing found in the last 30 days for what your user can see. If it adds `the plan is INCOMPLETE`, some batches could not be read: run `plan` again |
| `no answer in 900s` | Qualys took too long on one page. Set `QUALYS_API_TIMEOUT=1800`, or narrow the run with `--tags` / `--ids` |
| `new host detection API not available here (...) - using the classic VM API` | Informational: `plan` carries on with the classic API. Use `--vm-api classic` to skip the try |
| `new host detection API not usable on this platform / subscription` | Only with `--vm-api new`. Run without it (or with `--vm-api classic`) |
| `the plan is INCOMPLETE - N evidence batch(es) could not be read` | Run `plan` again (a later run often succeeds, and reads only the failed batches again), or split it with `--tags` |
| `resuming from checkpoint ...` | Informational: an interrupted `plan` or `apply` is carried on. Add `--fresh` to start over |
| `checkpoint ... ignored, starting fresh: ...` | Informational: the plan checkpoint was from another version, or its first run started more than 7 days ago |
| `could not write the checkpoint` | Informational: the run carries on; if it is interrupted, the next run may read some answers again. Check free disk space |
| `checkpoint ... holds N change(s) an interrupted apply made ...` | An interrupted `apply` by another Qualys user left changes not yet in the CSV. Run `apply` on that CSV as that user, or add `--fresh` to discard the record |
| `cannot write ... - is it open in another program (Excel)?` | Close the CSV in Excel and run again (Windows locks open files) |
| `running scripts is disabled on this system` (Windows) | `powershell -ExecutionPolicy Bypass -File .\run.ps1 check`, or `Unblock-File .\run.ps1` |

For support, send the `_run.log` file (it starts with the tool version). It has no credentials, but it does contain host names and IP addresses.

## Security

- No credentials are stored in this folder. The tool reads them from your `.env` file or from environment
  variables, and never prints or logs them. Keep `.env` private (`chmod 600 .env`; on Windows `run.ps1` prints the
  `icacls` command) and never share it. Checkpoints in `out/` hold no credentials or tokens.
- Files in `out/` contain host names, IP addresses and MCP server details from your environment. Treat them as
  internal data.
- Only `apply` writes anything, and only to TotalAI (MCP assets and scans). Nothing is changed on your hosts, in
  VMDR or in CSAM.

## Version

`./run.sh --version` (or `.\run.ps1 --version`) prints the version, and every run log starts with it. What changed in each version is in
[CHANGELOG.md](CHANGELOG.md). To upgrade, replace the whole folder but keep your `.env` and `out/`.

## Author

Yash Jhunjhunwala (Lead SME, Cloud Security)
Project: mcp-to-totalai
Last updated: December 2026

