# ai-inventory-export: find the AI in your Qualys subscription and export it as CSV and JSON

ai-inventory-export reads your Qualys subscription and works out which assets run AI: AI software and packages, running
AI processes and containers, AI browser extensions and IDE plugins, GPUs, model files, MCP servers, cloud AI services,
TotalAI models and AI container images. It writes what it finds as CSV files, plus a CycloneDX AI bill of materials
(AI-BOM) and a flat JSON file with one record per AI asset.

```
ai-inventory.conf ──► collect (11 Qualys sources) ──► classify ──► CSV files, ai-bom.cdx.json, ai-assets.json
```

Every Qualys call is a read. The tool changes nothing in Qualys or on your hosts; it only writes files to the output
folder on the machine you run it from.

## Requirements

- Python 3.9 or later on macOS, Linux or Windows. Standard library only, nothing to install.
- HTTPS access from that machine to your platform's `qualysapi.<...>` and `gateway.<...>` URLs. `HTTPS_PROXY` is
  honoured if you need a proxy.
- A Qualys user or OAuth client with API access. Read-only is enough: see [Qualys permissions](#qualys-permissions).

### Qualys permissions

The tool only reads. It never creates, changes or deletes anything in Qualys, so give it a **read-only** user.

**The account**

- **API access.** Manager users have it. For any other user, a Manager enables it once: Administration >
  Users > Roles and Scopes > **API Access**, and in VMDR the user role's **API** checkbox.
- **No SSO.** The Qualys APIs don't accept single sign-on logins: use a user that signs in with a password, or an
  OAuth client.
- **OAuth client** (instead of a user name and password): use a **user-level** client from Administration > Auth
  ID Client Management; it gets that user's modules and scope. Qualys documents that subscription-level clients are
  not supported by the CSAM APIs, which this tool needs.
- **Scope.** The tool sees only the assets, cloud accounts and images in the user's scope (asset groups, tags,
  connectors). A user limited to some tags gets an inventory of those tags only.

**The modules**

| Module | Permission (as Qualys names it) | APIs it allows | If missing |
|---|---|---|---|
| CSAM (Asset Inventory) | Module access + **API Access** | `/rest/2.0/search/am/asset`, `/rest/2.0/am/asset/component` | Required: the asset, software and component files depend on it |
| VMDR | Module access + user role **API** checkbox (a Reader is enough) | `/api/4.0/fo/asset/host/vm/detection/` | Required: the asset, software and component files depend on it |
| TotalCloud | A role that can read the inventory, and **Policy, Control and Exception Access** (`CLOUDVIEW.POLICY.CONTROL.ACCESS`) for posture. The **TotalCloud Policy Reader** role covers posture | `/cloudview-api/rest/v1/resourceTypes`, `/cloudview-api/rest/v2/resource/...`, `/cloudview-api/rest/v1/controls/metadata/list`, `/cloudview-api/rest/v1/{cloud}/evaluations/...` | `cloud` / `posture` are `error` or empty; the rest are written |
| TotalAI | **TotalAI UI Access** (the **TA Reader** role is enough) | `/tai/api/1.1/asset/search`, `/tai/api/1.0/detection/search` | `totalai` is `error` (no access) or a `Note:` (not in the subscription); the rest are written |
| Container Security | Module access + Container Security API access, with read access to images and containers | `/csapi/v1.3/images`, `/csapi/v1.3/images/{sha}/software`, `/csapi/v1.3/containers` | `containers` is `error` or a `Note:`; the rest are written |

A missing permission shows as HTTP 401 or 403 for that source in `01-summary.csv`, and the run exits 1. A module the
subscription doesn't have at all (HTTP 404) is only a `Note:`.

Qualys permission names come from the Qualys documentation:
[TotalAI roles](https://docs.qualys.com/en/admin/portal/latest/default_roles_and_permissions/total_ai.htm),
[TotalCloud scope-based access](https://docs.qualys.com/en/cloudview/latest/users/scope_based_access.htm),
[CSAM API authentication](https://docs.qualys.com/en/csam/api/get_started/API_Authentication.htm),
[Container Security APIs](https://docs.qualys.com/en/cs/api/).

Nothing else is needed: no database or local copy of the KnowledgeBase. The lists of AI QIDs the tool looks for ship
with it (see [Good to know](#good-to-know)).

## Contents

```
ai_inventory_export.py          the script you run
ai-inventory.conf.example    config template: platform, credentials, output options
.env.example                 alternative: credentials as environment variables
app/                         collection, classification and export code, and the AI QID / software lists
OUTPUT-FORMATS.md            the AI-BOM and AI asset JSON, field by field
CHANGELOG.md                 changes per version
```

## Quick start

### 1. Check Python

```bash
python3 --version              # 3.9 or later (Windows: py --version)
python3 ai_inventory_export.py --version
```

### 2. Set up the config file (once)

Find your platform (us01, us02, eu01 ...) from the URL you log in to, or at
https://www.qualys.com/platform-identification. Then:

```bash
cp ai-inventory.conf.example ai-inventory.conf
chmod 600 ai-inventory.conf    # it holds credentials
```

Fill in the `[qualys]` section:

```ini
[qualys]
platform = us02
# an OAuth client (My Profile > Auth ID Client Management)
client_id = ...
client_secret = ...
# username = ...         # or a user name and password instead
# password = ...

[output]
# also write ai-bom.cdx.json and ai-assets.json
aibom = true
json = true
zip = false
# 0 = all assets, like the Qualys console
window_days = 0
# optional: only assets with any of these Qualys tags, e.g. tags = Prod,Cloud Agent
tags =
```

For a private cloud platform, set `api_url` and `gateway_url` instead of `platform`. Never commit or share the
filled-in file.

### 3. Run it

```bash
python3 ai_inventory_export.py
```

Progress is printed as it goes, one line per source (`assets ok`, `detections ok` ...). A run takes from a few minutes
to about half an hour depending on the size of the subscription. At the end it prints the output folder, by default
`./ai-inventory-<platform>-<YYYYMMDD-HHMMSS>/`.

| Exit code | Meaning |
|---|---|
| `0` | All sources read |
| `1` | One or more sources failed (for example wrong credentials or no access to a module) or are partial (some items, pages or accounts could not be read). The files are still written and `01-summary.csv` shows the status of each source and a `Partial:` row with what failed. A module that isn't in the subscription at all (HTTP 404) is not a failure: it gets a `Note:` row instead |
| `2` | The run could not start (for example missing credentials, a mistake in the config file or a non-https `api_url`), or the output could not be written |

## Output

One CSV file per table, UTF-8 with a byte order mark so Excel opens it correctly. Every detail file starts with the
same Asset, Address and Asset ID columns, so you can filter to one asset or join back to `02-assets.csv`. Tables with
no rows are left out. Each table always has the same number, so a file keeps its name from run to run (for example
`18-ai-container-images.csv`) even when other tables are empty. When you write into a folder that already holds an
earlier export, this tool's old `NN-<table>.csv` files that the new run has no rows for are removed; nothing else in the
folder is touched.

| File | One row per | Columns |
|---|---|---|
| `01-summary.csv` | Count | Platform, collection time, time window, every count, the AI QID list used, status of each source (`ok`, `partial` or `error`), `Note:` rows for a module that isn't in the subscription, `Partial:` rows with the number and first few items that failed in a source, and the number of AI assets whose open ports could not be read (not in the CSAM search) |
| `02-assets.csv` | AI asset | Asset, Address, Asset ID, DNS, OS, Type, Cloud, Account, Region, Instance ID, Public IP, Cloud Agent, Last seen, TruRisk, Criticality, AI evidence, AI software, AI components, Running AI, AI extensions, Qualys Secure Plugin, AI QIDs, AI GPUs, Model files, Headless browsers, Listening AI services, AI vulnerabilities, Critical AI vulnerabilities, Tags |
| `03-asset-software.csv` | Software on an asset | Product, Publisher, Version, Category, AI or adjacent, Lifecycle, End of life, Install path, Last updated |
| `04-asset-components.csv` | AI component on an asset | Component, Version, Technology, AI family, AI component, Inside software, Path, Last found |
| `05-running-ai.csv` | AI process or container | Product, Group, Kind, Executable, Command line, User, PID, Started |
| `06-ai-extensions.csv` | Extension or plugin | Product, Category, Browser / IDE, Kind, Name as reported, Extension ID, Version, User, QID, Last found |
| `07-ai-qid-detections.csv` | AI QID on an asset | QID, Title, Category, First found, Last found, Result |
| `08-ai-vulnerabilities.csv` | Vulnerability on an asset | QID, Title, Severity, QDS, Status, AI product, CVEs, First found, Last found, Times found |
| `09-listening-ai-services.csv` | Port | Port, Protocol, Service, Confidence, Process, Seen on network, Sources, First found, Last updated |
| `10-gpus.csv` | GPU | GPU, Vendor, AI accelerator, Driver, Memory |
| `11-model-files.csv` | Model file | File, Format, Path, Size (bytes), Permissions, Insecure permissions, Last found |
| `12-headless-browsers.csv` | Headless browser use | Browser, Version, QID, Last found |
| `13-mcp-servers.csv` | MCP server | Name, Confidence, Type, Asset, Address, Cloud, Ports, Transports, Seen as, Versions, Paths, Commands, URLs, Last found |
| `14-cloud-ai-resources.csv` | Cloud resource | Cloud, Resource type, Name, Resource ID, Account, Account alias, Region, Failing AI controls, Posture, First seen, Last updated |
| `15-ai-posture-findings.csv` | Control on a resource | CID, Control, Criticality, Result, Cloud, Service, Account, Region, Resource type, Resource, Resource ID, Evaluated, Remediation |
| `16-totalai-models-and-mcp.csv` | TotalAI model or MCP server | Name, Type, Runtime, Model ID, Endpoint, Region, Status, Location, Asset, Last scan, Findings, Failing findings, Passing findings, Jailbreaks, Created |
| `17-totalai-findings.csv` | TotalAI finding | QID, Name, Attack, Severity, Result, Jailbreak, Fail %, Categories, OWASP, Model, Model type, Runtime, Last tested |
| `18-ai-container-images.csv` | Image | Repository, Image ID, SHA, AI found, Found by, AI packages, Vulnerabilities, Severity 4-5, Risk score, Containers, Running, Last scanned |
| `19-ai-containers.csv` | Container | Name, Container ID, State, Image, AI found, Host, IP, Cluster, Namespace, Pod, Root, Vulnerabilities, Severity 4-5, State changed |
| `20-qids-used.csv` | QID | QID, Title, Category, Used for, Group / product, KB category, Detection, Severity, Type, Published, AI assets, Note |
| `21-unclassified.csv` | Name seen on AI assets that matched no AI pattern | Kind (process / extension / component), Name, Detail, AI assets, Instances, Looks AI-related |

A cell that starts with `=`, `+`, `-` or `@` gets a leading `'` so a spreadsheet doesn't run it as a formula.

With `aibom = true` and `json = true` you also get:

| File | What it is |
|---|---|
| `ai-bom.cdx.json` | CycloneDX 1.6 AI-BOM, valid against the official schema. Hosts, cloud accounts, LLMs and container images are the top-level components, with what was found on each nested inside. MCP servers are services, `dependencies` say what runs on what, and detected AI vulnerabilities are in `vulnerabilities` |
| `ai-assets.json` | One record per AI asset with a `findings` list. Easier to load into a SIEM or data lake |

Both carry the Qualys identifiers (asset ID, host ID, asset UUID, Cloud Agent ID, software and component IDs, cloud
resource ID, TotalAI model ID, image and container IDs, QIDs) and join on `asset_uid` = `bom-ref`. Every field is
described in [OUTPUT-FORMATS.md](OUTPUT-FORMATS.md).

## Good to know

### When is an asset an AI asset?

When it has at least one of: AI software installed, an AI software component (package), one of the AI detection QIDs,
an AI process or container running, an AI browser extension or IDE plugin, or an AI accelerator GPU (NVIDIA
datacenter, AMD Instinct, Gaudi, Inferentia, Trainium). Assets with only weak signals, such as data science libraries
or a non-AI GPU, are counted in the summary but not listed. Listening AI services, vulnerabilities, model files (QIDs
45680 and 45682), cloud, TotalAI and Container Security data are reported with the asset but don't on their own make it
an AI asset. The MCP network probe QID 48288 counts only when the reply shows an MCP server (Confirmed or Likely in
`13-mcp-servers.csv`); a reply that is not MCP is still listed there as Unverified or Not MCP. The MCP Inspector (48301)
and MCP info (6330148) QIDs show as Likely MCP.

### The AI QID lists are fixed per version

The tool looks for the QIDs in `app/ai_qids.json` (79 AI detection QIDs) and `app/ai_vuln_qids.json` (4,045
vulnerability QIDs in AI products, from the KnowledgeBase as of 2026-12-09). It does not go looking for newer QIDs:
those come with the next version, once their output has been checked against the parsers. `01-summary.csv` shows
which list was used.

### Unclassified names

Processes, containers, extensions and software components on AI assets that don't match any AI pattern are counted
by name in `21-unclassified.csv`: the 200 most common names of each kind, plus every name that looks AI-related. It's
the quickest way to spot an AI tool the lists don't know yet. Only names are kept, never command lines or paths. Set
`json_unclassified = true` to add the same lists to `ai-assets.json`.

### All options

Every `[output]` setting has a command-line option; the command line wins over the config file, which wins over
environment variables and `.env`.

| Config key | Option | Default | What it does |
|---|---|---|---|
| `folder` | `--out DIR` | `./ai-inventory-<platform>-<time>` | Output folder |
| `zip` | `--zip` | false | Also write `<folder>.zip`, with only the files this run wrote |
| `aibom` | `--aibom` / `--no-aibom` | false | Also write `ai-bom.cdx.json` (`--no-aibom` overrides the config file) |
| `json` | `--json` / `--no-json` | false | Also write `ai-assets.json` (`--no-json` overrides the config file) |
| `json_unclassified` | `--json-unclassified` | false | Add the unclassified lists to `ai-assets.json` |
| `window_days` | `--window DAYS` | 0 (all) | Only assets seen in the last DAYS days. VMDR detections older than that are not fetched either, which makes a large subscription's pages smaller |
| `tags` | `--tags "Tag A,Tag B"` | (all) | Only assets with any of these Qualys asset tags (names): the CSAM AI assets and every VMDR detection call. Cloud, posture, TotalAI and container sources are not tag-scoped |
| `all_components` | `--all-components` | false | List every software component on AI assets, not only AI ones |
| `save_snapshot` | `--save-snapshot` | false | Keep the raw collected data as `snapshot.json` |
| | `--snapshot FILE` | | Export a saved `snapshot.json` again, without calling Qualys |
| | `--config FILE` | `./ai-inventory.conf`, else `ai-inventory.conf` next to `ai_inventory_export.py` | Another config file (or set `AI_INVENTORY_CONFIG`) |
| | `--pod PLATFORM` | | Override the platform |

Credentials can also come from environment variables, or the same names in a `.env` file (see `.env.example`).
Precedence: command line > config file > environment > `.env`.

| Variable | Also accepted | Meaning |
|---|---|---|
| `QUALYS_POD` | `QUALYS_PLATFORM` | Platform: us01 ... ksa01 (`US2`, `qg2`, `ca1` work too) |
| `QUALYS_CLIENT_ID` / `QUALYS_CLIENT_SECRET` | | OAuth client |
| `QUALYS_USER` / `QUALYS_PASS` | `QUALYS_USERNAME` / `QUALYS_PASSWORD` | Or a user name and password |
| `QUALYS_API_URL` / `QUALYS_GATEWAY_URL` | `QUALYS_API_BASE` / `QUALYS_GATEWAY` | Private platform URLs (https only). Without `QUALYS_POD`, one URL of a known platform is enough |
| `ENV_FILE` | | Another `.env` file |
| `AI_INVENTORY_CONFIG` | | Another config file |
| `QUALYS_API_TIMEOUT` | | Seconds one VMDR API request may take (default 900). A detection page that times out is asked for again with half as many hosts |

```bash
QUALYS_USER=your_api_user QUALYS_PASS='your_password' QUALYS_POD=ca01 python3 ai_inventory_export.py --zip
```

### Scheduling

Daily at 02:00 with cron, one dated folder per day:

```
0 2 * * * cd /opt/ai-inventory-export && python3 ai_inventory_export.py --out /data/ai/$(date +\%F) >> run.log 2>&1
```

Only the output folder is printed on stdout, so a script can pick it up. Don't point two runs at the same folder at
the same time.

### Qualys APIs called

All reads. Paths are relative to your platform's gateway URL or VM API URL.

| Source | API | What is read |
|---|---|---|
| Login | `POST /auth/oauth` or `/auth/oidc` (OAuth client), `POST /auth` (user) | Token |
| assets | `POST /rest/2.0/search/am/asset` | CSAM assets with AI software |
| detections | `POST /api/4.0/fo/asset/host/vm/detection/` | AI detection QIDs with their results |
| processes | same, QIDs 45517, 45551, 45565, 45594, 45367, 48206, 370440 | Running processes and containers on AI hosts |
| extensions | same, QIDs 45211, 45534, 45253, 45516, 45648, 45720, 45710, 45722, 45724, 45725, 45726 | Browser extensions, IDE plugins, headless browsers |
| components | `POST /rest/2.0/am/asset/component`, `GET /rest/2.0/am/asset/component/{assetId}` | Software components on AI assets |
| exposure | `POST /rest/2.0/search/am/asset` (open ports) | Ports matched to AI services |
| vulns | detection API with the AI vulnerability QIDs, confirmed, severity 3-5 | Open vulnerabilities in AI products, with QDS |
| cloud | `GET /cloudview-api/rest/v1/resourceTypes`, `GET /cloudview-api/rest/v2/resource/{type}/{cloud}` | AI resources in AWS, Azure, Google Cloud, OCI |
| posture | `GET /cloudview-api/rest/v1/controls/metadata/list` and the account evaluations | AI control results with remediation |
| totalai | `POST /tai/api/1.1/asset/search`, `POST /tai/api/1.0/detection/search` | Models, MCP servers, scan findings |
| containers | `GET /csapi/v1.3/images`, `/images/{sha}/software`, `/containers` | AI images and the containers running them |

HTTP 502, 503 and 504 are retried with back-off. HTTP 429 (rate limited) is retried up to 4 more times, waiting as long
as the `Retry-After` header says, or 5, 10, 20 and 40 seconds (never more than 60). If a source fails, the others still
run; if one item, page or account inside a source fails, the rest of that source is still read and the source is marked
`partial`.

## Troubleshooting

| Message | Fix |
|---|---|
| `ERROR: set client_id + client_secret ...` | No credentials found. Fill in the `[qualys]` section of `ai-inventory.conf`, or pass `--config` |
| `ERROR: ... unknown key` or `unknown section` | Typo in the config file. The message names the key and lists the valid ones |
| `WARNING: ... readable by other users` | `chmod 600 ai-inventory.conf` |
| HTTP 401 at login | Wrong platform or credentials |
| `Cannot reach ...` | No route to the Qualys URLs. Check the firewall or set `HTTPS_PROXY` |
| `these sources failed or are partial` (exit 1) | The user has no access to the module, or some items failed. Everything else is written; see the `Data source` and `Partial:` rows in `01-summary.csv` |
| `ERROR: --out ... is the tool's own folder` | Choose another output folder. The current folder is refused too when it holds `ai-inventory.conf` or `.env` |
| `ERROR: writing the output ... failed` (exit 2) | The output folder could not be written (permissions, disk full, a file in the way) |
| A file is missing | Tables with no rows are left out |
| `no answer in 900s` / a source runs for a long time | Each VMDR detection call takes a minute or more because Qualys reads the subscription before it answers. Set `QUALYS_API_TIMEOUT=1800`, set `window_days`, or split the subscription into runs with `--tags` |
| Counts differ from the Qualys console | Use `window_days` to match the console's time filter. Cloud posture can lag the inventory by a few hours |

## Security

- No credentials are stored in this folder. They come from your `ai-inventory.conf`, a local `.env` or environment
  variables, are used only to call the Qualys API, and are never written to the output or the log. Keep the config
  file at `chmod 600`; the tool warns you if other users can read it.
- Read-only: no create, update or delete calls to Qualys.
- Process names are kept, but the unclassified lists never hold command lines or paths. The command line of AI
  processes, as Qualys reports it, is in `05-running-ai.csv`, the `Commands` column of `13-mcp-servers.csv`, the AI-BOM
  (`qualys:process` properties) and `ai-assets.json` (`commands` on running process findings). Command lines can hold secrets (API
  keys or tokens passed as arguments): review them before sharing these files.
- Credentials are only sent to the Qualys URLs over https. They are never forwarded when Qualys redirects to another
  host, and `api_url` / `gateway_url` must start with `https://`.
- `--zip` packs only the files the run wrote, never other files in the output folder.
- The output is inventory data (host names, IPs, cloud accounts). Store and share it like any other inventory export.

## Version

`python3 ai_inventory_export.py --version` prints the version. Changes per version are in [CHANGELOG.md](CHANGELOG.md)
(semver). To upgrade, replace the folder but keep your `ai-inventory.conf`.

## Author

Yash Jhunjhunwala (Lead SME, Cloud Security)
Project: ai-inventory-export
Last updated: 17 December 2026
