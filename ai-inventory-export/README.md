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
- A Qualys user or OAuth client with API access. Read-only is enough. It needs these modules:

| Module | Used for | If you don't have it |
|---|---|---|
| CSAM (Asset Inventory) | AI assets, software components, open ports | Required |
| VMDR | AI detection QIDs, running AI, extensions, AI vulnerabilities | Required |
| TotalCloud | Cloud AI resources and AI posture | Those files are empty, the rest are written |
| TotalAI | Models, MCP servers, scan findings | Those files are empty, the rest are written |
| Container Security | AI images and containers | Those files are empty, the rest are written |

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
client_id = ...          # an OAuth client (My Profile > Auth ID Client Management)
client_secret = ...
# username = ...         # or a user name and password instead
# password = ...

[output]
aibom = true             # also write ai-bom.cdx.json
json = true              # also write ai-assets.json
zip = false
window_days = 0          # 0 = all assets, like the Qualys console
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
| `1` | One or more sources failed, usually a module that isn't in the subscription. The files are still written and `01-summary.csv` shows the status of each source |
| `2` | The run could not start, for example missing credentials or a mistake in the config file |

## Output

One CSV file per table, UTF-8 with a byte order mark so Excel opens it correctly. Every detail file starts with the
same Asset, Address and Asset ID columns, so you can filter to one asset or join back to `02-assets.csv`. Tables with
no rows are left out.

| File | One row per | Columns |
|---|---|---|
| `01-summary.csv` | Count | Platform, collection time, time window, every count, the AI QID list used, status of each source |
| `02-assets.csv` | AI asset | Asset, Address, Asset ID, DNS, OS, Type, Cloud, Account, Region, Instance ID, Public IP, Cloud Agent, Last seen, TruRisk, Criticality, AI evidence, AI software, AI components, Running AI, AI extensions, Qualys Secure Plugin, AI QIDs, AI GPUs, Model files, Headless browsers, Listening AI services, AI vulnerabilities, Critical AI vulnerabilities, Tags |
| `asset-software` | Software on an asset | Product, Publisher, Version, Category, AI or adjacent, Lifecycle, End of life, Install path, Last updated |
| `asset-components` | AI component on an asset | Component, Version, Technology, AI family, AI component, Inside software, Path, Last found |
| `running-ai` | AI process or container | Product, Group, Kind, Executable, Command line, User, PID, Started |
| `ai-extensions` | Extension or plugin | Product, Category, Browser / IDE, Kind, Name as reported, Extension ID, Version, User, QID, Last found |
| `ai-qid-detections` | AI QID on an asset | QID, Title, Category, First found, Last found, Result |
| `ai-vulnerabilities` | Vulnerability on an asset | QID, Title, Severity, QDS, Status, AI product, CVEs, First found, Last found, Times found |
| `listening-ai-services` | Port | Port, Protocol, Service, Confidence, Process, Seen on network, Sources, First found, Last updated |
| `gpus` | GPU | GPU, Vendor, AI accelerator, Driver, Memory |
| `model-files` | Model file | File, Format, Path, Size (bytes), Permissions, Insecure permissions, Last found |
| `headless-browsers` | Headless browser use | Browser, Version, QID, Last found |
| `mcp-servers` | MCP server | Name, Confidence, Type, Asset, Address, Cloud, Ports, Transports, Seen as, Versions, Paths, Commands, URLs, Last found |
| `cloud-ai-resources` | Cloud resource | Cloud, Resource type, Name, Resource ID, Account, Account alias, Region, Failing AI controls, Posture, First seen, Last updated |
| `ai-posture-findings` | Control on a resource | CID, Control, Criticality, Result, Cloud, Service, Account, Region, Resource type, Resource, Resource ID, Evaluated, Remediation |
| `totalai-models-and-mcp` | TotalAI model or MCP server | Name, Type, Runtime, Model ID, Endpoint, Region, Status, Location, Asset, Last scan, Findings, Failing findings, Passing findings, Jailbreaks, Created |
| `totalai-findings` | TotalAI finding | QID, Name, Attack, Severity, Result, Jailbreak, Fail %, Categories, OWASP, Model, Model type, Runtime, Last tested |
| `ai-container-images` | Image | Repository, Image ID, SHA, AI found, Found by, AI packages, Vulnerabilities, Severity 4-5, Risk score, Containers, Running, Last scanned |
| `ai-containers` | Container | Name, Container ID, State, Image, AI found, Host, IP, Cluster, Namespace, Pod, Root, Vulnerabilities, Severity 4-5, State changed |
| `unclassified` | Name seen on AI assets that matched no AI pattern | Kind (process / extension / component), Name, Detail, AI assets, Instances, Looks AI-related |
| `qids-used` | QID | QID, Title, Category, Used for, Group / product, KB category, Detection, Severity, Type, Published, AI assets, Note |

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
or a non-AI GPU, are counted in the summary but not listed. Listening AI services, vulnerabilities, model files, cloud,
TotalAI and Container Security data are reported with the asset but don't on their own make it an AI asset.

### The AI QID lists are fixed per version

The tool looks for the QIDs in `app/ai_qids.json` (79 AI detection QIDs) and `app/ai_vuln_qids.json` (4,045
vulnerability QIDs in AI products, from the KnowledgeBase as of 2026-12-09). It does not go looking for newer QIDs:
those come with the next version, once their output has been checked against the parsers. `01-summary.csv` shows
which list was used.

### Unclassified names

Processes, containers, extensions and software components on AI assets that don't match any AI pattern are counted
by name in `unclassified.csv`: the 200 most common names of each kind, plus every name that looks AI-related. It's
the quickest way to spot an AI tool the lists don't know yet. Only names are kept, never command lines or paths. Set
`json_unclassified = true` to add the same lists to `ai-assets.json`.

### All options

Every `[output]` setting has a command-line option; the command line wins over the config file, which wins over
environment variables and `.env`.

| Config key | Option | Default | What it does |
|---|---|---|---|
| `folder` | `--out DIR` | `./ai-inventory-<platform>-<time>` | Output folder |
| `zip` | `--zip` | false | Also write `<folder>.zip` |
| `aibom` | `--aibom` | false | Also write `ai-bom.cdx.json` |
| `json` | `--json` | false | Also write `ai-assets.json` |
| `json_unclassified` | `--json-unclassified` | false | Add the unclassified lists to `ai-assets.json` |
| `window_days` | `--window DAYS` | 0 (all) | Only assets seen in the last DAYS days |
| `all_components` | `--all-components` | false | List every software component on AI assets, not only AI ones |
| `save_snapshot` | `--save-snapshot` | false | Keep the raw collected data as `snapshot.json` |
| | `--snapshot FILE` | | Export a saved `snapshot.json` again, without calling Qualys |
| | `--config FILE` | `./ai-inventory.conf` | Another config file (or set `AI_INVENTORY_CONFIG`) |
| | `--pod PLATFORM` | | Override the platform |

Credentials can also come from `QUALYS_POD`, `QUALYS_CLIENT_ID` / `QUALYS_CLIENT_SECRET` (or `QUALYS_USER` /
`QUALYS_PASS`) in the environment or in a `.env` file (see `.env.example`).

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

HTTP 429, 502, 503 and 504 are retried with back-off. If a source fails, the others still run.

## Troubleshooting

| Message | Fix |
|---|---|
| `ERROR: set client_id + client_secret ...` | No credentials found. Fill in the `[qualys]` section of `ai-inventory.conf`, or pass `--config` |
| `ERROR: ... unknown key` or `unknown section` | Typo in the config file. The message names the key and lists the valid ones |
| `WARNING: ... readable by other users` | `chmod 600 ai-inventory.conf` |
| HTTP 401 at login | Wrong platform or credentials |
| `Cannot reach ...` | No route to the Qualys URLs. Check the firewall or set `HTTPS_PROXY` |
| `these sources failed` (exit 1) | The module isn't in the subscription or the user doesn't have it. Everything else is written; see `01-summary.csv` |
| A file is missing | Tables with no rows are left out |
| Counts differ from the Qualys console | Use `window_days` to match the console's time filter. Cloud posture can lag the inventory by a few hours |

## Security

- No credentials are stored in this folder. They come from your `ai-inventory.conf`, a local `.env` or environment
  variables, are used only to call the Qualys API, and are never written to the output or the log. Keep the config
  file at `chmod 600`; the tool warns you if other users can read it.
- Read-only: no create, update or delete calls to Qualys.
- Process names are kept, but the unclassified lists never hold command lines or paths. The `running-ai` file does
  show the command line of AI processes, as Qualys reports it.
- The output is inventory data (host names, IPs, cloud accounts). Store and share it like any other inventory export.

## Version

`python3 ai_inventory_export.py --version` prints the version. Changes per version are in [CHANGELOG.md](CHANGELOG.md)
(semver). To upgrade, replace the folder but keep your `ai-inventory.conf`.

## Author

Yash Jhunjhunwala (Lead SME, Cloud Security)
Project: ai-inventory-export
Last updated: December 2026
