# Requirements

Run `./run.sh check` (Windows: `.\run.ps1 check`) after setting up `.env`. It tests everything on this page that can
be tested without writing to TotalAI.

## 1. Machine

| | |
|---|---|
| OS | Linux, macOS or Windows (Windows PowerShell 5.1 or PowerShell 7) |
| Python | 3.9 or later (`python3 --version`; Windows: `py -3 --version`). Standard library only: nothing to `pip install` |
| Disk | A few MB per run in `out/`. While a plan runs, its checkpoint keeps the API answers read so far (deleted when the plan completes): on a large subscription this can be some hundreds of MB |
| Where | Any machine with HTTPS access to Qualys. It does **not** need to reach the MCP servers: Qualys scanners do the scanning |

## 2. Network

Outbound HTTPS (443) to your platform's two Qualys URLs:

| Platform (`QUALYS_POD`) | VM API server | API gateway |
|---|---|---|
| us01 | qualysapi.qualys.com | gateway.qg1.apps.qualys.com |
| us02 | qualysapi.qg2.apps.qualys.com | gateway.qg2.apps.qualys.com |
| us03 | qualysapi.qg3.apps.qualys.com | gateway.qg3.apps.qualys.com |
| us04 | qualysapi.qg4.apps.qualys.com | gateway.qg4.apps.qualys.com |
| eu01 | qualysapi.qualys.eu | gateway.qg1.apps.qualys.eu |
| eu02 | qualysapi.qg2.apps.qualys.eu | gateway.qg2.apps.qualys.eu |
| ca01 | qualysapi.qg1.apps.qualys.ca | gateway.qg1.apps.qualys.ca |
| in01 | qualysapi.qg1.apps.qualys.in | gateway.qg1.apps.qualys.in |

Find your platform at https://www.qualys.com/platform-identification/. On a private cloud platform, use
`plan --api <VM API URL> --gateway <gateway URL>` (see `./run.sh plan --help-all`).

- **Proxy:** set `HTTPS_PROXY=http://proxy:port` (and `NO_PROXY` if needed) before running.
- **TLS inspection:** if your proxy re-signs TLS, point `SSL_CERT_FILE` at a CA bundle that includes your proxy's CA.

## 3. Qualys user

One API-enabled Qualys user:

- **API access.** Manager users have it. For any other user, a Manager enables it once: Administration >
  Users > Roles and Scopes > **API Access**, and in VMDR the user role's **API** checkbox.
- **No SSO.** The Qualys APIs don't accept single sign-on logins: use a user that signs in with a password.
- **Read-only for `check`, `plan` and `status`; write for `apply`.** Least privilege: a reader user for
  `plan` / `status`, and a user with the TotalAI write permissions below only for whoever runs `apply`.

It needs access to:

| Module | Used for | Used by | If missing |
|---|---|---|---|
| **VMDR**: host detections | Finds MCP servers (QID 48288, the MCP host QIDs 5004519 / 48301 and the evidence QIDs, with results) | plan | Required |
| **VMDR**: scan list | Which scanner last scanned each host | plan | Optional: scanners are matched by subnet / cloud account instead |
| **VMDR**: scanner appliances | Appliance subnets and cloud accounts, to match private hosts | plan | Optional: matched by TotalAI appliance IP only |
| **CSAM** (Asset Inventory) | Open ports, cloud instance state (stopped / terminated), public IPs | plan | Required (troubleshooting option `plan --no-csam` skips it, with less accurate results) |
| **TotalAI**: view assets | Skips MCP servers that are already TotalAI assets | plan, apply | Required |
| **TotalAI**: create assets, launch scans | Onboards the MCP servers and scans them | apply | Required for apply |
| **TotalAI**: scanner appliances | The internal scanner appliances (IDs and tags) TotalAI can use | plan, apply | Needed only for MCP servers on private addresses |

### Permissions and the APIs they allow

| Module | Permission (as Qualys names it) | APIs used | Commands |
|---|---|---|---|
| Login | API access (above) | `POST {gateway}/auth` | all |
| VMDR | Module access + user role **API** checkbox (a Reader is enough) | `/api/6.0/fo/asset/host/vm/detection/`, `/api/4.0/fo/scan/?action=list`, `/api/3.0/fo/appliance/?action=list`, and on the gateway `POST /vmrs/api/1.0/host/list/detections` (the new host detection API, used when available) | check, plan |
| CSAM | Module access + **API Access** | `POST /rest/2.0/search/am/asset` | check, plan |
| TotalAI (read) | **TotalAI UI Access** (the **TA Reader** role has it) | `POST /tai/api/1.1/asset/search`, `GET /tai/api/1.1/scan/{id}`, `POST /tas/rest/appliance/1.0/search` | check, plan, apply, status |
| TotalAI (write) | Creating MCP assets and **TotalAI Scan Launch**: the **TA Manager** role has both; TA Reader has neither | `POST /tai/api/1.1/asset/`, `POST /tai/api/1.1/scan/launch` | apply |

Qualys permission names come from the Qualys documentation:
[TotalAI roles](https://docs.qualys.com/en/admin/portal/latest/default_roles_and_permissions/total_ai.htm) and
[CSAM API authentication](https://docs.qualys.com/en/csam/api/get_started/API_Authentication.htm).
The TotalAI page lists TotalAI UI Access, TotalAI Scan Launch and the model create / edit / delete permissions;
if you build a custom role instead of TA Manager, give it Scan Launch and the create permission, then run `apply` on
one row to confirm.

Notes:
- **Scope follows the user.** A user limited to some asset groups or tags only finds MCP servers on those hosts.
  Use a user whose scope covers the hosts you want to scan.
- **`check` cannot test create and launch,** because it never writes. The first `apply` confirms them: a missing
  permission shows as `FAILED` with an HTTP 403 in the `error` column.
- **Credentials** are read from `.env` (or the environment), sent only to your Qualys platform, and never written
  to the CSV or the log.

## 4. Data in VMDR

`plan` only finds MCP servers that Qualys already has evidence for, from the last 30 days:

- **QID 48288 "MCP Server Detected"**, from a VM network scan that reaches the MCP port, and / or
- **Cloud Agent** (or authenticated scan) data: running processes, Docker containers and listening ports, which the
  information-gathering QIDs report, on hosts with QID 48288, 5004519 (MCP SDK) or 48301 (MCP Inspector). Services,
  container images and installed software (QIDs 45460, 90065, 48207, 993308) are used as supporting evidence when
  present; they are not required.

Hosts with neither are not found. Scan them with VMDR (or install the Cloud Agent) first.

## 5. Scanners

| MCP server on | Scanned by | You need |
|---|---|---|
| A public address | The Qualys external scanner | Nothing. The MCP port must be reachable from the internet |
| A private address | An internal scanner appliance | A scanner appliance that is **registered for TotalAI**, **connected**, and has **network access to the MCP port** |

- `check` lists the TotalAI scanner appliances, how many are connected, and their tags.
- To scan through a pool of appliances, give them a common tag in Qualys and use `plan --scanner-tag <tag>`, or put the tag in
  the CSV's `scanner_tags` column.

## 6. MCP server auth (optional)

MCP servers that require auth need credentials on the TotalAI asset, otherwise the scan only sees the unauthenticated
surface. Either:

- put them in `.env` and run `./run.sh apply --auth-type BEARER_TOKEN | API_KEY | BASIC`: the same credential is
  used for every asset created in that run; or
- set them per asset in the TotalAI UI after `apply`, then set `action` to `rescan` and apply again.
