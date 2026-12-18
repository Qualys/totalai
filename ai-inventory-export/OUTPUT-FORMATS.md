# AI-BOM and AI asset JSON: output formats

ai-inventory-export can write the inventory as two JSON files:

| File | Format | For |
|---|---|---|
| `ai-bom.cdx.json` | **CycloneDX 1.6** AI bill of materials (industry standard, ECMA-424) | SBOM / AI-BOM tools (Dependency-Track and others), audits, supply-chain and compliance programs |
| `ai-assets.json` | **Flat JSON**: one record per asset, with the AI findings on it | Scripts, SIEM / data-lake ingestion, spreadsheets, quick reading |

Both come from the same snapshot, and every asset has the same identifier in both: `asset_uid` in `ai-assets.json` is
the `bom-ref` of the same asset in `ai-bom.cdx.json`. The files are written locally; nothing is sent anywhere.

| Where | AI-BOM | AI asset JSON |
|---|---|---|
| Command line | `python3 ai_inventory_export.py --aibom` | `python3 ai_inventory_export.py --json` |

## Contents

1. [Identifiers](#1-identifiers)
2. [AI-BOM (CycloneDX 1.6)](#2-ai-bom-cyclonedx-16)
3. [AI asset JSON (flat)](#3-ai-asset-json-flat)
4. [Validating and using the files](#4-validating-and-using-the-files)

---

## 1. Identifiers

Every record carries the identifier Qualys itself uses for it, so a customer can find it in the Qualys console or API:

| Record | Qualys identifier(s) | `bom-ref` / `asset_uid` |
|---|---|---|
| Host | CSAM asset ID, VMDR host ID, asset UUID, Cloud Agent ID | `qualys:asset:<assetId>` (`qualys:host:<hostId>` for a host VMDR knows but CSAM does not) |
| Installed AI software on a host | CSAM software ID | `qualys:asset:<assetId>/software:<softwareId>` |
| AI library on a host | CSAM software component ID | `qualys:asset:<assetId>/component:<componentId>` |
| Cloud AI resource | the cloud resource ID that TotalCloud reports (ARN, Azure resource ID, OCID) | `qualys:cloud-resource:<resourceId>` |
| Cloud account | cloud provider + account / subscription / tenancy ID | `qualys:cloud-account:<cloud>:<accountId>` |
| LLM or MCP server in TotalAI | TotalAI model ID and UUID | `qualys:totalai:<modelId>` |
| MCP server found on a host | host's CSAM asset ID + server name | `qualys:mcp:<assetKey>:<name>` |
| Container image / container | Container Security image UUID (and SHA-256) / container UUID | `qualys:image:<uuid>` / `qualys:container:<uuid>` |
| Vulnerability | QID (and its CVEs) | `qualys:qid:<qid>` |

Identifiers are stable between runs, so two files from different days can be compared record by record. If Qualys
returns two records with the same identifier (for example TotalCloud listing two SageMaker jobs under one ARN), the
second gets `#2`, the third `#3`, in both files.


---

## 2. AI-BOM (CycloneDX 1.6)

### Standards followed

- **CycloneDX 1.6** ([specification](https://cyclonedx.org/specification/overview/)); the file validates against the
  official JSON schema (`bom-1.6.schema.json`, strict mode).
- **Operations BOM layout**: `metadata.lifecycles` is `operations` (what is deployed, not what is built). Assets are
  top-level components and what was found on them is nested inside them as
  [assemblies](https://cyclonedx.org/use-cases/component-assemblies) (CycloneDX's "contains" relationship).
- **Dependency graph** ([dependencies](https://cyclonedx.org/use-cases/service-dependencies)): every `bom-ref` is
  listed; an empty `dependsOn` means "none known". Relationships read as "runs on" (see below).
- **Compositions**: each host lists its AI items only, not all its software, so hosts are declared `incomplete`.
- **Standard fields before properties**: `version`, `publisher`, `manufacturer`, `purl`, `hashes`, `tags`,
  `evidence.occurrences` (install paths), service `endpoints`, and a `vulnerabilities` section.
- **Property naming** ([CycloneDX property taxonomy](https://github.com/CycloneDX/cyclonedx-property-taxonomy)):
  `qualys:<namespace>:<name>`: lower case, colon-separated namespaces, snake_case names, no use of the reserved `cdx`
  namespace. Values are strings; lists are comma-separated; flags are `true` (absent means false or unknown).

### Layout

```
ai-bom.cdx.json
├── metadata
│   ├── lifecycles: operations
│   ├── tools: Qualys AI Inventory <version>
│   ├── component: "Qualys AI Inventory (<POD>)"           bom-ref "estate" (the root)
│   └── properties: qualys:ai_inventory:* (platform, snapshot, collected_at, window_days, counts)
├── components[]                                            TOP LEVEL = ASSETS
│   ├── host                         device
│   │   ├── operating system         operating-system
│   │   ├── installed AI software    application
│   │   │   └── AI library           library      (libraries shipped inside that software)
│   │   ├── AI library               library      (libraries not inside an AI software title)
│   │   ├── browser extension / IDE plugin   application
│   │   ├── running AI process / container   application  (AI seen running that is not installed software)
│   │   ├── AI accelerator (GPU)     device
│   │   └── model file on disk       machine-learning-model
│   ├── cloud account                platform
│   │   └── cloud AI resource        application | machine-learning-model | data | platform   (see mapping)
│   ├── LLM (TotalAI)                machine-learning-model
│   └── container image              container
│       └── container                container
├── services[]                                              MCP SERVERS
│   ├── MCP server on a host         (Confirmed / Likely only; MCP Inspector 48301 and MCP info 6330148 are Likely)
│   ├── MCP server in TotalAI that is not tied to a host
│   └── cloud MCP gateway (e.g. Bedrock AgentCore Gateway)
├── dependencies[]                                          "RUNS ON"
├── compositions[]                                          hosts: incomplete (AI items only)
└── vulnerabilities[]                                       detected AI vulnerability QIDs
```

### Cloud AI resource mapping

| Cloud resource (examples) | CycloneDX type | `qualys:ai_inventory:item_type` |
|---|---|---|
| Bedrock Agent, AgentCore Runtime, OCI Generative AI Agents | `application` | `ai_agent` |
| OCI Generative AI Agent Endpoints | `application` | `ai_agent_endpoint` |
| AgentCore Browser, Code Interpreter | `application` | `agent_tool` |
| Bedrock custom models, SageMaker models and endpoints, OCI models and deployments | `machine-learning-model` | `cloud_model` |
| Bedrock Knowledge Bases, AgentCore Memory | `data` | `knowledge_base` |
| AgentCore Gateway and Gateway Targets | `service` | `mcp_gateway` |
| AgentCore Workload Identity, OAuth2 and API key providers | `platform` | `agent_identity` |
| Bedrock Guardrails, AgentCore Policy | `platform` | `guardrail` |
| SageMaker training / tuning / processing jobs, Comprehend and Speech jobs | `platform` | `ai_job` |
| OCI Data Science / AI projects, Azure Machine Learning, Cognitive Services | `platform` | `ai_workspace` |
| Anything else | `platform` | `ai_service` |

### Relationships (`dependencies`)

| `ref` | `dependsOn` | Meaning |
|---|---|---|
| `estate` | every top-level component and service | The estate contains these assets |
| MCP server | its host | The MCP server runs on that host |
| LLM | its host, or its cloud resource | The model is served from there |
| Host in a cloud | its cloud account | The host runs in that account |
| Cloud MCP gateway | its cloud account | The gateway is in that account |
| Container | its host (when Qualys links it to one) | The container runs on that host |

### Vulnerabilities

One entry per detected AI vulnerability QID (LLM, MCP and AI/ML vulnerabilities; information-gathering QIDs are
properties on the host instead):

| Field | Value |
|---|---|
| `id`, `source` | the QID, `Qualys` |
| `references` | its CVEs, each with an NVD link |
| `ratings` | Qualys severity: 5 `critical`, 4 `high`, 3 `medium`, 2 `low`, 1 `info` |
| `description`, `published` | QID title, publication date |
| `affects` | the AI software or library on each host that the QID's product names; the host itself when no single item matches |
| `properties` | `qualys:vuln:category` (LLM / MCP / AI/ML vulnerability), `ai_product`, `detection_type`, `kb_category`, `affected_assets` |

### Property reference

Every component and service has `qualys:ai_inventory:item_type`. The other properties, by namespace:

| Namespace | Names | On |
|---|---|---|
| `qualys:ai_inventory` | `item_type`; metadata: `platform`, `snapshot`, `collected_at`, `window_days`, `ai_hosts`, `ai_assets_total`, `cloud_accounts`, `cloud_resources`, `llms`, `container_images`, `mcp_servers`, `vulnerabilities` | everything; metadata |
| `qualys:asset` | `id` (CSAM asset ID), `host_id` (VMDR host ID), `uuid`, `agent_id`, `agent_version`, `type`, `inventory_source`, `trurisk_score`, `criticality_score`, `last_seen`, `ai_evidence`, `ai_detection_qids`, `os_category`, `name` | hosts (and the host of an MCP server / container) |
| `qualys:network` | `ip_address`, `dns_name`, `public_ip_address` | hosts, MCP servers, containers |
| `qualys:cloud` | `provider`, `account_id`, `account_alias`, `region`, `instance_id`, `resource_id`, `resource_type`, `first_seen`, `last_updated`, `not_seen_last_7_days`, `on_attack_path` | cloud hosts, accounts, cloud AI resources |
| `qualys:posture` | `failing_ai_controls`, `failing_control_ids`, `worst_criticality` | cloud AI resources with failing AI controls |
| `qualys:software` | `id` (CSAM software ID), `full_name`, `category`, `lifecycle_stage`, `eol_date`, `discovery_sources`, `last_updated`, `running` | installed AI software |
| `qualys:component` | `id` (CSAM component ID), `technology`, `ai_family`, `parent_software`, `last_found` | AI libraries |
| `qualys:extension` | `id`, `host_app`, `display_name`, `category`, `user`, `qid`, `last_found` | browser extensions, IDE plugins |
| `qualys:process` | `ai_family`, `group`, `commands`, `qids`, `last_found` | running AI processes / containers |
| `qualys:gpu` | `driver`, `memory`, `qid` | AI accelerators |
| `qualys:model_file` | `format`, `size_bytes`, `permissions`, `insecure_permissions`, `qid` | model files on disk |
| `qualys:mcp` | `confidence`, `detected_by`, `ports`, `transports`, `publicly_exposed`, `packages`, `qids`, `last_found` | MCP servers |
| `qualys:totalai` | `model_id`, `model_uuid`, `model_type`, `runtime`, `model_identifier`, `endpoint`, `region`, `status`, `linked_to`, `host`, `last_scan`, `tests_failed`, `tests_passed`, `jailbreaks`, `top_owasp`, `model_ids` | LLMs and TotalAI MCP servers |
| `qualys:container_security` | `image_uuid`, `image_id`, `repositories`, `ai_found`, `found_by`, `ai_packages`, `running_containers`, `severity_4_5_vulns`, `last_scanned`; containers: `container_uuid`, `container_id`, `state`, `image`, `cluster`, `namespace`, `pod`, `runs_as_root`, `exposed` | images, containers |
| `qualys:vuln` | `category`, `ai_product`, `detection_type`, `kb_category`, `affected_assets` | vulnerabilities |

Install paths are in `evidence.occurrences[].location`; Qualys asset tags are in `tags`.

### Example (one host, shortened)

```json
{
  "type": "device",
  "bom-ref": "qualys:asset:100000001",
  "name": "ai-dev-01",
  "properties": [
    { "name": "qualys:ai_inventory:item_type", "value": "host" },
    { "name": "qualys:asset:id", "value": "100000001" },
    { "name": "qualys:asset:host_id", "value": "200000001" },
    { "name": "qualys:network:ip_address", "value": "10.0.1.20" },
    { "name": "qualys:cloud:provider", "value": "AWS" },
    { "name": "qualys:cloud:instance_id", "value": "i-0123456789abcdef0" }
  ],
  "components": [
    { "type": "operating-system", "bom-ref": "qualys:asset:100000001/os", "name": "Microsoft Windows Server 2022 Datacenter" },
    { "type": "application", "bom-ref": "qualys:asset:100000001/software:-1234567890123456789",
      "name": "Ollama", "version": "0.4.4", "publisher": "Ollama",
      "properties": [
        { "name": "qualys:ai_inventory:item_type", "value": "installed_software" },
        { "name": "qualys:software:id", "value": "-1234567890123456789" },
        { "name": "qualys:software:running", "value": "true" }
      ],
      "components": [
        { "type": "library", "bom-ref": "qualys:asset:100000001/component:30000000001",
          "name": "github.com/xo/terminfo", "purl": "pkg:golang/github.com/xo/terminfo@v0.0.0-20220910002029-abceb7e1c41e",
          "evidence": { "occurrences": [{ "location": "c:\\Users\\Administrator\\AppData\\Local\\Programs\\Ollama\\ollama.exe" }] },
          "properties": [{ "name": "qualys:component:id", "value": "30000000001" }] }
      ] }
  ]
}
```

---

## 3. AI asset JSON (flat)

Plain JSON with no BOM concepts: a list of assets, each with a `findings` list. Keys are snake_case; empty values are
left out.

```json
{
  "schema": "qualys-ai-inventory-assets",
  "schema_version": "1.0",
  "generated_at": "2026-12-09T10:00:00Z",
  "tool": { "name": "Qualys AI Inventory", "version": "1.0.0" },
  "platform": "us02", "snapshot": "...", "collected_at": "...", "window_days": 0,
  "summary": { "assets": { "host": 120, "cloud_resource": 700, "llm": 60, "mcp_server": 20, "container_image": 40 },
               "findings": { "installed_software": 1400, "ai_library": 1300, "vulnerability": 1600 } },
  "assets": [
    { "asset_type": "host", "asset_uid": "qualys:asset:100000002", "name": "ml-server-02",
      "qualys_asset_id": 100000002, "qualys_host_id": 200000002, "ip_address": "10.0.1.21", "os": "Ubuntu Linux 22.04.5",
      "cloud_provider": "AWS", "cloud_instance_id": "i-0fedcba9876543210", "trurisk_score": 600,
      "findings": [
        { "finding_type": "installed_software", "qualys_software_id": -2345678901234567890, "name": "Dify", "version": "1.2.0" },
        { "finding_type": "mcp_server", "name": "@modelcontextprotocol/server-filesystem", "confidence": "confirmed", "ports": [3000] },
        { "finding_type": "vulnerability", "qid": 1234567, "severity": 5, "cves": ["CVE-2025-00001"], "status": "Active" }
      ] }
  ]
}
```

### Asset types

| `asset_type` | Fields (besides `asset_type`, `asset_uid`, `name`, `findings`) |
|---|---|
| `host` | `qualys_asset_id`, `qualys_host_id`, `qualys_asset_uuid`, `qualys_agent_id`, `agent_version`, `inventory_source`, `ip_address`, `dns_name`, `public_ip_address`, `os`, `os_category`, `cloud_provider`, `cloud_account_id`, `cloud_region`, `cloud_instance_id`, `trurisk_score`, `criticality_score`, `last_seen`, `tags`, `ai_evidence` |
| `cloud_resource` | `resource_kind` (the `item_type` values above), `resource_type`, `resource_id`, `cloud_provider`, `cloud_account_id`, `cloud_account_alias`, `cloud_region`, `first_seen`, `last_updated`, `not_seen_last_7_days`, `on_attack_path`, `posture_state`, `failing_ai_controls` |
| `llm`, `mcp_server` (TotalAI) | `totalai_model_id`, `totalai_model_uuid`, `model_type`, `runtime`, `model_identifier`, `endpoint`, `region`, `status`, `linked_to`, `host_asset_uid`, `host_name`, `last_scan`, `tests_total`, `tests_failed`, `tests_passed`, `jailbreaks`, `top_owasp` |
| `container_image` | `qualys_image_uuid`, `image_id`, `sha256`, `repositories`, `ai_found`, `found_by`, `running_containers`, `vulnerabilities_by_severity`, `severity_4_5_vulns`, `risk_score`, `last_scanned` |

MCP servers found on a host are findings on that host; only TotalAI MCP servers not tied to a host are assets of their own.

### Finding types

| `finding_type` | On | Fields |
|---|---|---|
| `installed_software` | host | `qualys_software_id`, `name`, `full_name`, `version`, `publisher`, `category`, `lifecycle_stage`, `eol_date`, `install_path`, `discovery_sources`, `running`, `last_updated` |
| `ai_library` | host | `qualys_component_id`, `name`, `version`, `technology`, `ai_family`, `purl`, `parent_software`, `install_path`, `last_found` |
| `browser_extension`, `ide_plugin` | host | `name`, `extension_id`, `display_name`, `version`, `host_app`, `category`, `user`, `qid`, `last_found` |
| `running_process`, `running_container` | host | `name`, `ai_family`, `group`, `commands`, `qids`, `last_found` |
| `ai_accelerator` | host | `name`, `vendor`, `driver`, `memory`, `qid` |
| `model_file` | host | `name`, `path`, `format`, `size_bytes`, `permissions`, `insecure_permissions`, `qid` |
| `mcp_server` | host | `name`, `confidence`, `detected_by`, `ports`, `transports`, `urls`, `publicly_exposed`, `packages`, `qids`, `totalai_model_ids`, `last_found` |
| `llm_served` | host | `name`, `totalai_model_id`, `model_identifier`, `endpoint`, `runtime`, `port` |
| `ai_detection_qid` | host | `qid`, `title`, `qid_kind`, `first_found`, `last_found`, `result` (first 1,000 characters) |
| `vulnerability` | host | `qid`, `title`, `severity`, `qds`, `qds_severity`, `status`, `vuln_category`, `ai_product`, `cves`, `port`, `first_found`, `last_found`, `times_found` |
| `posture_control` | cloud_resource | `control_id`, `title`, `criticality`, `result` (`FAIL` / `PASS`), `evaluated_on`, `evidence` |
| `totalai_test` | llm, mcp_server | `qid`, `title`, `attack`, `severity`, `result`, `jailbreak`, `fail_percent`, `owasp`, `categories`, `last_tested` |
| `ai_package` | container_image | `name`, `version`, `ecosystem`, `ai_family`, `path`, `vulnerabilities` |
| `container` | container_image | `qualys_container_uuid`, `container_id`, `name`, `state`, `host_name`, `ip_address`, `cluster`, `namespace`, `pod`, `runs_as_root`, `exposed`, `severity_4_5_vulns` |

### Optional: `unclassified`

With `--json-unclassified` or `json_unclassified = true`, the file also
has an `unclassified` section: what was seen on AI assets but matched no AI pattern, counted by name so new AI tools
can be spotted. Names only, never command lines or paths.

```json
"unclassified": {
  "process":   { "distinct_names": 412, "instances": 5120, "possible_ai_names": 6,
                 "top": [{ "name": "python3: worker", "ai_assets": 31, "instances": 40 },
                         { "name": "my-llm-gateway", "ai_assets": 2, "instances": 2, "possible_ai": true }] },
  "extension": { "...": "same shape; detail = browser or IDE" },
  "component": { "...": "same shape; detail = technology (Python, Node.js, Go ...)" }
}
```

`top` holds the 200 names seen on the most AI assets for each kind, plus every name that looks AI-related.

---

## 4. Validating and using the files

Validate the AI-BOM against the official CycloneDX 1.6 schema (strict):

```bash
pip install cyclonedx-python-lib
python3 -c "
import sys
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(open(sys.argv[1]).read())
print('valid' if err is None else err)" ai-bom.cdx.json
```

Read the flat JSON with `jq`:

```bash
jq '.summary' ai-assets.json
jq -r '.assets[] | select(.asset_type=="host") | [.qualys_asset_id, .name, .ip_address, (.findings|length)] | @tsv' ai-assets.json
jq -r '.assets[] | .name as $h | .findings[]? | select(.finding_type=="mcp_server") | [$h, .name, .confidence] | @tsv' ai-assets.json
jq -r '.assets[] | .name as $h | .findings[]? | select(.finding_type=="vulnerability" and .severity>=4) | [$h, .qid, .title] | @tsv' ai-assets.json
```

Join the two files: take an `asset_uid` from `ai-assets.json` and look up the component or service with that `bom-ref`
in `ai-bom.cdx.json`.
