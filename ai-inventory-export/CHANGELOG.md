# Changelog

All notable changes to ai-inventory-export. Versions follow semver; `python3 ai_inventory_export.py --version` prints the
current one.

## 1.0.0 (2026-12-09)

First release.

- Reads 11 Qualys sources (read-only): CSAM assets, software components and open ports; VMDR AI detection QIDs,
  running processes and containers, browser extensions and IDE plugins, headless browsers and AI product
  vulnerabilities; TotalCloud AI resources and AI posture; TotalAI models, MCP servers and findings; Container
  Security images and containers. A source that fails is reported and the rest still run.
- Decides which assets are AI assets from six kinds of evidence: AI software, AI components, AI QIDs, running AI,
  AI extensions and AI accelerator GPUs.
- Writes one CSV per table, an optional CycloneDX 1.6 AI-BOM (`ai-bom.cdx.json`) and an optional flat AI asset JSON
  (`ai-assets.json`). Both JSON files carry the Qualys identifiers and join on `asset_uid` = `bom-ref`.
- Counts names on AI assets that match no AI pattern (`unclassified.csv`), to help spot new AI tools.
- AI QID lists fixed for this version: 79 AI detection QIDs and 4,045 AI product vulnerability QIDs, from the
  KnowledgeBase as of 2026-12-09.
- Config file `ai-inventory.conf` for the platform, credentials and output options.
- Python 3.9 or later, standard library only.
