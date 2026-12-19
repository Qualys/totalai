# Changelog

All notable changes to ai-inventory-export. Versions follow semver; `python3 ai_inventory_export.py --version` prints the
current one.

## 1.4.1 (2026-12-18)

- Latest VM host detection API version: `/api/6.0/fo/asset/host/vm/detection/` (was 4.0). Qualys supports an older
  major version for six months after a newer one is released. Same parameters and the same output (checked on a test subscription).

## 1.4.0 (2026-12-17)

Large subscriptions: bounded pages, timeouts that recover, a `--tags` filter, server-side window.

- **`--tags "Tag A,Tag B"`** (config `tags`): only assets with any of these Qualys asset tags. It scopes the CSAM AI
  asset search and every VMDR detection call; cloud, posture, TotalAI and container sources are not tag-scoped. Use it
  to split a large subscription into smaller runs.
- **`--window DAYS` now also filters on the server**: VMDR detections not tested in the last DAYS days are not fetched
  (`detection_last_tested_since_days`). The export drops them anyway, so the output is the same with smaller pages.
  Vulnerabilities are not windowed, as before. A `snapshot.json` saved with a window holds only that window.
- **Timeouts recover instead of hanging.** A VMDR request may take up to 900 s (was 1800 s; `QUALYS_API_TIMEOUT` sets
  it). A detection page that times out is asked for again with half as many hosts instead of the same request again.
  Page sizes are unchanged (1000 / 500 / 500 / 100): every page costs about as much Qualys time as the first, so smaller
  pages up front would make every run slower.
  Cut-off downloads are retried.
- One paging loop for every detection source (it was four copies).
- README: the config example had comments on the same line as values (`aibom = true   # ...`), which the config
  reader takes as part of the value (`Not a boolean`). The comments are now on their own lines.

## 1.3.0 (2026-12-15)

Environment variables, and fixes from a code review. No new AI signatures.

- Environment variables: other common names are accepted for every setting: `QUALYS_USERNAME` / `QUALYS_PASSWORD`,
  `QUALYS_PLATFORM`, `QUALYS_API_BASE` / `QUALYS_GATEWAY` (as other Qualys tools use them). They work in the
  environment and in `.env`; the environment still wins.
- Without `QUALYS_POD`, the platform is worked out from a known API or gateway URL, so one URL is enough.
- `--pod` on the command line now wins over URLs in the environment or `.env` (before, the URLs silently won). So do
  `platform` in the config file and `QUALYS_POD` over URLs set under other tools' names.
- README: a Qualys permissions section, with the permission each module needs (by its Qualys name), the APIs it
  allows and what happens without it. Read-only is enough.
- QID 48288 (MCP server probe) replies are kept whole, and a cut-off reply still counts as AI evidence.
- A cloud account or resource type that answers HTTP 404 (nothing there on this subscription) is a note in
  `01-summary.csv`, not a failure: the source stays `ok` and the exit code stays 0.

- `--zip` now packs only the files the run wrote. Before, it zipped the whole output folder, so a `.env`,
  `ai-inventory.conf` or anything else in it went into the zip. The tool's own folder is refused as the output folder,
  and so is the current folder when it holds `ai-inventory.conf` or `.env`.
- CSV file numbers are fixed per table (`18-ai-container-images.csv` is always 18), so file names no longer shift
  when a table is empty. Writing into a folder with an earlier export removes this tool's old `NN-<table>.csv` files
  that the new run has no rows for; other files are left alone.
- A host whose only AI is a browser extension or IDE plugin now gets its running processes read (extensions are
  collected before processes).
- One failed item no longer throws away a whole source: a failed asset (software components), batch of assets (open
  ports) or batch of hosts (AI vulnerabilities) is recorded and the rest is still read. Such a source, and a source
  where cloud resource types, posture accounts or container images failed, is marked `partial`; this counts as a
  failure for the exit code (1).
- `01-summary.csv` gets `Partial:` rows (how many items failed, and the first few), `Note:` rows when TotalAI or
  Container Security isn't in the subscription, and the number of AI assets whose open ports could not be read.
- TotalAI and Container Security: only HTTP 404 (or a 403 that says the module is not enabled) means "not
  subscribed". A 401, any other 403 or a failed OAuth client login now fails the source instead of being reported as ok.
- Container image software is read page by page (it stopped at the first 1,000 packages). Container Security and
  CloudView paging no longer stops early when a page has no `count` / `last` field; hitting the page limit is
  reported.
- HTTP 429: waits as long as `Retry-After` says (or 5, 10, 20, 40 seconds, at most 60) and retries up to 4 more times.
- Model file QIDs (45680, 45682) no longer make an asset an AI asset on their own, as the README says. The MCP
  network probe QID 48288 counts only when the reply shows MCP (Confirmed or Likely).
- MCP Inspector (QID 48301) and MCP info (QID 6330148) rows show as Likely instead of Not MCP.
- Credentials are no longer forwarded when Qualys redirects to another host, and `api_url` / `gateway_url` must use
  https. Login and token refresh are safe when several threads call the API at once.
- An error while writing the output prints `ERROR` and exits 2 instead of a traceback.
- `ai-inventory.conf` is also found next to `ai_inventory_export.py`, not only in the current folder.
- New `--no-aibom` and `--no-json` options override the config file.
- README: which output files hold command lines, and that they can contain secrets.

## 1.2.0 (2026-12-10)

New AI signatures. Version 1.1.0 made no changes to this tool.

- New AI products recognised in running processes and installed software: Devin (Cognition, the renamed Windsurf
  desktop app), Google Antigravity, Grammarly desktop, AI meeting assistants (Granola, Otter.ai, Krisp), Superhuman
  and agent-browser (Vercel).
- More process names for products already covered: GitHub Copilot (`copilot-runtime`, the Copilot SDK built into
  VS Code, and `copilot-agent-win`), OpenAI Codex helper processes, Perplexity Comet, Grok and the Wispr Flow helper.
- New IDE plugins: Agentforce Vibes and Agentforce DX (Salesforce), Azure MCP Server, Microsoft 365 Agents Toolkit,
  Gemini CLI companion, Google Cloud Data Agent Kit and CodeCursor. New browser extensions: Ask Gemma and
  Blackbox AI.
- macOS process names as written by `ps`, with underscores for spaces and arguments attached
  (`Devin_Helper_--type=gpu-process`), now match; this also fixes some existing signatures.
- macOS browser extension list (QID 45516): the Firefox and Safari sections are now read, not only the Chrome section.
- `unclassified.csv` lists containers whose image is only a hash by container name.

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
