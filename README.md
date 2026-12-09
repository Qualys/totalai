# Qualys TotalAI tools

Tools that help you get more out of Qualys TotalAI.

## Tools

| Tool | What it does |
|---|---|
| [mcp-to-totalai](mcp-to-totalai/) | Finds the MCP servers already running in your environment, using data you already have in Qualys VMDR, and onboards them into TotalAI for security scanning. |
| [ai-inventory-export](ai-inventory-export/) | Finds where AI runs in your Qualys subscription (AI software, models, MCP servers, GPUs, extensions, cloud AI services, AI containers) and exports it as CSV files, a CycloneDX AI-BOM and a flat JSON. Read-only. |

Each tool has its own README with requirements and step-by-step instructions.

## Security

No credentials are stored in this repository. Each tool reads Qualys API credentials from a local config or `.env`
file (see the tool's example files) or from environment variables. Never commit a filled-in copy.

## Author

Yash Jhunjhunwala (Lead SME, Cloud Security)
Project: Qualys TotalAI tools
Last updated: December 2026
