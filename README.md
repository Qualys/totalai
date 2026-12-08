# Qualys TotalAI tools

Tools that help you get more out of Qualys TotalAI.

| Tool | What it does |
|---|---|
| [mcp-to-totalai](mcp-to-totalai/) | Finds the MCP servers already running in your environment, using data you already have in Qualys VMDR, and onboards them into TotalAI for security scanning. |

Each tool has its own README with requirements and step-by-step instructions.

No credentials are stored in this repository. Each tool reads your Qualys API credentials from a local `.env` file (see the tool's `.env.example`) or from environment variables. Never commit a filled-in `.env`.
