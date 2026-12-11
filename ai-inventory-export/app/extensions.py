"""AI browser extensions and IDE plugins, read from the VMDR information-gathered QIDs that list installed extensions.

  45211 Chrome, 45534 Edge, 45253 Firefox     tab-separated: location, name, version (Chrome / Edge location holds the store ID)
  45516 macOS browser extensions              per browser and user: one extension name per line
  45648 VS Code                               "name  path  version"; the path holds <publisher>.<extension>-<version>
  45720 JetBrains IntelliJ IDEA plugins       plugin name and version per line (format not yet seen live: parsed leniently)

Only extensions in the AI catalog below are kept. Matching is by the VS Code extension ID or the Chrome / Edge store
ID where known, else by name. Names are matched whole-word so that, for example, "Bing" or "Google" never match.
"""
from __future__ import annotations

import html
import re

BROWSER = {45211: "Chrome", 45534: "Edge", 45253: "Firefox", 45516: "Browser (macOS)"}
IDE = {45648: "VS Code", 45720: "IntelliJ IDEA"}
QIDS = tuple(BROWSER) + tuple(IDE)

# VS Code marketplace IDs (publisher.extension, lower case) -> (product, category)
VSCODE = {
    "github.copilot": ("GitHub Copilot", "AI coding assistant"),
    "github.copilot-chat": ("GitHub Copilot Chat", "AI coding assistant"),
    "anthropic.claude-code": ("Claude Code", "AI coding agent"),
    "openai.chatgpt": ("OpenAI Codex", "AI coding agent"),
    "saoudrizwan.claude-dev": ("Cline", "AI coding agent"),
    "rooveterinaryinc.roo-cline": ("Roo Code", "AI coding agent"),
    "kilocode.kilo-code": ("Kilo Code", "AI coding agent"),
    "continue.continue": ("Continue", "AI coding assistant"),
    "codeium.codeium": ("Windsurf / Codeium", "AI coding assistant"),
    "codeium.windsurfplugin": ("Windsurf / Codeium", "AI coding assistant"),
    "tabnine.tabnine-vscode": ("Tabnine", "AI coding assistant"),
    "amazonwebservices.amazon-q-vscode": ("Amazon Q Developer", "AI coding assistant"),
    "google.geminicodeassist": ("Gemini Code Assist", "AI coding assistant"),
    "sourcegraph.cody-ai": ("Sourcegraph Cody", "AI coding assistant"),
    "supermaven.supermaven": ("Supermaven", "AI coding assistant"),
    "augment.vscode-augment": ("Augment Code", "AI coding assistant"),
    "codium.codium": ("Qodo Gen", "AI coding assistant"),
    "qodo.qodo-gen": ("Qodo Gen", "AI coding assistant"),
    "blackboxapp.blackbox": ("Blackbox AI", "AI coding assistant"),
    "bito.bito": ("Bito AI", "AI coding assistant"),
    "danielsanmedium.dscodegpt": ("CodeGPT", "AI coding assistant"),
    "genieai.chatgpt-vscode": ("ChatGPT (Genie AI)", "AI coding assistant"),
    "visualstudioexptteam.vscodeintellicode": ("IntelliCode", "AI coding assistant"),
    "ms-windows-ai-studio.windows-ai-studio": ("AI Toolkit for VS Code", "AI development"),
    "ms-toolsai.vscode-ai": ("Azure Machine Learning", "AI development"),
    "ms-toolsai.jupyter": ("Jupyter (VS Code)", "ML development"),
    "salesforce.salesforcedx-einstein-gpt": ("Agentforce Vibes", "AI coding assistant"),
    "salesforce.agentforce-vibes-autocomplete": ("Agentforce Vibes", "AI coding assistant"),
    "salesforce.salesforcedx-vscode-agents": ("Agentforce DX", "AI development"),
    "salesforce.agent-script-language-client": ("Agentforce DX", "AI development"),
    "ms-azuretools.vscode-azure-mcp-server": ("Azure MCP Server", "AI development"),
    "teamsdevapp.ms-teams-vscode-extension": ("Microsoft 365 Agents Toolkit", "AI development"),
    "google.gemini-cli-vscode-ide-companion": ("Gemini CLI", "AI coding agent"),
    "googlecloudtools.datacloud": ("Google Cloud Data Agent Kit", "AI development"),
    "ktiays.aicursor": ("CodeCursor", "AI coding assistant"),
}

# Chrome Web Store IDs (also used by Edge for Chrome-store installs) -> (product, category)
QSP = "Qualys Secure Plugin"
SECURITY = "AI browser security (Qualys)"  # a control, not AI use: shown, but does not make a host an AI asset
DLP = "AI data security (DLP)"  # e.g. Microsoft Purview, which monitors use of AI sites: also a control
CONTROLS = (SECURITY, DLP)

STORE = {
    "ahnonpjbkkenfkifkanbfaihcbmlmacl": (QSP, SECURITY),
    "fcoeoabgfenejglbffodgkkbkcdhcgfn": ("Claude", "AI assistant"),
    "ejcfepkfckglbgocfkanmcdngdijcgld": ("ChatGPT search", "AI assistant"),
    "hlgbcneanomplepojfcnclggenpcoldo": ("Perplexity", "AI assistant"),
    "ofpnmcalabcbjgholdjcjblkibolbppb": ("Monica", "AI assistant"),
    "difoiogjjojoaoomphldepapgpbgkhkb": ("Sider", "AI assistant"),
    "mhnlakgilnojmhinhkckjpncpbhabphi": ("MaxAI", "AI assistant"),
    "eanggfilgoajaocelnaflolkadkeghjp": ("HARPA AI", "AI assistant"),
    "camppjleccjaphfdbohjdohecfnoikec": ("Merlin", "AI assistant"),
    "ojnbohmppadfgpejeebfnmnknjdlckgj": ("AIPRM for ChatGPT", "AI assistant"),
    "kbfnbcaeplbcioakkpcpgfkobkghlhen": ("Grammarly", "AI writing assistant"),
    "daeaddalijienfjkhigbifmbdckbohjg": ("Ask Gemma", "AI assistant"),
    "mcgbeeipkmelnpldkobichboakdfaeon": ("Blackbox AI", "AI coding assistant"),
}

# Names, for browsers without a store ID (Firefox, macOS list, Edge add-ons store) and for IDE plugins.
NAMES = [
    (r"qualys\s+secure\s+plugin", QSP, SECURITY),
    (r"microsoft\s+purview", "Microsoft Purview", DLP),
    (r"perplexity", "Perplexity", "AI assistant"),
    (r"\bsider\b", "Sider", "AI assistant"),
    (r"\bmonica\b", "Monica", "AI assistant"),
    (r"\bmaxai\b", "MaxAI", "AI assistant"),
    (r"harpa", "HARPA AI", "AI assistant"),
    (r"\bmerlin\b", "Merlin", "AI assistant"),
    (r"aiprm", "AIPRM for ChatGPT", "AI assistant"),
    (r"chat\s*gpt|openai", "ChatGPT", "AI assistant"),
    (r"claude", "Claude", "AI assistant"),
    (r"google\s+gemini|gemini\s+(for|in|ai|code)", "Gemini", "AI assistant"),
    (r"github\s+copilot", "GitHub Copilot", "AI coding assistant"),
    (r"\bcopilot\b", "Copilot", "AI assistant"),
    (r"deepseek", "DeepSeek", "AI assistant"),
    (r"\bgrok\b", "Grok", "AI assistant"),
    (r"grammarly", "Grammarly", "AI writing assistant"),
    (r"quillbot", "QuillBot", "AI writing assistant"),
    (r"jasper", "Jasper", "AI writing assistant"),
    (r"wordtune", "Wordtune", "AI writing assistant"),
    (r"compose\s*ai", "Compose AI", "AI writing assistant"),
    (r"otter\.ai|fireflies|tl;?dv|fathom\s+ai", "AI meeting notes", "AI meeting assistant"),
    (r"jetbrains\s+ai|^ai\s+assistant$", "JetBrains AI Assistant", "AI coding assistant"),
    (r"\bjunie\b", "Junie", "AI coding agent"),
    (r"tabnine", "Tabnine", "AI coding assistant"),
    (r"codeium|windsurf", "Windsurf / Codeium", "AI coding assistant"),
    (r"amazon\s+q\b|codewhisperer", "Amazon Q Developer", "AI coding assistant"),
    (r"gemini\s+code\s+assist|duet\s+ai", "Gemini Code Assist", "AI coding assistant"),
    (r"\bcody\b", "Sourcegraph Cody", "AI coding assistant"),
    (r"codegpt", "CodeGPT", "AI coding assistant"),
    (r"\bcline\b", "Cline", "AI coding agent"),
    (r"continue\.dev", "Continue", "AI coding assistant"),
    (r"\bqodo\b", "Qodo Gen", "AI coding assistant"),
    (r"augment\s+code", "Augment Code", "AI coding assistant"),
    (r"supermaven", "Supermaven", "AI coding assistant"),
    (r"agentforce", "Agentforce", "AI coding assistant"),
    (r"blackbox\.?\s*ai", "Blackbox AI", "AI coding assistant"),
    (r"ask\s+gemma", "Ask Gemma", "AI assistant"),
]
_NAMES = [(re.compile(p, re.I), n, c) for p, n, c in NAMES]
# the generic "AI" word alone ("AI Writer", "Summarize with AI") marks an unnamed AI extension
_GENERIC_AI = re.compile(r"(^|[\s:(\-])(ai|gpt|llm)([\s:)\-]|$)", re.I)
_STORE_ID = re.compile(r"[\\/]Extensions[\\/]([a-p]{32})[\\/]", re.I)
_VSCODE_ID = re.compile(r"[\\/]extensions[\\/]([a-z0-9][\w-]*\.[\w.-]+?)-(\d[\w.+-]*)(?:-[a-z0-9-]+)?[\\/]", re.I)


def classify(name: str, ext_id: str = "", qid: int = 0) -> tuple[str, str] | None:
    """-> (product, category) for an AI extension, else None."""
    eid = (ext_id or "").lower()
    if eid in VSCODE:
        return VSCODE[eid]
    if eid in STORE:
        return STORE[eid]
    for rx, product, cat in _NAMES:
        if rx.search(name or "") or (eid and rx.search(eid)):
            return product, cat
    if name and _GENERIC_AI.search(name) and not name.startswith("__MSG"):
        return name.strip()[:60], "Other AI extension"
    return None


def _lines(text: str) -> list[str]:
    return [l.rstrip() for l in html.unescape(text or "").splitlines() if l.strip()]


def parse(qid: int, text: str, miss=None) -> list[dict]:
    """RESULTS of one extension-list QID -> AI extensions only:
    [{product, category, app, kind, name, id, version, user}]."""
    app = BROWSER.get(qid) or IDE.get(qid)
    if not app:
        return []
    kind = "Browser extension" if qid in BROWSER else "IDE plugin"
    out, seen = [], set()

    def add(name, eid="", version="", user=""):
        hit = classify(name, eid, qid)
        if not hit:
            label = (name or "").strip()
            if label.startswith("__MSG") or not label:  # Chrome's unresolved message key: the store ID names it better
                label = eid
            if miss and label:
                miss(label[:120], eid)
            return
        key = (hit[0], (eid or name).lower(), version, user)
        if key in seen:
            return
        seen.add(key)
        out.append({"product": hit[0], "category": hit[1], "app": app, "kind": kind, "name": (name or eid).strip()[:120],
                    "id": eid, "version": version, "user": user})

    lines = _lines(text)
    if qid in (45211, 45534, 45253):
        for l in lines[1:]:  # header: "<Browser> Extension Location  Name  Version"
            f = [x.strip().strip('"') for x in l.split("\t")]
            if len(f) < 2:
                continue
            loc, name, ver = f[0], f[1], (f[2] if len(f) > 2 else "")
            m = _STORE_ID.search(loc)
            user = (re.search(r"[\\/]users[\\/]([^\\/]+)", loc, re.I) or [None, ""])[1]
            add(name, m.group(1).lower() if m else "", ver, user)
    elif qid == 45516:
        # sections per browser ("Chrome Browser Extension List", "Safari Browser Extension List from AppExtensions" ...):
        # Chrome lists one name per line, Firefox gives JSON fragments (,"name":"X","), Safari plist keys
        # (<key>bundle.id (TEAMID)</key>)
        user = ""
        for l in lines:
            s = l.strip()
            if re.match(r"(processing\s+)?user:", s, re.I):
                user = s.split(":", 1)[1].strip()
            elif re.search(r"extension list", s, re.I):
                continue
            elif (m := re.search(r'"name"\s*:\s*"([^"]+)"', s)):
                add(m.group(1), "", "", user)
            elif (m := re.match(r"<key>\s*([^<]+?)(\s*\([A-Z0-9]{10}\))?\s*</key>", s)):
                add(m.group(1), "", "", user)
            elif not s.startswith(("{", ",", '"', "<")):
                add(s, "", "", user)
    elif qid == 45648:
        for l in lines[1:]:  # header: "Extention Name Installed Path Installed Version"
            m = _VSCODE_ID.search(l)
            if m:
                eid, ver = m.group(1).lower(), m.group(2)
                user = (re.search(r"[\\/]users[\\/]([^\\/]+)", l, re.I) or [None, ""])[1]
                add(l.split("\t")[0].split("%")[0].split("/")[0].strip(), eid, ver, user)
            else:
                add(l.strip())
    else:  # 45720 and anything else: one plugin per line, optional version at the end
        for l in lines[1:] if len(lines) > 1 and re.search(r"plugin|name", lines[0], re.I) else lines:
            f = [x.strip() for x in re.split(r"\t|\s{2,}", l.strip()) if x.strip()]
            if not f:
                continue
            ver = f[-1] if len(f) > 1 and re.match(r"^\d[\w.+-]*$", f[-1]) else ""
            add(f[0], "", ver)
    return out
