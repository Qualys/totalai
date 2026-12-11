"""AI product catalog: one place decides "is this AI?" for software, package, process, container and service names.

Matching is token-bounded on purpose: a loose substring match would count `pdns-recursor` as Cursor and
`libxdmcp` as MCP."""
from __future__ import annotations

import re

# family -> (group, regex over a normalised product/package/service name)
# Groups drive the report's sections; keep the list short and readable.
FAMILIES: list[tuple[str, str, str]] = [
    # LLM runtimes and model servers
    ("Ollama", "LLM runtime", r"ollama"),
    ("vLLM", "LLM runtime", r"vllm"),
    ("LM Studio", "LLM runtime", r"lm[ _-]?studio|lmstudio"),
    ("llama.cpp", "LLM runtime", r"llama[._ -]?cpp|llama[-_]server"),
    ("LocalAI", "LLM runtime", r"localai"),
    ("GPT4All", "LLM runtime", r"gpt4all"),
    ("LiteLLM", "LLM runtime", r"litellm"),
    ("NVIDIA Triton", "LLM runtime", r"triton[_ -]?(inference[_ -]?)?server|tritonserver"),
    ("TensorRT", "LLM runtime", r"tensorrt"),
    ("KServe / ModelMesh", "LLM runtime", r"(^|[^a-z])kserve|modelmesh"),
    ("Seldon Core", "LLM runtime", r"seldon[-_ ]?core"),
    ("BentoML", "LLM runtime", r"bentoml"),
    ("Xinference", "LLM runtime", r"xinference"),
    ("Other local LLM runtimes", "LLM runtime", r"llama[-_]cpp[-_]python|ctransformers|exllama|text[-_]generation[-_](inference|webui)|(^|[-_])tgi[-_]|mlc[-_]llm|llamafile|koboldcpp|oobabooga|torchserve|tensorflow[-_]serving|ray[-_]serve"),
    # MCP and agent platforms
    ("MCP server / SDK", "MCP & agents", r"(^|[-_ /])mcp([-_ ]|$)|mcp[-_ ]server|model[_ ]context[_ ]protocol|mcphost"),
    ("n8n", "MCP & agents", r"(^|[^a-z0-9])n8n([^a-z0-9]|$)"),
    ("Langflow", "MCP & agents", r"langflow"),
    ("Flowise", "MCP & agents", r"flowise"),
    ("Dify", "MCP & agents", r"(^|[^a-z])dify([^a-z]|$)"),
    ("OpenClaw", "MCP & agents", r"openclaw|clawdbot|moltbot"),
    ("AgentGateway", "MCP & agents", r"agentgateway"),
    ("Agent platforms (Letta, Agno…)", "MCP & agents", r"(^|[-_ ])letta([-_ ]|$)|memgpt|(^|[-_ ])agno([-_ ]|$)|phidata|ragflow"),
    # Chat and assistant apps
    ("Open WebUI", "AI apps & assistants", r"open[-_ ]?webui"),
    ("LibreChat", "AI apps & assistants", r"librechat"),
    ("AnythingLLM", "AI apps & assistants", r"anything[-_ ]?llm"),
    ("ChatGPT", "AI apps & assistants", r"chatgpt|openai[ _-]?atlas"),
    ("Claude", "AI apps & assistants", r"(^|[^a-z])claude([^a-z]|$)"),
    ("Microsoft Copilot", "AI apps & assistants", r"microsoft[ _-]?365[ _-]?copilot|m365[ _-]?copilot|copilot[ _-]?studio|^copilot( \(microsoft store\))?$|m365copilot"),
    ("Gradio", "AI apps & assistants", r"gradio|streamlit[-_]chat|chainlit"),
    ("Gemini", "AI apps & assistants", r"^(google[ _-])?gemini($|[ _-](app|desktop))"),
    ("Perplexity", "AI apps & assistants", r"perplexity"),
    ("Other AI chat apps", "AI apps & assistants", r"^msty$|^jan$|^jan[ .-]ai|^khoj|lobe[-_ ]?chat|^chatbox|^poe$|chatgpt[-_]next[-_]web|^lm[-_ ]?chat"),
    ("ComfyUI / Stable Diffusion", "AI apps & assistants", r"comfyui|stable[-_ ]?diffusion|automatic1111|invokeai|fooocus"),
    # AI coding tools
    ("Cursor", "AI coding tools", r"^cursor($|[ _-](code|editor|ai|sandbox))|cursorsan"),
    ("Windsurf", "AI coding tools", r"windsurf|codeium"),
    ("GitHub Copilot", "AI coding tools", r"github[ _-]?copilot|copilot[ _-]?(plugin|chat|for)"),
    ("Kiro", "AI coding tools", r"(^|[^a-z])kiro([^a-z]|$)"),
    ("Roo / Cline / Continue", "AI coding tools", r"roo[-_ ]?code|(^|[^a-z])cline([^a-z]|$)|continue[-_.]dev"),
    ("Other AI coding tools", "AI coding tools", r"tabnine|amazon[ _-]?q([ _-]|$)|codewhisperer|(^|[-_ ])aider([-_ ]|$)|aider[-_]chat|gemini[-_ ]cli|openai[-_ ]codex|codex[-_ ]cli|sourcery|zed[-_ ]ai"),
    # ML and data science platforms
    ("Jupyter", "ML platforms", r"jupyter|(^|[-_ ])notebook$|python[-_]notebook|ipykernel"),
    ("MLflow", "ML platforms", r"mlflow"),
    ("Ray", "ML platforms", r"(^|[^a-z])ray([^a-z]|$)(?!.*tracing)|raylet|ray[-_]project|anyscale"),
    ("Kubeflow", "ML platforms", r"kubeflow|katib"),
    ("ZenML", "ML platforms", r"zenml"),
    ("H2O.ai", "ML platforms", r"h2o[-_ .]?(ai|3|flow|wave)|h2oai"),
    ("RapidMiner", "ML platforms", r"rapidminer"),
    ("Experiment tracking & MLOps", "ML platforms", r"^wandb$|weights[ _-]?(and|&)[ _-]?biases|comet[-_]ml|neptune[-_]client|^neptune$|^dvc$|clearml|^(py3?-)?evidently$|deepchecks|^feast$|label[-_ ]?studio"),
    # Frameworks and libraries
    ("PyTorch", "AI frameworks", r"pytorch|(^|[-_ ])torch(vision|audio|text|metrics)?($|[-_ ](vision|audio|cuda))"),
    ("TensorFlow / Keras", "AI frameworks", r"tensorflow|tensorboard|(^|[^a-z])keras"),
    ("Hugging Face", "AI frameworks", r"hugging[-_ ]?face|(^|[-_ ])transformers$|safetensors|tokenizers$"),
    ("LangChain", "AI frameworks", r"langchain|langsmith|langgraph"),
    ("LlamaIndex", "AI frameworks", r"llama[-_ ]?index"),
    ("OpenAI SDK", "AI frameworks", r"^(py3?-|python3?-|go-)?openai$|openai[-_ ]?(python|sdk|node)|openai[-_]agents"),
    ("Other LLM SDKs", "AI frameworks", r"google[-_]generativeai|google[-_]genai|^(py3?-)?cohere$|mistralai|^(py3?-)?groq$|together[-_]?ai|^replicate$|^ollama[-_]python|^litellm[-_]proxy"),
    ("LLM app frameworks", "AI frameworks", r"^dspy|smolagents|pydantic[-_]ai|^instructor$|^guidance$|guardrails[-_]ai|nemoguardrails|^outlines$"),
    ("JAX", "AI frameworks", r"^(py3?-)?(jax|jaxlib|flax|optax)$"),
    ("Fine-tuning (PEFT, TRL…)", "AI frameworks", r"^(py3?-)?(peft|trl|accelerate|bitsandbytes|unsloth|deepspeed)$"),
    ("Diffusion & vision models", "AI frameworks", r"^(py3?-)?(diffusers|timm|ultralytics|open[-_]clip[-_]torch)$"),
    ("RAG & document AI", "AI frameworks", r"faiss|^docling|^unstructured$|firecrawl|^ragas$"),
    ("Anthropic SDK", "AI frameworks", r"^(py3?-|python3?-)?anthropic$"),
    ("Agent frameworks", "AI frameworks", r"crewai|autogen|haystack|semantic[-_ ]?kernel|nemo[-_ ]?toolkit|(^|[-_ ])nemo$|promptflow|lightrag"),
    ("ONNX", "AI frameworks", r"(^|[^a-z])onnx"),
    ("OpenVINO", "AI frameworks", r"openvino"),
    ("NLP libraries (spaCy, gensim)", "AI frameworks", r"^(py3?-)?(spacy|gensim)$"),
    ("NVIDIA CUDA", "AI frameworks", r"cuda[-_ ]?toolkit|nvidia[-_ ]?cuda|cudnn|(^|[-_])nccl"),
    ("AMD ROCm", "AI frameworks", r"^rocm|migraphx|miopen"),
    ("Classic ML (scikit-learn, XGBoost…)", "AI frameworks", r"scikit|sklearn|xgboost|lightgbm|catboost|deepspeed|paddle|mxnet"),
    # Vector databases
    ("Vector databases", "Vector databases", r"chromadb|^(py3?-|python3?-)?chroma(-hnswlib)?$|qdrant|weaviate|milvus|lancedb|pgvector|pinecone"),
]
_COMPILED = [(f, g, re.compile(r, re.I)) for f, g, r in FAMILIES]

# Product names that look like AI families but are not (verified FPs).
_NOT_AI = re.compile(
    r"v2ray|pdns|powerdns|libxcursor|xcursor|libxdmcp|thinkserver|h2o$|^h2o[-_ ]?(server|http)|cursor[-_ ]?theme|"
    r"ray[-_]?tracing|xray|x-ray|gray|array|spray|tray|stray|bray",
    re.I)

GROUP_ORDER = ["LLM runtime", "MCP & agents", "AI apps & assistants", "AI coding tools",
               "ML platforms", "AI frameworks", "Vector databases"]


_MODULE_PATH = re.compile(r"^(github\.com|golang\.org|gopkg\.in|go\.opentelemetry\.io|k8s\.io|sigs\.k8s\.io|google\.golang\.org|cloud\.google\.com/go)/", re.I)
_MODULE_AI = re.compile(r"ollama|openai|anthropic|langchain|mcp|huggingface|llama|vllm|mistral|cohere|gemini", re.I)


def classify(name: str | None) -> tuple[str, str] | None:
    """Return (family, group) for a product / package / service name, else None."""
    if not name:
        return None
    n = str(name).strip()
    if _MODULE_PATH.match(n):
        # Go module paths: only the repo/module name counts, and only for clear AI names
        tail = "/".join(n.split("/")[1:3])
        if not _MODULE_AI.search(tail):
            return None
        n = n.split("/")[2] if n.count("/") >= 2 else n
    if not n or _NOT_AI.search(n):
        return None
    for fam, grp, rx in _COMPILED:
        if rx.search(n):
            return fam, grp
    return None


# Ports that mean "an AI service is listening" when the service name is generic.
AI_PORTS = {
    11434: "Ollama", 1234: "LM Studio", 8000: None, 5000: None,  # generic, only with a name match
    7860: "Gradio", 8188: "ComfyUI / Stable Diffusion", 8265: "Ray", 6333: "Vector databases",
    19530: "Vector databases", 8888: "Jupyter", 5678: "n8n", 3000: None, 4000: "LiteLLM",
    8001: None, 8002: "NVIDIA Triton", 9997: "Xinference",
}

# AI IG QID groups (see ai_qids.json) mapped onto report groups.
IG_GROUP_MAP = {
    "MCP": "MCP & agents",
    "LLM runtime / model server": "LLM runtime",
    "AI models & model files": "Models on disk",
    "AI assistant / chat app": "AI apps & assistants",
    "AI coding tool": "AI coding tools",
    "AI agent / workflow platform": "MCP & agents",
    "ML / data science platform": "ML platforms",
    "Offensive AI tool": "Offensive AI tools",
    "AI framework library": "AI frameworks",
    "GPU / AI compute": "GPU compute",
    "AI software running (custom)": "AI software running",
}


# ── researched signatures (ai_signatures.json): exact names per kind + package namespaces per ecosystem ──
import json as _json
from pathlib import Path as _Path

_SIG = _json.loads((_Path(__file__).with_name("ai_signatures.json")).read_text(encoding="utf-8"))
_ECO = {"python": "pypi", "node.js": "npm", "nodejs": "npm", "javascript": "npm", "go": "go", "golang": "go", "java": "maven",
        ".net": "nuget", "dotnet": "nuget", "nuget": "nuget", "ruby": "gem", "rust": "crate"}


def _n(s: str) -> str:
    return re.sub(r"\s+", " ", str(s or "").strip().lower())


def _pypi(s: str) -> str:  # PEP 503 normalisation
    return re.sub(r"[-_.]+", "-", _n(s))


_EXACT = {"software": {}, "process": {}, "image": {}}
_PKG: dict = {}
_NOT: set = set()
for _f in _SIG["families"]:
    _v = (_f["family"], _f["group"])
    for _x in _f["software"]:
        _EXACT["software"].setdefault(_n(_x), _v)
    for _x in _f["processes"]:
        _EXACT["process"].setdefault(re.sub(r"\.exe$", "", _n(_x)), _v)
    for _x in _f["images"]:
        _img = _n(_x).split("@")[0].split(":")[0]
        _img = re.sub(r"^(docker\.io/|index\.docker\.io/)", "", _img)
        _EXACT["image"].setdefault(_img, _v)
    for _p in _f["packages"]:
        _k = _pypi(_p["name"]) if _p["eco"] == "pypi" else _n(_p["name"])
        _PKG.setdefault(_p["eco"], {}).setdefault(_k, _v)
    _NOT.update(_n(x) for x in _f["not"])
_PREFIX = {eco: [_n(p) for p in ps] for eco, ps in _SIG["prefixes"].items()}


def _prefix_family(name: str, eco: str):
    for p in _PREFIX.get(eco, []):
        if name == p.rstrip("/:.-_") or (name.startswith(p) and (p[-1] in "/:.-_" or name[len(p):len(p) + 1] in ("-", "_", ".", "["))):
            return classify(p.strip("@/:.-_").split("/")[-1]) or classify(name) or ("Other AI packages", "AI frameworks")
    return None


def classify_software(name):
    """Installed software product name."""
    n = _n(name)
    if not n or n in _NOT:
        return None
    return _EXACT["software"].get(n) or classify(name)


def classify_process(name):
    """Executable / script / module name of a running process (path already stripped)."""
    n = re.sub(r"\.(exe|py|js|mjs|jar|sh|bat|cmd|app)$", "", _n(name))
    if not n or n in _NOT:
        return None
    # macOS ps writes spaces as underscores and glues the arguments on: "Grok_Bot", "Devin_Helper_--type=gpu-process"
    alt = re.sub(r"_--.*$", "", n).replace("_", " ").strip()
    return _EXACT["process"].get(n) or (_EXACT["process"].get(alt) if alt != n else None) or classify(n)


def classify_image(image):
    """Container image reference: 'ghcr.io/open-webui/open-webui:main' / 'ollama/ollama@sha256:..'."""
    ref = re.sub(r"^(docker\.io/|index\.docker\.io/)", "", _n(image).split("@")[0])
    ref = re.sub(r":[^/]+$", "", ref)  # tag
    if not ref or ref.startswith("sha256"):
        return None
    for cand in (ref, ref.split("/", 1)[-1] if "." in ref.split("/")[0] else ref):
        if cand in _EXACT["image"]:
            return _EXACT["image"][cand]
    return classify(ref.split("/")[-1])


def classify_package(name, technology=None):
    """Software component (package) name; technology = the SwCA technology (Python, Node.js, Go, Java, .Net...)."""
    n = _n(name)
    if not n or n in _NOT:
        return None
    eco = _ECO.get(_n(technology)) if technology else None
    ecos = [eco] if eco else list(_PKG)
    for e in ecos:
        key = _pypi(n) if e == "pypi" else n
        if key in _PKG.get(e, {}):
            return _PKG[e][key]
        hit = _prefix_family(key, e)
        if hit:
            return hit
    # ordinary words that are AI only as Python packages (an npm "accelerate" is not Hugging Face's)
    if eco and eco != "pypi" and re.sub(r"^(py3?-)", "", n) in _PYPI_ONLY_WORDS:
        return None
    return classify(name)


_PYPI_ONLY_WORDS = {"accelerate", "peft", "trl", "instructor", "guidance", "outlines", "datasets", "evaluate", "replicate",
                    "together", "jax", "flax", "optax", "timm", "spacy", "gensim", "feast", "dvc", "neptune", "evidently",
                    "transformers", "tokenizers", "diffusers", "ultralytics", "deepchecks", "ragas", "unstructured"}
