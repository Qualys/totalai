"""AI vulnerability QID catalog: the classification rules and the list shipped with this version.

ai_vuln_qids.json is a point-in-time list, built from the Qualys KnowledgeBase when the version is released
(tools/build_catalogs.py, not shipped). The tool only uses the QIDs in it: QIDs published later are picked up by the
next release, after their results have been checked against the parsers.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE_FILE = HERE / "ai_vuln_qids.json"

# product -> title regex (word-bounded / anchored to avoid substrings like "Liferay", "Array", "DrayTek", "Sun Ray")
PRODUCTS = [
 ("Ray (Anyscale)",     r"^ray\s|\banyscale\b|\bkuberay\b|\bray\s+(?:ai|dashboard|framework|cluster|jobs|serve)\b|\bsecurity\s+update\s+for\s+(?:py3[\w.\-]*-|python3?-)?ray(?![\w.-])"),
 ("MLflow",             r"\bmlflow\b"),
 ("Ollama",             r"\bollama\b"),
 ("LangChain",          r"\blangchain\b|\blanggraph\b|\blangsmith\b"),
 ("LlamaIndex",         r"\bllama[-_ ]?index\b"),
 ("llama.cpp",          r"\bllama[.\-_ ]?cpp\b|\bllamafile\b"),
 ("vLLM",               r"\bvllm\b"),
 ("NVIDIA Triton",      r"\btriton\s+inference\s+server\b|\btritonserver\b"),
 ("NVIDIA TensorRT/NeMo/Merlin", r"\btensorrt(?:[-_ ]llm)?\b|\bnvidia\s+nemo\b|\bnemo\s+framework\b|\bnvidia\s+merlin\b|\bnvidia\s+megatron\b|\bnvidia\s+apex\b"),
 ("TorchServe",         r"\btorchserve\b"),
 ("PyTorch",            r"\bpytorch\b|\b(?:python|pypi|pip)\b.*\btorch\b|\btorch(?:vision|audio)?\s+(?:python\s+)?(?:package|library|module)\b|\bpy3[\w.\-]*-torch\b|\bpython3?-torch\b"),
 ("TensorFlow / Keras", r"\btensorflow\b|\bkeras\b"),
 ("ONNX / ONNX Runtime", r"\bonnx(?:runtime)?\b"),
 ("Hugging Face",       r"\bhugging\s*face\b|\bhuggingface\b|\b(?:python|pypi|pip)\b.*\btransformers\b|\btransformers\s+(?:python\s+)?(?:package|library)\b|\bpy3[\w.\-]*-transformers\b|\btext[-_ ]generation[-_ ]inference\b|\bsafetensors\b"),
 ("Jupyter",            r"\bjupyter(?:lab|hub|[-_ ]?(?:notebook|server|core|lab|hub))?\b|\bipython\b|\bnbconvert\b|\bipykernel\b"),
 ("Gradio",             r"\bgradio\b"),
 ("Streamlit",          r"\bstreamlit\b"),
 ("OpenAI SDK / Codex", r"\bopenai\b"),
 ("Anthropic SDK / Claude Code", r"\banthropic\b|\bclaude\s+code\b"),
 ("AnythingLLM",        r"\banything[-_ ]?llm\b"),
 ("Open WebUI",         r"\bopen[-_ ]?webui\b"),
 ("ComfyUI",            r"\bcomfy[-_ ]?ui\b"),
 ("BentoML",            r"\bbentoml\b"),
 ("Kubeflow / KServe / Katib", r"\bkubeflow\b|\bkserve\b|\bkatib\b"),
 ("LiteLLM",            r"\blitellm\b"),
 ("LocalAI / LM Studio / GPT4All / koboldcpp", r"\blocalai\b|\blm\s+studio\b|\bgpt4all\b|\bkoboldcpp\b|\btext[-_ ]generation[-_ ]webui\b"),
 ("Langflow / Flowise / Dify", r"\blangflow\b|\bflowise\b|\bdify\b"),
 ("Vector DBs (Qdrant/Milvus/Chroma/Weaviate)", r"\bqdrant\b|\bmilvus\b|\bchromadb\b|\bchroma\s+db\b|\bweaviate\b|\bpgvector\b"),
 ("H2O.ai",             r"\bh2o[-_ .]?(?:ai|3|llm|wave|flow)\b|\bh2o\s+(?:machine\s+learning|platform)\b"),
 ("MCP (Model Context Protocol)", r"\bmodel\s+context\s+protocol\b|\bmodelcontextprotocol\b|\bmcp[-_ ](?:server|inspector|remote|sdk)\b|\bmcp-remote\b|\bsecurity\s+update\s+for\s+(?:py3[\w.\-]*-|python3?-)?(?:fast)?mcp(?![\w.-])"),
 ("AI coding IDEs (Cursor/Windsurf)", r"\bcursor\s+(?:ai|ide|editor|code\s+editor)\b|\bwindsurf\b"),
 ("LLM app libraries", r"\bsecurity\s+update\s+for\s+(?:py3[\w.\-]*-|python3?-)?(?:unstructured|tiktoken|instructor|dspy|crewai|haystack-ai|farm-haystack|semantic-router|guidance|outlines|sentence-transformers|diffusers|accelerate|peft|tokenizers|datasets|xformers|deepspeed|bitsandbytes|faiss(?:-cpu|-gpu)?|langsmith|llm|smolagents|pydantic-ai|chainlit|vanna|pandasai|private-gpt|letta|mem0ai)(?![\w.-])"),
 ("Label Studio",       r"\blabel\s+studio\b"),
 ("Kedro / ZenML / ClearML / DVC / Weights&Biases", r"\bzenml\b|\bclearml\b|\bkedro\b|\bwandb\b|\bweights\s*(?:&|and)\s*biases\b"),
 ("NVIDIA GPU drivers / CUDA / DCGM", r"\bnvidia\b.*\b(?:gpu\s+display\s+driver|cuda|dcgm|container\s+toolkit|gpu\s+operator|data\s+center\s+gpu\s+manager)\b|\bnvidia-container-toolkit\b|\bcuda\s+toolkit\b"),
 ("Scikit-learn / XGBoost / LightGBM / SpaCy / NLTK", r"\bscikit[-_ ]learn\b|\bsklearn\b|\bxgboost\b|\blightgbm\b|\bspacy\b|\bnltk\b"),
 ("Amazon SageMaker / Bedrock SDK", r"\bsagemaker\b|\bbedrock[-_ ]agentcore\b|\bamazon\s+bedrock\b|\baws\s+bedrock\b"),
 ("Google Vertex / Gemini CLI", r"\bvertex\s+ai\b|\bgemini[-_ ]cli\b"),
 ("Microsoft Semantic Kernel / Copilot / AutoGen", r"\bsemantic\s+kernel\b|\bautogen\b|\bgithub\s+copilot\b|\b(?:microsoft\s+)?365\s+copilot\b"),
]
EXCLUDE = re.compile(r"\bliferay\b|\bdraytek\b|\barray\s+networks\b|\bsun\s+ray\b|\bx-?ray\b|\bspray\b|\bgrayscale\b", re.I)
SW_PRODUCTS = {  # exact KB software product names (vendor-agnostic) treated as AI products
    "mlflow","ollama","vllm","litellm","open-webui","open_webui","gradio","bentoml","anythingllm","triton_inference_server",
    "ray","ray dashboard","kuberay-operator","kuberay-operator-fips","torchserve","onnx","onnxruntime","langchain","py3-langchain",
    "jupyterlab","notebook","jupyterhub","jupyter-notebook","jupyter-server","jupyter-core","jupyter_server","comfyui","llama.cpp",
}
SW_PRODUCT_RX = re.compile(r"^(?:kubeflow.*|tensorflow.*|py3[\w.\-]*-(?:vllm|pytorch|torch|transformers|langchain|jupyterhub).*|"
                           r"vllm.*|tritonserver.*|ollama.*|mlflow.*|open-webui.*|litellm.*|jupyter.*)$")

ADJACENT = {"NVIDIA GPU drivers / CUDA / DCGM", "Scikit-learn / XGBoost / LightGBM / SpaCy / NLTK",
            "Anthropic SDK / Claude Code", "OpenAI SDK / Codex", "Google Vertex / Gemini CLI", "MCP (Model Context Protocol)",
            "Microsoft Semantic Kernel / Copilot / AutoGen", "Amazon SageMaker / Bedrock SDK", "AI coding IDEs (Cursor/Windsurf)"}
LLM = {"vLLM", "Ollama", "Open WebUI", "LangChain", "LiteLLM", "LLM app libraries", "LlamaIndex", "Anthropic SDK / Claude Code",
       "OpenAI SDK / Codex", "LocalAI / LM Studio / GPT4All / koboldcpp", "llama.cpp", "AnythingLLM", "Langflow / Flowise / Dify",
       "Hugging Face", "Microsoft Semantic Kernel / Copilot / AutoGen", "Google Vertex / Gemini CLI",
       "Amazon SageMaker / Bedrock SDK", "AI coding IDEs (Cursor/Windsurf)"}
# information-gathered QIDs whose title sounds AI-related: candidates for ai_qids.json (reviewed by hand before adding)
IG_HINT = re.compile(r"(?i)\b(?:ai|llm|llms|gpt|genai|generative|mcp|model\s+context\s+protocol|machine\s+learning|"
                     r"deep\s+learning|neural|inference|gpu|cuda|copilot|chatgpt|openai|anthropic|claude|gemini|ollama|"
                     r"hugging\s*face|langchain|llama|pytorch|tensorflow|jupyter|vector\s+database|ai\s+agents?|agentic)\b")
# KB categories that are not host detections the VM detection API returns (web apps, APIs, your own custom QIDs)
IG_SKIP_CATEGORIES = {"Web Application", "API Security", "Custom QID"}


def kind_of(product: str) -> str:
    if product.startswith("MCP"):
        return "MCP vulnerability"
    return "LLM vulnerability" if product in LLM else "AI/ML vulnerability"


def detection_of(remote, auth) -> str:
    auth = (auth or "").strip()
    if remote and auth:
        return f"Remote + authenticated ({auth})"
    if remote:
        return "Remote"
    return f"Authenticated ({auth})" if auth else "Authenticated"


_RX = [(p, re.compile(r, re.I)) for p, r in PRODUCTS]


def classify(qid, title, severity, vuln_type, published, cves, software, category, remote, auth) -> dict | None:
    """One KnowledgeBase QID -> catalog entry, or None if it is not a vulnerability in an AI product.
    cves: list of CVE IDs; software: list of [vendor, product]."""
    if vuln_type == "Information Gathered":
        return None
    t = title or ""
    if EXCLUDE.search(t):
        return None
    prod, how = next(((p, "title") for p, r in _RX if r.search(t)), (None, None))
    if not prod and software:
        prods = {str(x[1]).lower() for x in software if len(x) > 1 and x[1]}
        hit = sorted(x for x in prods if x in SW_PRODUCTS or SW_PRODUCT_RX.match(x))
        if hit:
            prod, how = "software:" + hit[0], "kb-software"
    if not prod:
        return None
    return {"qid": qid, "title": t, "product": prod, "tier": "adjacent" if prod in ADJACENT else "core",
            "severity": severity, "type": vuln_type, "cves": [c.strip() for c in cves if c and c.strip()],
            "published": (published or "")[:10], "match": how, "category": category,
            "detection": detection_of(remote, auth), "kind": kind_of(prod)}


def _read(p: Path) -> dict:
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return {}


def load() -> dict:
    """qid -> entry from the shipped list."""
    return {x["qid"]: x for x in _read(BASE_FILE).get("qids") or []}


def info() -> dict:
    """The QID list this version uses: count and the KnowledgeBase date it was built from."""
    base = _read(BASE_FILE)
    return {"qids": len(base.get("qids") or []), "kbLastModified": base.get("kbLastModified")}
