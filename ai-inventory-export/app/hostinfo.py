"""Host details parsed from information-gathered QID results: GPUs, AI model files on disk, headless browsers.

  45649  GPU             Windows: WMI table (Name, Description, VideoProcessor, DriverVersion, AdapterRAM, ...);
                         Linux: lspci lines ("00:1e.0 3D controller: NVIDIA Corporation TU104GL [Tesla T4] (rev a1)")
  45680  model files     AI / ML model files in default locations
  45682  insecure perms  model files from 45680 with insecure permissions
  45710 / 45722 / 45724 / 45725 / 45726   headless Chrome / Chromium / Firefox / Opera / Edge use

45680 / 45682 have not been seen in a live result yet, so they are parsed leniently: any path ending in a model-file
extension, with a size and permission string when one is on the same line. The raw text is kept so nothing is lost.
"""
from __future__ import annotations

import html
import re

GPU_QID, MODEL_FILES_QID, MODEL_PERMS_QID = 45649, 45680, 45682
HEADLESS = {45710: "Google Chrome", 45722: "Chromium", 45724: "Mozilla Firefox", 45725: "Opera", 45726: "Microsoft Edge"}

# datacenter / workstation accelerators used for AI (consumer and virtual display adapters are not)
AI_GPU = re.compile(r"NVIDIA.*\b(Tesla|A100|A10G?|A30|A40|H100|H200|H20|L4|L40S?|T4|V100|P100|K80|M60|"
                    r"RTX A\d+|RTX \d0\d0 Ada|RTX PRO|GH200|GB200|B200|B100|DGX)\b"
                    r"|\b(AMD )?Instinct MI\d+|\bGaudi\d?\b|\bInferentia\d?\b|\bTrainium\d?\b|AWS Neuron", re.I)
VIRTUAL = re.compile(r"vmware|virtualbox|hyper-v|microsoft basic|remote display|indirect display|virtual|"
                     r"cirrus|qxl|bochs|parallels|citrix|aspeed|matrox", re.I)
MODEL_EXT = r"gguf|ggml|safetensors|pt|pth|ckpt|onnx|pb|h5|keras|tflite|mlmodel|mlpackage|pkl|joblib|bin|llamafile|mar|engine|plan|nemo"
# a path starts at the line start or after a space / quote / '=' / ':' / '(' (so "12/08/2026" or "Size: 5 GB / Path:" is not
# taken as part of it); Windows paths may contain spaces, Unix paths may not
_PATH = re.compile(rf"(?<![^\s\"'=:(])((?:[A-Za-z]:\\[^\t\"'|<>]*?|%\w+%[^\s\"'|<>]*?|~?/[^\s\"'|<>]*?)\.(?:{MODEL_EXT}))(?=$|[\s\"',;|)])", re.I)
_SIZE_UNIT = re.compile(r"\b(\d+(?:\.\d+)?)\s*(B|bytes|KB|KiB|MB|MiB|GB|GiB|TB|TiB)\b", re.I)
_NUM = re.compile(r"(?<![\w.:/-])(\d{4,})(?![\w.:/-])")
_DATES = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?\S*)?|\d{1,2}/\d{1,2}/\d{2,4}|\d{1,2}:\d{2}(?::\d{2})?")
# permissions: an rwx string, an octal mode with a leading 0 ("0644"), or any octal number labelled mode / perm
_PERM = re.compile(r"(?<!\S)([-dl][rwxsStT-]{9})(?!\S)|(?<!\S)(0[0-7]{3})(?!\S)|\b(?:mode|perm\w*)\W{0,3}([0-7]{3,4})\b", re.I)
_UNITS = {"b": 1, "bytes": 1, "kb": 1e3, "kib": 1024, "mb": 1e6, "mib": 1024 ** 2, "gb": 1e9, "gib": 1024 ** 3, "tb": 1e12, "tib": 1024 ** 4}
FORMAT = {"gguf": "GGUF (llama.cpp)", "ggml": "GGML", "safetensors": "safetensors", "pt": "PyTorch", "pth": "PyTorch",
          "ckpt": "Checkpoint", "onnx": "ONNX", "pb": "TensorFlow", "h5": "Keras / HDF5", "keras": "Keras", "tflite": "TensorFlow Lite",
          "mlmodel": "Core ML", "mlpackage": "Core ML", "pkl": "Pickle", "joblib": "joblib", "bin": "Binary weights",
          "llamafile": "llamafile", "mar": "TorchServe archive", "engine": "TensorRT", "plan": "TensorRT", "nemo": "NeMo"}


def _lines(text: str) -> list[str]:
    return [l.rstrip() for l in html.unescape(text or "").splitlines() if l.strip()]


def _vendor(name: str) -> str:
    n = name.lower()
    for v in ("nvidia", "amd", "intel", "habana", "aws", "google", "microsoft", "vmware", "virtualbox", "citrix", "apple", "matrox", "aspeed"):
        if v in n:
            return {"aws": "AWS", "amd": "AMD", "nvidia": "NVIDIA", "vmware": "VMware", "virtualbox": "Oracle VirtualBox"}.get(v, v.title())
    return ""


def _wmi_ram(ram: str) -> str:
    """WMI AdapterRAM is a 32-bit value: anything at the top of its range means "4 GB or more", not 4 GB."""
    if not ram.isdigit() or int(ram) <= 0:
        return ""
    return "4 GB or more" if int(ram) >= 4293918720 else f"{int(ram) / 1024 ** 3:.0f} GB"


def parse_gpus(text: str) -> list[dict]:
    """-> [{name, vendor, ai, virtual, driver, memory}] one per adapter."""
    lines = _lines(text)
    out = []
    if lines and lines[0].startswith("Name\t"):  # Windows WMI
        hdr = [h.strip().lower() for h in lines[0].split("\t")]
        for l in lines[1:]:
            f = [x.strip() for x in l.split("\t")]
            g = lambda k: (f[hdr.index(k)] if k in hdr and hdr.index(k) < len(f) else "").replace("null", "").replace("N/A", "")
            name = g("videoprocessor") or g("name") or g("description")
            if not name:
                continue
            ram = g("adapterram")
            out.append({"name": g("name") or name, "vendor": _vendor(g("name") + " " + name), "driver": g("driverversion"),
                        "memory": _wmi_ram(ram)})
    else:  # Linux lspci: "<slot> <class>: <vendor> <device> [<model>] (rev ..)"
        for l in lines:
            m = re.match(r"^\S+\s+(VGA compatible controller|3D controller|Display controller|Processing accelerators|System peripheral)[^:]*:\s*(.+)$", l, re.I)
            if not m:
                continue
            if m.group(1).lower() == "system peripheral":
                # AWS Inferentia / Trainium (Neuron) chips: lspci shows them as an Amazon system peripheral, named
                # "NeuronDevice", "Inferentia" / "Trainium", or only by PCI device ID (7064 / 7164 / 7264 / 7364)
                if not re.search(r"amazon", m.group(2), re.I) or not re.search(r"neuron|inferentia|trainium|device 7[0-3]64\b", m.group(2), re.I):
                    continue
                desc = re.sub(r"\s*\(rev [^)]*\)\s*$", "", m.group(2)).strip()
                kind = (re.search(r"inferentia\d?|trainium\d?", desc, re.I) or [None])[0]
                out.append({"name": f"AWS {kind.title()}" if kind else "AWS Neuron (Inferentia / Trainium)", "vendor": "AWS",
                            "driver": "", "memory": "", "description": desc})
                continue
            desc = re.sub(r"\s*\(rev [^)]*\)\s*$", "", m.group(2)).strip()
            model = re.search(r"\[([^\]]+)\]\s*$", desc)
            vendor = _vendor(desc)
            name = f"{vendor} {model.group(1)}".strip() if model and vendor else desc
            out.append({"name": name, "vendor": vendor, "driver": "", "memory": "", "description": desc})
    for g in out:
        full = f"{g['vendor']} {g['name']} {g.get('description', '')}"
        g["ai"] = bool(AI_GPU.search(full))
        g["virtual"] = bool(VIRTUAL.search(full)) and not g["ai"]
    return out


def _size(text: str) -> int | None:
    """A size with a unit, else the largest bare number of 4+ digits once dates and times are removed."""
    m = _SIZE_UNIT.search(text)
    if m:
        return round(float(m.group(1)) * _UNITS[m.group(2).lower()])
    nums = [int(x) for x in _NUM.findall(_DATES.sub(" ", text))]
    return max(nums) if nums else None


def parse_model_files(text: str) -> list[dict]:
    """-> [{path, file, format, size, perms}] for every model-file path in the result."""
    out, seen = [], set()
    for l in _lines(text):
        for m in _PATH.finditer(l):
            path = m.group(1).strip()
            if path in seen:
                continue
            seen.add(path)
            rest = (l[:m.start()] + " " + l[m.end():])
            ext = path.rsplit(".", 1)[-1].lower()
            perm = _PERM.search(rest)
            if perm:
                rest = rest[:perm.start()] + " " + rest[perm.end():]  # so an octal mode is not read as a size
            out.append({"path": path, "file": re.split(r"[\\/]", path)[-1], "format": FORMAT.get(ext, ext),
                        "size": _size(rest), "perms": next((g for g in perm.groups() if g), "") if perm else ""})
    return out


def parse_headless(qid: int, text: str) -> dict | None:
    """-> {browser, version} from 'Google Chrome Headless Usage Enumeration\\n\\nGoogle Chrome 91.0.4472.114'."""
    browser = HEADLESS.get(qid)
    if not browser:
        return None
    lines = [l for l in _lines(text) if "headless usage" not in l.lower()]
    ver = ""
    for l in lines:
        m = re.search(r"(\d+(?:\.\d+)+(?:\s*beta)?)", l)
        if m:
            ver = m.group(1)
            break
    return {"browser": browser, "version": ver, "detail": " ".join(lines)[:300]}


def has_ai_gpu(text: str) -> bool:
    """True when a QID 45649 result lists an AI accelerator (one rule for evidence, filters and the GPU tab)."""
    gpus = parse_gpus(text)
    # a layout we cannot parse still counts when the raw text names an AI accelerator
    return any(g["ai"] for g in gpus) if gpus else bool(AI_GPU.search(text or ""))
