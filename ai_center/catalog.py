"""Catalogue de fournisseurs connus + détection d'un fournisseur d'après le format de la clé.

La détection se fait UNIQUEMENT localement (préfixe de la clé) : une clé n'est jamais
envoyée à un fournisseur qui n'est pas celui détecté.
"""
from collections import namedtuple

Preset = namedtuple("Preset", "slug name base_url is_free")

PRESET_LIST = [
    Preset("groq", "Groq", "https://api.groq.com/openai/v1", True),
    Preset("openrouter", "OpenRouter", "https://openrouter.ai/api/v1", True),
    Preset("gemini", "Google Gemini", "https://generativelanguage.googleapis.com/v1beta/openai", True),
    Preset("cerebras", "Cerebras", "https://api.cerebras.ai/v1", True),
    Preset("nvidia", "NVIDIA NIM", "https://integrate.api.nvidia.com/v1", True),
    Preset("huggingface", "Hugging Face", "https://router.huggingface.co/v1", True),
    Preset("mistral", "Mistral", "https://api.mistral.ai/v1", False),
    Preset("together", "Together AI", "https://api.together.xyz/v1", False),
    Preset("openai", "OpenAI", "https://api.openai.com/v1", False),
    Preset("xai", "xAI", "https://api.x.ai/v1", False),
    Preset("fireworks", "Fireworks AI", "https://api.fireworks.ai/inference/v1", False),
]
PRESETS = {p.slug: p for p in PRESET_LIST}

# (préfixe, slug) — du plus spécifique au plus général
PREFIXES = [
    ("sk-or-", "openrouter"), ("gsk_", "groq"), ("AIza", "gemini"), ("csk-", "cerebras"),
    ("nvapi-", "nvidia"), ("hf_", "huggingface"), ("xai-", "xai"), ("fw_", "fireworks"),
    ("sk-proj-", "openai"), ("sk-svcacct-", "openai"),
]
UNSUPPORTED = {"sk-ant-": "Anthropic"}   # pas d'API compatible OpenAI pour l'instant


def detect(key: str):
    """Retourne ('ok', Preset) | ('unsupported', nom) | ('unknown', None)."""
    for prefix, name in UNSUPPORTED.items():
        if key.startswith(prefix):
            return "unsupported", name
    for prefix, slug in PREFIXES:
        if key.startswith(prefix):
            return "ok", PRESETS[slug]
    return "unknown", None
