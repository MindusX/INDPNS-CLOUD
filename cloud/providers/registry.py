"""Explicit provider registry. No provider is enabled by default."""

_PROVIDERS = {}


def register_provider(provider):
    key = getattr(provider, "provider_key", None)
    if not key or key == "abstract":
        raise ValueError("A concrete provider_key is required")
    if key in _PROVIDERS:
        raise ValueError(f"Provider already registered: {key}")
    _PROVIDERS[key] = provider
    return provider


def get_provider(key):
    return _PROVIDERS.get(key)


def list_providers():
    return [{"key": key, "name": getattr(provider, "display_name", key)}
            for key, provider in sorted(_PROVIDERS.items())]
