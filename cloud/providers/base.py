"""Provider adapter contract for real infrastructure integrations.

A provider implementation must never report a resource as running until the
upstream provider confirms it. Implementations should be idempotent and should
store credentials in a secret manager, not in CloudResource.config_json.
"""
from abc import ABC, abstractmethod


class InfrastructureProvider(ABC):
    provider_key = "abstract"
    display_name = "Abstract provider"

    @abstractmethod
    def create_resource(self, *, resource_type: str, name: str, region: str, config: dict, idempotency_key: str) -> dict:
        """Create resource and return {provider_resource_id, status, metadata}."""
        raise NotImplementedError

    @abstractmethod
    def get_resource(self, provider_resource_id: str) -> dict:
        """Return confirmed upstream state and usage metadata."""
        raise NotImplementedError

    @abstractmethod
    def delete_resource(self, provider_resource_id: str) -> None:
        """Delete upstream resource; operation must be safe to retry."""
        raise NotImplementedError

    @abstractmethod
    def health_check(self) -> dict:
        """Return provider connectivity and capability information."""
        raise NotImplementedError
