"""Additive External AI Agent Integration package for AgentGuard (Step 11)."""

from external_integration.adapters import (
    ExternalToolAdapterRegistry,
    RegisteredToolAdapter,
    build_default_external_adapter_registry,
)
from external_integration.models import (
    ExternalAgentRecord,
    ExternalAgentView,
    ExternalConnectionStatus,
    ExternalOrganization,
)
from external_integration.registry import ExternalIdentityRegistry
from external_integration.service import (
    ExternalAuthError,
    ExternalAuthorizationResult,
    ExternalIntegrationService,
    ExternalLifecycleError,
    ExternalToolValidationError,
)

__all__ = [
    "ExternalAgentRecord",
    "ExternalAgentView",
    "ExternalAuthError",
    "ExternalAuthorizationResult",
    "ExternalConnectionStatus",
    "ExternalIdentityRegistry",
    "ExternalIntegrationService",
    "ExternalLifecycleError",
    "ExternalOrganization",
    "ExternalToolAdapterRegistry",
    "ExternalToolValidationError",
    "RegisteredToolAdapter",
    "build_default_external_adapter_registry",
]
