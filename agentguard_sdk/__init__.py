"""AgentGuard Python SDK - Universal AI Agent Security Platform.

Framework-independent security SDK that connects customer AI Agents
(LangGraph, LangChain, CrewAI, AutoGen, OpenAI Agents SDK, custom Python,
REST) to the AgentGuard Phase 1 Security Core.

No AI framework dependencies. No implicit ALLOW. Fail-closed.
"""

from .authorization import SDKAuthorization
from .client import AgentGuardClient
from .config import AgentGuardConfig
from .credentials import CredentialManager
from .execution import SDKExecutor
from .exceptions import (
    AgentGuardAuthenticationError,
    AgentGuardApprovalRequiredError,
    AgentGuardAuthorizationError,
    AgentGuardBlockedError,
    AgentGuardConfigurationError,
    AgentGuardConnectionError,
    AgentGuardError,
    AgentGuardIntegrationError,
    AgentGuardInvalidRequestError,
    AgentGuardTimeoutError,
)
from .models import (
    AgentGuardDecision,
    AgentGuardPrincipal,
    AgentGuardRequest,
)
from .transport import SDKTransport

__all__ = [
    "AgentGuardClient",
    "AgentGuardConfig",
    "AgentGuardDecision",
    "AgentGuardPrincipal",
    "AgentGuardRequest",
    "SDKAuthorization",
    "SDKExecutor",
    "SDKTransport",
    "CredentialManager",
    "AgentGuardError",
    "AgentGuardConfigurationError",
    "AgentGuardAuthenticationError",
    "AgentGuardAuthorizationError",
    "AgentGuardBlockedError",
    "AgentGuardApprovalRequiredError",
    "AgentGuardConnectionError",
    "AgentGuardTimeoutError",
    "AgentGuardIntegrationError",
    "AgentGuardInvalidRequestError",
]

__version__ = "2.0.0"
