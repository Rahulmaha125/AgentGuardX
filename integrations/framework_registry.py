"""Framework Integration Registry for AgentGuard Phase 2.

Central registry that tracks all framework adapters and their compatibility
status. Thread-safe. Provides lookup by framework name and status reporting.

Each entry records:
- framework name (e.g. "langgraph", "langchain", "crewai", "autogen", "openai_agents", "rest", "custom_python")
- detected version (or "not installed")
- compatibility status ("supported" or "PARTIAL")
- supported capabilities list
- integration status ("implemented" or "not_implemented")
- adapter instance (lazy-initialized)

Adapters are registered via register() and looked up via get_adapter() or
get_adapter_by_framework(). The build_default_framework_registry() factory
instantiates all known adapters, using import guards so missing frameworks
do not break the registry.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional

from integrations.custom_python.guard import CustomPythonGuard
from integrations.langgraph.adapter import LangGraphAgentGuard


@dataclass(frozen=True)
class FrameworkEntry:
    """Immutable registration record for a single framework adapter."""

    framework_name: str
    version: str
    compatibility_status: str  # "supported" | "PARTIAL"
    supported_capabilities: tuple[str, ...]
    integration_status: str  # "implemented" | "not_implemented"
    adapter_factory: Optional[Callable[..., Any]] = None
    bypass_notice: Optional[str] = None

    @property
    def is_available(self) -> bool:
        """True when compatibility is not blocked by missing dependencies."""
        return self.integration_status == "implemented"

    @property
    def is_partial(self) -> bool:
        return self.compatibility_status == "PARTIAL"


class FrameworkRegistryError(Exception):
    """Raised by FrameworkRegistry for invalid operations."""


class FrameworkRegistry:
    """Thread-safe registry of framework adapters."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: Dict[str, FrameworkEntry] = {}
        self._adapters: Dict[str, Any] = {}

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(self, entry: FrameworkEntry) -> None:
        """Register a framework adapter entry."""
        if not isinstance(entry, FrameworkEntry):
            raise FrameworkRegistryError("Expected FrameworkEntry instance")
        name = entry.framework_name.strip().lower()
        if not name:
            raise FrameworkRegistryError("framework_name must be non-empty")
        with self._lock:
            if name in self._entries:
                raise FrameworkRegistryError(
                    f"Framework '{name}' is already registered"
                )
            self._entries[name] = entry

    def get_entry(self, framework_name: str) -> Optional[FrameworkEntry]:
        """Return the FrameworkEntry for a framework, or None if not registered."""
        if not isinstance(framework_name, str):
            return None
        with self._lock:
            return self._entries.get(framework_name.strip().lower())

    def list_frameworks(self) -> list[str]:
        """Return all registered framework names, sorted."""
        with self._lock:
            return sorted(self._entries.keys())

    def list_available_frameworks(self) -> list[str]:
        """Return framework names whose adapters are implemented/available."""
        with self._lock:
            return sorted(
                name
                for name, entry in self._entries.items()
                if entry.integration_status == "implemented"
            )

    # ------------------------------------------------------------------
    # Adapter lookup & instantiation
    # ------------------------------------------------------------------

    def get_adapter(self, framework_name: str) -> Any:
        """Return (and lazily instantiate) the adapter for a framework.

        Raises FrameworkRegistryError if the framework is not registered or
        its adapter is not implemented.
        """
        entry = self.get_entry(framework_name)
        if entry is None:
            raise FrameworkRegistryError(
                f"Framework '{framework_name}' is not registered"
            )
        if entry.integration_status != "implemented":
            raise FrameworkRegistryError(
                f"Framework '{framework_name}' adapter is not implemented "
                f"(status={entry.integration_status})"
            )
        name = entry.framework_name.strip().lower()
        with self._lock:
            if name not in self._adapters and entry.adapter_factory is not None:
                self._adapters[name] = entry.adapter_factory()
            return self._adapters.get(name)

    def is_available(self, framework_name: str) -> bool:
        """True if the framework adapter is registered and available."""
        entry = self.get_entry(framework_name)
        return entry is not None and entry.is_available

    def is_partial(self, framework_name: str) -> bool:
        """True if the framework adapter exists but is PARTIAL (dependency missing)."""
        entry = self.get_entry(framework_name)
        return entry is not None and entry.is_partial

    # ------------------------------------------------------------------
    # Status reporting
    # ------------------------------------------------------------------

    def status_report(self) -> Dict[str, Dict[str, Any]]:
        """Return a full status report for all registered frameworks."""
        with self._lock:
            return {
                name: {
                    "version": entry.version,
                    "compatibility_status": entry.compatibility_status,
                    "supported_capabilities": list(entry.supported_capabilities),
                    "integration_status": entry.integration_status,
                    "is_available": entry.is_available,
                    "is_partial": entry.is_partial,
                }
                for name, entry in self._entries.items()
            }

    def bypass_notices(self) -> Dict[str, str]:
        """Return bypass-notice documentation for all frameworks."""
        with self._lock:
            return {
                name: entry.bypass_notice
                for name, entry in self._entries.items()
                if entry.bypass_notice is not None
            }


# ---------------------------------------------------------------------------
# Default registry factory
# ---------------------------------------------------------------------------

def _build_langgraph_factory() -> Callable[..., LangGraphAgentGuard]:
    from security.runtime import RuntimeEnforcer
    from security.authorization_service import AuthorizationService
    from security.contracts import SecurityPrincipal
    from security.engine import SecurityPolicyEngine
    from security.identity import IdentityVerifier, PermissionRegistry
    from security.policy import PolicyRegistry
    from security.trust import TrustManager

    def factory(**kwargs: Any) -> LangGraphAgentGuard:
        return LangGraphAgentGuard(**kwargs)

    return factory


def _build_custom_python_factory() -> Callable[..., CustomPythonGuard]:
    def factory(**kwargs: Any) -> CustomPythonGuard:
        return CustomPythonGuard(**kwargs)

    return factory


def build_default_framework_registry() -> FrameworkRegistry:
    """Build the default registry with all known Phase 2 framework adapters.

    Missing-framework adapters are registered as PARTIAL with import guards;
    they can be instantiated but will raise at use time if the underlying
    package is not installed.
    """
    registry = FrameworkRegistry()

    # --- Fully implemented adapters (dependencies installed) ---
    registry.register(
        FrameworkEntry(
            framework_name="langgraph",
            version="installed",
            compatibility_status="supported",
            supported_capabilities=(
                "protected_tool_wrappers",
                "pre_execution_authorization",
                "correlation_id_propagation",
                "audit_events",
                "enforce_and_execute",
                "is_authorized",
                "authorize_request",
            ),
            integration_status="implemented",
            adapter_factory=_build_langgraph_factory(),
            bypass_notice=(
                "Bypass paths: direct LangGraph node/tool calls not wrapped "
                "with protect_tool(), direct external API calls from agent "
                "code. Only calls routed through LangGraphAgentGuard are "
                "protected."
            ),
        )
    )

    registry.register(
        FrameworkEntry(
            framework_name="custom_python",
            version="n/a",
            compatibility_status="supported",
            supported_capabilities=(
                "guard_decorator",
                "pre_execution_authorization",
                "correlation_id_propagation",
                "audit_events",
            ),
            integration_status="implemented",
            adapter_factory=_build_custom_python_factory(),
            bypass_notice=(
                "Bypass paths: direct function calls not wrapped with the "
                "custom_python guard, direct external API calls from agent "
                "code. Only guarded calls are protected."
            ),
        )
    )

    # --- PARTIAL adapters (dependencies NOT installed) ---
    from integrations.langchain.adapter import (
        FRAMEWORK_NAME as LC_NAME,
        FRAMEWORK_VERSION as LC_VERSION,
        COMPATIBILITY_STATUS as LC_STATUS,
        SUPPORTED_CAPABILITIES as LC_CAPS,
        INTEGRATION_STATUS as LC_INT_STATUS,
    )
    registry.register(
        FrameworkEntry(
            framework_name=LC_NAME,
            version=LC_VERSION,
            compatibility_status=LC_STATUS,
            supported_capabilities=tuple(LC_CAPS),
            integration_status=LC_INT_STATUS,
        )
    )

    from integrations.crewai.adapter import (
        FRAMEWORK_NAME as CR_NAME,
        FRAMEWORK_VERSION as CR_VERSION,
        COMPATIBILITY_STATUS as CR_STATUS,
        SUPPORTED_CAPABILITIES as CR_CAPS,
        INTEGRATION_STATUS as CR_INT_STATUS,
    )
    registry.register(
        FrameworkEntry(
            framework_name=CR_NAME,
            version=CR_VERSION,
            compatibility_status=CR_STATUS,
            supported_capabilities=tuple(CR_CAPS),
            integration_status=CR_INT_STATUS,
        )
    )

    from integrations.autogen.adapter import (
        FRAMEWORK_NAME as AG_NAME,
        FRAMEWORK_VERSION as AG_VERSION,
        COMPATIBILITY_STATUS as AG_STATUS,
        SUPPORTED_CAPABILITIES as AG_CAPS,
        INTEGRATION_STATUS as AG_INT_STATUS,
    )
    registry.register(
        FrameworkEntry(
            framework_name=AG_NAME,
            version=AG_VERSION,
            compatibility_status=AG_STATUS,
            supported_capabilities=tuple(AG_CAPS),
            integration_status=AG_INT_STATUS,
        )
    )

    from integrations.openai_agents.adapter import (
        FRAMEWORK_NAME as OA_NAME,
        FRAMEWORK_VERSION as OA_VERSION,
        COMPATIBILITY_STATUS as OA_STATUS,
        SUPPORTED_CAPABILITIES as OA_CAPS,
        INTEGRATION_STATUS as OA_INT_STATUS,
    )
    registry.register(
        FrameworkEntry(
            framework_name=OA_NAME,
            version=OA_VERSION,
            compatibility_status=OA_STATUS,
            supported_capabilities=tuple(OA_CAPS),
            integration_status=OA_INT_STATUS,
        )
    )

    # --- REST integration ---
    from integrations.rest.client import RestAgentClient, RestAuthMiddleware

    registry.register(
        FrameworkEntry(
            framework_name="rest",
            version="n/a",
            compatibility_status="supported",
            supported_capabilities=(
                "client_side_signing",
                "server_side_verification",
                "hmac_sha256_authentication",
                "nonce_replay_protection",
            ),
            integration_status="implemented",
        )
    )

    return registry


__all__ = [
    "FrameworkEntry",
    "FrameworkRegistry",
    "FrameworkRegistryError",
    "build_default_framework_registry",
]
