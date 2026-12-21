"""Framework-neutral identity provider protocol for AgentGuard Phase 1.

This module defines the :class:`AgentIdentityProvider` protocol that the
Security Core depends on instead of any framework-specific registry
(e.g., LangGraph AgentState or agents.registry.AgentRegistry).

Any object that structurally implements the required methods can serve as an
identity provider. The existing ``agents.registry.AgentRegistry`` already
provides ``exists()`` and ``get()`` with matching semantics, so it satisfies
this protocol without modification.
"""

from __future__ import annotations

from typing import Optional, Protocol, Tuple, List

from agents.registry import AgentDefinition, AgentStatus


class AgentIdentityProvider(Protocol):
    """Framework-neutral protocol for agent identity lookup.

    The Security Core depends on this protocol, not on a concrete registry
    class. This keeps the core independent of LangGraph, LangChain, CrewAI,
    AutoGen, or any other AI framework.

    Required methods:
    - exists(agent_id) -> bool
    - get(agent_id) -> AgentDefinition
    - is_active(agent_id) -> bool
    - get_allowed_tools(agent_id) -> Tuple[str, ...]
    """

    def exists(self, agent_id: str) -> bool:
        """Return True if an agent with the given ID is registered."""
        ...

    def get(self, agent_id: str) -> AgentDefinition:
        """Return the agent definition for the given ID.

        Raises KeyError if the agent is not found.
        """
        ...

    def is_active(self, agent_id: str) -> bool:
        """Return True if the agent exists and has ACTIVE status."""
        ...

    def get_allowed_tools(self, agent_id: str) -> Tuple[str, ...]:
        """Return the agent's registered allowed_tools as an immutable tuple."""
        ...


# ---------------------------------------------------------------------------
# Runtime checkable helper for isinstance/issubclass
# ---------------------------------------------------------------------------


def is_identity_provider(obj: object) -> bool:
    """Return True if obj structurally satisfies AgentIdentityProvider."""
    return (
        hasattr(obj, "exists")
        and hasattr(obj, "get")
        and hasattr(obj, "is_active")
        and hasattr(obj, "get_allowed_tools")
    )


# ---------------------------------------------------------------------------
# Default implementation adapter for AgentRegistry
# ---------------------------------------------------------------------------


class AgentRegistryIdentityAdapter:
    """Thin adapter wrapping ``agents.registry.AgentRegistry`` to satisfy
    :class:`AgentIdentityProvider`.

    This adapter exists for explicitness and documentation. Because
    ``AgentRegistry`` already has ``exists()`` and ``get()`` methods with
    compatible signatures, it structurally satisfies the protocol without
    this adapter. The adapter is provided for clarity and future extension
    points.
    """

    def __init__(self, agent_registry: "AgentRegistry") -> None:
        self._registry = agent_registry

    def exists(self, agent_id: str) -> bool:
        return self._registry.exists(agent_id)

    def get(self, agent_id: str) -> AgentDefinition:
        return self._registry.get(agent_id)

    def is_active(self, agent_id: str) -> bool:
        if not self._registry.exists(agent_id):
            return False
        agent = self._registry.get(agent_id)
        return agent.status == AgentStatus.ACTIVE

    def get_allowed_tools(self, agent_id: str) -> Tuple[str, ...]:
        agent = self._registry.get(agent_id)
        return tuple(agent.allowed_tools)
