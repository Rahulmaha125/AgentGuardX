"""Agent Registry foundation for AgentGuard.

This module defines a minimal in‑memory registry for agents. It provides:
* A ``AgentDefinition`` Pydantic model describing the metadata of an agent.
* An ``AgentRegistry`` class offering registration, lookup, listing and status
  updates.

No persistence, authorization or policy enforcement is performed here –
those concerns will be addressed by separate components later.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Tuple

from pydantic import BaseModel, Field, field_validator

# ---------------------------------------------------------------------------
# Pydantic model for an agent description
# ---------------------------------------------------------------------------

class AgentStatus(str, Enum):
    """Lifecycle status of an agent.

    REGISTERED   - Identity created but not yet activated.
    ACTIVE       - Identity is active and may perform protected operations.
    SUSPENDED    - Identity temporarily disabled; no protected operations allowed.
    REVOKED      - Identity permanently disabled; cannot be re-activated.
    """

    REGISTERED = "registered"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"
    INACTIVE = "inactive"

    @property
    def is_active(self) -> bool:
        """True only when status is ACTIVE."""
        return self == AgentStatus.ACTIVE

    @property
    def is_revoked(self) -> bool:
        """True when status is REVOKED."""
        return self == AgentStatus.REVOKED

    @property
    def is_suspended(self) -> bool:
        """True when status is SUSPENDED."""
        return self == AgentStatus.SUSPENDED


class AgentDefinition(BaseModel):
    """Definition of an AgentGuard agent.

    Fields correspond to the minimal metadata required for registration and
    later discovery. Validation rules enforce non-empty identifiers and ensure
    timestamps are timezone-aware UTC values.
    """

    agent_id: str = Field(..., description="Unique, non-empty identifier for the agent")
    name: str = Field(..., description="Human‑readable name of the agent")
    role: str = Field(..., description="Description of the agent's responsibility")
    description: str | None = Field(
        None, description="Short explanatory text about the agent"
    )
    capabilities: List[str] = Field(
        default_factory=list,
        description="List of capabilities assigned to the agent",
    )
    allowed_tools: List[str] = Field(
        default_factory=list,
        description="List of tool names the agent may use",
    )
    status: AgentStatus = Field(
        default=AgentStatus.ACTIVE,
        description="Current lifecycle status of the agent",
    )
    registered_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the agent was registered",
    )

    # -------------------------------------------------------------------
    # Validators
    # -------------------------------------------------------------------
    @field_validator("agent_id", "name", "role")
    @classmethod
    def _non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non‑empty string")
        return v.strip()

    @field_validator("registered_at")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        # Reject naive datetimes – they must carry timezone info.
        if v.tzinfo is None:
            raise ValueError("registered_at must be timezone‑aware")
        # Normalise to UTC.
        return v.astimezone(timezone.utc)

    @field_validator("capabilities", "allowed_tools")
    @classmethod
    def _unique_items(cls, v: List[str]) -> List[str]:
        # Preserve order while removing duplicates.
        seen = set()
        uniq: List[str] = []
        for item in v:
            if item not in seen:
                seen.add(item)
                uniq.append(item)
        return uniq


# ---------------------------------------------------------------------------
# In‑memory registry implementation
# ---------------------------------------------------------------------------

class AgentRegistry:
    """Simple in‑memory registry for ``AgentDefinition`` objects.

    The registry stores agents by their ``agent_id``. All operations raise
    explicit ``KeyError`` or ``ValueError`` exceptions when preconditions are
    violated, providing clear error messages for callers and for the test
    suite.
    """

    def __init__(self) -> None:
        # Using a plain dict keeps the implementation lightweight and easily
        # testable. Keys are the ``agent_id`` strings, values are ``AgentDefinition``.
        self._agents: Dict[str, AgentDefinition] = {}

    # -------------------------------------------------------------------
    # Core operations
    # -------------------------------------------------------------------
    def register(self, agent: AgentDefinition) -> None:
        """Register a new agent.

        Raises
        ------
        ValueError
            If an agent with the same ``agent_id`` is already present.
        """
        if agent.agent_id in self._agents:
            raise ValueError(f"Agent with id '{agent.agent_id}' already registered")
        self._agents[agent.agent_id] = agent.model_copy(deep=True)

    def get(self, agent_id: str) -> AgentDefinition:
        """Retrieve an agent by its identifier.

        Raises
        ------
        KeyError
            If the ``agent_id`` is not present in the registry.
        """
        try:
            # Return a deep copy to protect internal state from external mutation.
            return self._agents[agent_id].model_copy(deep=True)
        except KeyError as exc:
            raise KeyError(f"Agent with id '{agent_id}' not found") from exc

    def list_agents(self) -> List[AgentDefinition]:
        """Return a list of all registered agents (in insertion order)."""
        # Return deep copies to prevent external mutation of stored agents.
        return [agent.model_copy(deep=True) for agent in self._agents.values()]

    def update_status(self, agent_id: str, status: AgentStatus) -> None:
        """Change the lifecycle status of a registered agent.

        Raises
        ------
        KeyError
            If the ``agent_id`` does not exist.
        """
        # Validate and normalise the supplied status.
        if isinstance(status, str):
            try:
                status_enum = AgentStatus(status)
            except ValueError as exc:
                raise ValueError(f"Invalid status '{status}'") from exc
        elif isinstance(status, AgentStatus):
            status_enum = status
        else:
            raise ValueError(f"Invalid status type: {type(status).__name__}")

        # Retrieve a deep copy (get already returns a deep copy, raising KeyError if missing)
        agent = self.get(agent_id)
        # ``copy(update=…)`` creates a new instance with the updated field –
        # this keeps the model immutable from the caller's perspective.
        updated = agent.model_copy(update={"status": status_enum})
        self._agents[agent_id] = updated

    def exists(self, agent_id: str) -> bool:
        """Return ``True`` if an agent with ``agent_id`` is registered."""
        return agent_id in self._agents

    def is_active(self, agent_id: str) -> bool:
        """Return ``True`` if the agent exists and has ACTIVE status."""
        if not self.exists(agent_id):
            return False
        return self._agents[agent_id].status.is_active

    def get_allowed_tools(self, agent_id: str) -> Tuple[str, ...]:
        """Return the agent's registered allowed_tools as an immutable tuple.

        Raises KeyError if the agent is not found.
        """
        agent = self._agents[agent_id]
        return tuple(agent.allowed_tools)
