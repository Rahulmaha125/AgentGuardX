import pytest
from datetime import datetime, timezone, timedelta

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus


def make_agent(**overrides):
    """Helper to build a minimal valid AgentDefinition with optional overrides."""
    base = {
        "agent_id": "agent-1",
        "name": "Test Agent",
        "role": "testing",
        "description": "A test agent",
        "capabilities": ["cap1", "cap2", "cap1"],  # duplicate to test deduplication
        "allowed_tools": ["toolA", "toolB", "toolA"],
        # registered_at left to default (UTC now)
    }
    base.update(overrides)
    return AgentDefinition(**base)


def test_non_empty_string_validation():
    # Empty identifier should raise validation error
    with pytest.raises(ValueError, match="must be a non‑empty string"):
        make_agent(agent_id="   ")
    # Empty name
    with pytest.raises(ValueError, match="must be a non‑empty string"):
        make_agent(name="")
    # Empty role
    with pytest.raises(ValueError, match="must be a non‑empty string"):
        make_agent(role="   ")


def test_timestamp_handling():
    # Naive datetime should be rejected
    naive = datetime(2023, 1, 1, 12, 0, 0)
    with pytest.raises(ValueError, match="registered_at must be timezone‑aware"):
        AgentDefinition(
            agent_id="a",
            name="B",
            role="C",
            description="D",
            capabilities=[],
            allowed_tools=[],
            registered_at=naive,
        )
    # Timezone‑aware datetime should be normalized to UTC
    aware = datetime(2023, 1, 1, 12, 0, 0, tzinfo=timezone(timedelta(hours=5)))
    agent = AgentDefinition(
        agent_id="a",
        name="B",
        role="C",
        description="D",
        capabilities=[],
        allowed_tools=[],
        registered_at=aware,
    )
    assert agent.registered_at.tzinfo == timezone.utc
    # original offset 5h becomes UTC 07:00
    assert agent.registered_at == datetime(2023, 1, 1, 7, 0, 0, tzinfo=timezone.utc)


def test_duplicate_deduplication():
    agent = make_agent()
    # Duplicates should be removed while preserving order
    assert agent.capabilities == ["cap1", "cap2"]
    assert agent.allowed_tools == ["toolA", "toolB"]




def test_update_status_using_enum_and_string():
    registry = AgentRegistry()
    registry.register(make_agent(agent_id="agent-2"))
    # Using enum value (ACTIVE) – should be a no‑op but still succeed
    registry.update_status("agent-2", AgentStatus.ACTIVE)
    assert registry.get("agent-2").status == AgentStatus.ACTIVE
    # Using valid string "inactive"
    registry.update_status("agent-2", "inactive")
    assert registry.get("agent-2").status == AgentStatus.INACTIVE


def test_update_status_invalid_string_raises_and_preserves():
    registry = AgentRegistry()
    registry.register(make_agent(agent_id="agent-3"))
    original = registry.get("agent-3")
    with pytest.raises(ValueError, match="Invalid status 'bogus'"):
        registry.update_status("agent-3", "bogus")
    # Record should remain unchanged
    after = registry.get("agent-3")
    assert after == original


def test_update_status_invalid_type_raises():
    registry = AgentRegistry()
    registry.register(make_agent(agent_id="agent-4"))
    with pytest.raises(ValueError, match="Invalid status type"):
        registry.update_status("agent-4", 123)


def test_update_status_unknown_id_raises_keyerror():
    registry = AgentRegistry()
    with pytest.raises(KeyError, match="not found"):
        registry.update_status("nonexistent", AgentStatus.ACTIVE)
