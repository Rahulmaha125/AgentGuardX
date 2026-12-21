import pytest

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus


def make_base_agent():
    return AgentDefinition(
        agent_id="agent-1",
        name="Test Agent",
        role="testing",
        description="A test agent",
        capabilities=["cap1", "cap2"],
        allowed_tools=["toolA", "toolB"],
    )


def test_original_object_mutation_not_reflected():
    registry = AgentRegistry()
    original = make_base_agent()
    registry.register(original)
    # Mutate the original after registration
    original.capabilities.append("cap3")
    original.allowed_tools.append("toolC")
    # Registry should still have the original values (deep copy)
    stored = registry.get("agent-1")
    assert stored.capabilities == ["cap1", "cap2"]
    assert stored.allowed_tools == ["toolA", "toolB"]


def test_get_return_mutation_not_affect_registry():
    registry = AgentRegistry()
    registry.register(make_base_agent())
    fetched = registry.get("agent-1")
    # Mutate the fetched copy
    fetched.capabilities.append("capX")
    fetched.allowed_tools.append("toolY")
    # Subsequent fetch should give the unchanged original
    fresh = registry.get("agent-1")
    assert fresh.capabilities == ["cap1", "cap2"]
    assert fresh.allowed_tools == ["toolA", "toolB"]


def test_list_agents_mutation_not_affect_registry():
    registry = AgentRegistry()
    registry.register(make_base_agent())
    lst = registry.list_agents()
    # Mutate the first element in the list
    lst[0].capabilities.append("newcap")
    lst[0].allowed_tools.append("newtool")
    # New list should still contain original values
    fresh_list = registry.list_agents()
    assert fresh_list[0].capabilities == ["cap1", "cap2"]
    assert fresh_list[0].allowed_tools == ["toolA", "toolB"]
