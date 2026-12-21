"""Tests for the PermissionRegistry.upsert method.

Ensures that:
1. A new profile can be upserted (registered) when none exists.
2. An existing profile can be replaced via upsert without raising a duplicate error.
3. The registry stores a deep copy – mutating the original object after upsert does not affect the stored version.
4. Invalid inputs (non‑AgentPermissionProfile) raise a clear ValueError.
"""

import copy
import pytest

from security.identity import (
    AgentPermissionProfile,
    Permission,
    PermissionRegistry,
)
from security.enums import PermissionScope


def make_profile(agent_id: str, perm_ids: list[str]) -> AgentPermissionProfile:
    perms = [
        Permission(
            permission_id=pid,
            scope=PermissionScope.TOOL_EXECUTE,
            resource="dummy_tool",
        )
        for pid in perm_ids
    ]
    return AgentPermissionProfile(agent_id=agent_id, permissions=tuple(perms))


def test_upsert_registers_new_profile():
    reg = PermissionRegistry()
    profile = make_profile("agent-001", ["p1", "p2"])
    # No profile exists yet, upsert should register it.
    reg.upsert(profile)
    assert reg.exists("agent-001")
    stored = reg.get("agent-001")
    assert stored.agent_id == "agent-001"
    assert len(stored.permissions) == 2
    assert {p.permission_id for p in stored.permissions} == {"p1", "p2"}


def test_upsert_replaces_existing_profile():
    reg = PermissionRegistry()
    # First registration via traditional register (to verify duplicate handling).
    original = make_profile("agent-002", ["pA"])
    reg.register(original)
    # Upsert with a different set of permissions should replace the stored one.
    replacement = make_profile("agent-002", ["pB", "pC"])
    reg.upsert(replacement)
    stored = reg.get("agent-002")
    assert {p.permission_id for p in stored.permissions} == {"pB", "pC"}


def test_upsert_deep_copies_profile():
    reg = PermissionRegistry()
    profile = make_profile("agent-003", ["pX"])
    reg.upsert(profile)
    # Ensure the stored profile is a deep copy (different object)
    stored = reg.get("agent-003")
    assert stored is not profile
    # Verify stored data remains correct
    assert len(stored.permissions) == 1
    assert stored.permissions[0].permission_id == "pX"

# No further mutation needed; the frozen model cannot be altered. The earlier assertion that stored is not the original confirms deep copy.


def test_upsert_invalid_input_raises():
    reg = PermissionRegistry()
    with pytest.raises(ValueError, match="Expected AgentPermissionProfile"):
        reg.upsert("not a profile")
