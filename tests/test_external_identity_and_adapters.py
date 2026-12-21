"""Unit & security boundary tests for ExternalIdentityRegistry and ExternalToolAdapterRegistry (Step 11)."""

from __future__ import annotations

import pytest
from pydantic import BaseModel, Field

from external_integration.adapters import (
    ExternalToolAdapterRegistry,
    RegisteredToolAdapter,
    build_default_external_adapter_registry,
)
from external_integration.models import ExternalConnectionStatus
from external_integration.registry import ExternalIdentityRegistry
from security.enums import PermissionScope
from security.identity import Permission


def test_external_agent_lifecycle_distinguishes_registered_active_and_revoked():
    reg = ExternalIdentityRegistry()
    reg.register_organization("org-alpha", "Alpha Corp")

    rec = reg.register_agent(
        organization_id="org-alpha",
        agent_id="alpha-bot",
        name="Alpha Bot",
        allowed_tools=("sandbox_account_lookup",),
        permissions=(
            Permission(
                permission_id="p-alpha-1",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="sandbox_account_lookup",
            ),
        ),
        credential="alpha-secret-token-123",
    )

    # Registration alone does NOT mark agent connected/active
    assert rec.connection_status == ExternalConnectionStatus.REGISTERED
    assert rec.credential_hash != "alpha-secret-token-123"
    assert reg.list_connected_organizations() == []
    view_reg = rec.to_public_view()
    assert view_reg.connected is False
    assert view_reg.authenticated is False
    assert "credential_hash" not in view_reg.model_dump()

    # Invalid credential fails authentication
    with pytest.raises(PermissionError):
        reg.connect_agent("org-alpha", "alpha-bot", "wrong-token")
    assert reg.get_agent("org-alpha", "alpha-bot").connection_status == ExternalConnectionStatus.REGISTERED

    # Valid credential transitions to ACTIVE (connected)
    connected = reg.connect_agent("org-alpha", "alpha-bot", "alpha-secret-token-123")
    assert connected.connection_status == ExternalConnectionStatus.ACTIVE
    assert connected.last_authenticated_at is not None
    assert [o.organization_id for o in reg.list_connected_organizations()] == ["org-alpha"]

    # Revocation disconnects cleanly and prevents reconnection
    revoked = reg.revoke_agent("org-alpha", "alpha-bot")
    assert revoked.connection_status == ExternalConnectionStatus.REVOKED
    assert reg.list_connected_organizations() == []
    with pytest.raises(PermissionError):
        reg.connect_agent("org-alpha", "alpha-bot", "alpha-secret-token-123")


def test_external_registry_enforces_organization_isolation():
    reg = ExternalIdentityRegistry()
    reg.register_organization("org-a", "Org A")
    reg.register_organization("org-b", "Org B")

    reg.register_agent(
        organization_id="org-a",
        agent_id="shared-name",
        name="Org A Agent",
        credential="token-org-a-1234",
    )
    reg.register_agent(
        organization_id="org-b",
        agent_id="shared-name",
        name="Org B Agent",
        credential="token-org-b-5678",
    )

    # Same agent_id in different organizations must not authenticate across org boundaries
    assert reg.verify_credential("org-a", "shared-name", "token-org-a-1234") is True
    assert reg.verify_credential("org-a", "shared-name", "token-org-b-5678") is False
    assert reg.verify_credential("org-b", "shared-name", "token-org-a-1234") is False

    # Deactivating Org A stops Org A agent connections while Org B remains active
    reg.deactivate_organization("org-a")
    with pytest.raises(PermissionError):
        reg.connect_agent("org-a", "shared-name", "token-org-a-1234")
    b_conn = reg.connect_agent("org-b", "shared-name", "token-org-b-5678")
    assert b_conn.connection_status == ExternalConnectionStatus.ACTIVE


def test_adapter_registry_rejects_unknown_tools_and_invalid_parameters():
    adapters = build_default_external_adapter_registry()
    assert "sandbox_account_lookup" in adapters.list_tool_names()

    with pytest.raises(KeyError):
        adapters.validate_parameters("arbitrary_eval", {"code": "print(1)"})

    with pytest.raises(ValueError):
        adapters.validate_parameters("sandbox_compliance_check", {"entity_name": "Test", "amount": -10.0})

    with pytest.raises(ValueError):
        adapters.validate_parameters(
            "sandbox_account_lookup",
            {"account_id": "EXT-ACC-100", "unexpected_code": "__import__('os')"},
        )


def test_custom_registered_adapter_executes_with_validated_params():
    class EchoParams(BaseModel):
        model_config = {"extra": "forbid"}
        message: str = Field(..., min_length=1)

    adapters = ExternalToolAdapterRegistry()
    adapters.register(
        RegisteredToolAdapter(
            tool_name="custom_echo",
            description="Safe test adapter",
            param_model=EchoParams,
            handler=lambda p: {"echo": p.message},
        )
    )
    validated = adapters.validate_parameters("custom_echo", {"message": "hello"})
    assert adapters.get("custom_echo").handler(validated) == {"echo": "hello"}
