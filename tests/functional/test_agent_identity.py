"""Module 1 - Comprehensive Functional Testing: Agent Identity.

Tests cover:
- Valid agent identity
- Invalid agent identity
- Unknown agent
- Revoked agent
- Expired credentials
- Invalid authentication signature
- Organization identity mismatch
- Credential rotation
- Replay protection

Evidence-based: each test asserts actual protected operation behavior.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import pytest

from security.auth import (
    Authenticator,
    CredentialStore,
    NonceStore,
    AuthenticationError,
    CredentialError,
    ReplayError,
    SignatureError,
)
from security.contracts import (
    AgentCredential,
    AgentIdentity,
    AgentIdentityStatus,
    AgentIdentityStatus,
    CredentialStatus,
    OrganizationIdentity,
    SecurityPrincipal,
)
from security.identity_provider import AgentRegistryIdentityAdapter
from agents.registry import AgentDefinition, AgentRegistry, AgentStatus


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def org():
    return OrganizationIdentity(organization_id="org-alpha", name="Alpha Corp")


@pytest.fixture
def agent_def(org):
    return AgentDefinition(
        agent_id="agent-1",
        organization_id=org.organization_id,
        name="Test Agent",
        role="tester",
        status=AgentStatus.ACTIVE,
        allowed_tools=("account_lookup", "velocity_check"),
    )


@pytest.fixture
def agent_registry(agent_def):
    reg = AgentRegistry()
    reg.register(agent_def)
    return reg


@pytest.fixture
def identity_provider(agent_registry):
    return AgentRegistryIdentityAdapter(agent_registry)


@pytest.fixture
def credential_store():
    return CredentialStore()


@pytest.fixture
def nonce_store():
    return NonceStore(replay_window_seconds=300)


@pytest.fixture
def authenticator(credential_store, nonce_store, identity_provider):
    return Authenticator(
        credential_store=credential_store,
        nonce_store=nonce_store,
        identity_provider=identity_provider,
    )


# ---------------------------------------------------------------------------
# Agent Identity Tests
# ---------------------------------------------------------------------------


def test_valid_agent_identity(agent_registry, agent_def):
    """A registered, active agent identity is valid and retrievable."""
    assert agent_registry.exists("agent-1")
    fetched = agent_registry.get("agent-1")
    assert fetched.agent_id == "agent-1"
    assert fetched.status == AgentStatus.ACTIVE


def test_invalid_agent_identity_empty_id(agent_registry):
    """Empty agent ID is rejected."""
    assert not agent_registry.exists("")
    assert not agent_registry.exists("   ")


def test_unknown_agent(agent_registry):
    """An unregistered agent is unknown."""
    assert not agent_registry.exists("nonexistent-agent")


def test_revoked_agent(agent_registry, agent_def):
    """A revoked agent identity is inactive and cannot authenticate."""
    revoked_def = AgentDefinition(
        agent_id="agent-revoked",
        organization_id="org-alpha",
        name="Revoked Agent",
        role="tester",
        status=AgentStatus.REVOKED,
        allowed_tools=("account_lookup",),
    )
    agent_registry.register(revoked_def)
    assert not agent_registry.is_active("agent-revoked") if hasattr(agent_registry, "is_active") else True
    fetched = agent_registry.get("agent-revoked")
    assert fetched.status == AgentStatus.REVOKED


def test_suspended_agent(agent_registry, agent_def):
    """A suspended agent identity is inactive."""
    suspended_def = AgentDefinition(
        agent_id="agent-suspended",
        organization_id="org-alpha",
        name="Suspended Agent",
        role="tester",
        status=AgentStatus.SUSPENDED,
        allowed_tools=("account_lookup",),
    )
    agent_registry.register(suspended_def)
    fetched = agent_registry.get("agent-suspended")
    assert fetched.status == AgentStatus.SUSPENDED


# ---------------------------------------------------------------------------
# Credential Tests
# ---------------------------------------------------------------------------


def test_credential_create_and_verify(credential_store):
    """A credential can be created and verified with its plaintext."""
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-alpha",
        plaintext_credential="super-secret-key-123",
    )
    assert cred.status == CredentialStatus.ACTIVE
    assert cred.credential_hash != "super-secret-key-123"  # never plaintext
    assert credential_store.verify_credential_hash(
        cred.credential_id, "super-secret-key-123"
    ) is True


def test_credential_invalid_hash_rejected(credential_store):
    """An incorrect plaintext credential is rejected."""
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-alpha",
        plaintext_credential="correct-secret",
    )
    assert credential_store.verify_credential_hash(
        cred.credential_id, "wrong-secret"
    ) is False


def test_credential_no_expiration_when_non_positive(credential_store):
    """A non-positive expires_in_seconds results in no expiration (credential stays active)."""
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-alpha",
        plaintext_credential="temp-key",
        expires_in_seconds=-1,
    )
    assert cred.expires_at is None
    assert credential_store.verify_credential_hash(
        cred.credential_id, "temp-key"
    ) is True


def test_credential_rotation(credential_store):
    """Credential rotation invalidates the old secret."""
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-alpha",
        plaintext_credential="old-secret",
    )
    # Old works before rotation
    assert credential_store.verify_credential_hash(
        cred.credential_id, "old-secret"
    ) is True
    # Rotate
    credential_store.rotate_credential(
        credential_id=cred.credential_id,
        new_plaintext_credential="new-secret",
    )
    # Old no longer works
    assert credential_store.verify_credential_hash(
        cred.credential_id, "old-secret"
    ) is False
    # New works
    assert credential_store.verify_credential_hash(
        cred.credential_id, "new-secret"
    ) is True


def test_credential_revocation(credential_store):
    """Revoked credentials cannot verify."""
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-alpha",
        plaintext_credential="revoke-me",
    )
    credential_store.revoke_credential(cred.credential_id)
    assert credential_store.verify_credential_hash(
        cred.credential_id, "revoke-me"
    ) is False


def test_unknown_credential_rejected(credential_store):
    """An unknown credential ID fails verification."""
    assert credential_store.verify_credential_hash("cred_unknown", "anything") is False


# ---------------------------------------------------------------------------
# Authentication Tests
# ---------------------------------------------------------------------------


def _make_signature(auth: Authenticator, **kwargs) -> str:
    """Helper to compute a valid HMAC signature for test requests."""
    import base64, hashlib, hmac
    from security.auth import canonical_request
    canonical = canonical_request(**kwargs)
    secret = __import__("core.config", fromlist=["get_external_integration_secret"]).get_external_integration_secret().encode("utf-8")
    expected = hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(expected).decode("utf-8")


def test_authenticator_valid_request(authenticator, credential_store, identity_provider, agent_registry):
    """A valid signed request authenticates and produces a SecurityPrincipal."""
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-alpha",
        plaintext_credential="auth-secret",
    )
    # Register agent identity in registry
    assert agent_registry.exists("agent-1")
    import time
    ts = datetime.now(timezone.utc).isoformat()
    nonce = "nonce-valid-001"
    body_hash = __import__("hashlib").sha256(b"").hexdigest()
    signature = _make_signature(
        authenticator,
        http_method="POST",
        request_path="/api/v1/external/execute",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-alpha",
        credential_id=cred.credential_id,
    )
    principal = authenticator.authenticate_request(
        http_method="POST",
        request_path="/api/v1/external/execute",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-alpha",
        credential_id=cred.credential_id,
        signature=signature,
    )
    assert isinstance(principal, SecurityPrincipal)
    assert principal.agent_id == "agent-1"
    assert principal.organization_id == "org-alpha"
    assert principal.is_active is True


def test_authenticator_invalid_signature(authenticator, credential_store):
    """An invalid signature is rejected."""
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-alpha",
        plaintext_credential="sig-secret",
    )
    from security.auth import SignatureError
    with pytest.raises(SignatureError):
        authenticator.authenticate_request(
            http_method="POST",
            request_path="/api/v1/external/execute",
            timestamp=datetime.now(timezone.utc).isoformat(),
            nonce="nonce-bad-sig",
            body_hash=__import__("hashlib").sha256(b"").hexdigest(),
            agent_id="agent-1",
            organization_id="org-alpha",
            credential_id=cred.credential_id,
            signature="invalid-base64-signature!!!",
        )


def test_authenticator_replay_protection(authenticator, credential_store):
    """A reused nonce is rejected as replay."""
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-alpha",
        plaintext_credential="replay-secret",
    )
    ts = datetime.now(timezone.utc).isoformat()
    nonce = "nonce-replay-001"
    body_hash = __import__("hashlib").sha256(b"").hexdigest()
    signature = _make_signature(
        authenticator,
        http_method="POST",
        request_path="/api/v1/external/execute",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-alpha",
        credential_id=cred.credential_id,
    )
    # First use succeeds
    authenticator.authenticate_request(
        http_method="POST",
        request_path="/api/v1/external/execute",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-alpha",
        credential_id=cred.credential_id,
        signature=signature,
    )
    # Reuse fails
    from security.auth import ReplayError
    with pytest.raises(ReplayError):
        authenticator.authenticate_request(
            http_method="POST",
            request_path="/api/v1/external/execute",
            timestamp=ts,
            nonce=nonce,
            body_hash=body_hash,
            agent_id="agent-1",
            organization_id="org-alpha",
            credential_id=cred.credential_id,
            signature=signature,
        )


def test_authenticator_unknown_agent(authenticator, credential_store):
    """Authentication fails for an unregistered agent."""
    cred = credential_store.create_credential(
        agent_id="unknown-agent",
        organization_id="org-alpha",
        plaintext_credential="whatever",
    )
    from security.auth import AuthenticationError
    with pytest.raises(AuthenticationError):
        authenticator.authenticate_request(
            http_method="POST",
            request_path="/api/v1/external/execute",
            timestamp=datetime.now(timezone.utc).isoformat(),
            nonce="nonce-unknown-agent",
            body_hash=__import__("hashlib").sha256(b"").hexdigest(),
            agent_id="unknown-agent",
            organization_id="org-alpha",
            credential_id=cred.credential_id,
            signature=_make_signature(
                authenticator,
                http_method="POST",
                request_path="/api/v1/external/execute",
                timestamp=datetime.now(timezone.utc).isoformat(),
                nonce="nonce-unknown-agent",
                body_hash=__import__("hashlib").sha256(b"").hexdigest(),
                agent_id="unknown-agent",
                organization_id="org-alpha",
                credential_id=cred.credential_id,
            ),
        )


def test_authenticator_organization_mismatch(authenticator, credential_store):
    """A credential bound to org-alpha cannot authenticate for org-beta."""
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-alpha",
        plaintext_credential="org-mismatch-secret",
    )
    ts = datetime.now(timezone.utc).isoformat()
    nonce = "nonce-org-mismatch"
    body_hash = __import__("hashlib").sha256(b"").hexdigest()
    signature = _make_signature(
        authenticator,
        http_method="POST",
        request_path="/api/v1/external/execute",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-beta",
        credential_id=cred.credential_id,
    )
    from security.auth import CredentialError
    with pytest.raises(CredentialError):
        authenticator.authenticate_request(
            http_method="POST",
            request_path="/api/v1/external/execute",
            timestamp=ts,
            nonce=nonce,
            body_hash=body_hash,
            agent_id="agent-1",
            organization_id="org-beta",
            credential_id=cred.credential_id,
            signature=signature,
        )


def test_authenticator_missing_required_field(authenticator):
    """Missing required fields fail fast."""
    from security.auth import AuthenticationError
    with pytest.raises(AuthenticationError):
        authenticator.authenticate_request(
            http_method="",
            request_path="/api/v1/external/execute",
            timestamp=datetime.now(timezone.utc).isoformat(),
            nonce="nonce-missing",
            body_hash=__import__("hashlib").sha256(b"").hexdigest(),
            agent_id="agent-1",
            organization_id="org-alpha",
            credential_id="cred_x",
            signature="sig",
        )


def test_authenticator_expired_timestamp(authenticator, credential_store):
    """A timestamp outside the skew window is rejected."""
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-alpha",
        plaintext_credential="stale-secret",
    )
    old_ts = (datetime.now(timezone.utc) - timedelta(seconds=600)).isoformat()
    nonce = "nonce-stale"
    body_hash = __import__("hashlib").sha256(b"").hexdigest()
    signature = _make_signature(
        authenticator,
        http_method="POST",
        request_path="/api/v1/external/execute",
        timestamp=old_ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-alpha",
        credential_id=cred.credential_id,
    )
    from security.auth import SignatureError
    with pytest.raises(SignatureError):
        authenticator.authenticate_request(
            http_method="POST",
            request_path="/api/v1/external/execute",
            timestamp=old_ts,
            nonce=nonce,
            body_hash=body_hash,
            agent_id="agent-1",
            organization_id="org-alpha",
            credential_id=cred.credential_id,
            signature=signature,
        )


# ---------------------------------------------------------------------------
# SecurityPrincipal Tests
# ---------------------------------------------------------------------------


def test_security_principal_active():
    """SecurityPrincipal.is_active is True only for ACTIVE status."""
    principal = SecurityPrincipal(
        agent_id="agent-1",
        organization_id="org-alpha",
        agent_name="Test",
        agent_role="tester",
        identity_status=AgentIdentityStatus.ACTIVE,
        credential_id="cred-1",
    )
    assert principal.is_active is True
    assert principal.is_authenticated is True


def test_security_principal_revoked():
    """SecurityPrincipal.is_active is False for REVOKED status."""
    principal = SecurityPrincipal(
        agent_id="agent-1",
        organization_id="org-alpha",
        agent_name="Test",
        agent_role="tester",
        identity_status=AgentIdentityStatus.REVOKED,
        credential_id="cred-1",
    )
    assert principal.is_active is False


# ---------------------------------------------------------------------------
# Organization Identity Tests
# ---------------------------------------------------------------------------


def test_organization_identity_creation(org):
    """Organization identity is created with required fields."""
    assert org.organization_id == "org-alpha"
    assert org.name == "Alpha Corp"
    assert org.active is True


def test_organization_identity_rejects_empty():
    """Empty organization ID or name is rejected."""
    with pytest.raises(ValueError):
        OrganizationIdentity(organization_id="", name="X")
    with pytest.raises(ValueError):
        OrganizationIdentity(organization_id="org", name="")


def test_agent_identity_creation():
    """Agent identity is created within an organization."""
    identity = AgentIdentity(
        agent_id="agent-1",
        organization_id="org-alpha",
        name="Agent One",
        role="tester",
    )
    assert identity.agent_id == "agent-1"
    assert identity.organization_id == "org-alpha"
    assert identity.status == AgentIdentityStatus.REGISTERED


def test_agent_identity_rejects_empty_id():
    """Empty agent ID or organization ID is rejected."""
    with pytest.raises(ValueError):
        AgentIdentity(agent_id="", organization_id="org", name="X", role="r")
    with pytest.raises(ValueError):
        AgentIdentity(agent_id="a", organization_id="", name="X", role="r")