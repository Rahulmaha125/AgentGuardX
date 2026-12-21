"""Tests for security.auth - Module 3: Cryptographic Caller Authentication."""

import base64
import hashlib
import hmac
from datetime import datetime, timedelta, timezone

import pytest

from agents.registry import AgentRegistry, AgentDefinition, AgentStatus
from security.auth import (
    Authenticator,
    CredentialStore,
    NonceStore,
    AuthenticationError,
    CredentialError,
    ReplayError,
    SignatureError,
    canonical_request,
    compute_body_hash,
)
from security.contracts import (
    AgentIdentityStatus,
    CredentialStatus,
    SecurityPrincipal,
)
from security.identity_provider import AgentRegistryIdentityAdapter


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def agent_registry():
    reg = AgentRegistry()
    reg.register(
        AgentDefinition(
            agent_id="agent-1",
            name="Test Agent",
            role="tester",
            allowed_tools=["fetch_history", "check_velocity"],
        )
    )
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


@pytest.fixture
def test_credential(credential_store):
    return credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-1",
        plaintext_credential="test-secret-key-1234567890",
        expires_in_seconds=3600,
    )


# ---------------------------------------------------------------------------
# canonical_request
# ---------------------------------------------------------------------------


def test_canonical_request_format():
    canon = canonical_request(
        http_method="POST",
        request_path="/api/v1/security/authenticate",
        timestamp="2026-01-01T00:00:00+00:00",
        nonce="abc123",
        body_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        agent_id="agent-1",
        organization_id="org-1",
        credential_id="cred-1",
    )
    lines = canon.split("\n")
    assert lines[0] == "1"  # format version
    assert lines[1] == "POST"
    assert lines[2] == "/api/v1/security/authenticate"
    assert lines[3] == "2026-01-01T00:00:00+00:00"
    assert lines[4] == "abc123"
    assert lines[5] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert lines[6] == "agent-1"
    assert lines[7] == "org-1"
    assert lines[8] == "cred-1"


def test_compute_body_hash_empty():
    h = compute_body_hash(None)
    assert h == hashlib.sha256(b"").hexdigest()


# ---------------------------------------------------------------------------
# CredentialStore
# ---------------------------------------------------------------------------


def test_credential_store_create_and_verify(credential_store):
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-1",
        plaintext_credential="my-secret-key",
    )
    assert cred.status == CredentialStatus.ACTIVE
    assert cred.credential_hash != "my-secret-key"  # not plaintext

    # Verify correct credential
    assert credential_store.verify_credential_hash(cred.credential_id, "my-secret-key") is True

    # Verify wrong credential
    assert credential_store.verify_credential_hash(cred.credential_id, "wrong-key") is False


def test_credential_store_unknown_credential(credential_store):
    assert credential_store.verify_credential_hash("cred-unknown", "anything") is False


def test_credential_store_revoke(credential_store):
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-1",
        plaintext_credential="key-to-revoke",
    )
    credential_store.revoke_credential(cred.credential_id)
    assert credential_store.verify_credential_hash(cred.credential_id, "key-to-revoke") is False


def test_credential_store_rotate(credential_store):
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-1",
        plaintext_credential="old-key",
    )
    updated = credential_store.rotate_credential(
        credential_id=cred.credential_id,
        new_plaintext_credential="new-key",
    )
    # Old key no longer works
    assert credential_store.verify_credential_hash(cred.credential_id, "old-key") is False
    # New key works
    assert credential_store.verify_credential_hash(cred.credential_id, "new-key") is True


def test_credential_store_binding(credential_store):
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-1",
        plaintext_credential="key",
    )
    binding = credential_store.get_binding(cred.credential_id)
    assert binding == ("agent-1", "org-1")


# ---------------------------------------------------------------------------
# NonceStore
# ---------------------------------------------------------------------------


def test_nonce_store_consume_first_use(nonce_store):
    result = nonce_store.consume(
        nonce="nonce-1",
        agent_id="agent-1",
        organization_id="org-1",
        timestamp=datetime.now(timezone.utc),
    )
    assert result is True


def test_nonce_store_rejects_replay(nonce_store):
    ts = datetime.now(timezone.utc)
    nonce_store.consume(nonce="nonce-1", agent_id="agent-1", organization_id="org-1", timestamp=ts)
    result = nonce_store.consume(nonce="nonce-1", agent_id="agent-1", organization_id="org-1", timestamp=ts)
    assert result is False  # replay detected


# ---------------------------------------------------------------------------
# Authenticator
# ---------------------------------------------------------------------------


def _make_signature(canonical: str) -> str:
    """Helper to compute a valid HMAC-SHA256 signature."""
    from core.config import get_external_integration_secret
    secret = get_external_integration_secret().encode("utf-8")
    sig = hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(sig).decode("utf-8")


def test_authenticator_valid_request(authenticator, test_credential, agent_registry):
    ts = datetime.now(timezone.utc).isoformat()
    nonce = "test-nonce-001"
    body_hash = compute_body_hash(b"")

    canon = canonical_request(
        http_method="POST",
        request_path="/api/v1/security/authenticate",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-1",
        credential_id=test_credential.credential_id,
    )
    signature = _make_signature(canon)

    principal = authenticator.authenticate_request(
        http_method="POST",
        request_path="/api/v1/security/authenticate",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-1",
        credential_id=test_credential.credential_id,
        signature=signature,
    )

    assert isinstance(principal, SecurityPrincipal)
    assert principal.agent_id == "agent-1"
    assert principal.organization_id == "org-1"
    assert principal.is_active is True
    assert principal.auth_method == "hmac_sha256"


def test_authenticator_invalid_signature(authenticator, test_credential):
    ts = datetime.now(timezone.utc).isoformat()
    with pytest.raises(SignatureError):
        authenticator.authenticate_request(
            http_method="POST",
            request_path="/api/v1/security/authenticate",
            timestamp=ts,
            nonce="nonce-002",
            body_hash=compute_body_hash(b""),
            agent_id="agent-1",
            organization_id="org-1",
            credential_id=test_credential.credential_id,
            signature="invalid-signature",
        )


def test_authenticator_replay_detection(authenticator, test_credential):
    ts = datetime.now(timezone.utc).isoformat()
    nonce = "replay-nonce"
    body_hash = compute_body_hash(b"")

    canon = canonical_request(
        http_method="POST",
        request_path="/api/v1/security/authenticate",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-1",
        credential_id=test_credential.credential_id,
    )
    signature = _make_signature(canon)

    # First request succeeds
    authenticator.authenticate_request(
        http_method="POST", request_path="/api/v1/security/authenticate",
        timestamp=ts, nonce=nonce, body_hash=body_hash,
        agent_id="agent-1", organization_id="org-1",
        credential_id=test_credential.credential_id, signature=signature,
    )
    # Replay with same nonce fails
    with pytest.raises(ReplayError):
        authenticator.authenticate_request(
            http_method="POST", request_path="/api/v1/security/authenticate",
            timestamp=ts, nonce=nonce, body_hash=body_hash,
            agent_id="agent-1", organization_id="org-1",
            credential_id=test_credential.credential_id, signature=signature,
        )


def test_authenticator_unknown_agent(authenticator, credential_store):
    # Create credential for an agent not in the registry
    cred = credential_store.create_credential(
        agent_id="unknown-agent",
        organization_id="org-1",
        plaintext_credential="key",
    )
    ts = datetime.now(timezone.utc).isoformat()
    nonce = "nonce-unknown"
    body_hash = compute_body_hash(b"")

    canon = canonical_request(
        http_method="POST",
        request_path="/api/v1/security/authenticate",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="unknown-agent",
        organization_id="org-1",
        credential_id=cred.credential_id,
    )
    signature = _make_signature(canon)

    with pytest.raises(AuthenticationError):
        authenticator.authenticate_request(
            http_method="POST", request_path="/api/v1/security/authenticate",
            timestamp=ts, nonce=nonce, body_hash=body_hash,
            agent_id="unknown-agent", organization_id="org-1",
            credential_id=cred.credential_id, signature=signature,
        )


def test_authenticator_revoked_credential(authenticator, credential_store):
    cred = credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-1",
        plaintext_credential="revoked-key",
    )
    credential_store.revoke_credential(cred.credential_id)
    ts = datetime.now(timezone.utc).isoformat()
    nonce = "nonce-revoked"
    body_hash = compute_body_hash(b"")

    canon = canonical_request(
        http_method="POST",
        request_path="/api/v1/security/authenticate",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-1",
        credential_id=cred.credential_id,
    )
    signature = _make_signature(canon)

    with pytest.raises(CredentialError):
        authenticator.authenticate_request(
            http_method="POST", request_path="/api/v1/security/authenticate",
            timestamp=ts, nonce=nonce, body_hash=body_hash,
            agent_id="agent-1", organization_id="org-1",
            credential_id=cred.credential_id, signature=signature,
        )


def test_authenticator_missing_required_field(authenticator, test_credential):
    ts = datetime.now(timezone.utc).isoformat()
    with pytest.raises(AuthenticationError):
        authenticator.authenticate_request(
            http_method="",
            request_path="/api/v1/security/authenticate",
            timestamp=ts,
            nonce="nonce",
            body_hash=compute_body_hash(b""),
            agent_id="agent-1",
            organization_id="org-1",
            credential_id=test_credential.credential_id,
            signature="sig",
        )
