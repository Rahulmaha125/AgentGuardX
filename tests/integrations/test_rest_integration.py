"""Tests for integrations.rest - Phase 2 REST integration."""

from __future__ import annotations

import base64
import hashlib
import hmac
from datetime import datetime, timezone

import pytest

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from integrations.rest.client import (
    RestAgentClient,
    RestAuthMiddleware,
    build_rest_auth_middleware,
    compute_request_body_hash,
    extract_signature_headers,
)
from security.auth import (
    Authenticator,
    CredentialStore,
    NonceStore,
    canonical_request,
    compute_body_hash,
)
from security.contracts import SecurityPrincipal
from security.identity_provider import AgentRegistryIdentityAdapter
from core.config import get_external_integration_secret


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
            allowed_tools=["fetch_history"],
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
def test_credential(credential_store):
    return credential_store.create_credential(
        agent_id="agent-1",
        organization_id="org-1",
        plaintext_credential="test-secret-key-1234567890",
        expires_in_seconds=3600,
    )


@pytest.fixture
def authenticator(credential_store, nonce_store, identity_provider):
    return Authenticator(
        credential_store=credential_store,
        nonce_store=nonce_store,
        identity_provider=identity_provider,
    )


def _make_signature(canonical: str) -> str:
    """Compute a valid base64-encoded HMAC-SHA256 signature."""
    secret = get_external_integration_secret().encode("utf-8")
    sig = hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(sig).decode("utf-8")


# ---------------------------------------------------------------------------
# compute_request_body_hash
# ---------------------------------------------------------------------------


def test_compute_request_body_hash_empty():
    result = compute_request_body_hash(None)
    assert result == hashlib.sha256(b"").hexdigest()


def test_compute_request_body_hash_with_body():
    body = b'{"key": "value"}'
    result = compute_request_body_hash(body)
    assert result == hashlib.sha256(body).hexdigest()


# ---------------------------------------------------------------------------
# extract_signature_headers
# ---------------------------------------------------------------------------


def test_extract_signature_headers_all_present():
    headers = {
        "X-AgentGuard-Timestamp": "2026-01-01T00:00:00Z",
        "X-AgentGuard-Nonce": "nonce-123",
        "X-AgentGuard-Agent-Id": "agent-1",
        "X-AgentGuard-Organization-Id": "org-1",
        "X-AgentGuard-Credential-Id": "cred-1",
        "X-AgentGuard-Signature": "sig-abc",
        "X-AgentGuard-Body-Hash": "hash-def",
    }
    result = extract_signature_headers(headers)
    assert result["timestamp"] == "2026-01-01T00:00:00Z"
    assert result["nonce"] == "nonce-123"
    assert result["agent_id"] == "agent-1"
    assert result["organization_id"] == "org-1"
    assert result["credential_id"] == "cred-1"
    assert result["signature"] == "sig-abc"
    assert result["body_hash"] == "hash-def"


def test_extract_signature_headers_missing():
    result = extract_signature_headers({})
    assert all(v is None for v in result.values())


# ---------------------------------------------------------------------------
# RestAuthMiddleware.verify_request
# ---------------------------------------------------------------------------


def test_rest_auth_middleware_verify_success(authenticator, test_credential):
    ts = datetime.now(timezone.utc).isoformat()
    nonce = "test-nonce-001"
    body = b'{"action":"execute"}'
    body_hash = compute_body_hash(body)

    canon = canonical_request(
        http_method="POST",
        request_path="/authorize",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-1",
        credential_id=test_credential.credential_id,
    )
    signature = _make_signature(canon)

    middleware = RestAuthMiddleware(
        credential_store=authenticator._credential_store,
        nonce_store=authenticator._nonce_store,
        identity_provider=authenticator._identity_provider,
    )

    principal = middleware.verify_request(
        http_method="POST",
        request_path="/authorize",
        timestamp=ts,
        nonce=nonce,
        body_hash=body_hash,
        agent_id="agent-1",
        organization_id="org-1",
        credential_id=test_credential.credential_id,
        signature=signature,
        body=body,
    )
    assert isinstance(principal, SecurityPrincipal)
    assert principal.agent_id == "agent-1"
    assert principal.organization_id == "org-1"


def test_rest_auth_middleware_verify_bad_signature(authenticator, test_credential):
    middleware = RestAuthMiddleware(
        credential_store=authenticator._credential_store,
        nonce_store=authenticator._nonce_store,
        identity_provider=authenticator._identity_provider,
    )
    with pytest.raises(Exception):
        middleware.verify_request(
            http_method="POST",
            request_path="/authorize",
            timestamp=datetime.now(timezone.utc).isoformat(),
            nonce="nonce",
            body_hash="hash",
            agent_id="agent-1",
            organization_id="org-1",
            credential_id=test_credential.credential_id,
            signature="bad-signature",
        )


# ---------------------------------------------------------------------------
# build_rest_auth_middleware factory
# ---------------------------------------------------------------------------


def test_build_rest_auth_middleware(authenticator):
    mw = build_rest_auth_middleware(
        credential_store=authenticator._credential_store,
        nonce_store=authenticator._nonce_store,
        identity_provider=authenticator._identity_provider,
    )
    assert isinstance(mw, RestAuthMiddleware)


# ---------------------------------------------------------------------------
# RestAgentClient (instantiation only - needs network for calls)
# ---------------------------------------------------------------------------


def test_rest_agent_client_instantiation():
    client = RestAgentClient(
        api_url="https://api.example.com",
        agent_id="agent-1",
        organization_id="org-1",
        credential_id="cred-1",
        credential_secret="secret",
    )
    assert client is not None
