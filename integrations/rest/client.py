"""REST integration for AgentGuard Phase 2.

Provides client-side and server-side REST integration for remote agents.
Uses HMAC-SHA256 request signing, timestamp validation, nonce-based replay
protection, and Phase 1 Security Core authorization.

Never trusts unsigned Agent IDs. Never logs credentials or secrets.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from agentguard_sdk import AgentGuardClient
from agentguard_sdk.transport import SDKTransport
from security.auth import Authenticator, CredentialStore, NonceStore
from security.contracts import SecurityPrincipal
from security.identity_provider import AgentIdentityProvider


class RestAgentClient:
    """Client-side REST integration for remote agents.

    Signs requests to a remote AgentGuard API using HMAC-SHA256.
    Never stores or logs plaintext credentials.
    """

    def __init__(
        self,
        *,
        api_url: str,
        agent_id: str,
        organization_id: str,
        credential_id: str,
        credential_secret: str,
        request_timeout_seconds: int = 30,
    ) -> None:
        self._client = AgentGuardClient(
            api_url=api_url,
            agent_id=agent_id,
            organization_id=organization_id,
            credential_id=credential_id,
            credential_secret=credential_secret,
            request_timeout_seconds=request_timeout_seconds,
        )

    def authorize(
        self,
        *,
        action: str,
        resource: str,
        scope: str = "tool:execute",
        context: Optional[Dict[str, Any]] = None,
        request_id: Optional[str] = None,
    ):
        """Authorize via remote AgentGuard REST API.

        Returns the raw response dict from the server.
        Raises on connection or authorization errors.
        """
        return self._client.remote_authorize(
            action=action,
            resource=resource,
            scope=scope,
            context=context,
            request_id=request_id,
        )


class RestAuthMiddleware:
    """Server-side middleware for verifying signed REST requests.

    Wraps Phase 1 Authenticator to verify incoming HMAC-SHA256 signed
    requests and produce SecurityPrincipal objects for downstream
    authorization.

    Never trusts unsigned Agent IDs. All required fields must be present
    and valid (fail-closed).
    """

    def __init__(
        self,
        *,
        credential_store: CredentialStore,
        nonce_store: NonceStore,
        identity_provider: AgentIdentityProvider,
        max_timestamp_skew_seconds: int = 300,
        replay_window_seconds: int = 300,
    ) -> None:
        self._authenticator = Authenticator(
            credential_store=credential_store,
            nonce_store=nonce_store,
            identity_provider=identity_provider,
            max_timestamp_skew_seconds=max_timestamp_skew_seconds,
            replay_window_seconds=replay_window_seconds,
        )

    def verify_request(
        self,
        *,
        http_method: str,
        request_path: str,
        timestamp: str,
        nonce: str,
        body_hash: str,
        agent_id: str,
        organization_id: str,
        credential_id: str,
        signature: str,
        body: Optional[bytes] = None,
    ) -> SecurityPrincipal:
        """Verify a signed REST request and return a SecurityPrincipal.

        Raises AuthenticationError on any failure (fail-closed).
        Never returns a principal for unsigned or tampered requests.
        """
        return self._authenticator.authenticate_request(
            http_method=http_method,
            request_path=request_path,
            timestamp=timestamp,
            nonce=nonce,
            body_hash=body_hash,
            agent_id=agent_id,
            organization_id=organization_id,
            credential_id=credential_id,
            signature=signature,
            body=body,
        )


def build_rest_auth_middleware(
    *,
    credential_store: CredentialStore,
    nonce_store: NonceStore,
    identity_provider: AgentIdentityProvider,
) -> RestAuthMiddleware:
    """Factory for building a RestAuthMiddleware instance."""
    return RestAuthMiddleware(
        credential_store=credential_store,
        nonce_store=nonce_store,
        identity_provider=identity_provider,
    )


def extract_signature_headers(
    headers: Dict[str, str],
) -> Dict[str, Optional[str]]:
    """Extract AgentGuard signature headers from an HTTP request.

    Returns a dictionary with keys: timestamp, nonce, agent_id,
    organization_id, credential_id, signature, body_hash.
    Missing headers return None.
    """
    return {
        "timestamp": headers.get("X-AgentGuard-Timestamp"),
        "nonce": headers.get("X-AgentGuard-Nonce"),
        "agent_id": headers.get("X-AgentGuard-Agent-Id"),
        "organization_id": headers.get("X-AgentGuard-Organization-Id"),
        "credential_id": headers.get("X-AgentGuard-Credential-Id"),
        "signature": headers.get("X-AgentGuard-Signature"),
        "body_hash": headers.get("X-AgentGuard-Body-Hash"),
    }


def compute_request_body_hash(body: Optional[bytes]) -> str:
    """Compute SHA-256 hex digest of an HTTP request body."""
    import hashlib

    if body is None:
        body = b""
    return hashlib.sha256(body).hexdigest()
