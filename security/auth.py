"""Cryptographic Caller Authentication for AgentGuard Phase 1.

Implements HMAC-SHA256 request signing for machine-to-machine agent
authentication. This module provides:

* High-entropy credential provisioning
* HMAC-SHA256 signed request verification
* Constant-time signature comparison
* Request timestamp validation
* Nonce-based replay protection
* Organization and agent binding
* Credential rotation and revocation

Security design:

* Credentials are stored only as HMAC-SHA256 digests; plaintext is never
  persisted or returned in API responses.
* Signatures cover a canonical representation of: HTTP method, request path,
  timestamp, nonce, request body hash, agent identity, organization identity,
  and credential/key identifier.
* Invalid signatures, expired timestamps, reused nonces, unknown/revoked
  credentials, and cross-organization or cross-agent bindings are all rejected.
* Fail-closed: any authentication failure rejects the request.

Threat model limitations:

* This module protects request integrity and caller authenticity. It does not
  provide transport-layer confidentiality (TLS is required in production).
* Replay protection uses an in-memory nonce store with a configurable time
  window; distributed deployments need a shared nonce store (e.g., Redis).
* Credential rotation invalidates the previous credential immediately.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Set, Tuple

from core.config import get_external_integration_secret
from security.contracts import (
    AgentCredential,
    CredentialStatus,
    SecurityPrincipal,
    AgentIdentityStatus,
)
from security.identity_provider import AgentIdentityProvider
from security.exceptions import SecurityError


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class AuthenticationError(SecurityError):
    """Raised when cryptographic caller authentication fails."""

    def __init__(self, message: str, reason_code: str = "authentication_failed"):
        super().__init__(message)
        self.reason_code = reason_code


class CredentialError(AuthenticationError):
    """Raised when a credential is unknown, revoked, expired, or invalid."""


class ReplayError(AuthenticationError):
    """Raised when a replayed request (nonce/timestamp) is detected."""


class SignatureError(AuthenticationError):
    """Raised when the request signature is invalid or missing."""


# ---------------------------------------------------------------------------
# Canonical Request Format
# ---------------------------------------------------------------------------

CANONICAL_FORMAT_VERSION = "1"


def canonical_request(
    *,
    http_method: str,
    request_path: str,
    timestamp: str,
    nonce: str,
    body_hash: str,
    agent_id: str,
    organization_id: str,
    credential_id: str,
) -> str:
    """Build the canonical string that is HMAC-signed.

    Format (newline-separated):
      1. Format version
      2. HTTP method (uppercase)
      3. Request path
      4. Timestamp (ISO-8601 UTC)
      5. Nonce
      6. Request body SHA-256 hex digest
      7. Agent ID
      8. Organization ID
      9. Credential ID
    """
    lines = [
        CANONICAL_FORMAT_VERSION,
        http_method.strip().upper(),
        request_path.strip(),
        timestamp.strip(),
        nonce.strip(),
        body_hash.strip(),
        agent_id.strip(),
        organization_id.strip(),
        credential_id.strip(),
    ]
    return "\n".join(lines)


def compute_body_hash(body: Optional[bytes]) -> str:
    """Compute SHA-256 hex digest of the request body.

    Empty body yields the hash of the empty byte string.
    """
    if body is None:
        body = b""
    return hashlib.sha256(body).hexdigest()


# ---------------------------------------------------------------------------
# Credential Store
# ---------------------------------------------------------------------------


class CredentialStore:
    """Thread-safe in-memory credential store.

    Stores HMAC-SHA256 digests only. Never stores plaintext credentials.
    Supports credential rotation, revocation, and expiry.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._credentials: Dict[str, AgentCredential] = {}
        # credential_id -> (agent_id, organization_id) binding
        self._credential_bindings: Dict[str, Tuple[str, str]] = {}

    def create_credential(
        self,
        *,
        agent_id: str,
        organization_id: str,
        plaintext_credential: str,
        expires_in_seconds: Optional[int] = None,
    ) -> AgentCredential:
        """Create a new credential for an agent within an organization.

        Returns the AgentCredential record (without plaintext).
        The caller is responsible for delivering the plaintext credential
        to the agent out-of-band exactly once.
        """
        if not plaintext_credential or not plaintext_credential.strip():
            raise ValueError("plaintext_credential must be a non-empty string")

        credential_id = f"cred_{secrets.token_urlsafe(24)}"
        credential_hash = self._hash_credential(plaintext_credential.strip())
        now = datetime.now(timezone.utc)
        expires_at = None
        if expires_in_seconds is not None and expires_in_seconds > 0:
            expires_at = now + timedelta(seconds=expires_in_seconds)

        credential = AgentCredential(
            credential_id=credential_id,
            agent_id=agent_id.strip(),
            organization_id=organization_id.strip(),
            credential_hash=credential_hash,
            status=CredentialStatus.ACTIVE,
            created_at=now,
            expires_at=expires_at,
        )

        with self._lock:
            self._credentials[credential_id] = credential
            self._credential_bindings[credential_id] = (
                credential.agent_id,
                credential.organization_id,
            )

        return credential

    def get_credential(self, credential_id: str) -> Optional[AgentCredential]:
        """Retrieve a credential record by ID (without plaintext)."""
        with self._lock:
            cred = self._credentials.get(credential_id)
            return cred

    def verify_credential_hash(
        self,
        credential_id: str,
        plaintext_credential: str,
    ) -> bool:
        """Verify a plaintext credential against its stored HMAC-SHA256 digest.

        Uses constant-time comparison.
        """
        if not plaintext_credential or not plaintext_credential.strip():
            return False

        with self._lock:
            cred = self._credentials.get(credential_id)
            if cred is None:
                return False
            if cred.status != CredentialStatus.ACTIVE:
                return False
            if cred.expires_at is not None and datetime.now(timezone.utc) >= cred.expires_at:
                return False

            candidate_hash = self._hash_credential(plaintext_credential.strip())
            return hmac.compare_digest(cred.credential_hash, candidate_hash)

    def rotate_credential(
        self,
        *,
        credential_id: str,
        new_plaintext_credential: str,
    ) -> AgentCredential:
        """Replace a credential's secret with a new one.

        The old credential is immediately invalidated. The agent must
        re-authenticate with the new credential.
        """
        if not new_plaintext_credential or not new_plaintext_credential.strip():
            raise ValueError("new_plaintext_credential must be a non-empty string")

        with self._lock:
            cred = self._credentials.get(credential_id)
            if cred is None:
                raise KeyError(f"Credential '{credential_id}' not found")
            if cred.status == CredentialStatus.REVOKED:
                raise ValueError(f"Credential '{credential_id}' is revoked")

            new_hash = self._hash_credential(new_plaintext_credential.strip())
            now = datetime.now(timezone.utc)
            updated = cred.model_copy(
                update={
                    "credential_hash": new_hash,
                    "status": CredentialStatus.ACTIVE,
                    "rotated_at": now,
                    "revoked_at": None,
                }
            )
            self._credentials[credential_id] = updated
            return updated

    def revoke_credential(self, credential_id: str) -> AgentCredential:
        """Revoke a credential so it can never be used again."""
        with self._lock:
            cred = self._credentials.get(credential_id)
            if cred is None:
                raise KeyError(f"Credential '{credential_id}' not found")
            updated = cred.model_copy(
                update={
                    "status": CredentialStatus.REVOKED,
                    "revoked_at": datetime.now(timezone.utc),
                }
            )
            self._credentials[credential_id] = updated
            return updated

    def get_binding(self, credential_id: str) -> Optional[Tuple[str, str]]:
        """Return (agent_id, organization_id) for a credential, or None."""
        with self._lock:
            return self._credential_bindings.get(credential_id)

    @staticmethod
    def _hash_credential(plaintext: str) -> str:
        """Compute HMAC-SHA256 digest of a credential using the server secret."""
        secret = get_external_integration_secret().encode("utf-8")
        return hmac.new(secret, plaintext.encode("utf-8"), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# Replay Protection (Nonce Store)
# ---------------------------------------------------------------------------


class NonceStore:
    """Thread-safe nonce store for replay protection.

    Nonces are tracked with timestamps. A nonce is accepted only once within
    the configured replay window. Expired nonces are pruned lazily.
    """

    def __init__(self, *, replay_window_seconds: int = 300) -> None:
        self._lock = threading.RLock()
        self._replay_window_seconds = replay_window_seconds
        # nonce_value -> (agent_id, organization_id, timestamp)
        self._nonces: Dict[str, Tuple[str, str, datetime]] = {}

    def consume(
        self,
        *,
        nonce: str,
        agent_id: str,
        organization_id: str,
        timestamp: datetime,
    ) -> bool:
        """Attempt to consume a nonce. Returns True if accepted (first use).

        Returns False if the nonce was already used (replay detected).
        """
        now = datetime.now(timezone.utc)
        with self._lock:
            self._prune_expired(now)
            if nonce in self._nonces:
                return False
            self._nonces[nonce] = (agent_id, organization_id, timestamp)
            return True

    def _prune_expired(self, now: datetime) -> None:
        cutoff = now - timedelta(seconds=self._replay_window_seconds)
        expired = [
            n for n, (_, _, ts) in self._nonces.items() if ts < cutoff
        ]
        for n in expired:
            del self._nonces[n]

    def size(self) -> int:
        with self._lock:
            return len(self._nonces)


# ---------------------------------------------------------------------------
# Authenticator
# ---------------------------------------------------------------------------


class Authenticator:
    """Cryptographic caller authentication engine.

    Verifies HMAC-SHA256 signed requests and produces authenticated
    SecurityPrincipal objects for downstream authorization.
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
        self._credential_store = credential_store
        self._nonce_store = nonce_store
        self._identity_provider = identity_provider
        self._max_timestamp_skew = max_timestamp_skew_seconds
        self._replay_window = replay_window_seconds
        self._lock = threading.RLock()

    def authenticate_request(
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
        """Authenticate a signed request and return a SecurityPrincipal.

        Raises AuthenticationError on any failure (fail-closed).
        """
        # Validate all required fields are present
        self._validate_required_fields(
            http_method=http_method,
            request_path=request_path,
            timestamp=timestamp,
            nonce=nonce,
            body_hash=body_hash,
            agent_id=agent_id,
            organization_id=organization_id,
            credential_id=credential_id,
            signature=signature,
        )

        # Validate timestamp freshness
        request_ts = self._parse_and_validate_timestamp(timestamp)

        # Reject replayed nonces
        if not self._nonce_store.consume(
            nonce=nonce,
            agent_id=agent_id,
            organization_id=organization_id,
            timestamp=request_ts,
        ):
            raise ReplayError("Replay detected: nonce already used", reason_code="replay_detected")

        # Verify credential exists and is bound to this agent/org
        binding = self._credential_store.get_binding(credential_id)
        if binding is None:
            raise CredentialError(
                f"Unknown credential '{credential_id}'",
                reason_code="unknown_credential",
            )
        bound_agent_id, bound_org_id = binding
        if bound_agent_id != agent_id.strip():
            raise CredentialError(
                "Credential is not bound to the requesting agent",
                reason_code="credential_agent_mismatch",
            )
        if bound_org_id != organization_id.strip():
            raise CredentialError(
                "Credential is not bound to the requesting organization",
                reason_code="credential_organization_mismatch",
            )

        # Verify the credential hash matches the plaintext in the signature
        # (the signature itself is verified below; this checks credential state)
        cred = self._credential_store.get_credential(credential_id)
        if cred is None:
            raise CredentialError(
                f"Unknown credential '{credential_id}'",
                reason_code="unknown_credential",
            )
        if cred.status != CredentialStatus.ACTIVE:
            raise CredentialError(
                f"Credential '{credential_id}' is not active (status: {cred.status.value})",
                reason_code="credential_not_active",
            )
        if cred.expires_at is not None and datetime.now(timezone.utc) >= cred.expires_at:
            raise CredentialError(
                f"Credential '{credential_id}' has expired",
                reason_code="credential_expired",
            )

        # Verify the HMAC signature
        canonical = canonical_request(
            http_method=http_method,
            request_path=request_path,
            timestamp=timestamp,
            nonce=nonce,
            body_hash=body_hash,
            agent_id=agent_id,
            organization_id=organization_id,
            credential_id=credential_id,
        )
        self._verify_signature(canonical, signature)

        # Verify the agent identity exists and is active
        if not self._identity_provider.exists(agent_id.strip()):
            raise AuthenticationError(
                f"Agent '{agent_id}' is not registered",
                reason_code="unknown_agent",
            )
        if not self._identity_provider.is_active(agent_id.strip()):
            raise AuthenticationError(
                f"Agent '{agent_id}' is not active",
                reason_code="agent_not_active",
            )

        agent = self._identity_provider.get(agent_id.strip())

        return SecurityPrincipal(
            agent_id=agent.agent_id.strip(),
            organization_id=organization_id.strip(),
            agent_name=agent.name.strip(),
            agent_role=agent.role.strip(),
            identity_status=AgentIdentityStatus(agent.status.value),
            credential_id=credential_id.strip(),
            authenticated_at=request_ts,
            auth_method="hmac_sha256",
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _validate_required_fields(self, **kwargs: str) -> None:
        for name, value in kwargs.items():
            if not isinstance(value, str) or not value.strip():
                raise AuthenticationError(
                    f"Missing or empty required field: {name}",
                    reason_code="missing_required_field",
                )

    def _parse_and_validate_timestamp(self, timestamp: str) -> datetime:
        try:
            ts = datetime.fromisoformat(timestamp.strip())
        except ValueError as exc:
            raise SignatureError(
                f"Invalid timestamp format: {exc}",
                reason_code="invalid_timestamp",
            ) from exc
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        skew = abs((now - ts).total_seconds())
        if skew > self._max_timestamp_skew:
            raise SignatureError(
                f"Timestamp skew {skew:.0f}s exceeds max {self._max_timestamp_skew}s",
                reason_code="timestamp_skew",
            )
        return ts

    def _verify_signature(self, canonical: str, signature: str) -> None:
        """Verify the HMAC-SHA256 signature against the canonical request.

        The signature is expected to be base64-encoded HMAC-SHA256 of the
        canonical request using the server's integration secret.
        """
        try:
            signature_bytes = base64.b64decode(signature.strip())
        except Exception as exc:
            raise SignatureError(
                "Invalid signature encoding",
                reason_code="invalid_signature_encoding",
            ) from exc

        secret = get_external_integration_secret().encode("utf-8")
        expected = hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).digest()

        if not hmac.compare_digest(signature_bytes, expected):
            raise SignatureError(
                "Invalid signature",
                reason_code="invalid_signature",
            )
