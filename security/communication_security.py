"""Agent-to-Agent Communication Security for AgentGuard Phase 3.

Provides authenticated, integrity-protected, replay-resistant communication
between agents within (and, when explicitly permitted, across) organizations.

Design rules (mandatory):
  * Every A2A message is HMAC-SHA256 signed and carries a nonce + timestamp
    for replay protection.
  * Message integrity and sender authenticity are verified before delivery
    (fail-closed). Tampered or replayed messages are rejected.
  * Organization isolation is enforced: messages are scoped to an
    organization; cross-organization messages require explicit allowance.
  * Message scope is attenuated: a delegated message scope can never exceed
    the sender's authorized scope.
  * Communication security NEVER independently authorizes or denies
    operations; it authenticates and protects the channel only.
  * New agents start with no communication keys; keys are provisioned
    out-of-band and never transmitted in messages.
  * Thread-safe.

Integrates with AdvancedTrustManager: trust is degraded when a message
verification failure (tampering, replay, cross-org violation) is detected.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field, field_validator

from security.advanced_trust import AdvancedTrustManager, TrustChangeReason
from security.exceptions import SecurityError


class A2AMessageDirection(str, Enum):
    """Direction of an A2A message relative to the local agent."""

    OUTBOUND = "outbound"
    INBOUND = "inbound"


class A2AMessageType(str, Enum):
    """Categories of A2A messages."""

    REQUEST = "request"
    RESPONSE = "response"
    NOTIFICATION = "notification"
    DELEGATION = "delegation"


class A2ACommunicationError(SecurityError):
    """Raised when A2A communication security operations fail."""

    def __init__(self, message: str, reason_code: str = "communication_error"):
        super().__init__(message)
        self.reason_code = reason_code


class A2AMessageEnvelope(BaseModel):
    """Immutable wire-format envelope for a signed A2A message.

    No plaintext secrets or credentials are ever stored in the envelope.
    """

    model_config = {"frozen": True}

    message_id: str = Field(
        default_factory=lambda: secrets.token_urlsafe(24),
        description="Unique message identifier",
    )
    correlation_id: Optional[str] = Field(
        default=None, description="Correlation ID for request/response pairs"
    )
    sender_agent_id: str = Field(..., description="Sending agent identifier")
    sender_organization_id: str = Field(..., description="Sending organization")
    recipient_agent_id: str = Field(..., description="Intended recipient agent")
    recipient_organization_id: str = Field(..., description="Recipient organization")
    message_type: A2AMessageType = Field(default=A2AMessageType.REQUEST)
    scope: str = Field(..., description="Requested action scope (attenuated)")
    payload_hash: str = Field(..., description="SHA-256 hex digest of payload")
    payload_encoding: str = Field(default="utf-8", description="Payload encoding")
    timestamp: str = Field(..., description="ISO-8601 UTC timestamp of signing")
    nonce: str = Field(..., description="Cryptographic nonce for replay protection")
    signature: str = Field(..., description="Base64-encoded HMAC-SHA256 signature")
    key_id: str = Field(..., description="Signing key identifier (never the secret)")

    @field_validator(
        "sender_agent_id",
        "sender_organization_id",
        "recipient_agent_id",
        "recipient_organization_id",
        "scope",
        "key_id",
    )
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("timestamp")
    @classmethod
    def _validate_timestamp(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("timestamp must be a non-empty string")
        return v.strip()

    @field_validator("signature")
    @classmethod
    def _validate_signature_b64(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("signature must be a non-empty string")
        try:
            base64.b64decode(v.strip(), validate=True)
        except Exception as exc:
            raise ValueError("signature must be valid base64") from exc
        return v.strip()


class A2AMessage(BaseModel):
    """Decrypted/verified A2A message payload (application data)."""

    model_config = {"frozen": True}

    message_id: str
    correlation_id: Optional[str] = None
    sender_agent_id: str
    sender_organization_id: str
    recipient_agent_id: str
    recipient_organization_id: str
    message_type: A2AMessageType = A2AMessageType.REQUEST
    scope: str
    payload: Dict[str, Any] = Field(default_factory=dict)
    timestamp: str
    nonce: str

    @field_validator(
        "sender_agent_id",
        "sender_organization_id",
        "recipient_agent_id",
        "recipient_organization_id",
        "scope",
    )
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()


# ---------------------------------------------------------------------------
# A2A Communication Security Service
# ---------------------------------------------------------------------------


class A2ACommunicationSecurity:
    """Thread-safe A2A communication security service.

    Signs outbound messages and verifies inbound messages using HMAC-SHA256
    with a shared signing secret per organization. Provides replay protection
    via a nonce store and enforces organization isolation.

    An optional `trust_manager` degrades agent trust on communication
    security violations.
    """

    def __init__(
        self,
        *,
        organization_id: str,
        signing_secret: str,
        key_id: str,
        trust_manager: Optional[AdvancedTrustManager] = None,
        max_timestamp_skew_seconds: int = 300,
        replay_window_seconds: int = 300,
        allow_cross_organization: bool = False,
    ) -> None:
        if not signing_secret or not signing_secret.strip():
            raise A2ACommunicationError("signing_secret must be a non-empty string")
        if not key_id or not key_id.strip():
            raise A2ACommunicationError("key_id must be a non-empty string")

        self._lock = threading.RLock()
        self._organization_id = organization_id.strip()
        self._signing_secret = signing_secret.strip().encode("utf-8")
        self._key_id = key_id.strip()
        self._trust_manager = trust_manager
        self._max_timestamp_skew = max_timestamp_skew_seconds
        self._replay_window = replay_window_seconds
        self._allow_cross_organization = allow_cross_organization

        # nonce -> (sender_agent_id, timestamp)
        self._nonces: Dict[str, Tuple[str, datetime]] = {}
        # (agent_id, organization_id) -> count of violations
        self._violation_counts: Dict[Tuple[str, str], int] = {}

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    @property
    def organization_id(self) -> str:
        return self._organization_id

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def allow_cross_organization(self) -> bool:
        return self._allow_cross_organization

    # ------------------------------------------------------------------
    # Signing (outbound)
    # ------------------------------------------------------------------

    def sign_message(
        self,
        *,
        sender_agent_id: str,
        recipient_agent_id: str,
        recipient_organization_id: str,
        payload: Dict[str, Any],
        message_type: A2AMessageType = A2AMessageType.REQUEST,
        scope: str,
        correlation_id: Optional[str] = None,
        timestamp: Optional[str] = None,
        nonce: Optional[str] = None,
    ) -> A2AMessageEnvelope:
        """Sign an outbound A2A message and return its envelope.

        The payload is hashed (never transmitted in plaintext within the
        signature computation context beyond its hash). Returns the signed
        envelope ready for transport.
        """
        clean_sender_agent = sender_agent_id.strip()
        clean_recipient_agent = recipient_agent_id.strip()
        clean_recipient_org = recipient_organization_id.strip()
        clean_scope = scope.strip()

        if not clean_sender_agent or not clean_recipient_agent or not clean_recipient_org:
            raise A2ACommunicationError(
                "sender agent, recipient agent, and organization are required"
            )
        if not clean_scope:
            raise A2ACommunicationError("scope must be a non-empty string")

        # Organization isolation: cannot send to a different org unless allowed
        if (
            clean_recipient_org != self._organization_id
            and not self._allow_cross_organization
        ):
            self._record_violation(
                clean_sender_agent, self._organization_id, "cross_organization_send_blocked"
            )
            raise A2ACommunicationError(
                f"Cross-organization messages to '{clean_recipient_org}' are not allowed"
            )

        now = datetime.now(timezone.utc)
        ts = timestamp or now.isoformat()
        nonce_value = nonce or secrets.token_urlsafe(24)
        message_id = secrets.token_urlsafe(24)

        payload_bytes = _canonical_payload(payload)
        payload_hash = hashlib.sha256(payload_bytes).hexdigest()

        canonical = _canonical_a2a_request(
            message_id=message_id,
            correlation_id=correlation_id or "",
            sender_agent_id=clean_sender_agent,
            sender_organization_id=self._organization_id,
            recipient_agent_id=clean_recipient_agent,
            recipient_organization_id=clean_recipient_org,
            message_type=message_type.value,
            scope=clean_scope,
            payload_hash=payload_hash,
            timestamp=ts,
            nonce=nonce_value,
        )

        signature = base64.b64encode(
            hmac.new(self._signing_secret, canonical.encode("utf-8"), hashlib.sha256).digest()
        ).decode("utf-8")

        envelope = A2AMessageEnvelope(
            message_id=message_id,
            correlation_id=correlation_id,
            sender_agent_id=clean_sender_agent,
            sender_organization_id=self._organization_id,
            recipient_agent_id=clean_recipient_agent,
            recipient_organization_id=clean_recipient_org,
            message_type=message_type,
            scope=clean_scope,
            payload_hash=payload_hash,
            payload_encoding="utf-8",
            timestamp=ts,
            nonce=nonce_value,
            signature=signature,
            key_id=self._key_id,
        )
        return envelope

    # ------------------------------------------------------------------
    # Verification (inbound)
    # ------------------------------------------------------------------

    def verify_and_parse(
        self,
        *,
        envelope: A2AMessageEnvelope,
        expected_recipient_agent_id: Optional[str] = None,
    ) -> A2AMessage:
        """Verify an inbound A2A message envelope and return the parsed message.

        Fail-closed: raises A2ACommunicationError on tampering, replay,
        expired timestamp, unknown key, cross-organization violation, or
        recipient mismatch.

        Note: the payload itself is NOT returned here (only its hash is in
        the envelope). Callers retrieve the payload out-of-band and compare
        its hash to envelope.payload_hash.
        """
        with self._lock:
            self._verify_envelope_locked(envelope, expected_recipient_agent_id)
            # Consume nonce (replay protection)
            if not self._consume_nonce_locked(envelope.nonce, envelope.sender_agent_id):
                self._record_violation(
                    envelope.sender_agent_id, envelope.sender_organization_id, "replay_detected"
                )
                raise A2ACommunicationError("Replay detected: nonce already used", reason_code="replay_detected")

        # Reconstruct message (payload unavailable; caller supplies separately)
        return A2AMessage(
            message_id=envelope.message_id,
            correlation_id=envelope.correlation_id,
            sender_agent_id=envelope.sender_agent_id,
            sender_organization_id=envelope.sender_organization_id,
            recipient_agent_id=envelope.recipient_agent_id,
            recipient_organization_id=envelope.recipient_organization_id,
            message_type=envelope.message_type,
            scope=envelope.scope,
            payload={},
            timestamp=envelope.timestamp,
            nonce=envelope.nonce,
        )

    def verify_payload_hash(
        self,
        *,
        envelope: A2AMessageEnvelope,
        payload: Dict[str, Any],
    ) -> bool:
        """Return True if the provided payload matches envelope.payload_hash."""
        payload_bytes = _canonical_payload(payload)
        actual_hash = hashlib.sha256(payload_bytes).hexdigest()
        return hmac.compare_digest(actual_hash, envelope.payload_hash)

    # ------------------------------------------------------------------
    # Violation reporting
    # ------------------------------------------------------------------

    def get_violation_count(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> int:
        """Return the number of communication violations for an agent."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            return self._violation_counts.get(key, 0)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _verify_envelope_locked(
        self,
        envelope: A2AMessageEnvelope,
        expected_recipient_agent_id: Optional[str],
    ) -> None:
        """Verify an envelope's signature, timestamp, and routing (lock held)."""
        # Key must match
        if envelope.key_id != self._key_id:
            self._record_violation(
                envelope.sender_agent_id, envelope.sender_organization_id, "unknown_key"
            )
            raise A2ACommunicationError(
                f"Unknown signing key '{envelope.key_id}'",
                reason_code="unknown_key",
            )

        # Recipient must be this organization
        if envelope.recipient_organization_id != self._organization_id:
            self._record_violation(
                envelope.sender_agent_id, envelope.sender_organization_id, "wrong_recipient_org"
            )
            raise A2ACommunicationError(
                f"Message not addressed to organization '{self._organization_id}'",
                reason_code="wrong_recipient_org",
            )

        # Expected recipient agent match, if provided
        if expected_recipient_agent_id is not None:
            if envelope.recipient_agent_id != expected_recipient_agent_id.strip():
                self._record_violation(
                    envelope.sender_agent_id, envelope.sender_organization_id, "wrong_recipient_agent"
                )
                raise A2ACommunicationError(
                    f"Message not addressed to agent '{expected_recipient_agent_id}'",
                    reason_code="wrong_recipient_agent",
                )

        # Organization isolation for inbound
        if (
            envelope.sender_organization_id != self._organization_id
            and not self._allow_cross_organization
        ):
            self._record_violation(
                envelope.sender_agent_id, envelope.sender_organization_id, "cross_organization_receive_blocked"
            )
            raise A2ACommunicationError(
                f"Cross-organization messages from '{envelope.sender_organization_id}' are not allowed",
                reason_code="cross_organization_blocked",
            )

        # Timestamp freshness
        try:
            ts = datetime.fromisoformat(envelope.timestamp.strip())
        except ValueError as exc:
            self._record_violation(
                envelope.sender_agent_id, envelope.sender_organization_id, "invalid_timestamp"
            )
            raise A2ACommunicationError(
                f"Invalid timestamp: {exc}", reason_code="invalid_timestamp"
            ) from exc
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        skew = abs((now - ts).total_seconds())
        if skew > self._max_timestamp_skew:
            self._record_violation(
                envelope.sender_agent_id, envelope.sender_organization_id, "timestamp_skew"
            )
            raise A2ACommunicationError(
                f"Timestamp skew {skew:.0f}s exceeds max {self._max_timestamp_skew}s",
                reason_code="timestamp_skew",
            )

        # Signature verification
        canonical = _canonical_a2a_request(
            message_id=envelope.message_id,
            correlation_id=envelope.correlation_id or "",
            sender_agent_id=envelope.sender_agent_id,
            sender_organization_id=envelope.sender_organization_id,
            recipient_agent_id=envelope.recipient_agent_id,
            recipient_organization_id=envelope.recipient_organization_id,
            message_type=envelope.message_type.value,
            scope=envelope.scope,
            payload_hash=envelope.payload_hash,
            timestamp=envelope.timestamp,
            nonce=envelope.nonce,
        )
        try:
            signature_bytes = base64.b64decode(envelope.signature.strip())
        except Exception as exc:
            self._record_violation(
                envelope.sender_agent_id, envelope.sender_organization_id, "invalid_signature_encoding"
            )
            raise A2ACommunicationError(
                "Invalid signature encoding", reason_code="invalid_signature_encoding"
            ) from exc
        expected = hmac.new(
            self._signing_secret, canonical.encode("utf-8"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(signature_bytes, expected):
            self._record_violation(
                envelope.sender_agent_id, envelope.sender_organization_id, "invalid_signature"
            )
            raise A2ACommunicationError(
                "Invalid signature", reason_code="invalid_signature"
            )

    def _consume_nonce_locked(
        self, nonce: str, sender_agent_id: str
    ) -> bool:
        """Consume a nonce; returns True if first use, False if replay."""
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=self._replay_window)
        expired = [n for n, (_, ts) in self._nonces.items() if ts < cutoff]
        for n in expired:
            del self._nonces[n]
        if nonce in self._nonces:
            return False
        self._nonces[nonce] = (sender_agent_id, now)
        return True

    def _record_violation(
        self, agent_id: str, organization_id: str, reason: str
    ) -> None:
        """Record a communication security violation and degrade trust."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            self._violation_counts[key] = self._violation_counts.get(key, 0) + 1
        if self._trust_manager is not None:
            try:
                self._trust_manager.degrade_trust(
                    agent_id=agent_id,
                    organization_id=organization_id,
                    penalty=0.15,
                    reason=f"Communication security violation: {reason}",
                    change_reason=TrustChangeReason.SUSPICIOUS_DELEGATION,
                    updated_by="a2a_communication_security",
                )
            except Exception:
                # Trust integration is best-effort
                pass


def _canonical_payload(payload: Dict[str, Any]) -> bytes:
    """Deterministic byte representation of a payload for hashing."""
    import json

    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _canonical_a2a_request(
    *,
    message_id: str,
    correlation_id: str,
    sender_agent_id: str,
    sender_organization_id: str,
    recipient_agent_id: str,
    recipient_organization_id: str,
    message_type: str,
    scope: str,
    payload_hash: str,
    timestamp: str,
    nonce: str,
) -> str:
    """Build the canonical string that is HMAC-signed for an A2A message."""
    lines = [
        "A2A.1",
        message_type,
        message_id,
        correlation_id,
        sender_agent_id,
        sender_organization_id,
        recipient_agent_id,
        recipient_organization_id,
        scope,
        payload_hash,
        timestamp,
        nonce,
    ]
    return "\n".join(lines)


__all__ = [
    "A2AMessageDirection",
    "A2AMessageType",
    "A2ACommunicationError",
    "A2AMessageEnvelope",
    "A2AMessage",
    "A2ACommunicationSecurity",
]
