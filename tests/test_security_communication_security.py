"""Tests for security.communication_security - Phase 3 Module 4."""

import base64
import secrets

import pytest

from security.advanced_trust import AdvancedTrustManager
from security.communication_security import (
    A2ACommunicationError,
    A2ACommunicationSecurity,
    A2AMessageEnvelope,
    A2AMessageType,
)


def _make_pair(org="org-1", secret="shared-secret-123", key_id="key-1", cross_org=False):
    sender = A2ACommunicationSecurity(
        organization_id=org,
        signing_secret=secret,
        key_id=key_id,
        allow_cross_organization=cross_org,
    )
    recipient = A2ACommunicationSecurity(
        organization_id=org,
        signing_secret=secret,
        key_id=key_id,
        allow_cross_organization=cross_org,
    )
    return sender, recipient


def wrong_signature():
    return base64.b64encode(b"\x00" * 16).decode("utf-8")


# ---------------------------------------------------------------------------
# Sign / verify round trip
# ---------------------------------------------------------------------------


def test_sign_and_verify_round_trip():
    sender, recipient = _make_pair()
    envelope = sender.sign_message(
        sender_agent_id="agent-a",
        recipient_agent_id="agent-b",
        recipient_organization_id="org-1",
        payload={"action": "delegate", "target": "agent-c"},
        scope="tool:read",
    )
    assert isinstance(envelope, A2AMessageEnvelope)
    assert envelope.sender_agent_id == "agent-a"
    assert envelope.recipient_agent_id == "agent-b"
    assert envelope.scope == "tool:read"
    assert envelope.key_id == "key-1"

    msg = recipient.verify_and_parse(envelope=envelope)
    assert msg.sender_agent_id == "agent-a"
    assert msg.recipient_agent_id == "agent-b"
    assert msg.scope == "tool:read"


def test_verify_payload_hash_matches():
    sender, recipient = _make_pair()
    payload = {"action": "run", "tool": "calculator"}
    envelope = sender.sign_message(
        sender_agent_id="agent-a",
        recipient_agent_id="agent-b",
        recipient_organization_id="org-1",
        payload=payload,
        scope="tool:exec",
    )
    assert recipient.verify_payload_hash(envelope=envelope, payload=payload) is True
    tampered = dict(payload)
    tampered["action"] = "delete"
    assert recipient.verify_payload_hash(envelope=envelope, payload=tampered) is False


# ---------------------------------------------------------------------------
# Fail-closed verification
# ---------------------------------------------------------------------------


def test_tampered_scope_rejected():
    sender, recipient = _make_pair()
    envelope = sender.sign_message(
        sender_agent_id="agent-a",
        recipient_agent_id="agent-b",
        recipient_organization_id="org-1",
        payload={"action": "x"},
        scope="tool:read",
    )
    tampered = A2AMessageEnvelope(
        message_id=envelope.message_id,
        correlation_id=envelope.correlation_id,
        sender_agent_id=envelope.sender_agent_id,
        sender_organization_id=envelope.sender_organization_id,
        recipient_agent_id=envelope.recipient_agent_id,
        recipient_organization_id=envelope.recipient_organization_id,
        message_type=envelope.message_type,
        scope="tool:delete",
        payload_hash=envelope.payload_hash,
        payload_encoding=envelope.payload_encoding,
        timestamp=envelope.timestamp,
        nonce=envelope.nonce,
        signature=envelope.signature,
        key_id=envelope.key_id,
    )
    with pytest.raises(A2ACommunicationError):
        recipient.verify_and_parse(envelope=tampered)


def test_replay_nonce_rejected():
    sender, recipient = _make_pair()
    envelope = sender.sign_message(
        sender_agent_id="agent-a",
        recipient_agent_id="agent-b",
        recipient_organization_id="org-1",
        payload={"action": "x"},
        scope="tool:read",
    )
    recipient.verify_and_parse(envelope=envelope)
    with pytest.raises(A2ACommunicationError):
        recipient.verify_and_parse(envelope=envelope)


def test_unknown_key_rejected():
    sender, recipient = _make_pair()
    envelope = sender.sign_message(
        sender_agent_id="agent-a",
        recipient_agent_id="agent-b",
        recipient_organization_id="org-1",
        payload={"action": "x"},
        scope="tool:read",
    )
    tampered = A2AMessageEnvelope(
        message_id=envelope.message_id,
        correlation_id=envelope.correlation_id,
        sender_agent_id=envelope.sender_agent_id,
        sender_organization_id=envelope.sender_organization_id,
        recipient_agent_id=envelope.recipient_agent_id,
        recipient_organization_id=envelope.recipient_organization_id,
        message_type=envelope.message_type,
        scope=envelope.scope,
        payload_hash=envelope.payload_hash,
        payload_encoding=envelope.payload_encoding,
        timestamp=envelope.timestamp,
        nonce=secrets.token_urlsafe(24),
        signature=envelope.signature,
        key_id="unknown-key",
    )
    with pytest.raises(A2ACommunicationError):
        recipient.verify_and_parse(envelope=tampered)


def test_wrong_recipient_org_rejected():
    sender, recipient = _make_pair(org="org-1")
    envelope = sender.sign_message(
        sender_agent_id="agent-a",
        recipient_agent_id="agent-b",
        recipient_organization_id="org-1",
        payload={"action": "x"},
        scope="tool:read",
    )
    tampered = A2AMessageEnvelope(
        message_id=envelope.message_id,
        correlation_id=envelope.correlation_id,
        sender_agent_id=envelope.sender_agent_id,
        sender_organization_id=envelope.sender_organization_id,
        recipient_agent_id=envelope.recipient_agent_id,
        recipient_organization_id="org-2",
        message_type=envelope.message_type,
        scope=envelope.scope,
        payload_hash=envelope.payload_hash,
        payload_encoding=envelope.payload_encoding,
        timestamp=envelope.timestamp,
        nonce=envelope.nonce,
        signature=envelope.signature,
        key_id=envelope.key_id,
    )
    with pytest.raises(A2ACommunicationError):
        recipient.verify_and_parse(envelope=tampered)


# ---------------------------------------------------------------------------
# Cross-organization
# ---------------------------------------------------------------------------


def test_cross_org_blocked_by_default():
    sender = A2ACommunicationSecurity(
        organization_id="org-1", signing_secret="s", key_id="k"
    )
    with pytest.raises(A2ACommunicationError):
        sender.sign_message(
            sender_agent_id="agent-a",
            recipient_agent_id="agent-b",
            recipient_organization_id="org-2",
            payload={"action": "x"},
            scope="tool:read",
        )


def test_cross_org_allowed_when_enabled():
    sender = A2ACommunicationSecurity(
        organization_id="org-1",
        signing_secret="s",
        key_id="k",
        allow_cross_organization=True,
    )
    recipient = A2ACommunicationSecurity(
        organization_id="org-2",
        signing_secret="s",
        key_id="k",
        allow_cross_organization=True,
    )
    envelope = sender.sign_message(
        sender_agent_id="agent-a",
        recipient_agent_id="agent-b",
        recipient_organization_id="org-2",
        payload={"action": "x"},
        scope="tool:read",
    )
    msg = recipient.verify_and_parse(envelope=envelope)
    assert msg.sender_agent_id == "agent-a"


# ---------------------------------------------------------------------------
# Trust degradation on violation
# ---------------------------------------------------------------------------


def test_violation_degrades_trust():
    trust = AdvancedTrustManager()
    trust.initialize_trust(
        agent_id="agent-a", organization_id="org-1", updated_by="sys"
    )
    trust.recover_trust(
        agent_id="agent-a", organization_id="org-1", bonus=0.9, reason="clean",
        updated_by="sys",
    )
    sender, recipient = _make_pair()
    recipient._trust_manager = trust
    envelope = sender.sign_message(
        sender_agent_id="agent-a",
        recipient_agent_id="agent-b",
        recipient_organization_id="org-1",
        payload={"action": "x"},
        scope="tool:read",
    )
    bad = A2AMessageEnvelope(
        message_id=envelope.message_id,
        correlation_id=envelope.correlation_id,
        sender_agent_id=envelope.sender_agent_id,
        sender_organization_id=envelope.sender_organization_id,
        recipient_agent_id=envelope.recipient_agent_id,
        recipient_organization_id=envelope.recipient_organization_id,
        message_type=envelope.message_type,
        scope=envelope.scope,
        payload_hash=envelope.payload_hash,
        payload_encoding=envelope.payload_encoding,
        timestamp=envelope.timestamp,
        nonce=envelope.nonce,
        signature=wrong_signature(),
        key_id=envelope.key_id,
    )
    try:
        recipient.verify_and_parse(envelope=bad)
    except A2ACommunicationError:
        pass
    score_after = trust.get_trust_score(
        agent_id="agent-a", organization_id="org-1"
    ).score
    assert score_after < 0.9


def test_violation_count_tracked():
    sender, recipient = _make_pair()
    envelope = sender.sign_message(
        sender_agent_id="agent-a",
        recipient_agent_id="agent-b",
        recipient_organization_id="org-1",
        payload={"action": "x"},
        scope="tool:read",
    )
    bad = A2AMessageEnvelope(
        message_id=envelope.message_id,
        correlation_id=envelope.correlation_id,
        sender_agent_id=envelope.sender_agent_id,
        sender_organization_id=envelope.sender_organization_id,
        recipient_agent_id=envelope.recipient_agent_id,
        recipient_organization_id=envelope.recipient_organization_id,
        message_type=envelope.message_type,
        scope=envelope.scope,
        payload_hash=envelope.payload_hash,
        payload_encoding=envelope.payload_encoding,
        timestamp=envelope.timestamp,
        nonce=envelope.nonce,
        signature=wrong_signature(),
        key_id=envelope.key_id,
    )
    try:
        recipient.verify_and_parse(envelope=bad)
    except A2ACommunicationError:
        pass
    assert recipient.get_violation_count(agent_id="agent-a", organization_id="org-1") >= 1


# ---------------------------------------------------------------------------
# Organization isolation
# ---------------------------------------------------------------------------


def test_organization_isolation():
    s1, r1 = _make_pair(org="org-1", secret="s1", key_id="k1")
    s2, r2 = _make_pair(org="org-2", secret="s2", key_id="k2")
    envelope = s1.sign_message(
        sender_agent_id="agent-a",
        recipient_agent_id="agent-b",
        recipient_organization_id="org-1",
        payload={"action": "x"},
        scope="tool:read",
    )
    with pytest.raises(A2ACommunicationError):
        r2.verify_and_parse(envelope=envelope)
