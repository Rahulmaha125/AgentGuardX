"""Module 1 - Comprehensive Functional Testing: Trust Engine.

Tests cover:
- New agent cold start (UNTRUSTED)
- Normal trust evaluation
- Trust degradation
- Trust recovery
- Suspicious agent restriction
- Trust history
- Organization isolation
- Invalid trust transitions

Evidence-based: each test verifies actual trust score/level behavior.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from security.advanced_trust import (
    AdvancedTrustLevel,
    AdvancedTrustManager,
    AdvancedTrustError,
    TrustChangeReason,
)
from security.trust import (
    TrustLevel,
    TrustManager,
    compute_trust_level,
    default_trust_score,
)


# ---------------------------------------------------------------------------
# Advanced Trust Manager Tests (Phase 3)
# ---------------------------------------------------------------------------


@pytest.fixture
def trust_manager():
    return AdvancedTrustManager()


def test_new_agent_cold_start_untrusted(trust_manager):
    """A new agent with no trust record is UNTRUSTED (fail-closed)."""
    level = trust_manager.get_trust_level(
        agent_id="new-agent", organization_id="org-alpha"
    )
    assert level is None
    assert trust_manager.is_trusted(
        agent_id="new-agent", organization_id="org-alpha"
    ) is False


def test_initialize_trust_untrusted_default(trust_manager):
    """Initializing trust creates a UNTRUSTED record with score 0.0."""
    entry = trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert entry.score == 0.0
    assert entry.level == AdvancedTrustLevel.UNTRUSTED
    assert entry.change_reason == TrustChangeReason.INITIALIZED


def test_initialize_trust_duplicate_raises(trust_manager):
    """Re-initializing trust for an existing agent raises AdvancedTrustError."""
    trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")
    with pytest.raises(AdvancedTrustError):
        trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")


def test_normal_trust_evaluation(trust_manager):
    """A trust score in the TRUSTED range evaluates correctly."""
    trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")
    entry = trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.6,
        reason="Established baseline",
        change_reason=TrustChangeReason.INITIALIZED,
        updated_by="system",
    )
    assert entry.level == AdvancedTrustLevel.TRUSTED
    assert trust_manager.is_trusted(
        agent_id="agent-1", organization_id="org-alpha", minimum_level=AdvancedTrustLevel.NORMAL
    ) is True


def test_trust_degradation_lowers_score(trust_manager):
    """Degrading trust subtracts a penalty from the current score."""
    trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")
    trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.8,
        reason="Baseline",
        change_reason=TrustChangeReason.INITIALIZED,
        updated_by="system",
    )
    entry = trust_manager.degrade_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        penalty=0.3,
        reason="Security incident",
        change_reason=TrustChangeReason.SECURITY_INCIDENT,
        updated_by="system",
    )
    assert entry.score == 0.5  # 0.8 - 0.3
    assert entry.previous_score == 0.8


def test_trust_degradation_bounded_at_zero(trust_manager):
    """Trust score cannot go below 0.0."""
    trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")
    entry = trust_manager.degrade_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        penalty=1.0,
        reason="Severe incident",
        change_reason=TrustChangeReason.SECURITY_INCIDENT,
        updated_by="system",
    )
    assert entry.score == 0.0
    assert entry.level == AdvancedTrustLevel.UNTRUSTED


def test_trust_recovery_increases_score(trust_manager):
    """Recovering trust adds a bonus to the current score."""
    trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")
    trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.2,
        reason="Low baseline",
        change_reason=TrustChangeReason.INITIALIZED,
        updated_by="system",
    )
    entry = trust_manager.recover_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        bonus=0.5,
        reason="Verified clean period",
        change_reason=TrustChangeReason.VERIFIED_CLEAN_PERIOD,
        updated_by="system",
    )
    assert entry.score == 0.7  # 0.2 + 0.5


def test_trust_recovery_bounded_at_one(trust_manager):
    """Trust score cannot exceed 1.0."""
    trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")
    trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.9,
        reason="High baseline",
        change_reason=TrustChangeReason.INITIALIZED,
        updated_by="system",
    )
    entry = trust_manager.recover_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        bonus=0.5,
        reason="Recovery",
        change_reason=TrustChangeReason.APPROVED_RECOVERY,
        updated_by="system",
    )
    assert entry.score == 1.0


def test_suspicious_agent_restriction(trust_manager):
    """A SUSPICIOUS agent does not meet NORMAL trust minimum."""
    trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")
    trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.01,
        reason="Suspicious activity",
        change_reason=TrustChangeReason.SECURITY_INCIDENT,
        updated_by="system",
    )
    assert trust_manager.is_trusted(
        agent_id="agent-1",
        organization_id="org-alpha",
        minimum_level=AdvancedTrustLevel.NORMAL,
    ) is False


def test_trust_history_most_recent_first(trust_manager):
    """Trust history is returned most recent first."""
    trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")
    trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.5,
        reason="Update 1",
        change_reason=TrustChangeReason.INITIALIZED,
        updated_by="system",
    )
    trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.7,
        reason="Update 2",
        change_reason=TrustChangeReason.INITIALIZED,
        updated_by="system",
    )
    history = trust_manager.get_history(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert len(history) >= 2
    assert history[0].score == 0.7  # most recent first


def test_organization_isolation(trust_manager):
    """Trust records are isolated per organization."""
    trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-beta"
    )
    alpha = trust_manager.get_trust_score(
        agent_id="agent-1", organization_id="org-alpha"
    )
    beta = trust_manager.get_trust_score(
        agent_id="agent-1", organization_id="org-beta"
    )
    assert alpha is not None
    assert beta is not None
    assert alpha.organization_id == "org-alpha"
    assert beta.organization_id == "org-beta"


def test_invalid_trust_transition_score_out_of_bounds(trust_manager):
    """Scores outside [0.0, 1.0] are rejected."""
    trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")
    with pytest.raises(AdvancedTrustError):
        trust_manager.update_trust(
            agent_id="agent-1",
            organization_id="org-alpha",
            score=1.5,
            reason="Invalid",
            change_reason=TrustChangeReason.INITIALIZED,
            updated_by="system",
        )
    with pytest.raises(AdvancedTrustError):
        trust_manager.update_trust(
            agent_id="agent-1",
            organization_id="org-alpha",
            score=-0.1,
            reason="Invalid",
            change_reason=TrustChangeReason.INITIALIZED,
            updated_by="system",
        )


def test_revoke_trust_sets_untrusted(trust_manager):
    """Revoking trust sets score to 0.0 and level to UNTRUSTED."""
    trust_manager.initialize_trust(agent_id="agent-1", organization_id="org-alpha")
    trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.9,
        reason="High trust",
        change_reason=TrustChangeReason.INITIALIZED,
        updated_by="system",
    )
    entry = trust_manager.revoke_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        reason="Compromised",
        updated_by="admin",
    )
    assert entry.score == 0.0
    assert entry.level == AdvancedTrustLevel.UNTRUSTED


# ---------------------------------------------------------------------------
# Phase 1 Trust Manager Tests
# ---------------------------------------------------------------------------


@pytest.fixture
def phase1_trust_manager():
    return TrustManager()


def test_compute_trust_level_untrusted():
    """Score 0.0 maps to REVOKED; low scores map to UNTRUSTED."""
    assert compute_trust_level(0.0) == TrustLevel.REVOKED
    assert compute_trust_level(0.1) == TrustLevel.UNTRUSTED
    assert compute_trust_level(0.24) == TrustLevel.UNTRUSTED


def test_compute_trust_level_verified():
    """Scores 0.25-0.49 map to VERIFIED."""
    assert compute_trust_level(0.25) == TrustLevel.VERIFIED
    assert compute_trust_level(0.49) == TrustLevel.VERIFIED


def test_compute_trust_level_trusted():
    """Scores 0.50+ map to TRUSTED."""
    assert compute_trust_level(0.50) == TrustLevel.TRUSTED
    assert compute_trust_level(1.0) == TrustLevel.TRUSTED


def test_compute_trust_level_invalid():
    """Scores outside [0.0, 1.0] raise ValueError."""
    with pytest.raises(ValueError):
        compute_trust_level(-0.1)
    with pytest.raises(ValueError):
        compute_trust_level(1.1)


def test_default_trust_score():
    """Default trust score is UNTRUSTED with score 0.0."""
    score = default_trust_score(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert score.score == 0.0
    assert score.level == TrustLevel.UNTRUSTED


def test_phase1_initialize_and_get(phase1_trust_manager):
    """Phase 1 TrustManager initialize and get."""
    entry = phase1_trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert entry.score == 0.0
    fetched = phase1_trust_manager.get_trust_score(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert fetched is not None
    assert fetched.score == 0.0


def test_phase1_trust_manager_duplicate_initialization(phase1_trust_manager):
    """Re-initializing raises ValueError."""
    phase1_trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    with pytest.raises(ValueError):
        phase1_trust_manager.initialize_trust(
            agent_id="agent-1", organization_id="org-alpha"
        )


def test_phase1_trust_manager_get_nonexistent(phase1_trust_manager):
    """Getting trust for unknown agent returns None."""
    assert phase1_trust_manager.get_trust_score(
        agent_id="unknown", organization_id="org-alpha"
    ) is None


def test_phase1_update_trust(phase1_trust_manager):
    """Updating trust score works."""
    phase1_trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    entry = phase1_trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.8,
        reason="Good behavior",
        updated_by="system",
    )
    assert entry.score == 0.8


def test_phase1_update_trust_invalid_score(phase1_trust_manager):
    """Invalid scores are rejected."""
    phase1_trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    with pytest.raises(ValueError):
        phase1_trust_manager.update_trust(
            agent_id="agent-1",
            organization_id="org-alpha",
            score=1.5,
            reason="Invalid",
            updated_by="system",
        )


def test_phase1_revoke_trust(phase1_trust_manager):
    """Revoking trust sets score to 0.0."""
    phase1_trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    phase1_trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.9,
        reason="High",
        updated_by="system",
    )
    entry = phase1_trust_manager.revoke_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        reason="Revoked",
        updated_by="admin",
    )
    assert entry.score == 0.0
    assert entry.level == TrustLevel.REVOKED


def test_phase1_is_trusted(phase1_trust_manager):
    """is_trusted checks against minimum level."""
    phase1_trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert phase1_trust_manager.is_trusted(
        agent_id="agent-1", organization_id="org-alpha", minimum_level=TrustLevel.UNTRUSTED
    ) is True


def test_phase1_trust_manager_org_isolation(phase1_trust_manager):
    """Phase 1 TrustManager isolates trust per organization."""
    phase1_trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    phase1_trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-beta"
    )
    agents_alpha = phase1_trust_manager.list_agents_for_organization(
        organization_id="org-alpha"
    )
    agents_beta = phase1_trust_manager.list_agents_for_organization(
        organization_id="org-beta"
    )
    assert "agent-1" in agents_alpha
    assert "agent-1" in agents_beta


def test_phase1_record_security_incident(phase1_trust_manager):
    """Recording a security incident reduces trust score."""
    phase1_trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    phase1_trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.8,
        reason="Baseline",
        updated_by="system",
    )
    entry = phase1_trust_manager.record_security_incident(
        agent_id="agent-1",
        organization_id="org-alpha",
        reason="Unauthorized access attempt",
    )
    assert entry.score == pytest.approx(0.6)  # 0.8 - 0.2 default penalty


def test_phase1_trust_history(phase1_trust_manager):
    """Phase 1 trust history is returned most recent first."""
    phase1_trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    phase1_trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.5,
        reason="First",
        updated_by="system",
    )
    history = phase1_trust_manager.get_history(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert len(history) >= 2
    assert history[0].score == 0.5