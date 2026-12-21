"""Tests for security.trust - Module 6: Trust Management Foundation."""

from datetime import datetime, timezone

import pytest

from security.trust import (
    TrustManager,
    TrustLevel,
    TrustScore,
    TrustRecord,
    compute_trust_level,
    default_trust_score,
    evaluate_trust_for_authorization,
    TrustEvaluationResult,
)


# ---------------------------------------------------------------------------
# compute_trust_level
# ---------------------------------------------------------------------------


def test_compute_trust_level_untrusted():
    assert compute_trust_level(0.1) == TrustLevel.UNTRUSTED
    assert compute_trust_level(0.24) == TrustLevel.UNTRUSTED


def test_compute_trust_level_verified():
    assert compute_trust_level(0.25) == TrustLevel.VERIFIED
    assert compute_trust_level(0.49) == TrustLevel.VERIFIED


def test_compute_trust_level_trusted():
    assert compute_trust_level(0.50) == TrustLevel.TRUSTED
    assert compute_trust_level(0.89) == TrustLevel.TRUSTED


def test_compute_trust_level_high():
    assert compute_trust_level(0.90) == TrustLevel.TRUSTED
    assert compute_trust_level(1.0) == TrustLevel.TRUSTED


def test_compute_trust_level_invalid():
    with pytest.raises(ValueError):
        compute_trust_level(-0.1)
    with pytest.raises(ValueError):
        compute_trust_level(1.1)


# ---------------------------------------------------------------------------
# default_trust_score
# ---------------------------------------------------------------------------


def test_default_trust_score():
    score = default_trust_score(
        agent_id="agent-1",
        organization_id="org-1",
    )
    assert score.score == 0.0
    assert score.level == TrustLevel.UNTRUSTED
    assert score.agent_id == "agent-1"
    assert score.organization_id == "org-1"


# ---------------------------------------------------------------------------
# TrustManager
# ---------------------------------------------------------------------------


def test_trust_manager_initialize_and_get():
    tm = TrustManager()
    entry = tm.initialize_trust(
        agent_id="agent-1",
        organization_id="org-1",
    )
    assert entry.score == 0.0
    assert entry.level == TrustLevel.UNTRUSTED

    score = tm.get_trust_score(agent_id="agent-1", organization_id="org-1")
    assert score is not None
    assert score.score == 0.0


def test_trust_manager_duplicate_initialization():
    tm = TrustManager()
    tm.initialize_trust(agent_id="agent-1", organization_id="org-1")
    with pytest.raises(ValueError):
        tm.initialize_trust(agent_id="agent-1", organization_id="org-1")


def test_trust_manager_get_nonexistent():
    tm = TrustManager()
    score = tm.get_trust_score(agent_id="unknown", organization_id="org-1")
    assert score is None


def test_trust_manager_update_trust():
    tm = TrustManager()
    tm.initialize_trust(agent_id="agent-1", organization_id="org-1")
    entry = tm.update_trust(
        agent_id="agent-1",
        organization_id="org-1",
        score=0.75,
        reason="Good security history",
        updated_by="admin",
    )
    assert entry.score == 0.75
    assert entry.level == TrustLevel.TRUSTED


def test_trust_manager_update_trust_invalid_score():
    tm = TrustManager()
    tm.initialize_trust(agent_id="agent-1", organization_id="org-1")
    with pytest.raises(ValueError):
        tm.update_trust(
            agent_id="agent-1",
            organization_id="org-1",
            score=1.5,
            reason="bad",
            updated_by="admin",
        )


def test_trust_manager_revoke_trust():
    tm = TrustManager()
    tm.initialize_trust(agent_id="agent-1", organization_id="org-1")
    tm.update_trust(
        agent_id="agent-1",
        organization_id="org-1",
        score=0.8,
        reason="good",
        updated_by="admin",
    )
    entry = tm.revoke_trust(
        agent_id="agent-1",
        organization_id="org-1",
        reason="security violation",
        updated_by="admin",
    )
    assert entry.score == 0.0
    assert entry.level == TrustLevel.REVOKED


def test_trust_manager_is_trusted():
    tm = TrustManager()
    tm.initialize_trust(agent_id="agent-1", organization_id="org-1")
    assert tm.is_trusted(agent_id="agent-1", organization_id="org-1") is False

    tm.update_trust(
        agent_id="agent-1",
        organization_id="org-1",
        score=0.8,
        reason="good",
        updated_by="admin",
    )
    assert tm.is_trusted(agent_id="agent-1", organization_id="org-1") is True


def test_trust_manager_org_isolation():
    tm = TrustManager()
    tm.initialize_trust(agent_id="agent-1", organization_id="org-1")
    tm.update_trust(
        agent_id="agent-1",
        organization_id="org-1",
        score=0.9,
        reason="good",
        updated_by="admin",
    )
    # Agent is trusted in org-1 but not in org-2
    assert tm.is_trusted(agent_id="agent-1", organization_id="org-1") is True
    assert tm.is_trusted(agent_id="agent-1", organization_id="org-2") is False


def test_trust_manager_record_security_incident():
    tm = TrustManager()
    tm.initialize_trust(agent_id="agent-1", organization_id="org-1")
    tm.update_trust(
        agent_id="agent-1",
        organization_id="org-1",
        score=0.8,
        reason="good",
        updated_by="admin",
    )
    entry = tm.record_security_incident(
        agent_id="agent-1",
        organization_id="org-1",
        reason="policy violation",
        penalty=0.5,
    )
    assert entry.score == pytest.approx(0.3)  # 0.8 - 0.5 = 0.3


def test_trust_manager_history():
    tm = TrustManager()
    tm.initialize_trust(agent_id="agent-1", organization_id="org-1", reason="init", updated_by="system")
    tm.update_trust(
        agent_id="agent-1",
        organization_id="org-1",
        score=0.5,
        reason="updated",
        updated_by="admin",
    )
    history = tm.get_history(agent_id="agent-1", organization_id="org-1")
    assert len(history) == 2
    assert history[0].reason == "updated"  # most recent first


# ---------------------------------------------------------------------------
# TrustEvaluationResult
# ---------------------------------------------------------------------------


def test_evaluate_trust_for_authorization_no_record():
    tm = TrustManager()
    result = evaluate_trust_for_authorization(
        trust_manager=tm,
        agent_id="unknown",
        organization_id="org-1",
    )
    assert result.trusted is False
    assert result.level == TrustLevel.UNTRUSTED
    assert result.score == 0.0


def test_evaluate_trust_for_authorization_meets_minimum():
    tm = TrustManager()
    tm.initialize_trust(agent_id="agent-1", organization_id="org-1")
    tm.update_trust(
        agent_id="agent-1",
        organization_id="org-1",
        score=0.8,
        reason="good",
        updated_by="admin",
    )
    result = evaluate_trust_for_authorization(
        trust_manager=tm,
        agent_id="agent-1",
        organization_id="org-1",
        minimum_level=TrustLevel.TRUSTED,
    )
    assert result.trusted is True
    assert result.level == TrustLevel.TRUSTED
