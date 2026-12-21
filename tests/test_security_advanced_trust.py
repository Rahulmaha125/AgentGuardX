"""Tests for security.advanced_trust - Phase 3 Module 1: Advanced Trust Engine."""

import pytest

from security.advanced_trust import (
    AdvancedTrustLevel,
    AdvancedTrustError,
    AdvancedTrustManager,
    TrustChangeReason,
    TrustThresholdConfig,
    TrustEvaluationContext,
    TrustRecord,
    TrustScoreRecord,
)


# ---------------------------------------------------------------------------
# TrustThresholdConfig
# ---------------------------------------------------------------------------


def test_trust_threshold_default_levels():
    cfg = TrustThresholdConfig()
    assert cfg.level_for_score(0.0) == AdvancedTrustLevel.UNTRUSTED
    assert cfg.level_for_score(0.005) == AdvancedTrustLevel.SUSPICIOUS
    assert cfg.level_for_score(0.01) == AdvancedTrustLevel.RESTRICTED
    assert cfg.level_for_score(0.24) == AdvancedTrustLevel.RESTRICTED
    assert cfg.level_for_score(0.25) == AdvancedTrustLevel.NORMAL
    assert cfg.level_for_score(0.49) == AdvancedTrustLevel.NORMAL
    assert cfg.level_for_score(0.50) == AdvancedTrustLevel.TRUSTED
    assert cfg.level_for_score(1.0) == AdvancedTrustLevel.TRUSTED


def test_trust_threshold_invalid_score():
    cfg = TrustThresholdConfig()
    with pytest.raises(ValueError):
        cfg.level_for_score(-0.1)
    with pytest.raises(ValueError):
        cfg.level_for_score(1.1)


def test_trust_threshold_frozen():
    cfg = TrustThresholdConfig()
    with pytest.raises(Exception):
        cfg.trusted_min = 0.9


# ---------------------------------------------------------------------------
# AdvancedTrustManager initialization
# ---------------------------------------------------------------------------


def test_initialize_trust_untrusted_default():
    mgr = AdvancedTrustManager()
    entry = mgr.initialize_trust(
        agent_id="agent-1", organization_id="org-1", updated_by="sys"
    )
    assert entry.score == 0.0
    assert entry.level == AdvancedTrustLevel.UNTRUSTED
    assert entry.change_reason == TrustChangeReason.INITIALIZED
    assert entry.updated_by == "sys"


def test_initialize_trust_already_exists_raises():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    with pytest.raises(AdvancedTrustError):
        mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")


def test_get_trust_score_none_when_missing():
    mgr = AdvancedTrustManager()
    assert mgr.get_trust_score(agent_id="none", organization_id="org-1") is None


def test_exists_false_for_missing():
    mgr = AdvancedTrustManager()
    assert mgr.exists(agent_id="none", organization_id="org-1") is False


# ---------------------------------------------------------------------------
# Degrade / Recover / Revoke
# ---------------------------------------------------------------------------


def test_degrade_trust_lowers_score():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    # recover first to have some score
    mgr.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.8,
        reason="clean period", updated_by="sys",
    )
    entry = mgr.degrade_trust(
        agent_id="agent-1", organization_id="org-1", penalty=0.4,
        reason="suspicious activity", change_reason=TrustChangeReason.SECURITY_INCIDENT,
        updated_by="sys",
    )
    assert entry.score == 0.4
    assert entry.level == AdvancedTrustLevel.NORMAL


def test_degrade_trust_bounded_at_zero():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    entry = mgr.degrade_trust(
        agent_id="agent-1", organization_id="org-1", penalty=0.5,
        reason="x", change_reason=TrustChangeReason.SECURITY_INCIDENT,
        updated_by="sys",
    )
    assert entry.score == 0.0
    assert entry.level == AdvancedTrustLevel.UNTRUSTED


def test_degrade_trust_records_previous():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    mgr.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.8,
        reason="clean", updated_by="sys",
    )
    entry = mgr.degrade_trust(
        agent_id="agent-1", organization_id="org-1", penalty=0.3,
        reason="x", change_reason=TrustChangeReason.SECURITY_INCIDENT,
        updated_by="sys",
    )
    assert entry.previous_score == 0.8
    assert entry.previous_level == AdvancedTrustLevel.TRUSTED


def test_recover_trust_raises_bounds():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    with pytest.raises(AdvancedTrustError):
        mgr.recover_trust(
            agent_id="agent-1", organization_id="org-1", bonus=1.5,
            reason="x", updated_by="sys",
        )


def test_recover_trust_bounded_at_one():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    mgr.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=1.0,
        reason="x", updated_by="sys",
    )
    entry = mgr.get_trust_score(agent_id="agent-1", organization_id="org-1")
    assert entry.score == 1.0
    assert entry.level == AdvancedTrustLevel.TRUSTED


def test_revoke_trust_sets_untrusted():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    mgr.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.9,
        reason="x", updated_by="sys",
    )
    mgr.revoke_trust(
        agent_id="agent-1", organization_id="org-1", reason="compromised",
        updated_by="admin",
    )
    entry = mgr.get_trust_score(agent_id="agent-1", organization_id="org-1")
    assert entry.score == 0.0
    assert entry.level == AdvancedTrustLevel.UNTRUSTED


# ---------------------------------------------------------------------------
# is_trusted
# ---------------------------------------------------------------------------


def test_is_trusted_cold_start_false():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    assert mgr.is_trusted(agent_id="agent-1", organization_id="org-1") is False


def test_is_trusted_meets_threshold():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    mgr.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.9,
        reason="x", updated_by="sys",
    )
    assert mgr.is_trusted(agent_id="agent-1", organization_id="org-1") is True


def test_is_trusted_missing_agent_false():
    mgr = AdvancedTrustManager()
    assert mgr.is_trusted(agent_id="none", organization_id="org-1") is False


def test_is_trusted_custom_minimum():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    mgr.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.4,
        reason="x", updated_by="sys",
    )
    # 0.4 -> NORMAL, meets NORMAL minimum but not TRUSTED
    assert mgr.is_trusted(
        agent_id="agent-1", organization_id="org-1",
        minimum_level=AdvancedTrustLevel.NORMAL,
    ) is True
    assert mgr.is_trusted(
        agent_id="agent-1", organization_id="org-1",
        minimum_level=AdvancedTrustLevel.TRUSTED,
    ) is False


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------


def test_get_history_recent_first():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    mgr.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.5,
        reason="a", updated_by="sys",
    )
    mgr.degrade_trust(
        agent_id="agent-1", organization_id="org-1", penalty=0.2,
        reason="b", change_reason=TrustChangeReason.BEHAVIORAL_ANOMALY,
        updated_by="sys",
    )
    history = mgr.get_history(agent_id="agent-1", organization_id="org-1")
    assert len(history) == 3
    assert history[0].reason == "b"  # most recent first


def test_list_agents_for_organization():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    mgr.initialize_trust(agent_id="agent-2", organization_id="org-1", updated_by="sys")
    mgr.initialize_trust(agent_id="agent-3", organization_id="org-2", updated_by="sys")
    agents = mgr.list_agents_for_organization(organization_id="org-1")
    assert set(agents) == {"agent-1", "agent-2"}


# ---------------------------------------------------------------------------
# TrustEvaluationContext
# ---------------------------------------------------------------------------


def test_evaluate_trust_context_missing():
    mgr = AdvancedTrustManager()
    ctx = mgr.evaluate_trust_context(agent_id="none", organization_id="org-1")
    assert ctx.trusted is False
    assert ctx.level == AdvancedTrustLevel.UNTRUSTED
    assert ctx.score == 0.0
    assert isinstance(ctx, TrustEvaluationContext)


def test_evaluate_trust_context_existing():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    mgr.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.9,
        reason="x", updated_by="sys",
    )
    ctx = mgr.evaluate_trust_context(agent_id="agent-1", organization_id="org-1")
    assert ctx.trusted is True
    assert ctx.level == AdvancedTrustLevel.TRUSTED
    assert ctx.score == 0.9
    assert ctx.history_count == 2


# ---------------------------------------------------------------------------
# Organization isolation
# ---------------------------------------------------------------------------


def test_organization_isolation():
    mgr = AdvancedTrustManager()
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    mgr.initialize_trust(agent_id="agent-1", organization_id="org-2", updated_by="sys")
    mgr.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.9,
        reason="x", updated_by="sys",
    )
    assert mgr.get_trust_level(agent_id="agent-1", organization_id="org-1") == AdvancedTrustLevel.TRUSTED
    assert mgr.get_trust_level(agent_id="agent-1", organization_id="org-2") == AdvancedTrustLevel.UNTRUSTED
