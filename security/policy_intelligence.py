"""Security Policy Intelligence for AgentGuard Phase 3.

Provides security policy registration, evaluation, conflict detection, and
advisory policy recommendations based on risk and trust signals. Policy
intelligence is advisory: it never independently overrides base
authorization decisions.

Design rules (mandatory):
  * Policy evaluation is deterministic and fail-closed: default BLOCK.
  * A matching BLOCK policy always wins over ALLOW (most restrictive wins).
  * Policy recommendations are advisory only — they never auto-apply or
    independently grant/deny permission.
  * Organization-level isolation: policies never cross org boundaries.
  * Policy conflicts are detected and reported, not silently resolved.
  * Risk and trust are input signals for recommendations only.
  * Thread-safe.

Integrates with DynamicRiskIntelligenceEngine and AdvancedTrustManager as
optional inputs for risk-aware recommendations.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field, field_validator

from security.advanced_trust import AdvancedTrustManager, AdvancedTrustLevel
from security.contracts import PermissionScope, SecurityRequest
from security.enums import PolicyDecision
from security.exceptions import SecurityError
from security.risk_intelligence import DynamicRiskIntelligenceEngine, RiskLevel


class PolicyConditionType(str, Enum):
    """Types of policy conditions."""

    AGENT_ROLE = "agent_role"
    TIME_WINDOW = "time_window"
    SOURCE_IP = "source_ip"
    TRUST_LEVEL = "trust_level"
    RISK_LEVEL = "risk_level"


class PolicyConflictSeverity(str, Enum):
    """Severity of a detected policy conflict."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class PolicyRecommendationAction(str, Enum):
    """Advisory recommendation actions (never auto-applied)."""

    TIGHTEN = "tighten"
    LOOSEN = "loosen"
    ADD_REQUIRE_APPROVAL = "add_require_approval"
    REVOKE = "revoke"
    MONITOR = "monitor"


class SecurityPolicyError(SecurityError):
    """Raised when security policy operations fail."""


class SecurityPolicy(BaseModel):
    """Immutable security policy rule.

    Defines conditions under which a decision applies for a scope/resource
    within an organization.
    """

    model_config = {"frozen": True}

    policy_id: str = Field(
        default_factory=lambda: uuid.uuid4().hex,
        description="Unique policy identifier",
    )
    organization_id: str = Field(..., description="Owning organization")
    name: str = Field(..., description="Human-readable policy name")
    scope: PermissionScope = Field(..., description="Permission scope")
    resource_pattern: str = Field(
        ..., description="Tool/resource pattern (exact match or prefix)"
    )
    decision: PolicyDecision = Field(
        ..., description="ALLOW, BLOCK, or REQUIRE_APPROVAL"
    )
    priority: int = Field(
        default=0, description="Higher priority takes precedence on ties"
    )
    conditions: Dict[str, Any] = Field(
        default_factory=dict,
        description="Condition key/value pairs evaluated against context",
    )
    is_active: bool = Field(default=True, description="Whether the policy is active")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
    )

    @field_validator("organization_id", "name", "resource_pattern")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("created_at")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    def matches(
        self,
        *,
        scope: PermissionScope,
        resource: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Return True if this policy applies to the given request."""
        if not self.is_active:
            return False
        if self.scope != scope:
            return False
        # Resource pattern: exact match or prefix match
        if self.resource_pattern != resource and not resource.startswith(
            self.resource_pattern.rstrip("*")
        ):
            return False
        if context:
            for key, expected in self.conditions.items():
                if context.get(key) != expected:
                    return False
        return True


class PolicyEvaluation(BaseModel):
    """Result of evaluating security policies for a request."""

    model_config = {"frozen": True}

    request_id: str
    agent_id: str
    organization_id: str
    scope: PermissionScope
    resource: str
    decision: PolicyDecision
    reason: str = Field(..., description="Human-readable rationale")
    matched_policies: List[str] = Field(
        default_factory=list, description="IDs of policies that matched"
    )
    evaluated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
    )

    @property
    def is_allowed(self) -> bool:
        return self.decision == PolicyDecision.ALLOW

    @property
    def is_blocked(self) -> bool:
        return self.decision == PolicyDecision.BLOCK


class PolicyConflict(BaseModel):
    """A detected conflict between two policies."""

    model_config = {"frozen": True}

    conflict_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    policy_a_id: str
    policy_b_id: str
    organization_id: str
    severity: PolicyConflictSeverity
    reason: str
    detected_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
    )


class PolicyRecommendation(BaseModel):
    """An advisory policy recommendation (never auto-applied)."""

    model_config = {"frozen": True}

    recommendation_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    organization_id: str
    agent_id: Optional[str] = None
    action: PolicyRecommendationAction
    target_policy_id: Optional[str] = None
    reason: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    based_on: List[str] = Field(
        default_factory=list,
        description="Signals used (e.g. risk_level, trust_level)",
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
    )


# ---------------------------------------------------------------------------
# Security Policy Intelligence Engine
# ---------------------------------------------------------------------------


class SecurityPolicyIntelligenceEngine:
    """Thread-safe security policy intelligence service.

    Registers, evaluates, and analyzes security policies. Provides
    advisory recommendations based on risk and trust. Never independently
    overrides base authorization.
    """

    def __init__(
        self,
        *,
        trust_manager: Optional[AdvancedTrustManager] = None,
        risk_engine: Optional[DynamicRiskIntelligenceEngine] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._trust_manager = trust_manager
        self._risk_engine = risk_engine
        # organization_id -> list of SecurityPolicy
        self._policies: Dict[str, List[SecurityPolicy]] = {}

    # ------------------------------------------------------------------
    # Policy registration
    # ------------------------------------------------------------------

    def register_policy(self, policy: SecurityPolicy) -> None:
        """Register a security policy for its organization."""
        org = policy.organization_id.strip()
        with self._lock:
            self._policies.setdefault(org, []).append(policy)

    def get_policies(
        self, *, organization_id: str
    ) -> List[SecurityPolicy]:
        """Return all active policies for an organization."""
        org = organization_id.strip()
        with self._lock:
            return [
                p
                for p in self._policies.get(org, [])
                if p.is_active
            ]

    # ------------------------------------------------------------------
    # Policy evaluation
    # ------------------------------------------------------------------

    def evaluate(
        self,
        *,
        request: SecurityRequest,
        context: Optional[Dict[str, Any]] = None,
    ) -> PolicyEvaluation:
        """Evaluate security policies for a request.

        Fail-closed: default BLOCK. A matching BLOCK policy always wins.
        Among ALLOW/REQUIRE_APPROVAL matches, the highest priority wins;
        REQUIRE_APPROVAL is more restrictive than ALLOW.

        Never independently grants permission beyond base policy.
        """
        clean_agent = request.agent_id.strip()
        clean_org = request.organization_id.strip()
        context = context or {}

        with self._lock:
            policies = list(self.get_policies(organization_id=clean_org))

        matched: List[SecurityPolicy] = []
        for policy in policies:
            if policy.matches(
                scope=request.scope, resource=request.resource, context=context
            ):
                matched.append(policy)

        matched_ids = [p.policy_id for p in matched]

        if not matched:
            return PolicyEvaluation(
                request_id=request.request_id,
                agent_id=clean_agent,
                organization_id=clean_org,
                scope=request.scope,
                resource=request.resource,
                decision=PolicyDecision.BLOCK,
                reason="No matching security policy; default deny",
                matched_policies=[],
            )

        # Most restrictive decision wins: BLOCK > REQUIRE_APPROVAL > ALLOW
        decision_order = {
            PolicyDecision.BLOCK: 3,
            PolicyDecision.REQUIRE_APPROVAL: 2,
            PolicyDecision.ALLOW: 1,
        }
        best = max(matched, key=lambda p: (decision_order[p.decision], p.priority))
        decision = best.decision

        if decision == PolicyDecision.BLOCK:
            reason = f"Blocked by policy '{best.name}' (priority {best.priority})"
        elif decision == PolicyDecision.REQUIRE_APPROVAL:
            reason = (
                f"Approval required by policy '{best.name}' (priority {best.priority})"
            )
        else:
            reason = f"Allowed by policy '{best.name}' (priority {best.priority})"

        return PolicyEvaluation(
            request_id=request.request_id,
            agent_id=clean_agent,
            organization_id=clean_org,
            scope=request.scope,
            resource=request.resource,
            decision=decision,
            reason=reason,
            matched_policies=matched_ids,
        )

    # ------------------------------------------------------------------
    # Conflict detection
    # ------------------------------------------------------------------

    def detect_conflicts(
        self, *, organization_id: str
    ) -> List[PolicyConflict]:
        """Detect conflicting policies within an organization.

        Two policies conflict if they match the same scope/resource but
        have different decisions and overlapping conditions.
        """
        org = organization_id.strip()
        with self._lock:
            policies = list(self.get_policies(organization_id=org))

        conflicts: List[PolicyConflict] = []
        for i in range(len(policies)):
            for j in range(i + 1, len(policies)):
                a, b = policies[i], policies[j]
                if a.scope != b.scope:
                    continue
                # Same resource pattern => potential conflict
                if a.resource_pattern != b.resource_pattern:
                    continue
                if a.decision == b.decision:
                    continue
                severity = PolicyConflictSeverity.HIGH
                if PolicyDecision.BLOCK in {a.decision, b.decision}:
                    severity = PolicyConflictSeverity.CRITICAL
                conflicts.append(
                    PolicyConflict(
                        policy_a_id=a.policy_id,
                        policy_b_id=b.policy_id,
                        organization_id=org,
                        severity=severity,
                        reason=(
                            f"Policies '{a.name}' ({a.decision.value}) and "
                            f"'{b.name}' ({b.decision.value}) conflict on "
                            f"scope {a.scope.value} resource {a.resource_pattern}"
                        ),
                    )
                )
        return conflicts

    # ------------------------------------------------------------------
    # Advisory recommendations
    # ------------------------------------------------------------------

    def recommend_adjustments(
        self,
        *,
        organization_id: str,
        agent_id: Optional[str] = None,
    ) -> List[PolicyRecommendation]:
        """Produce advisory policy recommendations based on risk/trust.

        Recommendations are advisory only and never auto-applied.
        """
        clean_org = organization_id.strip()
        clean_agent = agent_id.strip() if agent_id else None
        recommendations: List[PolicyRecommendation] = []

        risk_level: Optional[RiskLevel] = None
        trust_level: Optional[AdvancedTrustLevel] = None
        based_on: List[str] = []

        if self._risk_engine is not None and clean_agent:
            assessment = self._risk_engine.assess_risk(
                agent_id=clean_agent, organization_id=clean_org
            )
            risk_level = assessment.level
            based_on.append("risk_level")

        if self._trust_manager is not None and clean_agent:
            ctx = self._trust_manager.evaluate_trust_context(
                agent_id=clean_agent, organization_id=clean_org
            )
            trust_level = ctx.level
            based_on.append("trust_level")

        # High risk => recommend tightening
        if risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
            recommendations.append(
                PolicyRecommendation(
                    organization_id=clean_org,
                    agent_id=clean_agent,
                    action=PolicyRecommendationAction.ADD_REQUIRE_APPROVAL,
                    reason=(
                        f"Agent risk is {risk_level.value}; consider requiring "
                        f"approval for sensitive operations"
                    ),
                    confidence=0.8,
                    based_on=based_on,
                )
            )

        # Low trust => recommend monitoring/tightening
        if trust_level == AdvancedTrustLevel.UNTRUSTED:
            recommendations.append(
                PolicyRecommendation(
                    organization_id=clean_org,
                    agent_id=clean_agent,
                    action=PolicyRecommendationAction.MONITOR,
                    reason=(
                        "Agent is untrusted; consider restricting execution "
                        "until trust is established"
                    ),
                    confidence=0.7,
                    based_on=based_on,
                )
            )

        # Policy conflicts => recommend review
        conflicts = self.detect_conflicts(organization_id=clean_org)
        if conflicts:
            recommendations.append(
                PolicyRecommendation(
                    organization_id=clean_org,
                    agent_id=None,
                    action=PolicyRecommendationAction.MONITOR,
                    reason=(
                        f"{len(conflicts)} policy conflict(s) detected; "
                        f"review to avoid inconsistent decisions"
                    ),
                    confidence=0.9,
                    based_on=["policy_conflict"],
                )
            )

        return recommendations


__all__ = [
    "PolicyConditionType",
    "PolicyConflictSeverity",
    "PolicyRecommendationAction",
    "SecurityPolicyError",
    "SecurityPolicy",
    "PolicyEvaluation",
    "PolicyConflict",
    "PolicyRecommendation",
    "SecurityPolicyIntelligenceEngine",
]
