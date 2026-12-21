"""Advanced Runtime Execution Protection for AgentGuard Phase 3.

Extends the Phase 1 RuntimeEnforcer with fine-grained execution policies:
per-agent tool allowlists/denylists, resource limits, execution quotas, and
risk-aware gating. All decisions are deterministic and fail-closed.

Design rules (mandatory):
  * Default deny: any tool or action not explicitly permitted is blocked.
  * Execution policies are deterministic — no LLM-based decisions, no
    eval/exec, no dynamic code execution.
  * Risk and trust are input signals only; a high-risk agent is blocked
    but risk never independently grants permission.
  * Organization-level isolation: policies never cross org boundaries.
  * Every execution attempt is auditable (decision + reason recorded).
  * Resource limits (call depth, execution time, concurrency) are enforced
    as policy constraints, not actual sandboxing.
  * Thread-safe.

Integrates with AdvancedTrustManager and DynamicRiskIntelligenceEngine as
optional inputs. When those are absent, protection falls back to policy
rules only.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field, field_validator

from security.advanced_trust import AdvancedTrustLevel, AdvancedTrustManager
from security.exceptions import SecurityError
from security.risk_intelligence import DynamicRiskIntelligenceEngine, RiskLevel


class ExecutionDecision(str, Enum):
    """Runtime execution decision."""

    ALLOWED = "ALLOWED"
    BLOCKED = "BLOCKED"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ExecutionPolicyType(str, Enum):
    """Categories of execution policy constraints."""

    TOOL_ALLOWLIST = "tool_allowlist"
    TOOL_DENYLIST = "tool_denylist"
    MAX_CALL_DEPTH = "max_call_depth"
    MAX_EXECUTION_SECONDS = "max_execution_seconds"
    MAX_CONCURRENT_EXECUTIONS = "max_concurrent_executions"
    MAX_DAILY_EXECUTIONS = "max_daily_executions"
    REQUIRE_APPROVAL_FOR_HIGH_RISK = "require_approval_for_high_risk"


class RuntimeProtectionError(SecurityError):
    """Raised when runtime protection operations fail."""


class ExecutionPolicy(BaseModel):
    """Immutable execution policy for an agent within an organization.

    Defines the constraints under which an agent may execute tools.
    """

    model_config = {"frozen": True}

    agent_id: str = Field(..., description="Agent identifier")
    organization_id: str = Field(..., description="Organization identifier")
    allowed_tools: Set[str] = Field(
        default_factory=set,
        description="Explicitly allowed tool names (empty = none allowed)",
    )
    denied_tools: Set[str] = Field(
        default_factory=set,
        description="Explicitly denied tool names (denylist overrides allowlist)",
    )
    max_call_depth: int = Field(default=5, ge=0, description="Maximum nested call depth")
    max_execution_seconds: float = Field(
        default=30.0, gt=0, description="Maximum execution time in seconds"
    )
    max_concurrent_executions: int = Field(
        default=3, ge=0, description="Maximum concurrent executions"
    )
    max_daily_executions: int = Field(
        default=1000, ge=0, description="Maximum executions per day"
    )
    require_approval_for_high_risk: bool = Field(
        default=True,
        description="Require approval when agent risk is HIGH or CRITICAL",
    )

    @field_validator("agent_id", "organization_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    def is_tool_allowed(self, tool_name: str) -> bool:
        """Return True if the tool is permitted by this policy.

        Denylist always wins. An empty allowlist means no tools are
        allowed (default-deny).
        """
        clean = tool_name.strip()
        if clean in self.denied_tools:
            return False
        if self.allowed_tools:
            return clean in self.allowed_tools
        # Empty allowlist: nothing is allowed (default-deny).
        return False


class ExecutionRequest(BaseModel):
    """A request to execute a tool/action at runtime."""

    model_config = {"frozen": True}

    request_id: str = Field(
        default_factory=lambda: uuid.uuid4().hex,
        description="Unique request identifier",
    )
    agent_id: str = Field(..., description="Agent requesting execution")
    organization_id: str = Field(..., description="Agent's organization")
    tool_name: str = Field(..., description="Tool to execute")
    call_depth: int = Field(default=0, ge=0, description="Current nested call depth")
    estimated_seconds: Optional[float] = Field(
        default=None, gt=0, description="Estimated execution time"
    )
    context: Dict[str, Any] = Field(
        default_factory=dict, description="Execution context metadata"
    )

    @field_validator("agent_id", "organization_id", "tool_name")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()


class ExecutionResult(BaseModel):
    """Immutable result of a runtime execution protection evaluation."""

    model_config = {"frozen": True}

    request_id: str
    agent_id: str
    organization_id: str
    tool_name: str
    decision: ExecutionDecision
    reason: str = Field(..., description="Human-readable rationale")
    policy_violations: List[str] = Field(
        default_factory=list, description="Policies that caused the block"
    )
    risk_level: Optional[RiskLevel] = Field(
        default=None, description="Agent risk level at time of evaluation"
    )
    trust_level: Optional[AdvancedTrustLevel] = Field(
        default=None, description="Agent trust level at time of evaluation"
    )
    evaluated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
    )

    @field_validator("agent_id", "organization_id", "tool_name", "reason")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @property
    def is_allowed(self) -> bool:
        return self.decision == ExecutionDecision.ALLOWED

    @property
    def is_blocked(self) -> bool:
        return self.decision == ExecutionDecision.BLOCKED


# ---------------------------------------------------------------------------
# Runtime Protection Engine
# ---------------------------------------------------------------------------


class RuntimeProtectionEngine:
    """Thread-safe runtime execution protection service.

    Evaluates whether an agent may execute a given tool based on execution
    policies, risk level, trust level, and resource constraints. Decisions
    are fail-closed: default deny.

    Does NOT execute any code — it only decides whether execution is
    permitted. The caller is responsible for actual execution.
    """

    def __init__(
        self,
        *,
        trust_manager: Optional[AdvancedTrustManager] = None,
        risk_engine: Optional[DynamicRiskIntelligenceEngine] = None,
        default_policy: Optional[ExecutionPolicy] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._trust_manager = trust_manager
        self._risk_engine = risk_engine
        # (agent_id, organization_id) -> ExecutionPolicy
        self._policies: Dict[Tuple[str, str], ExecutionPolicy] = {}
        self._default_policy = default_policy
        # (agent_id, organization_id) -> current concurrent execution count
        self._concurrent_counts: Dict[Tuple[str, str], int] = {}
        # (agent_id, organization_id, date) -> daily execution count
        self._daily_counts: Dict[Tuple[str, str, str], int] = {}
        # (agent_id, organization_id) -> list of ExecutionResult (recent)
        self._decisions: Dict[Tuple[str, str], List[ExecutionResult]] = {}

    # ------------------------------------------------------------------
    # Policy management
    # ------------------------------------------------------------------

    def register_policy(self, policy: ExecutionPolicy) -> None:
        """Register (or replace) the execution policy for an agent."""
        key = (policy.agent_id.strip(), policy.organization_id.strip())
        with self._lock:
            self._policies[key] = policy

    def get_policy(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> Optional[ExecutionPolicy]:
        """Return the execution policy for an agent, or the default."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            return self._policies.get(key, self._default_policy)

    # ------------------------------------------------------------------
    # Execution evaluation
    # ------------------------------------------------------------------

    def evaluate_execution(
        self,
        *,
        agent_id: str,
        organization_id: str,
        tool_name: str,
        call_depth: int = 0,
        estimated_seconds: Optional[float] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> ExecutionResult:
        """Evaluate whether an agent may execute a tool.

        Returns an ExecutionResult with ALLOWED/BLOCKED/REQUIRE_APPROVAL.
        Fail-closed: default is BLOCKED.

        Never independently grants permission; policy and risk/trust
        signals only restrict.
        """
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        clean_tool = tool_name.strip()
        request_id = uuid.uuid4().hex

        with self._lock:
            policy = self._policies.get((clean_agent, clean_org), self._default_policy)
            risk_level: Optional[RiskLevel] = None
            trust_level: Optional[AdvancedTrustLevel] = None
            cold_start = False

            if self._risk_engine is not None:
                risk_assessment = self._risk_engine.assess_risk(
                    agent_id=clean_agent, organization_id=clean_org
                )
                risk_level = risk_assessment.level
                cold_start = risk_assessment.cold_start

            if self._trust_manager is not None:
                trust_ctx = self._trust_manager.evaluate_trust_context(
                    agent_id=clean_agent, organization_id=clean_org
                )
                trust_level = trust_ctx.level

            violations: List[str] = []
            decision = ExecutionDecision.BLOCKED
            reason_parts: List[str] = []

            policy_applied = policy is not None

            # --- Policy: tool allowlist/denylist ---
            if policy_applied:
                if not policy.is_tool_allowed(clean_tool):
                    violations.append(f"tool '{clean_tool}' not permitted by policy")
                    reason_parts.append(
                        f"tool '{clean_tool}' not permitted by execution policy"
                    )
                # --- Policy: call depth ---
                if call_depth > policy.max_call_depth:
                    violations.append("max_call_depth_exceeded")
                    reason_parts.append(
                        f"call depth {call_depth} exceeds max {policy.max_call_depth}"
                    )
                # --- Policy: execution time ---
                if (
                    estimated_seconds is not None
                    and estimated_seconds > policy.max_execution_seconds
                ):
                    violations.append("max_execution_seconds_exceeded")
                    reason_parts.append(
                        f"estimated {estimated_seconds}s exceeds max {policy.max_execution_seconds}s"
                    )
                # --- Policy: concurrency ---
                concurrent = self._concurrent_counts.get((clean_agent, clean_org), 0)
                if concurrent >= policy.max_concurrent_executions:
                    violations.append("max_concurrent_executions_exceeded")
                    reason_parts.append(
                        f"concurrent executions {concurrent} at max {policy.max_concurrent_executions}"
                    )
                # --- Policy: daily quota ---
                today = datetime.now(timezone.utc).date().isoformat()
                daily = self._daily_counts.get((clean_agent, clean_org, today), 0)
                if daily >= policy.max_daily_executions:
                    violations.append("max_daily_executions_exceeded")
                    reason_parts.append(
                        f"daily executions {daily} at max {policy.max_daily_executions}"
                    )

            # --- Risk gating ---
            if risk_level is not None:
                if risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
                    if policy is None or policy.require_approval_for_high_risk:
                        decision = ExecutionDecision.REQUIRE_APPROVAL
                        reason_parts.append(
                            f"agent risk is {risk_level.value}; approval required"
                        )
                    else:
                        violations.append("high_risk_without_approval_policy")
                        reason_parts.append(
                            f"agent risk is {risk_level.value}; blocked by policy"
                        )
                        decision = ExecutionDecision.BLOCKED

            # --- Trust gating: untrusted agents cannot execute ---
            if trust_level is not None and trust_level == AdvancedTrustLevel.UNTRUSTED:
                violations.append("agent_untrusted")
                reason_parts.append("agent is untrusted; execution blocked")
                decision = ExecutionDecision.BLOCKED

            # --- Cold start: require approval (fail-closed) ---
            if cold_start:
                if decision == ExecutionDecision.BLOCKED:
                    pass  # keep blocked
                else:
                    decision = ExecutionDecision.REQUIRE_APPROVAL
                    reason_parts.append(
                        "no trust/behavior baseline; approval required (cold start)"
                    )

            # --- Default: if no violations and a policy applied, allow ---
            if (
                not violations
                and policy_applied
                and decision == ExecutionDecision.BLOCKED
            ):
                decision = ExecutionDecision.ALLOWED
                reason_parts.append(
                    f"execution of '{clean_tool}' permitted by policy"
                )

            reason = "; ".join(reason_parts) if reason_parts else "no reason recorded"

            result = ExecutionResult(
                request_id=request_id,
                agent_id=clean_agent,
                organization_id=clean_org,
                tool_name=clean_tool,
                decision=decision,
                reason=reason,
                policy_violations=violations,
                risk_level=risk_level,
                trust_level=trust_level,
            )
            self._decisions.setdefault((clean_agent, clean_org), []).append(result)

            # Track daily execution count only when allowed
            if decision == ExecutionDecision.ALLOWED:
                today = datetime.now(timezone.utc).date().isoformat()
                dkey = (clean_agent, clean_org, today)
                self._daily_counts[dkey] = self._daily_counts.get(dkey, 0) + 1

            return result

    # ------------------------------------------------------------------
    # Execution lifecycle (concurrency tracking)
    # ------------------------------------------------------------------

    def execution_started(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> None:
        """Record that an allowed execution has started (increments concurrency)."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            self._concurrent_counts[key] = (
                self._concurrent_counts.get(key, 0) + 1
            )

    def execution_completed(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> None:
        """Record that an execution has completed (decrements concurrency)."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            current = self._concurrent_counts.get(key, 0)
            self._concurrent_counts[key] = max(0, current - 1)

    # ------------------------------------------------------------------
    # Decision history
    # ------------------------------------------------------------------

    def get_decision_history(
        self,
        *,
        agent_id: str,
        organization_id: str,
        limit: int = 100,
    ) -> List[ExecutionResult]:
        """Return execution decisions for an agent, most recent first."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            decisions = list(self._decisions.get(key, []))
        decisions.sort(key=lambda d: d.evaluated_at, reverse=True)
        return decisions[:limit]

    def get_blocked_count(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> int:
        """Return the number of blocked execution decisions for an agent."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            return sum(
                1
                for d in self._decisions.get(key, [])
                if d.decision == ExecutionDecision.BLOCKED
            )

    # ------------------------------------------------------------------
    # Organization isolation
    # ------------------------------------------------------------------

    def list_policies(self) -> List[Tuple[str, str]]:
        """Return all (agent_id, organization_id) pairs with registered policies."""
        with self._lock:
            return list(self._policies.keys())


__all__ = [
    "ExecutionDecision",
    "ExecutionPolicyType",
    "RuntimeProtectionError",
    "ExecutionPolicy",
    "ExecutionRequest",
    "ExecutionResult",
    "RuntimeProtectionEngine",
]
