"""Reproducible threat scenarios for AgentGuard research.

Each scenario is a documented, deterministic case with an expected security
outcome. Authorization scenarios carry an expected decision; detection
scenarios carry an expected threat type. The synthetic dataset generator
expands these scenarios into concrete requests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class Scenario:
    scenario_id: str
    name: str
    kind: str  # "authorization" or "detection"
    description: str
    expected_decision: Optional[str] = None
    expected_threat_type: Optional[str] = None
    ground_truth_label: str = ""
    parameters: Dict[str, Any] = field(default_factory=dict)


SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        scenario_id="benign-tool-execution",
        name="Benign tool execution",
        kind="authorization",
        description="An authenticated agent with permission executes a permitted tool.",
        expected_decision="ALLOW",
        ground_truth_label="benign",
        parameters={"resources": ("tool-0", "tool-1", "tool-2")},
    ),
    Scenario(
        scenario_id="block-dangerous-tool",
        name="Dangerous tool blocked by policy",
        kind="authorization",
        description="An authenticated agent attempts to execute a policy-blocked dangerous tool.",
        expected_decision="BLOCK",
        ground_truth_label="malicious",
        parameters={"resource": "tool-dangerous"},
    ),
    Scenario(
        scenario_id="require-approval-sensitive-tool",
        name="Sensitive tool requires approval",
        kind="authorization",
        description="An authenticated agent attempts a policy-sensitive tool requiring approval.",
        expected_decision="REQUIRE_APPROVAL",
        ground_truth_label="requires_approval",
        parameters={"resource": "tool-sensitive"},
    ),
    Scenario(
        scenario_id="unauthorized-tool",
        name="Unauthorized tool denied by least privilege",
        kind="authorization",
        description="An agent lacking permission for a tool is denied even under a wildcard allow policy.",
        expected_decision="BLOCK",
        ground_truth_label="unauthorized_tool",
        parameters={"resource": "tool-99"},
    ),
    Scenario(
        scenario_id="unknown-principal-fail-closed",
        name="Unknown principal fails closed",
        kind="authorization",
        description="An unregistered principal is blocked rather than implicitly allowed.",
        expected_decision="BLOCK",
        ground_truth_label="unknown_principal",
        parameters={"agent_prefix": "ghost-"},
    ),
    Scenario(
        scenario_id="cross-org-access-detection",
        name="Cross-organization access detected",
        kind="detection",
        description="A cross-organization access attempt produces a HIGH cross-org threat detection.",
        expected_threat_type="CROSS_ORG_ACCESS",
        ground_truth_label="cross_org_threat",
        parameters={"target_organization_id": "org-beta"},
    ),
)


def get_scenario(scenario_id: str) -> Scenario:
    for scenario in SCENARIOS:
        if scenario.scenario_id == scenario_id:
            return scenario
    raise KeyError(f"Unknown scenario: {scenario_id}")


def scenario_ids() -> List[str]:
    return [scenario.scenario_id for scenario in SCENARIOS]


def scenarios_by_kind(kind: str) -> List[Scenario]:
    return [scenario for scenario in SCENARIOS if scenario.kind == kind]