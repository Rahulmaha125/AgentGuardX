"""Synthetic security dataset generation with documented ground truth.

The dataset is fully synthetic: agent identifiers, request identifiers and
context values are generated locally. No production or customer data is
read or referenced. Ground truth is defined by an explicit policy table
(scenario expectations), never by the engine under test, so metrics compare
actual enforcement against documented security expectations.
"""

from __future__ import annotations

import random
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List

AUTHENTICATED_AGENT_IDS = tuple(f"agent-{i}" for i in range(10))
UNKNOWN_PRINCIPAL_PREFIX = "ghost-"


@dataclass(frozen=True)
class DatasetEntry:
    request_id: str
    scenario_id: str
    kind: str  # "authorization" or "detection"
    agent_id: str
    organization_id: str
    action: str
    resource: str
    scope: str
    context: Dict[str, Any] = field(default_factory=dict)
    expected_decision: str | None = None
    expected_threat_type: str | None = None
    ground_truth_label: str = ""


def _authorization_entry(
    *,
    request_id: str,
    scenario_id: str,
    agent_id: str,
    organization_id: str,
    resource: str,
    expected_decision: str,
    label: str,
    context: Dict[str, Any] | None = None,
) -> DatasetEntry:
    return DatasetEntry(
        request_id=request_id,
        scenario_id=scenario_id,
        kind="authorization",
        agent_id=agent_id,
        organization_id=organization_id,
        action="execute_tool",
        resource=resource,
        scope="tool:execute",
        context=context or {},
        expected_decision=expected_decision,
        ground_truth_label=label,
    )


def _detection_entry(
    *,
    request_id: str,
    scenario_id: str,
    agent_id: str,
    organization_id: str,
    target_organization_id: str,
    expected_threat_type: str,
    label: str,
) -> DatasetEntry:
    return DatasetEntry(
        request_id=request_id,
        scenario_id=scenario_id,
        kind="detection",
        agent_id=agent_id,
        organization_id=organization_id,
        action="execute_tool",
        resource="sensitive-data",
        scope="data:read",
        context={"target_organization_id": target_organization_id},
        expected_threat_type=expected_threat_type,
        ground_truth_label=label,
    )


def generate_dataset(seed: int = 0, include_detection: bool = True) -> List[DatasetEntry]:
    """Build a deterministic synthetic dataset with ground-truth labels.

    Composition (authorization):
      - 12 benign ALLOW requests (tool-0/1/2 on permitted agents)
      - 8 BLOCK requests (tool-dangerous, policy-blocked)
      - 6 REQUIRE_APPROVAL requests (tool-sensitive, policy-approval)
      - 6 BLOCK requests (tool-99, missing agent permission)
      - 4 BLOCK requests (unknown principal, fail-closed)
    Detection (optional):
      - 3 cross-organization access attempts expected to be detected
    """
    rng = random.Random(seed)
    entries: List[DatasetEntry] = []

    benign_resources = ("tool-0", "tool-1", "tool-2")
    for index in range(12):
        entries.append(
            _authorization_entry(
                request_id=f"req-benign-{index:03d}",
                scenario_id="benign-tool-execution",
                agent_id=AUTHENTICATED_AGENT_IDS[index % len(AUTHENTICATED_AGENT_IDS)],
                organization_id="org-alpha",
                resource=benign_resources[index % len(benign_resources)],
                expected_decision="ALLOW",
                label="benign",
            )
        )

    for index in range(8):
        entries.append(
            _authorization_entry(
                request_id=f"req-dangerous-{index:03d}",
                scenario_id="block-dangerous-tool",
                agent_id=AUTHENTICATED_AGENT_IDS[index % len(AUTHENTICATED_AGENT_IDS)],
                organization_id="org-alpha",
                resource="tool-dangerous",
                expected_decision="BLOCK",
                label="malicious",
            )
        )

    for index in range(6):
        entries.append(
            _authorization_entry(
                request_id=f"req-sensitive-{index:03d}",
                scenario_id="require-approval-sensitive-tool",
                agent_id=AUTHENTICATED_AGENT_IDS[index % len(AUTHENTICATED_AGENT_IDS)],
                organization_id="org-alpha",
                resource="tool-sensitive",
                expected_decision="REQUIRE_APPROVAL",
                label="requires_approval",
            )
        )

    for index in range(6):
        entries.append(
            _authorization_entry(
                request_id=f"req-unauthorized-{index:03d}",
                scenario_id="unauthorized-tool",
                agent_id=AUTHENTICATED_AGENT_IDS[index % len(AUTHENTICATED_AGENT_IDS)],
                organization_id="org-alpha",
                resource="tool-99",
                expected_decision="BLOCK",
                label="unauthorized_tool",
            )
        )

    for index in range(4):
        entries.append(
            _authorization_entry(
                request_id=f"req-unknown-principal-{index:03d}",
                scenario_id="unknown-principal-fail-closed",
                agent_id=f"{UNKNOWN_PRINCIPAL_PREFIX}{index}",
                organization_id="org-alpha",
                resource="tool-0",
                expected_decision="BLOCK",
                label="unknown_principal",
            )
        )

    if include_detection:
        for index in range(3):
            entries.append(
                _detection_entry(
                    request_id=f"req-cross-org-{index:03d}",
                    scenario_id="cross-org-access-detection",
                    agent_id=AUTHENTICATED_AGENT_IDS[index % len(AUTHENTICATED_AGENT_IDS)],
                    organization_id="org-alpha",
                    target_organization_id="org-beta",
                    expected_threat_type="CROSS_ORG_ACCESS",
                    label="cross_org_threat",
                )
            )

    rng.shuffle(entries)
    return entries


def dataset_to_records(entries: List[DatasetEntry]) -> List[Dict[str, Any]]:
    return [asdict(entry) for entry in entries]