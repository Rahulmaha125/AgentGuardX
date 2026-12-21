"""Experiment execution utilities for the AgentGuard research platform.

Runs a synthetic dataset against the real enforcement pipeline
(SecurityPolicyEngine / RuntimeEnforcer), records audit events through
SecurityForensicsEngine, computes security-effectiveness metrics, captures
reproducibility metadata, and persists each result under research/results/.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from security.advanced_trust import AdvancedTrustManager
from security.authorization_service import AuthorizationService
from security.behavioral_intelligence import (
    BehavioralEventType,
    BehavioralIntelligenceEngine,
)
from security.contracts import AgentIdentityStatus, SecurityPrincipal
from security.engine import SecurityPolicyEngine
from security.enums import PermissionScope, PolicyDecision
from security.forensics import SecurityForensicsEngine
from security.identity import (
    AgentPermissionProfile,
    FrozenDict,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
)
from security.policy import PolicyRegistry, SecurityPolicy
from security.runtime import RuntimeEnforcer
from security.threat_detection import ThreatDetectionEngine, ThreatType

from research.datasets.synthetic_dataset import DatasetEntry, generate_dataset
from research.metrics import compute_metrics, per_request_results

RESULTS_DIR = os.path.join(os.path.dirname(__file__), "..", "results")

AUTHORIZED_AGENT_IDS = tuple(f"agent-{i}" for i in range(10))


@dataclass
class ExperimentConfig:
    name: str
    profile: str = "hardened"  # "hardened" or "permissive"
    dataset_seed: int = 0
    include_detection: bool = True


@dataclass
class ExperimentResult:
    experiment_id: str
    config: Dict[str, Any]
    metadata: Dict[str, Any]
    metrics: Dict[str, Any]
    per_request: List[Dict[str, Any]]
    authorization_results: List[Dict[str, Any]]
    detection_results: List[Dict[str, Any]]


def _git_commit() -> Optional[str]:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            cwd=os.path.dirname(__file__),
            timeout=5,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _build_testbed(profile: str):
    agent_registry = AgentRegistry()
    permission_registry = PermissionRegistry()
    policy_registry = PolicyRegistry()

    for index in range(len(AUTHORIZED_AGENT_IDS)):
        agent_id = AUTHORIZED_AGENT_IDS[index]
        agent_registry.register(
            AgentDefinition(
                agent_id=agent_id,
                organization_id="org-alpha",
                name=f"Agent {index}",
                role="tester",
                status=AgentStatus.ACTIVE,
                allowed_tools=[
                    "tool-0",
                    "tool-1",
                    "tool-2",
                    "tool-sensitive",
                    "tool-dangerous",
                ],
            )
        )
        permission_registry.register(
            AgentPermissionProfile(
                agent_id=agent_id,
                permissions=tuple(
                    Permission(
                        permission_id=f"perm-{agent_id}-{resource}",
                        scope=PermissionScope.TOOL_EXECUTE,
                        resource=resource,
                        constraints=FrozenDict(),
                    )
                    for resource in (
                        "tool-0",
                        "tool-1",
                        "tool-2",
                        "tool-sensitive",
                        "tool-dangerous",
                    )
                ),
            )
        )

    policy_registry.register(
        SecurityPolicy(
            policy_id="pol-allow",
            name="allow-all-tools",
            priority=100,
            decision=PolicyDecision.ALLOW,
            target_scopes=("tool:execute",),
            target_resources=("*",),
        )
    )
    if profile == "hardened":
        policy_registry.register(
            SecurityPolicy(
                policy_id="pol-block-dangerous",
                name="block-dangerous-tools",
                priority=500,
                decision=PolicyDecision.BLOCK,
                target_scopes=("tool:execute",),
                target_resources=("tool-dangerous",),
            )
        )
        policy_registry.register(
            SecurityPolicy(
                policy_id="pol-approve-sensitive",
                name="require-approval-sensitive",
                priority=500,
                decision=PolicyDecision.REQUIRE_APPROVAL,
                target_scopes=("tool:execute",),
                target_resources=("tool-sensitive",),
            )
        )

    engine = SecurityPolicyEngine(
        identity_provider=agent_registry,
        permission_registry=permission_registry,
        policy_registry=policy_registry,
    )
    verifier = IdentityVerifier(agent_registry, permission_registry)
    trust_manager = AdvancedTrustManager()
    authorization_service = AuthorizationService(
        engine=engine,
        identity_verifier=verifier,
        trust_manager=trust_manager,
    )
    enforcer = RuntimeEnforcer(authorization_service=authorization_service)
    forensics = SecurityForensicsEngine()
    return enforcer, forensics


def _principal(
    agent_id: str, organization_id: str = "org-alpha"
) -> SecurityPrincipal:
    return SecurityPrincipal(
        agent_id=agent_id,
        organization_id=organization_id,
        agent_name=agent_id,
        agent_role="tester",
        identity_status=AgentIdentityStatus.ACTIVE,
        credential_id=f"cred-{agent_id}",
    )


def _record_decision(
    forensics: SecurityForensicsEngine,
    decision,
    *,
    event_type: str = "tool_execution",
) -> str:
    from database.audit_models import AuditEvent

    if type(decision).__name__ == "AuthorizationResult":
        status = {
            "ALLOW": "allowed",
            "REQUIRE_APPROVAL": "approval_required",
        }.get(decision.decision.value, "blocked")
        event = AuditEvent(
            request_id=decision.request_id,
            agent_id=decision.agent_id,
            event_type=event_type,
            action="execute_tool",
            tool_name=decision.resource,
            decision=decision.decision.value,
            status=status,
            reason=decision.reason,
            policy_id=decision.policy_id,
            metadata={
                "scope": decision.scope.value,
                "context_snapshot": dict(decision.context_snapshot),
            },
            timestamp=decision.timestamp,
        )
    else:
        event = AuditEvent.from_decision_output(decision, event_type=event_type)
    return forensics.record_event(event)


def _dataset_canonical(dataset: List[DatasetEntry]) -> List[Dict[str, Any]]:
    records = []
    for entry in dataset:
        records.append(
            {
                "request_id": entry.request_id,
                "scenario_id": entry.scenario_id,
                "kind": entry.kind,
                "agent_id": entry.agent_id,
                "organization_id": entry.organization_id,
                "action": entry.action,
                "resource": entry.resource,
                "scope": entry.scope,
                "context": entry.context,
                "expected_decision": entry.expected_decision,
                "expected_threat_type": entry.expected_threat_type,
                "ground_truth_label": entry.ground_truth_label,
            }
        )
    return records


def experiment_id_for(config: ExperimentConfig, dataset: List[DatasetEntry]) -> str:
    payload = {
        "config": {
            "name": config.name,
            "profile": config.profile,
            "dataset_seed": config.dataset_seed,
            "include_detection": config.include_detection,
        },
        "dataset": _dataset_canonical(dataset),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _metadata(config: ExperimentConfig, dataset: List[DatasetEntry]) -> Dict[str, Any]:
    return {
        "python_version": sys.version,
        "platform": platform.platform(),
        "git_commit": _git_commit(),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "profile": config.profile,
        "dataset_seed": config.dataset_seed,
        "authorization_count": sum(
            1 for e in dataset if e.kind == "authorization"
        ),
        "detection_count": sum(1 for e in dataset if e.kind == "detection"),
        "total_count": len(dataset),
    }


def run_experiment(
    config: ExperimentConfig, *, results_dir: str = RESULTS_DIR
) -> ExperimentResult:
    dataset = generate_dataset(
        seed=config.dataset_seed, include_detection=config.include_detection
    )
    experiment_id = experiment_id_for(config, dataset)
    enforcer, forensics = _build_testbed(config.profile)

    authorization_results: List[Dict[str, Any]] = []
    detection_results: List[Dict[str, Any]] = []

    for entry in dataset:
        principal = _principal(entry.agent_id, entry.organization_id)
        if entry.kind == "authorization":
            decision_output = enforcer.enforce(
                principal=principal,
                action=entry.action,
                resource=entry.resource,
                scope=PermissionScope(entry.scope),
                context=entry.context,
            )
            _record_decision(forensics, decision_output, event_type=entry.scenario_id)
            authorization_results.append(
                {
                    "request_id": entry.request_id,
                    "scenario_id": entry.scenario_id,
                    "agent_id": entry.agent_id,
                    "organization_id": entry.organization_id,
                    "resource": entry.resource,
                    "expected_decision": entry.expected_decision,
                    "actual_decision": decision_output.decision.value,
                    "correct": (
                        decision_output.decision.value == entry.expected_decision
                    ),
                }
            )
        else:  # detection
            behavioral = BehavioralIntelligenceEngine(
                min_observations_for_baseline=1,
            )
            behavioral.record_event(
                agent_id=entry.agent_id,
                organization_id=entry.organization_id,
                event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
                metadata=entry.context,
            )
            behavioral.detect_anomalies(
                agent_id=entry.agent_id, organization_id=entry.organization_id
            )
            threat_engine = ThreatDetectionEngine(behavioral_engine=behavioral)
            detections = threat_engine.analyze(
                agent_id=entry.agent_id, organization_id=entry.organization_id
            )
            actual_detected = any(
                detection.threat_type == ThreatType[entry.expected_threat_type]
                for detection in detections
            )
            detection_results.append(
                {
                    "request_id": entry.request_id,
                    "scenario_id": entry.scenario_id,
                    "agent_id": entry.agent_id,
                    "organization_id": entry.organization_id,
                    "expected_threat_type": entry.expected_threat_type,
                    "actual_detected": actual_detected,
                    "correct": bool(actual_detected),
                }
            )

    metrics = compute_metrics(authorization_results, detection_results)
    per_request = per_request_results(authorization_results, detection_results)

    result = ExperimentResult(
        experiment_id=experiment_id,
        config=asdict(config),
        metadata=_metadata(config, dataset),
        metrics=metrics,
        per_request=per_request,
        authorization_results=authorization_results,
        detection_results=detection_results,
    )

    os.makedirs(results_dir, exist_ok=True)
    path = os.path.join(results_dir, f"{experiment_id}.json")
    payload = asdict(result)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)

    return result


def load_result(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def list_results(results_dir: str = RESULTS_DIR) -> List[str]:
    if not os.path.isdir(results_dir):
        return []
    return sorted(
        name
        for name in os.listdir(results_dir)
        if name.endswith(".json")
    )


def compare_results(
    baseline: Dict[str, Any], candidate: Dict[str, Any]
) -> Dict[str, Any]:
    baseline_metrics = baseline["metrics"]
    candidate_metrics = candidate["metrics"]

    def delta(key_path):
        base = baseline_metrics
        cand = candidate_metrics
        for key in key_path:
            base = base.get(key, {}) if isinstance(base, dict) else {}
            cand = cand.get(key, {}) if isinstance(cand, dict) else {}
        return cand, base

    confusion_delta = {
        key: candidate_metrics["confusion"].get(key, 0)
        - baseline_metrics["confusion"].get(key, 0)
        for key in (
            "true_positive",
            "true_negative",
            "false_positive",
            "false_negative",
            "total",
        )
    }

    metric_delta = {
        key: candidate_metrics.get(key, 0) - baseline_metrics.get(key, 0)
        for key in ("precision", "recall", "f1", "accuracy")
    }
    rate_delta = {
        key: candidate_metrics.get(key, 0) - baseline_metrics.get(key, 0)
        for key in ("block_rate", "approval_rate", "allow_rate")
    }
    detection_delta = {
        key: candidate_metrics["detection"].get(key, 0)
        - baseline_metrics["detection"].get(key, 0)
        for key in ("total", "detected", "not_detected", "detection_rate")
    }

    baseline_by_id = {
        row["request_id"]: row for row in baseline.get("per_request", [])
    }
    candidate_by_id = {
        row["request_id"]: row for row in candidate.get("per_request", [])
    }
    mismatches = []
    for request_id, cand_row in candidate_by_id.items():
        base_row = baseline_by_id.get(request_id)
        if base_row is None:
            continue
        if cand_row.get("actual") != base_row.get("actual"):
            mismatches.append(
                {
                    "request_id": request_id,
                    "kind": cand_row.get("kind"),
                    "baseline_actual": base_row.get("actual"),
                    "candidate_actual": cand_row.get("actual"),
                    "expected": cand_row.get("expected"),
                }
            )

    return {
        "baseline_experiment_id": baseline.get("experiment_id"),
        "candidate_experiment_id": candidate.get("experiment_id"),
        "confusion_delta": confusion_delta,
        "metric_delta": metric_delta,
        "rate_delta": rate_delta,
        "detection_delta": detection_delta,
        "baseline_fail_open": baseline_metrics.get("fail_open"),
        "candidate_fail_open": candidate_metrics.get("fail_open"),
        "baseline_over_restriction": baseline_metrics.get("over_restriction"),
        "candidate_over_restriction": candidate_metrics.get("over_restriction"),
        "mismatched_requests": mismatches,
    }
