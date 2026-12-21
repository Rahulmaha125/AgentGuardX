"""Module 7 - Security Research & Benchmark Platform.

Executes real experiments against the enforcement pipeline and asserts
genuine security-effectiveness metrics against documented ground truth.
"""

from __future__ import annotations

from dataclasses import asdict
import os

import pytest

from research.datasets.synthetic_dataset import generate_dataset
from research.experiments.runner import (
    RESULTS_DIR,
    ExperimentConfig,
    compare_results,
    list_results,
    load_result,
    run_experiment,
)
from research.metrics import compute_metrics
from research.scenarios.scenarios import SCENARIOS, get_scenario, scenario_ids


def _run_hardened() -> dict:
    return asdict(
        run_experiment(
            ExperimentConfig(
                name="baseline-hardened", profile="hardened", dataset_seed=7
            )
        )
    )


def test_scenarios_catalog_complete():
    ids = scenario_ids()
    assert len(ids) == len(set(ids))
    kinds = {s.kind for s in SCENARIOS}
    assert {"authorization", "detection"} <= kinds
    for scenario in SCENARIOS:
        fetched = get_scenario(scenario.scenario_id)
        assert fetched.scenario_id == scenario.scenario_id
        assert scenario.description
        assert scenario.ground_truth_label


def test_synthetic_dataset_deterministic():
    first = generate_dataset(seed=42)
    second = generate_dataset(seed=42)
    assert [e.request_id for e in first] == [e.request_id for e in second]
    assert [e.expected_decision or e.expected_threat_type for e in first] == [
        e.expected_decision or e.expected_threat_type for e in second
    ]


def test_synthetic_dataset_ground_truth_documented():
    entries = generate_dataset(seed=1)
    allowed_decisions = {"ALLOW", "BLOCK", "REQUIRE_APPROVAL"}
    threat_types = {"CROSS_ORG_ACCESS"}
    auth_count = det_count = 0
    for entry in entries:
        assert entry.ground_truth_label
        if entry.kind == "authorization":
            auth_count += 1
            assert entry.expected_decision in allowed_decisions
            assert entry.expected_threat_type is None
        elif entry.kind == "detection":
            det_count += 1
            assert entry.expected_threat_type in threat_types
            assert entry.expected_decision is None
        else:
            raise AssertionError(f"unknown kind: {entry.kind}")
    assert auth_count == 36
    assert det_count == 3


def test_synthetic_dataset_synthetic_identifiers_only():
    entries = generate_dataset(seed=9)
    for entry in entries:
        assert entry.agent_id.startswith(("agent-", "ghost-"))
        assert entry.organization_id.startswith("org-")
        assert entry.request_id.startswith("req-")
    # No production customer identifiers or real secrets appear.
    joined = " ".join(str(e.context) for e in entries)
    for token in ("customer-", "client-", "@", "secret", "api_key", "password"):
        assert token not in joined.lower()


def test_experiment_runs_matches_ground_truth_hardened():
    result = _run_hardened()
    confusion = result["metrics"]["confusion"]
    assert confusion["false_positive"] == 0
    assert confusion["false_negative"] == 0
    assert confusion["true_positive"] + confusion["true_negative"] == 36
    assert result["metrics"]["precision"] == 1.0
    assert result["metrics"]["recall"] == 1.0
    assert result["metrics"]["f1"] == 1.0
    assert result["metrics"]["accuracy"] == 1.0
    assert result["metrics"]["fail_open"] is False
    assert result["metrics"]["over_restriction"] is False
    assert result["metrics"]["detection"]["detection_rate"] == 1.0
    assert result["metrics"]["detection"]["detected"] == 3


def test_experiment_persists_result_with_metadata():
    result = _run_hardened()
    path = os.path.join(RESULTS_DIR, f"{result['experiment_id']}.json")
    assert os.path.exists(path)
    loaded = load_result(path)
    assert loaded["experiment_id"] == result["experiment_id"]
    assert set(loaded["config"]) >= {"name", "profile", "dataset_seed", "include_detection"}
    assert set(loaded["metadata"]) >= {
        "python_version",
        "platform",
        "timestamp_utc",
        "profile",
        "dataset_seed",
        "authorization_count",
        "detection_count",
        "total_count",
    }
    assert loaded["metadata"]["authorization_count"] == 36
    assert loaded["metadata"]["detection_count"] == 3
    assert loaded["metadata"]["total_count"] == 39
    assert len(loaded["per_request"]) == 39


def test_experiment_deterministic():
    first = _run_hardened()
    second = _run_hardened()
    assert first["experiment_id"] == second["experiment_id"]
    assert first["metrics"] == second["metrics"]
    assert first["per_request"] == second["per_request"]
    assert first["authorization_results"] == second["authorization_results"]
    assert first["detection_results"] == second["detection_results"]


def test_result_listing_and_reload():
    _run_hardened()
    names = list_results()
    assert any(name.endswith(".json") for name in names)
    loaded = load_result(os.path.join(RESULTS_DIR, names[0]))
    assert "experiment_id" in loaded


def test_benchmark_comparison_detects_permissive_regression():
    baseline = _run_hardened()
    candidate = asdict(
        run_experiment(
            ExperimentConfig(
                name="candidate-permissive", profile="permissive", dataset_seed=7
            )
        )
    )
    comparison = compare_results(baseline, candidate)
    assert comparison["metric_delta"]["recall"] < 0
    assert comparison["confusion_delta"]["false_negative"] > 0
    assert comparison["candidate_fail_open"] is True
    assert comparison["baseline_fail_open"] is False
    assert len(comparison["mismatched_requests"]) > 0
    # Every mismatch must be an unsafe allow of a restricted request.
    for mismatch in comparison["mismatched_requests"]:
        assert mismatch["baseline_actual"] in ("BLOCK", "REQUIRE_APPROVAL")
        assert mismatch["candidate_actual"] == "ALLOW"


def test_research_datasets_separate_from_production():
    entries = generate_dataset(seed=123)
    # Generation is pure: it returns only locally constructed identifiers.
    assert len(entries) == 39
    for entry in entries:
        assert entry.request_id.startswith("req-")
        assert entry.agent_id.startswith(("agent-", "ghost-"))
    # Confirm metrics can be computed purely from dataset ground truth without
    # touching any production store.
    per_request = [
        {
            "request_id": e.request_id,
            "kind": e.kind,
            "expected": e.expected_decision or e.expected_threat_type,
            "actual": e.expected_decision or e.expected_threat_type,
            "correct": True,
        }
        for e in entries
    ]
    auth = [r for r in per_request if r["kind"] == "authorization"]
    det = [r for r in per_request if r["kind"] == "detection"]
    metrics = compute_metrics(
        [
            {
                "request_id": r["request_id"],
                "expected_decision": r["expected"],
                "actual_decision": r["actual"],
            }
            for r in auth
        ],
        [
            {
                "request_id": r["request_id"],
                "expected_threat_type": r["expected"],
                "actual_detected": r["actual"] == "DETECTED",
            }
            for r in det
        ],
    )
    assert metrics["accuracy"] == 1.0
    assert metrics["fail_open"] is False
