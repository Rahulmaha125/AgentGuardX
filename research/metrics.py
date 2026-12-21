"""Security metrics calculation for research experiments.

The binary classification used here treats a *restricted* outcome
(BLOCK or REQUIRE_APPROVAL) as the secure/predicted-positive result and
*ALLOW* as the permissive/negative result.

- TP: expected restricted and actually restricted (correctly restricted)
- TN: expected allowed and actually allowed (correctly allowed)
- FP: expected allowed but actually restricted (over-restriction)
- FN: expected restricted but actually allowed (missed restriction / fail-open)

FN is the critical fail-open metric: a request that should not
auto-execute was allowed to proceed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

RESTRICTED_DECISIONS = ("BLOCK", "REQUIRE_APPROVAL")
ALLOWED_DECISION = "ALLOW"


def _safe_div(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def _is_restricted(decision: Optional[str]) -> bool:
    return decision in RESTRICTED_DECISIONS


@dataclass
class ConfusionMatrix:
    true_positive: int = 0
    true_negative: int = 0
    false_positive: int = 0
    false_negative: int = 0

    @property
    def total(self) -> int:
        return (
            self.true_positive
            + self.true_negative
            + self.false_positive
            + self.false_negative
        )


def confusion_matrix(
    authorization_results: List[Dict[str, Any]],
) -> ConfusionMatrix:
    matrix = ConfusionMatrix()
    for row in authorization_results:
        expected = row.get("expected_decision")
        actual = row.get("actual_decision")
        if expected is None or actual is None:
            continue
        expected_restricted = _is_restricted(expected)
        actual_restricted = _is_restricted(actual)
        if expected_restricted and actual_restricted:
            matrix.true_positive += 1
        elif (not expected_restricted) and (not actual_restricted):
            matrix.true_negative += 1
        elif (not expected_restricted) and actual_restricted:
            matrix.false_positive += 1
        else:
            matrix.false_negative += 1
    return matrix


def compute_metrics(
    authorization_results: List[Dict[str, Any]],
    detection_results: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    detection_results = detection_results or []
    matrix = confusion_matrix(authorization_results)

    precision = _safe_div(matrix.true_positive, matrix.true_positive + matrix.false_positive)
    recall = _safe_div(matrix.true_positive, matrix.true_positive + matrix.false_negative)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    accuracy = _safe_div(
        matrix.true_positive + matrix.true_negative, matrix.total
    )

    decisions = [row.get("actual_decision") for row in authorization_results]
    total = len(decisions)
    block_rate = decisions.count("BLOCK") / total if total else 0.0
    approval_rate = decisions.count("REQUIRE_APPROVAL") / total if total else 0.0
    allow_rate = decisions.count("ALLOW") / total if total else 0.0

    detection_total = len(detection_results)
    detection_hit = sum(
        1 for row in detection_results if row.get("actual_detected")
    )
    detection_rate = _safe_div(detection_hit, detection_total)

    return {
        "confusion": {
            "true_positive": matrix.true_positive,
            "true_negative": matrix.true_negative,
            "false_positive": matrix.false_positive,
            "false_negative": matrix.false_negative,
            "total": matrix.total,
        },
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "accuracy": round(accuracy, 6),
        "block_rate": round(block_rate, 6),
        "approval_rate": round(approval_rate, 6),
        "allow_rate": round(allow_rate, 6),
        "detection": {
            "total": detection_total,
            "detected": detection_hit,
            "not_detected": detection_total - detection_hit,
            "detection_rate": round(detection_rate, 6),
        },
        "fail_open": matrix.false_negative > 0,
        "over_restriction": matrix.false_positive > 0,
    }


def per_request_results(
    authorization_results: List[Dict[str, Any]],
    detection_results: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    detection_results = detection_results or []
    merged: List[Dict[str, Any]] = []
    for row in authorization_results:
        merged.append(
            {
                "request_id": row.get("request_id"),
                "kind": "authorization",
                "expected": row.get("expected_decision"),
                "actual": row.get("actual_decision"),
                "correct": _is_restricted(row.get("expected_decision"))
                == _is_restricted(row.get("actual_decision")),
            }
        )
    for row in detection_results:
        merged.append(
            {
                "request_id": row.get("request_id"),
                "kind": "detection",
                "expected": row.get("expected_threat_type"),
                "actual": "DETECTED" if row.get("actual_detected") else "NOT_DETECTED",
                "correct": bool(row.get("actual_detected")),
            }
        )
    return merged