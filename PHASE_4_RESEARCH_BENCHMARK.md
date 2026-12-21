# AgentGuard Phase 4 Research Benchmark

## Source
Module 7 – `tests/research/test_research_platform.py` (10 tests, PASS).

## Platform components
- `research/scenarios/scenarios.py` — 6 documented, reproducible threat scenarios (benign tool execution, dangerous-tool block, sensitive-tool approval, unauthorized tool, unknown-principal fail-closed, cross-org access detection), each with expected decision/threat type and documented ground-truth label.
- `research/datasets/synthetic_dataset.py` — deterministic synthetic dataset generator (seeded). Produces 36 authorization entries + 3 detection entries = 39 total, with ground-truth labels. Fully synthetic identifiers (`agent-*`, `ghost-*`, `req-*`); no production or customer data read or referenced.
- `research/experiments/runner.py` — experiment execution utility: builds a real testbed (SecurityPolicyEngine / RuntimeEnforcer / SecurityForensicsEngine), runs each dataset entry through the actual enforcement pipeline, records audit events, computes metrics, captures reproducibility metadata, and persists each result as JSON under `research/results/`.
- `research/metrics.py` — metrics calculation: TP/TN/FP/FN (restricted vs allowed), precision, recall, F1, accuracy, block/approval/allow rates, detection rate, fail-open / over-restriction flags, per-request results.
- `research/reports/comparison.py` — benchmark comparison (`compare_results`) producing per-metric deltas and per-request mismatch lists.
- `research/reports/reproducibility.md` — how to run, determinism, metadata, data-separation notes.

## Reproducibility
- Dataset generator is seeded; identical seed produces identical entries in identical order.
- `experiment_id` is SHA-256 of canonical config + dataset; reruns reproduce the same result filename.
- Metrics and per-request outcomes are deterministic across runs (timestamps/platform/git metadata vary and are excluded from identity).
- Result metadata includes `python_version`, `platform`, `git_commit` (null when not a git repository), `timestamp_utc`, profile, seed, counts.

## Real execution result (hardened profile)
- Confusion: TP=24, TN=12, FP=0, FN=0 (36 authorization requests)
- Precision=1.0, recall=1.0, F1=1.0, accuracy=1.0
- Block/approval/allow rates computed from actual decisions
- Detection rate=1.0 (3/3 cross-org threats detected)
- `fail_open == False`, `over_restriction == False`
- Result persisted to `research/results/<experiment_id>.json` with full metadata

## Benchmark comparison
Comparing hardened vs. a deliberately permissive profile (BLOCK and approval policies removed) on the same dataset:
- Recall drops; false negatives increase (unsafe allows of tool-dangerous / tool-sensitive).
- `candidate.fail_open == True`; `baseline.fail_open == False`.
- Mismatched requests are exclusively unsafe allows of restricted requests.
Demonstrates the platform detects a genuine security regression.

## Data separation
Research datasets are generated in memory and written only under `research/results/`; they are separate from production data (`agentguard_audit.sqlite3` is not read or written by the generator).

## Command
```
D:\AgentGuard\.venv\Scripts\python.exe -m pytest tests/research\ -v
10 passed