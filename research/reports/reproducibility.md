# AgentGuard Research Benchmark – Reproducibility

## Purpose
The `research/` package provides a reproducible security benchmark platform.
It is intentionally separate from production data: all agents, requests,
contexts, and ground-truth labels are synthetic.

## Contents
- `research/scenarios/` — documented threat scenarios with expected outcomes.
- `research/datasets/` — synthetic dataset generator with documented ground truth.
- `research/experiments/` — experiment runner and result persistence.
- `research/results/` — per-experiment JSON results with reproducibility metadata.
- `research/reports/` — comparison utilities and this documentation.

## How to run
From `D:\AgentGuard`, using the project venv:

    D:\AgentGuard\.venv\Scripts\python.exe -m pytest tests/research/ -v

Or run a single experiment directly:

    D:\AgentGuard\.venv\Scripts\python.exe -m research.experiments.runner

## Determinism
- The dataset generator is seeded (`dataset_seed`); identical seed produces
  identical entries in identical order.
- `experiment_id` is a SHA-256 of the canonical config + dataset, so reruns
  with the same configuration reproduce the same result file name.
- Timestamps and Python/platform metadata vary per run and are excluded from
  `experiment_id`; determinism is asserted on metrics and per-request outcomes,
  not on the full JSON.

## Reproducibility metadata captured
Each result file includes:
- `experiment_id` (content hash of config + dataset)
- `config` (profile, dataset_seed, include_detection)
- `metadata` (python_version, platform, git_commit, timestamp_utc, counts)
- `metrics` (confusion matrix, precision, recall, F1, accuracy, block/approval/allow rates, detection rate)
- `per_request` (expected vs actual for every request)

## Data separation
The synthetic generator creates all data in memory and does not read any
production database, customer record, or `.env` secret. Research results are
written only under `research/results/`.

## Notes
- `git_commit` is `null` when the working tree is not a git repository.
- The `hardened` profile is the security expectation: no miss (false negative)
  and no over-restriction (false positive). The `permissive` profile is used
  only in benchmark comparison to demonstrate detection of a regression.
