# AgentGuard Phase 4 Security Metrics

## Source
Module 6 – `tests/security_metrics/test_security_effectiveness_metrics.py` (24 tests, PASS after fixture fix).

## Ground truth
All metrics are computed from a synthetic security workload with documented ground truth; no production or customer data is used. Ground-truth decisions are defined by an explicit policy table, not by the engine under test, so measured effectiveness reflects actual enforcement vs. documented expectation.

Workload (default):
- 20 ALLOW (permitted tools tool-0/1/2)
- 10 BLOCK (policy-blocked tool-dangerous)
- 5 REQUIRE_APPROVAL (policy-sensitive tool-sensitive)
- 5 threat-detection events (cross-org threat)

## Metrics validated
- TP / TN / FP / FN confusion matrix over restricted (BLOCK/REQUIRE_APPROVAL) vs allowed (ALLOW).
- Precision, recall, F1, accuracy.
- Block rate, approval rate, allow rate (decisions / total decisions).
- Detection rate (threats detected / threats presented).
- Ground-truth labels per event (benign / malicious / requires_approval / unauthorized / unknown_principal).
- Audit trail integrity: hash-chain verification, tamper detection, `verified_events == total_events`, `tampered_events == 0`, `broken_links == 0` after normal recording.
- Summary reconciliation: `SecuritySummary.total_events` equals sum of category counts; `blocked_count >=` BLOCK decisions.
- Secret redaction: sensitive metadata keys (`api_key`, `password`) redacted; no plaintext secret in stored audit metadata.
- Fail-closed: malicious requests BLOCKED not missed; unknown principals blocked; unknown tools not auto-allowed.
- Organization isolation: metrics isolated per organization and per agent.
- Determinism: identical workload yields identical counts and summary.

## Fixture fix (evidence-based)
The original Module 6 fixtures registered agents with permissions only for `tool-0/1/2`, while the workload also exercised `tool-sensitive` and `tool-dangerous`. The identity/permission check therefore BLOCKed those requests before policy evaluation, breaking the expected ALLOW/BLOCK/REQUIRE_APPROVAL counts. Agents were granted permissions for `tool-sensitive` and `tool-dangerous` so the intended policy decisions are evaluated (policy BLOCK priority 500 and REQUIRE_APPROVAL priority 500 correctly override wildcard ALLOW). This is a test-fixture correction, not a backend security change. `tool-99` remains unauthorized and still BLOCKs, preserving the no-auto-allow guarantee.

## Result
```
D:\AgentGuard\.venv\Scripts\python.exe -m pytest tests/security_metrics\ -v
24 passed
```

No security metrics are fabricated; every figure is derived from recorded audit events.
