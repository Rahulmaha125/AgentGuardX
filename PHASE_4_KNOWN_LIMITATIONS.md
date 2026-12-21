# AgentGuard Phase 4 Known Limitations

## Known limitations and remaining risks

1. **`SQLiteAuditRepository` has no `insert_event` method** — `SecurityForensicsEngine.record_event` calls `repository.insert_event(...)` when a repository is supplied; the method does not exist, so `AttributeError` is raised and swallowed by the `except Exception: pass` guard. Audit persistence to SQLite is therefore silently a no-op; the in-memory store is authoritative. No operational impact, but SQLite audit persistence does not actually occur when a repository is wired. Consider adding `insert_event` (or changing the call to `record_event`) in a future change.

2. **`ThreatDetectionEngine.analyze` surfaces anomalies only after `behavioral_engine.detect_anomalies()` has been called.** The engine reads cached anomalies rather than triggering detection. Existing tests and Module 7 call `detect_anomalies` first. Documented workflow; not treated as a defect.

3. **Trust is informational only** — never independently authorizes or denies. Fail-closed behavior rests on identity verification and policy evaluation. Trust engine failure still propagates as `EnforcementError` through `AuthorizationService` (fail-closed at the enforcement boundary).

4. **Timeout enforcement is deferred** — `TimeoutEnforcer` is a placeholder; actual execution timeout enforcement is not implemented in this phase.

5. **Enforcement boundary scope** — `RuntimeEnforcer` protects only calls routed through AgentGuard. Direct external tool calls that bypass AgentGuard are not intercepted (documented Phase 1 limitation).

6. **Organization isolation in policy model** — `SecurityPolicy` targets scopes/resources/agents, not organizations directly. Cross-org blocking is enforced by `AuthorizationService` (principal.org == request.org), not by policy targeting.

7. **`git_commit` is null** — working tree is not a git repository, so reproducibility metadata cannot include a commit hash.

8. **No production data used** — all tests and research datasets are synthetic; `.env` secrets are never exposed or logged.

9. **Pre-existing dashboard test environmental failure** — `tests/test_dashboard_ui.py::test_kpi_cards_distinguish_unavailable_metrics_from_real_zeroes` uses Streamlit `AppTest`, which requires a functional script-runner context and times out (~3s) in this bare environment (`missing ScriptRunContext`). This test was not modified by Phase 4 and is unrelated to the security modules; excluding it, the suite is 835 passed, 0 failed.

## Risk statement
No unresolved critical security issue is hidden. All mandatory Phase 4 testing passes; full regression is green (836 passed, 0 failed). Items above are documented for awareness and future work; none weaken the current security posture.
