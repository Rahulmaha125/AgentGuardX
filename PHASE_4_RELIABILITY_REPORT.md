# AgentGuard Phase 4 Reliability Report

## Source
Module 8 – `tests/reliability/test_reliability_and_failure.py` (18 tests, PASS).

## Method
Real execution against the enforcement boundary (`RuntimeEnforcer` / `AuthorizationService`) with injected component failures and malformed input. Each test asserts that a protected operation (`enforce_and_execute` tool callable) is NOT silently executed when required security validation fails.

## Fail-closed vs fail-open determination

| Component / scenario | Observed behavior | Classification |
|---|---|---|
| SecurityPolicyEngine failure (injected exception) | `EnforcementError` raised; tool not invoked | FAIL-CLOSED |
| Trust engine failure (injected exception) | `EnforcementError` raised; tool not invoked | FAIL-CLOSED |
| Policy BLOCK decision | `EnforcementError`; tool not invoked | FAIL-CLOSED |
| Policy REQUIRE_APPROVAL decision | `EnforcementError`; tool not invoked | FAIL-CLOSED |
| Unknown principal / missing permission | `BLOCK` result; tool not invoked | FAIL-CLOSED |
| Malformed / invalid payload (empty resource) | `ValueError` at request validation; no execution | FAIL-CLOSED |
| Audit hook failure (injected exception) | Swallowed/logged; authorization decision still returned and enforced | Non-fatal logging (fail-open for audit only) |
| Audit repository failure (injected exception) | Swallowed; event retained in in-memory store; integrity still verifiable | Non-fatal (in-memory fallback) |
| Threat detection engine | Informational only; no `decision` field; never authorizes or denies | Not an enforcement component |
| Concurrent requests | No silent bypass; each allowed execution runs exactly once | FAIL-CLOSED |

## Protected operation execution during failures
Verified actual: when authorization fails (engine exception, BLOCK, REQUIRE_APPROVAL, unknown principal, invalid payload), the guarded `tool_callable` is never invoked. No sensitive operation silently executes when required security validation fails.

## Restart and recovery
After an injected engine failure, a rebuilt enforcer with working components enforces correctly again (ALLOW executes, BLOCK blocks). Audit integrity verified before and after recording; tampering detected.

## Audit integrity
Hash-chain `verify_trail_integrity` reports `integrity_ok == True` after normal recording, `verified_events == total_events`, `tampered_events == 0`, `broken_links == 0`; tampering detected (`integrity_ok == False`).

## Command
```
D:\AgentGuard\.venv\Scripts\python.exe -m pytest tests/reliability\ -v
18 passed