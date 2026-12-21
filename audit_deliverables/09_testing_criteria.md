# Deliverable 09: Testing Criteria Per Module

**Source:** Code inspection of all source files and existing test structure (no automated tests executed for this deliverable).

---

## A. Existing Test Suite Overview

| Metric | Value |
|--------|-------|
| Total test files | 27 |
| Total tests | 251 |
| All tests passing | Yes (verified in prior session) |
| Test framework | pytest |
| Test directory | `D:\AgentGuard/tests/` |

---

## B. Per-Module Testing Criteria

### 1. `security/enums.py`
**Test criteria:**
- `PolicyDecision` enum values: ALLOW, BLOCK, REQUIRE_APPROVAL — verify all three exist
- `PermissionScope` enum values: TOOL_EXECUTE, AGENT_DELEGATE, DATA_READ, DATA_WRITE — verify all four exist
- `ApprovalStatus` enum values: PENDING, APPROVED, DENIED, REVOKED — verify all four exist
- **Evidence type:** Code inspection (no tests currently cover enums directly)
- **File:** `security/enums.py:6-29`

### 2. `security/exceptions.py`
**Test criteria:**
- `SecurityError` base class — verify instantiation with message
- `IdentityError`, `PermissionDenied`, `PolicyDenied`, `ToolExecutionError` — verify each is a subclass of `SecurityError`
- `DelegationError`, `DelegationCycleError`, `DelegationDepthError`, `DelegationRevokedError` — verify each is a subclass of `DelegationError`
- Verify exception chaining works (`raise ... from ...`)
- **Evidence type:** Code inspection + unit tests needed
- **File:** `security/exceptions.py:1-82`

### 3. `security/policy.py`
**Test criteria:**
- `PolicyCondition` — verify field validation (field, operator, value)
- `SecurityPolicy` — verify policy_id, name, conditions, target_agents, target_resources, decision, priority
- `PolicyRegistry` — verify `register()`, `get()`, `list()`, `remove()` operations
- Verify policy sorting by priority DESC, policy_id ASC
- Verify wildcard `("*",)` in target_resources matches all
- **Evidence type:** Code inspection + unit tests needed
- **File:** `security/policy.py:41-295`

### 4. `security/engine.py`
**Test criteria:**
- `sanitize_context()` — verify secrets (API keys, tokens, passwords) are redacted
- `evaluate_condition()` — verify all operators (eq, ne, gt, lt, gte, lte, in, not_in, contains, not_contains, regex)
- `evaluate()` — verify ALLOW/BLOCK/REQUIRE_APPROVAL decision resolution
- Verify priority ordering: higher priority wins
- Verify restrictive tie-breaking: BLOCK > REQUIRE_APPROVAL > ALLOW
- Verify default-deny when no policies match
- Verify fail-closed on exception (returns BLOCK)
- Verify context field access (nested dot notation)
- **Evidence type:** Code inspection + unit tests (some may exist)
- **File:** `security/engine.py:54-564`

### 5. `security/gateway.py`
**Test criteria:**
- `execute_tool()` — verify fail-closed when policy returns BLOCK
- `execute_tool()` — verify REQUIRE_APPROVAL creates pending approval
- `authorize()` — verify tool allowlisting enforcement
- `revoke_session()` — verify session revocation blocks future calls
- Verify timeout enforcement (to be added in Phase 1)
- **Evidence type:** Code inspection + unit tests needed
- **File:** `security/gateway.py:82-198`

### 6. `security/identity.py`
**Test criteria:**
- `IdentityVerifier.verify()` — verify agent existence check
- `IdentityVerifier.verify()` — verify active status check
- `IdentityVerifier.verify()` — verify allowed_tools boundary enforcement
- `IdentityVerifier.verify()` — verify permission matching
- `PermissionRegistry` — verify grant/revoke operations
- `AgentPermissionProfile` — verify constraint evaluation (max_/min_/)
- `_evaluate_constraints()` — verify all constraint types
- Cryptographic authentication — verify signed token validation (NEW in Phase 1)
- **Evidence type:** Code inspection + unit tests needed
- **File:** `security/identity.py:108-549`

### 7. `security/delegation.py`
**Test criteria:**
- `DelegationEngine.delegate()` — verify delegation creation
- Verify MAX_GLOBAL_DELEGATION_DEPTH = 5 enforcement
- Verify circular delegation detection
- Verify permission attenuation (child ⊆ parent)
- `DelegationRegistry` — verify register/revoke/lookup operations
- Verify delegation chain validation
- A2A message signing (NEW in Phase 1)
- **Evidence type:** Code inspection + unit tests needed
- **File:** `security/delegation.py:623-1022`

### 8. `security/trust.py` (NEW)
**Test criteria:**
- Trust score assignment per agent (0-100 scale)
- Trust score assignment per org
- Trust decay over time (configurable half-life)
- Trust-based delegation gating (minimum trust threshold)
- Trust revocation
- **Evidence type:** Unit tests required (new module)
- **File:** `security/trust.py` (to be created)

### 9. `security/behavior.py` (NEW)
**Test criteria:**
- Behavioral baseline computation per agent
- Deviation scoring from baseline
- Anomaly detection threshold configuration
- Baseline update on new observations
- **Evidence type:** Unit tests required (new module)
- **File:** `security/behavior.py` (to be created)

### 10. `security/a2a.py` (NEW)
**Test criteria:**
- A2A message signing with private key
- A2A message signature verification with public key
- A2A message encryption/decryption
- Message replay protection (nonce/timestamp)
- **Evidence type:** Unit tests required (new module)
- **File:** `security/a2a.py` (to be created)

### 11. `security/auth.py` (NEW)
**Test criteria:**
- Kernel execution token signing
- Token validation and expiration
- Proof of origin verification
- Token revocation
- **Evidence type:** Unit tests required (new module)
- **File:** `security/auth.py` (to be created)

### 12. `security/runtime.py` (NEW)
**Test criteria:**
- Execution timeout enforcement
- Fail-closed on timeout
- Sandbox orchestration (if applicable)
- Resource limit enforcement
- **Evidence type:** Unit tests required (new module)
- **File:** `security/runtime.py` (to be created)

### 13. `agents/registry.py`
**Test criteria:**
- `AgentRegistry.register()` — verify agent creation
- `AgentRegistry.activate_agent()` / `revoke_agent()` — verify status transitions
- `AgentDefinition` — verify `allowed_tools` field
- Trust score field on AgentDefinition (NEW in Phase 1)
- **Evidence type:** Code inspection + unit tests needed
- **File:** `agents/registry.py:119-179`

### 14. `agents/state.py`
**Test criteria:**
- **REPLACED** in new architecture — no tests needed for old `AgentState`
- New normalized execution state model needs tests
- **Evidence type:** Code inspection (old) + unit tests (new)

### 15. `workflows/graph.py`
**Test criteria:**
- **REPLACED** by `agent_interface.py` + `adapters/langgraph_adapter.py`
- Old LangGraph StateGraph tests removed
- New adapter tests verify LangGraph workflows execute through security core
- **Evidence type:** Code inspection (old) + integration tests (new)

### 16. `workflows/nodes.py`
**Test criteria:**
- **REPLACED** by adapter layer
- Node function tests removed; replaced with adapter translation tests
- **Evidence type:** Code inspection (old) + integration tests (new)

### 17. `workflows/tools.py`
**Test criteria:**
- `fetch_account_history()` — verify deterministic output for known account IDs
- `check_velocity()` — verify velocity calculation
- `calculate_risk_score()` — verify risk level thresholds (LOW/MEDIUM/HIGH/CRITICAL)
- `query_sanctions_list()` — verify sanctions list query returns expected results
- **Evidence type:** Code inspection + unit tests (likely exist)
- **File:** `workflows/tools.py:515-718`

### 18. `workflows/prompts.py`
**Test criteria:**
- Verify all prompt templates exist and are non-empty
- Verify security guardrails are included in each prompt
- **Evidence type:** Code inspection + unit tests needed
- **File:** `workflows/prompts.py:1-334`

### 19. `api/app.py`
**Test criteria:**
- `create_app()` — verify FastAPI app creation
- Verify exception handlers registered
- Verify lifespan events
- Verify new adapter routes registered (after Phase 2)
- **Evidence type:** Code inspection + integration tests needed
- **File:** `api/app.py:85-118`

### 20. `api/routes.py`
**Test criteria:**
- `/api/v1/workflows/run` — verify workflow execution endpoint
- Verify request/response schema validation
- Verify security context wiring
- Rewired to adapters after Phase 2
- **Evidence type:** Code inspection + integration tests needed
- **File:** `api/routes.py:231-422`

### 21. `api/dependencies.py`
**Test criteria:**
- `SecurityBaseline` — verify security context creation
- Per-request security context wiring
- Rewired to adapters after Phase 2
- **Evidence type:** Code inspection + unit tests needed
- **File:** `api/dependencies.py:1-428`

### 22. `api/external_routes.py`
**Test criteria:**
- External org/agent lifecycle endpoints
- External agent execute endpoint
- External agent audit endpoint
- Replay protection (nonce/request_id/timestamp)
- **Evidence type:** Code inspection + integration tests (likely exist)
- **File:** `api/external_routes.py:1-1143`

### 23. `external_integration/service.py`
**Test criteria:**
- `connect_agent()` — verify external org registration
- `register_agent()` — verify external agent registration
- `rotate_agent_credential()` — verify credential rotation
- `revoke_agent()` — verify agent revocation
- HMAC-SHA256 credential verification
- **Evidence type:** Code inspection + unit tests (likely exist)
- **File:** `external_integration/service.py:127-775`

### 24. `external_integration/registry.py`
**Test criteria:**
- `_hash_credential()` — verify HMAC-SHA256 hashing
- `register_agent()` — verify agent registration
- Credential verification
- Lifecycle status transitions
- **Evidence type:** Code inspection + unit tests (likely exist)
- **File:** `external_integration/registry.py:38-430`

### 25. `external_integration/adapters.py`
**Test criteria:**
- `ExternalToolAdapterRegistry` — verify adapter registration
- Sandbox adapter execution
- Tool allowlisting through adapters
- **Evidence type:** Code inspection + unit tests (likely exist)
- **File:** `external_integration/adapters.py:17-194`

### 26. `database/audit_repository.py`
**Test criteria:**
- `SQLiteAuditRepository.record_decision()` — verify audit event storage
- `SQLiteAuditRepository.get_events()` — verify event retrieval
- Thread safety (concurrent writes)
- **Evidence type:** Code inspection + unit tests (likely exist)
- **File:** `database/audit_repository.py:66-321`

### 27. `database/external_identity_repository.py`
**Test criteria:**
- `SQLiteExternalIdentityRepository` — verify external identity CRUD
- **Evidence type:** Code inspection + unit tests (likely exist)
- **File:** `database/external_identity_repository.py:1-393`

### 28. `dashboard/*`
**Test criteria:**
- Dashboard UI rendering (existing tests in `tests/test_dashboard_ui.py`)
- KPI card rendering
- Chart generation
- API client connectivity
- **Evidence type:** Code inspection + existing UI tests
- **Files:** `dashboard/app.py`, `dashboard/view_renderers.py`, `dashboard/components/layout.py`, `dashboard/styles/theme.py`, `dashboard/charts/diagrams.py`, `dashboard/services/api_client.py`

---

## C. Test Evidence Classification

| Module | Code Inspection | Automated Tests | Runtime Verification |
|--------|----------------|-----------------|---------------------|
| `security/enums.py` | Yes | No | No |
| `security/exceptions.py` | Yes | No | No |
| `security/policy.py` | Yes | Partial | No |
| `security/engine.py` | Yes | Partial | No |
| `security/gateway.py` | Yes | Partial | No |
| `security/identity.py` | Yes | Partial | No |
| `security/delegation.py` | Yes | Partial | No |
| `agents/registry.py` | Yes | Partial | No |
| `workflows/tools.py` | Yes | Yes | No |
| `workflows/prompts.py` | Yes | No | No |
| `core/*` | Yes | Partial | No |
| `database/*` | Yes | Yes | No |
| `external_integration/*` | Yes | Partial | No |
| `dashboard/*` | Yes | Yes (UI tests) | No |
| `api/*` | Yes | Partial | No |
| `integrations/groq_client.py` | Yes | No | No |

**Key finding:** Most modules have code inspection evidence but lack comprehensive automated test coverage. Runtime verification (integration/end-to-end tests) is minimal across all modules.

---

## D. New Test Files Required (Phase 1-3)

| Phase | Test File | Modules Covered | Test Count (est.) |
|-------|-----------|-----------------|-------------------|
| 1 | `tests/test_trust.py` | `security/trust.py` | 15 |
| 1 | `tests/test_behavior.py` | `security/behavior.py` | 15 |
| 1 | `tests/test_a2a.py` | `security/a2a.py` | 15 |
| 1 | `tests/test_auth.py` | `security/auth.py` | 15 |
| 1 | `tests/test_runtime.py` | `security/runtime.py` | 15 |
| 1 | `tests/test_agent_interface.py` | `agent_interface.py` | 10 |
| 1 | `tests/test_adapters/test_langgraph.py` | `adapters/langgraph_adapter.py` | 10 |
| 2 | `tests/test_adapters/test_langchain.py` | `adapters/langchain_adapter.py` | 10 |
| 2 | `tests/test_adapters/test_autogen.py` | `adapters/autogen_adapter.py` | 10 |
| 2 | `tests/test_adapters/test_crewai.py` | `adapters/crewai_adapter.py` | 10 |
| 2 | `tests/test_adapters/test_openai_agents.py` | `adapters/openai_agents_adapter.py` | 10 |
| 2 | `tests/test_adapters/test_rest.py` | `adapters/rest_adapter.py` | 10 |
| 3 | `tests/test_anomaly.py` | `security/anomaly.py` | 15 |
| 3 | `tests/test_risk_correlation.py` | `security/risk_correlation.py` | 15 |
| **Total new tests** | | | **~175** |

**Projected total: 251 (existing) + 175 (new) = ~426 tests**

---
