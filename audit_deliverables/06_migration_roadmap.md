# Deliverable 06: Migration Roadmap — Phase 1 Through Phase 5

**Source:** Code inspection findings from deliverables 01-05; product vision from task context (no automated tests or runtime execution used).

---

## A. Overall Roadmap Principles

1. **Security Core First** — Build and stabilize the framework-independent core before any adapters or runtime features.
2. **Adapter Layer Second** — Once the core is stable, build framework adapters so existing LangGraph workflows can run on the new core without modification.
3. **Runtime & Intelligence Third** — Add behavioral intelligence, A2A comms security, risk correlation, and timeout enforcement.
4. **Testing & Research Parallel** — Test at every phase; research new framework support (AutoGen, CrewAI, OpenAI Agents SDK) throughout.
5. **Dashboard Last** — Dashboard is already functional; only needs repointing to new API endpoints after core stabilization.

---

## B. Phase 1: Security Core Foundation (Weeks 1-4)

**Objective:** Build the framework-independent security core with Identity, Trust, Permissions, Policy Engine, and Runtime Execution Protection.

### New Files to Create

| File | Purpose | Priority |
|------|---------|----------|
| `security/trust.py` | TrustManager — trust scores per agent/org, decay, revocation | HIGH |
| `security/behavior.py` | BehavioralIntelligence — baselines, deviation scoring, anomaly detection | HIGH |
| `security/a2a.py` | AgentToAgentSecurity — message signing, encryption, validation | HIGH |
| `security/runtime.py` | RuntimeProtection — execution timeout enforcement, sandbox orchestration | MEDIUM |
| `security/auth.py` | CryptographicAuth — signed kernel execution tokens, proof of origin | HIGH |
| `agent_interface.py` | NormalizedAgentExecutionInterface — execute_tool(), delegate(), report_decision() | HIGH |
| `adapters/langgraph_adapter.py` | LangGraph adapter — translates LangGraph calls to Normalized Interface | HIGH |
| `tests/test_trust.py`, `tests/test_behavior.py`, `tests/test_a2a.py`, `tests/test_auth.py` | Unit tests for new modules | HIGH |

### Files to Modify

| File | Change |
|------|--------|
| `security/identity.py` | Extract `AgentRegistry` dependency; add `CryptographicAuth` integration point |
| `security/engine.py` | Add runtime policy reload support |
| `security/gateway.py` | Add execution timeout enforcement |
| `agents/registry.py` | Extend `AgentDefinition` with trust score field |

### Files NOT Touched (Reusable as-is)

- `security/enums.py`, `security/exceptions.py`, `security/policy.py`, `security/engine.py` (core logic), `security/gateway.py` (core logic), `workflows/tools.py`, `workflows/prompts.py`, `agents/registry.py` (registry logic), `core/*`, `database/*`, `external_integration/*`, `dashboard/*`

### Entry Criteria
- All new security core modules have unit tests passing
- Policy engine evaluates ALLOW/BLOCK/REQUIRE_APPROVAL correctly with attribute-based conditions
- Identity verifier supports cryptographic caller authentication (signed tokens)

### Exit Criteria
- Security core passes all unit tests (target: 100+ new tests)
- Framework-independent core can be imported without LangGraph or LangChain dependencies

---

## C. Phase 2: Framework Adapters & SDKs (Weeks 5-8)

**Objective:** Build adapter layer so LangGraph, LangChain, AutoGen, CrewAI, OpenAI Agents SDK, and REST-based agents can all execute through the security core.

### New Files to Create

| File | Purpose | Priority |
|------|---------|----------|
| `adapters/langchain_adapter.py` | LangChain adapter | MEDIUM |
| `adapters/autogen_adapter.py` | AutoGen adapter | MEDIUM |
| `adapters/crewai_adapter.py` | CrewAI adapter | MEDIUM |
| `adapters/openai_agents_adapter.py` | OpenAI Agents SDK adapter | MEDIUM |
| `adapters/rest_adapter.py` | REST-based agent adapter | HIGH |
| `tests/test_adapters/` | Integration tests for each adapter | HIGH |

### Files to Modify

| File | Change |
|------|--------|
| `api/app.py` | Register adapter routes instead of LangGraph routes |
| `api/routes.py` | Rewire workflow execution through Normalized Interface + adapters |
| `api/dependencies.py` | Rewire security context through adapters |
| `main.py` | Add adapter initialization on startup |

### Files NOT Touched

- All security core modules (`security/*`), `workflows/tools.py`, `workflows/prompts.py`, `database/*`, `external_integration/*`, `dashboard/*`

### Entry Criteria
- Phase 1 security core stable and tested
- Normalized Interface defined and implemented

### Exit Criteria
- LangGraph workflows execute through new core via adapter (backward compatible)
- REST-based agents can execute through security core
- All adapter integration tests pass

---

## D. Phase 3: Runtime Security & Intelligence (Weeks 9-12)

**Objective:** Add behavioral intelligence, A2A communication security, cross-agent risk correlation, and execution timeout enforcement.

### New Files to Create

| File | Purpose | Priority |
|------|---------|----------|
| `security/anomaly.py` | Anomaly detection engine | HIGH |
| `security/risk_correlation.py` | Cross-agent risk correlation | MEDIUM |
| `tests/test_anomaly.py`, `tests/test_risk_correlation.py` | Unit tests | HIGH |

### Files to Modify

| File | Change |
|------|--------|
| `security/behavior.py` | Integrate anomaly detection engine |
| `security/a2a.py` | Integrate message signing/encryption with delegation engine |
| `security/runtime.py` | Integrate timeout enforcement with tool gateway |
| `security/trust.py` | Integrate trust-based delegation gating |
| `database/audit_models.py` | Add behavioral event fields to AuditEvent |

### Entry Criteria
- Phase 2 adapters stable and tested

### Exit Criteria
- Behavioral baselines computed per agent with deviation scoring
- A2A messages signed and validated
- Cross-agent risk correlation produces aggregated risk scores
- Execution timeouts enforced with fail-closed behavior

---

## E. Phase 4: Testing & Research (Weeks 13-16)

**Objective:** Comprehensive testing coverage and research into additional framework support.

### Activities

| Activity | Description | Priority |
|----------|-------------|----------|
| Full regression test suite | Run all existing 251 tests + new tests against new core | HIGH |
| Adapter compatibility matrix | Test each framework adapter with representative agent patterns | HIGH |
| Security penetration testing | Test fail-closed behavior, timeout enforcement, token validation | HIGH |
| Performance benchmarking | Measure policy evaluation latency, gateway overhead | MEDIUM |
| Documentation | API docs, adapter integration guide, migration guide | MEDIUM |

### Entry Criteria
- Phase 3 runtime and intelligence features stable

### Exit Criteria
- 100% test pass rate across all 27+ test files
- All framework adapters validated with integration tests
- Security penetration testing complete with no critical findings

---

## F. Phase 5: Dashboard & Operations (Weeks 17-20)

**Objective:** Update dashboard to work with new API endpoints; add operations tooling.

### Files to Modify

| File | Change |
|------|--------|
| `dashboard/services/api_client.py` | Update API client to call new adapter endpoints |
| `dashboard/view_renderers.py` | Repoint pages to new API endpoints |
| `dashboard/components/layout.py` | No changes needed (already framework-agnostic) |
| `dashboard/styles/theme.py` | No changes needed |
| `dashboard/charts/diagrams.py` | Add trust score and behavioral anomaly charts |

### New Files to Create

| File | Purpose |
|------|---------|
| `dashboard/charts/trust_charts.py` | Trust score visualization |
| `dashboard/charts/behavior_charts.py` | Behavioral anomaly visualization |

### Entry Criteria
- All phases 1-4 complete and tested

### Exit Criteria
- Dashboard fully functional with new security core API
- All 251 existing tests + new tests pass

---

## G. Timeline Summary

| Phase | Duration | Objective | Key Deliverables |
|-------|----------|-----------|-----------------|
| Phase 1 | Weeks 1-4 | Security Core Foundation | `security/trust.py`, `security/behavior.py`, `security/a2a.py`, `security/auth.py`, `security/runtime.py`, `agent_interface.py`, `adapters/langgraph_adapter.py` |
| Phase 2 | Weeks 5-8 | Framework Adapters & SDKs | `adapters/langchain_adapter.py`, `adapters/autogen_adapter.py`, `adapters/crewai_adapter.py`, `adapters/openai_agents_adapter.py`, `adapters/rest_adapter.py` |
| Phase 3 | Weeks 9-12 | Runtime Security & Intelligence | `security/anomaly.py`, `security/risk_correlation.py`, trust integration, A2A signing, timeout enforcement |
| Phase 4 | Weeks 13-16 | Testing & Research | Regression suite, adapter compatibility matrix, penetration testing, documentation |
| Phase 5 | Weeks 17-20 | Dashboard & Operations | Dashboard repointed to new API, trust/behavioral charts |

---

## H. Entry/Exit Criteria Per Phase

| Phase | Entry Criteria | Exit Criteria |
|-------|---------------|---------------|
| 1 | None (start) | Core modules unit-tested; no LangGraph/LangChain imports in security core |
| 2 | Phase 1 complete | LangGraph backward-compatible; REST agents work through core |
| 3 | Phase 2 complete | Behavioral baselines, A2A signing, risk correlation, timeouts enforced |
| 4 | Phase 3 complete | 100% test pass rate; penetration testing clean |
| 5 | Phase 4 complete | Dashboard functional with new API; all tests pass |

---
