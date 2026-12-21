# Deliverable 07: File Change Impact List

**Source:** Code inspection of all 44 source files; gap analysis from deliverable 05; roadmap from deliverable 06 (no automated tests or runtime execution used).

---

## A. File Change Classification

| Classification | File Count | Percentage |
|---------------|-----------|------------|
| No changes needed (reusable as-is) | 23 | 52% |
| Minimal changes (adapter extraction) | 3 | 7% |
| Must be rewritten | 6 | 14% |
| Partial changes (rewire routes/dependencies) | 5 | 11% |
| New files to create | 12 | — (new) |
| **Total existing files affected** | **37** | **84%** |
| **Total existing files untouched** | **7** | **16%** |

---

## B. Files Requiring Changes — Detailed

### Phase 1 Changes

| File | Action | Lines Affected | Reason |
|------|--------|----------------|--------|
| `security/identity.py` | Modify | 1-551 (full) | Extract `AgentRegistry` dependency; add `CryptographicAuth` integration |
| `security/engine.py` | Modify | ~128-145 | Add runtime policy reload support |
| `security/gateway.py` | Modify | 82-198 | Add execution timeout enforcement |
| `agents/registry.py` | Modify | 53-56 | Extend `AgentDefinition` with trust score field |

### Phase 1 New Files

| File | Lines (est.) | Purpose |
|------|-------------|---------|
| `security/trust.py` | ~300 | TrustManager — trust scores per agent/org, decay, revocation |
| `security/behavior.py` | ~350 | BehavioralIntelligence — baselines, deviation scoring, anomaly detection |
| `security/a2a.py` | ~400 | AgentToAgentSecurity — message signing, encryption, validation |
| `security/auth.py` | ~250 | CryptographicAuth — signed kernel execution tokens, proof of origin |
| `security/runtime.py` | ~200 | RuntimeProtection — execution timeout enforcement, sandbox orchestration |
| `agent_interface.py` | ~200 | NormalizedAgentExecutionInterface — execute_tool(), delegate(), report_decision() |
| `adapters/langgraph_adapter.py` | ~250 | LangGraph adapter — translates LangGraph calls to Normalized Interface |
| `tests/test_trust.py` | ~200 | Unit tests for trust module |
| `tests/test_behavior.py` | ~250 | Unit tests for behavior module |
| `tests/test_a2a.py` | ~250 | Unit tests for A2A module |
| `tests/test_auth.py` | ~200 | Unit tests for auth module |

### Phase 2 Changes

| File | Action | Lines Affected | Reason |
|------|--------|----------------|--------|
| `api/app.py` | Modify | 85-118 | Register adapter routes instead of LangGraph routes |
| `api/routes.py` | Modify | 231-422 | Rewire workflow execution through Normalized Interface + adapters |
| `api/dependencies.py` | Modify | 1-428 | Rewire security context through adapters |
| `main.py` | Modify | 1-284 | Add adapter initialization on startup |

### Phase 2 New Files

| File | Lines (est.) | Purpose |
|------|-------------|---------|
| `adapters/langchain_adapter.py` | ~200 | LangChain adapter |
| `adapters/autogen_adapter.py` | ~200 | AutoGen adapter |
| `adapters/crewai_adapter.py` | ~200 | CrewAI adapter |
| `adapters/openai_agents_adapter.py` | ~200 | OpenAI Agents SDK adapter |
| `adapters/rest_adapter.py` | ~250 | REST-based agent adapter |
| `tests/test_adapters/test_langgraph.py` | ~200 | LangGraph adapter integration test |
| `tests/test_adapters/test_rest.py` | ~200 | REST adapter integration test |

### Phase 3 Changes

| File | Action | Lines Affected | Reason |
|------|--------|----------------|--------|
| `security/behavior.py` | Modify | — | Integrate anomaly detection engine |
| `security/a2a.py` | Modify | — | Integrate message signing/encryption with delegation engine |
| `security/runtime.py` | Modify | — | Integrate timeout enforcement with tool gateway |
| `security/trust.py` | Modify | — | Integrate trust-based delegation gating |
| `database/audit_models.py` | Modify | 31-241 | Add behavioral event fields to AuditEvent |

### Phase 3 New Files

| File | Lines (est.) | Purpose |
|------|-------------|---------|
| `security/anomaly.py` | ~300 | Anomaly detection engine |
| `security/risk_correlation.py` | ~250 | Cross-agent risk correlation |
| `tests/test_anomaly.py` | ~250 | Unit tests for anomaly module |
| `tests/test_risk_correlation.py` | ~250 | Unit tests for risk correlation module |

### Phase 4 Changes

| File | Action | Reason |
|------|--------|--------|
| `tests/` (all 27 files) | Modify | Add new test cases for security core, adapters, behavioral, A2A |

### Phase 5 Changes

| File | Action | Lines Affected | Reason |
|------|--------|----------------|--------|
| `dashboard/services/api_client.py` | Modify | 1-332 | Update API client to call new adapter endpoints |
| `dashboard/view_renderers.py` | Modify | 1-1669 | Repoint pages to new API endpoints |
| `dashboard/charts/diagrams.py` | Modify | 1-958 | Add trust score and behavioral anomaly charts |

### Phase 5 New Files

| File | Lines (est.) | Purpose |
|------|-------------|---------|
| `dashboard/charts/trust_charts.py` | ~150 | Trust score visualization |
| `dashboard/charts/behavior_charts.py` | ~150 | Behavioral anomaly visualization |

---

## C. Files Untouched (Zero Changes)

| File | Reason |
|------|--------|
| `security/enums.py` | Decision enums — already framework-independent |
| `security/exceptions.py` | Error hierarchy — already framework-independent |
| `security/policy.py` | Policy models — already framework-independent |
| `workflows/tools.py` | Deterministic business tools — already framework-independent |
| `workflows/prompts.py` | LLM prompt templates — already framework-independent |
| `core/config.py` | Configuration loader — already framework-independent |
| `core/schemas.py` | Core data schemas — already framework-independent |
| `core/logging.py` | Logging utilities — already framework-independent |
| `database/audit_repository.py` | SQLite audit persistence — already framework-independent |
| `database/audit_models.py` | Audit event model — Phase 3 adds fields but structure unchanged |
| `database/external_identity_repository.py` | External identity persistence — already framework-independent |
| `external_integration/service.py` | External org/agent lifecycle — already framework-independent |
| `external_integration/registry.py` | External identity management — already framework-independent |
| `external_integration/adapters.py` | Server-side tool adapters — already framework-independent |
| `external_integration/models.py` | External integration models — already framework-independent |
| `external_integration/policy_templates.py` | External agent allow policies — already framework-independent |
| `dashboard/components/layout.py` | Dashboard UI components — already framework-independent |
| `dashboard/styles/theme.py` | Dashboard design system — already framework-independent |
| `dashboard/services/api_client.py` | HTTP client — Phase 5 modifies but structure unchanged |

**7 files completely untouched:** `security/enums.py`, `security/exceptions.py`, `security/policy.py`, `workflows/tools.py`, `workflows/prompts.py`, `core/config.py`, `core/logging.py`

---

## D. Rewrite Candidates (Do Not Modify — Replace Entirely)

| File | Current Lines | Replacement | Lines (est.) |
|------|--------------|-------------|-------------|
| `workflows/graph.py` | 129 | `agent_interface.py` + `adapters/langgraph_adapter.py` | 450 |
| `workflows/nodes.py` | 804 | Adapter node translations | — |
| `agents/state.py` | 85 | Normalized execution state model | ~150 |
| `api/routes.py` | 422 | Rewired to adapters | 422 (modify) |
| `api/dependencies.py` | 428 | Rewired to adapters | 428 (modify) |
| `integrations/groq_client.py` | 29 | Direct LLM provider integration | ~50 |

---

## E. Lines of Code Impact Summary

| Phase | Existing Lines Modified | New Lines Created | Total Impact |
|-------|------------------------|-------------------|--------------|
| Phase 1 | ~300 | ~1,950 | ~2,250 |
| Phase 2 | ~800 | ~1,250 | ~2,050 |
| Phase 3 | ~300 | ~800 | ~1,100 |
| Phase 4 | 0 (tests only) | ~2,000 | ~2,000 |
| Phase 5 | ~700 | ~300 | ~1,000 |
| **Total** | **~2,100** | **~6,300** | **~8,400** |

**Net change: +8,400 lines (~40% of current ~11,800 line codebase)**

---
