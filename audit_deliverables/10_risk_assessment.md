# Deliverable 10: Risk Assessment

**Source:** Code inspection of all source files; gap analysis; migration roadmap (no automated tests or runtime execution used).

---

## A. Risk Register

| ID | Risk | Category | Likelihood | Impact | Risk Score | Mitigation | Owner |
|----|------|----------|------------|--------|------------|------------|-------|
| R1 | LangGraph coupling prevents framework-independent execution | Technical | High | High | **Critical** | Build adapter layer; rewrite `workflows/graph.py` and `workflows/nodes.py` | Engineering |
| R2 | No cryptographic caller authentication — identity is in-process only | Security | High | High | **Critical** | Implement `security/auth.py` with signed kernel execution tokens (Phase 1) | Security |
| R3 | Trust management entirely missing — no trust scores, decay, or gating | Security | High | High | **Critical** | Implement `security/trust.py` (Phase 1) | Security |
| R4 | Behavioral intelligence entirely missing — no baselines, deviation, anomaly | Security | Medium | High | **High** | Implement `security/behavior.py` and `security/anomaly.py` (Phase 1-3) | Security |
| R5 | A2A communication has no message signing or encryption | Security | Medium | High | **High** | Implement `security/a2a.py` with message signing/encryption (Phase 1-3) | Security |
| R6 | `langchain-groq` dependency couples LLM integration to LangChain | Technical | Medium | Medium | **Medium** | Replace with direct LLM provider integration (Phase 2) | Engineering |
| R7 | No execution timeout enforcement — tools can run indefinitely | Security | Medium | Medium | **Medium** | Implement `security/runtime.py` with timeout enforcement (Phase 1) | Security |
| R8 | No runtime policy reload — policies loaded once at engine init | Operational | Medium | Low | **Low** | Add policy reload endpoint to `security/engine.py` (Phase 1) | Engineering |
| R9 | No cross-agent risk correlation — risk limited to single transactions | Security | Medium | Medium | **Medium** | Implement `security/risk_correlation.py` (Phase 3) | Security |
| R10 | Test coverage gaps — many modules lack automated tests | Quality | High | Medium | **High** | Add ~175 new tests across all new modules (Phase 4) | QA |
| R11 | Migration complexity — 37 of 44 files require changes | Project | High | High | **Critical** | Follow 5-phase roadmap; Phase 1 core first, adapters second | Project Lead |
| R12 | Backward compatibility risk — existing LangGraph workflows must continue working | Project | Medium | High | **High** | Build `adapters/langgraph_adapter.py` with full backward compatibility (Phase 2) | Engineering |
| R13 | New dependency risk — `cryptography`, `scikit-learn`, `jwt`, `bcrypt` add supply chain surface | Operational | Low | Medium | **Low** | Pin exact versions; vulnerability scanning in CI | DevOps |
| R14 | Dashboard repointing to new API endpoints may break existing UI | Project | Medium | Medium | **Medium** | Phase 5 dashboard update after core stabilization; regression test UI | Engineering |

---

## B. Risk Heat Map

```
Impact
  High | R1  R2  R3  R11
       | R5  R12
  Med  | R4  R6  R7  R9  R10 R14
       | R8
  Low  | R13
       +----------------
         Low  Medium  High   Likelihood
```

---

## C. Top 5 Risks — Detailed

### R1: LangGraph Coupling (Critical)
- **Description:** `workflows/graph.py` and `workflows/nodes.py` are tightly coupled to LangGraph StateGraph API. The entire workflow execution path flows through LangGraph-specific types.
- **Impact:** Cannot support LangChain, AutoGen, CrewAI, OpenAI Agents SDK, or REST-based agents without full rewrite of workflow layer.
- **Mitigation:** Phase 1 builds `agent_interface.py`; Phase 2 builds `adapters/langgraph_adapter.py` for backward compatibility plus adapters for each new framework.
- **Residual risk after mitigation:** Low (adapter pattern preserves backward compatibility).

### R2: No Cryptographic Caller Authentication (Critical)
- **Description:** `security/identity.py:13-16` explicitly states "does NOT provide cryptographic caller authentication." Agent identity is in-process `agent_id` strings with no signed tokens or proof of origin.
- **Impact:** Any process with access to the AgentRegistry can impersonate any agent. Production deployment is unsafe.
- **Mitigation:** Phase 1 implements `security/auth.py` with signed kernel execution tokens and `security/identity.py` integration.
- **Residual risk after mitigation:** Low.

### R3: Trust Management Entirely Missing (Critical)
- **Description:** No trust scores per agent or org, no trust decay, no trust-based delegation gating. This is a core objective of the new vision.
- **Impact:** Cannot implement trust-based access control; delegation cannot be gated by trust level.
- **Mitigation:** Phase 1 implements `security/trust.py`.
- **Residual risk after mitigation:** Low.

### R11: Migration Complexity (Critical)
- **Description:** 37 of 44 existing files (84%) require changes. ~8,400 lines of net code change across 5 phases over 20 weeks.
- **Impact:** Schedule slippage, regression risk, team capacity constraints.
- **Mitigation:** Phase-gated approach with entry/exit criteria; security core first (highest value, lowest dependency); adapters second; dashboard last.
- **Residual risk after mitigation:** Medium (complexity remains but is managed).

### R12: Backward Compatibility (High)
- **Description:** Existing LangGraph-based banking workflows must continue to work during and after migration.
- **Impact:** Breaking changes could disrupt production customers using the existing API.
- **Mitigation:** `adapters/langgraph_adapter.py` translates LangGraph calls to the Normalized Interface, preserving the existing `/api/v1/workflows/run` endpoint behavior.
- **Residual risk after mitigation:** Low (adapter preserves existing behavior).

---

## D. Risk by Phase

| Phase | Primary Risks | Risk Level |
|-------|--------------|------------|
| Phase 1 (Security Core) | R2, R3, R5, R7 — security gaps in new core | High |
| Phase 2 (Adapters) | R1, R6, R12 — coupling removal, backward compatibility | High |
| Phase 3 (Runtime & Intelligence) | R4, R9 — behavioral intelligence, risk correlation | Medium |
| Phase 4 (Testing) | R10 — test coverage gaps | Medium |
| Phase 5 (Dashboard) | R14 — UI repointing | Low |

---

## E. Risk Acceptance Criteria

| Risk | Acceptable When |
|------|-----------------|
| R1 | LangGraph adapter passes integration tests with existing workflows |
| R2 | Signed token validation unit tests pass; token expiration enforced |
| R3 | Trust scores computed correctly; decay function validated; gating tested |
| R4 | Behavioral baselines computed; anomaly detection has <5% false positive rate |
| R5 | A2A message signing/encryption unit tests pass; replay protection verified |
| R6 | Groq client rewritten without LangChain; all LLM integration tests pass |
| R7 | Timeout enforcement unit tests pass; fail-closed behavior verified |
| R10 | 426 total tests pass (251 existing + 175 new) |
| R11 | All 5 phases complete with entry/exit criteria met |
| R12 | Existing `/api/v1/workflows/run` endpoint returns identical responses through adapter |

---
