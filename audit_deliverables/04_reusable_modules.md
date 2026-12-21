# Deliverable 04: Reusable Modules Inventory

**Source:** Code inspection of all source files (no automated tests or runtime execution used).

---

## A. Reusable Without Changes (Framework-Independent, Ready for New Platform)

These modules contain no LangGraph, LangChain, AutoGen, CrewAI, or OpenAI Agents SDK imports and can be dropped into the new platform as-is.

| # | File | Lines | Classes/Functions | Purpose | Reuse Confidence |
|---|------|-------|-------------------|---------|-----------------|
| 1 | `security/enums.py` | 1-29 | `PolicyDecision`, `PermissionScope`, `ApprovalStatus` | Decision enums shared across core | **High** |
| 2 | `security/exceptions.py` | 1-82 | `SecurityError`, `IdentityError`, `PermissionDenied`, `PolicyDenied`, `ToolExecutionError`, `DelegationError`, `DelegationCycleError`, `DelegationDepthError`, `DelegationRevokedError` | Security error hierarchy | **High** |
| 3 | `security/policy.py` | 1-295 | `PolicyCondition`, `SecurityPolicy`, `PolicyRegistry`, `create_workflow_policy`, `create_rest_agent_policy` | Declarative policy models | **High** |
| 4 | `security/engine.py` | 1-564 | `SecurityPolicyEngine`, `evaluate()`, `evaluate_condition()`, `_resolve_decision()`, `sanitize_context()` | Deterministic policy evaluation engine | **High** |
| 5 | `security/gateway.py` | 1-198 | `ToolExecutionGateway`, `execute_tool()`, `authorize()`, `revoke_session()` | Fail-closed tool execution wrapper | **High** |
| 6 | `workflows/tools.py` | 1-718 | `fetch_account_history()`, `check_velocity()`, `calculate_risk_score()`, `query_sanctions_list()` | Deterministic business logic tools | **High** |
| 7 | `workflows/prompts.py` | 1-334 | `COORDINATOR_PROMPT`, `TRANSACTION_PROMPT`, `RISK_ANALYST_PROMPT`, `INVESTIGATION_PROMPT`, `SECURITY_GUARDRAILS_PROMPT`, `REPORT_PROMPT` | LLM prompt templates | **High** |
| 8 | `agents/registry.py` | 1-179 | `AgentRegistry`, `AgentDefinition`, `AgentStatus`, `register_agent()`, `activate_agent()`, `revoke_agent()` | Internal agent registry | **High** |
| 9 | `core/config.py` | 1-155 | `load_config()`, `validate_config()` | Configuration loader & validation | **High** |
| 10 | `core/schemas.py` | 1-180 | `TransactionRecord`, `RiskAssessment`, `InvestigationFinding`, `RiskLevel` | Core data schemas | **High** |
| 11 | `core/logging.py` | 1-32 | `setup_logging()`, `get_logger()` | Logging utilities | **High** |
| 12 | `database/audit_repository.py` | 1-321 | `SQLiteAuditRepository`, `record_decision()`, `get_events()` | Thread-safe SQLite audit persistence | **High** |
| 13 | `database/audit_models.py` | 1-241 | `AuditEvent` | Audit event data model | **High** |
| 14 | `database/external_identity_repository.py` | 1-393 | `SQLiteExternalIdentityRepository` | External identity persistence | **High** |
| 15 | `external_integration/service.py` | 1-775 | `ExternalIntegrationService` | External org/agent lifecycle management | **High** |
| 16 | `external_integration/registry.py` | 1-430 | `ExternalIdentityRegistry`, `_hash_credential()`, `register_agent()` | External identity management | **High** |
| 17 | `external_integration/adapters.py` | 1-194 | `ExternalToolAdapterRegistry`, `build_default_external_adapter_registry()` | Server-side tool adapters | **High** |
| 18 | `external_integration/models.py` | 1-172 | `ExternalOrganization`, `ExternalAgentRecord`, `ExternalConnectionStatus`, `ExternalAgentView` | External integration models | **High** |
| 19 | `external_integration/policy_templates.py` | 1-44 | `EXTERNAL_ALLOW_POLICY_TEMPLATE`, `create_external_agent_allow_policy()` | External agent allow policies | **High** |
| 20 | `dashboard/components/layout.py` | 1-259 | `render_sidebar()`, `render_header()`, `render_kpi_cards()`, `render_agent_cards()` | Dashboard UI components | **High** |
| 21 | `dashboard/styles/theme.py` | 1-476 | `decision_badge_html()`, `GLOBAL_CSS`, `PALETTE` | Dashboard design system | **High** |
| 22 | `dashboard/charts/diagrams.py` | 1-958 | Plotly chart builders (decision distribution, timeline, delegation graphs, ecosystem diagrams, risk trend) | Dashboard charts | **High** |
| 23 | `dashboard/services/api_client.py` | 1-332 | `AgentGuardApiClient`, `ApiResult` | HTTP client for FastAPI backend | **High** |

**Total: 23 of 44 files (52%) reusable without changes**

---

## B. Reusable with Minimal Changes (Adapter Extraction Required)

These modules contain business logic that is framework-agnostic but are currently coupled to LangGraph state types or imports. They need the LangGraph-specific pieces extracted before reuse.

| # | File | LangGraph Coupling | Lines | Extraction Effort | Reusable Logic |
|---|------|-------------------|-------|------------------|----------------|
| 1 | `security/identity.py` | Imports `agents.registry.AgentRegistry` | 1-551 | Low — `IdentityVerifier` and `PermissionRegistry` are framework-agnostic classes; only constructor takes `AgentRegistry` | Identity verification, permission registry, constraint evaluation |
| 2 | `security/delegation.py` | Imports `agents.registry.AgentRegistry` | 1-1060 | Low — `DelegationEngine` and `DelegationRegistry` are framework-agnostic; only constructor takes `AgentRegistry` | Delegation control, depth limits, cycle prevention, permission attenuation |
| 3 | `agents/registry.py` | No LangGraph imports | 1-179 | None needed — already framework-independent | Agent registry (but `AgentStatus` may need extension) |

**Total: 3 of 44 files (7%) reusable with minimal changes**

---

## C. NOT Reusable — Must Be Rewritten (LangGraph or LangChain Coupled)

These modules are tightly coupled to LangGraph or LangChain and cannot be reused in a framework-independent platform without full replacement.

| # | File | Coupling | Lines | Replacement Needed |
|---|------|----------|-------|-------------------|
| 1 | `workflows/graph.py` | `from langgraph.graph import StateGraph, END`; `StateGraph(AgentState)` | 1-129 | New `NormalizedAgentExecutionInterface` + framework adapters |
| 2 | `workflows/nodes.py` | LangGraph node signatures; `AgentState` TypedDict with `add` reducers | 1-804 | New adapter layer translating framework calls to security core |
| 3 | `agents/state.py` | `TypedDict` with `Annotated[..., add]` reducers | 1-85 | New normalized execution state model |
| 4 | `api/routes.py` | Calls `build_workflow_graph()`; LangGraph `build_workflow_graph` import | 231-422 | Rewire to Normalized Interface + adapters |
| 5 | `api/dependencies.py` | Wires LangGraph execution context | 1-428 | Rewire to framework adapters |
| 6 | `integrations/groq_client.py` | `from langchain_groq import ChatGroq` | 1-29 | Replace with direct LLM provider integration |

**Total: 6 of 44 files (14%) must be rewritten**

---

## D. Partially Reusable — Needs Rewiring

| # | File | Issue | Lines | Action |
|---|------|-------|-------|--------|
| 1 | `api/app.py` | FastAPI factory — reusable but needs new route registrations | 1-121 | Register adapter routes instead of LangGraph routes |
| 2 | `api/schemas.py` | Workflow-specific schemas | 1-92 | Add normalized execution schemas |
| 3 | `api/external_routes.py` | External agent routes — reusable | 1-1143 | Keep, add framework adapter endpoints |
| 4 | `api/external_schemas.py` | External agent schemas — reusable | 1-240 | Keep |
| 5 | `main.py` | Unified entry point — needs new adapter startup | 1-284 | Add adapter initialization |

---

## E. Dashboard Files (Frontend — Fully Reusable)

| File | Purpose | Reuse Confidence |
|------|---------|-----------------|
| `dashboard/app.py` | Streamlit entry point | **High** |
| `dashboard/view_renderers.py` | 9 page renderers | **High** |
| `dashboard/components/layout.py` | Sidebar, header, KPI cards | **High** |
| `dashboard/styles/theme.py` | CSS design system | **High** |
| `dashboard/charts/diagrams.py` | Plotly charts | **High** |
| `dashboard/services/api_client.py` | FastAPI HTTP client | **High** |

**Total: 6 of 6 dashboard files (100%) reusable**

---

## F. Summary Table

| Category | File Count | Percentage | Files |
|----------|-----------|------------|-------|
| Reusable without changes | 23 | 52% | security/enums.py, security/exceptions.py, security/policy.py, security/engine.py, security/gateway.py, workflows/tools.py, workflows/prompts.py, agents/registry.py, core/config.py, core/schemas.py, core/logging.py, database/audit_repository.py, database/audit_models.py, database/external_identity_repository.py, external_integration/service.py, external_integration/registry.py, external_integration/adapters.py, external_integration/models.py, external_integration/policy_templates.py, dashboard/* (6 files) |
| Reusable with minimal changes | 3 | 7% | security/identity.py, security/delegation.py, agents/registry.py (partial) |
| Must be rewritten | 6 | 14% | workflows/graph.py, workflows/nodes.py, agents/state.py, api/routes.py, api/dependencies.py, integrations/groq_client.py |
| Partially reusable (rewire) | 5 | 11% | api/app.py, api/schemas.py, api/external_routes.py, api/external_schemas.py, main.py |
| **Total** | **44** | **100%** | |

**Overall reusable core: 26 of 44 files (59%) can be used as-is or with minimal changes.**

---
