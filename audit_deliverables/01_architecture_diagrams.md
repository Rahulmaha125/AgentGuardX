# Deliverable 01: Architecture Diagrams — Current State vs Target State

**Source:** Code inspection of all `D:\AgentGuard` source files (no automated tests or runtime execution used for this deliverable).

---

## A. Current Architecture (LangGraph-Centric Banking Workflow)

**Mermaid Diagram — Current State**

```mermaid
flowchart TB
    subgraph Client["Client / Dashboard"]
        UI[Streamlit Dashboard<br/>dashboard/app.py]
    end

    subgraph API["FastAPI API Layer<br/>api/app.py, api/routes.py"]
        RT[/api/v1/workflows/run]
        ER[/api/v1/external/*]
    end

    subgraph WF["LangGraph Workflow<br/>workflows/graph.py, workflows/nodes.py"]
        CN[coordinator_node]
        TN[transaction_node]
        RN[risk_node]
        IN[investigation_node]
        SD[security_decision_node]
        RP[report_node]
        DN[security_denial_node]
    end

    subgraph SEC["Security Core<br/>security/engine.py, security/gateway.py, security/identity.py, security/delegation.py, security/policy.py"]
        PE[SecurityPolicyEngine]
        TG[ToolExecutionGateway]
        IV[IdentityVerifier]
        DE[DelegationEngine]
        PR[PolicyRegistry]
    end

    subgraph TOOLS["Deterministic Business Tools<br/>workflows/tools.py"]
        FAH[fetch_account_history]
        CV[check_velocity]
        CRS[calculate_risk_score]
        QSL[query_sanctions_list]
    end

    subgraph DB["Persistence<br/>database/audit_repository.py, database/external_identity_repository.py"]
        SAR[SQLiteAuditRepository]
        SEIR[SQLiteExternalIdentityRepository]
    end

    subgraph AGENTS["Agent Registry<br/>agents/registry.py"]
        AR[AgentRegistry]
    end

    UI --> RT
    UI --> ER
    RT --> CN
    CN --> TN
    TN --> RN
    RN --> IN
    IN --> SD
    SD --> RP
    SD --> DN
    RP --> END((END))
    DN --> END

    CN -.-> DE
    TN -.-> TG
    RN -.-> TG
    IN -.-> TG
    SD -.-> PE

    TG --> PE
    PE --> IV
    PE --> PR
    DE --> AR

    TG --> FAH
    TG --> CV
    TG --> CRS
    TG --> QSL

    CN -.-> AR

    TG -.-> SAR
    DE -.-> SAR

    classDef langgraph fill:#ff9900,stroke:#e67e00,color:#fff;
    class CN,TN,RN,IN,SD,RP,DN langgraph;
```

**Key coupling points (read-only evidence):**
- `workflows/graph.py:1` — module docstring states "LangGraph StateGraph construction for AgentGuard workflow"
- `workflows/graph.py:32` — `from langgraph.graph import StateGraph, END` (hard LangGraph import)
- `workflows/graph.py:59` — `graph = StateGraph(AgentState)` (LangGraph-specific state type)
- `workflows/nodes.py:1` — module docstring states "LangGraph Agent Node Functions"
- `agents/state.py:20` — `class AgentState(TypedDict, total=False)` with LangGraph `Annotated[..., add]` reducers
- `workflows/graph.py:71` — `graph.set_entry_point("coordinator")` (LangGraph API)
- `workflows/graph.py:118-126` — `graph.add_conditional_edges(...)` and `graph.add_edge(...)` (LangGraph API)

**Target Architecture (Framework-Independent Security Core)**

```mermaid
flowchart TB
    subgraph Client["Client / External Agents / Dashboard"]
        UI[Streamlit Dashboard]
        EXT[External Agents via REST]
    end

    subgraph API["Unified API Gateway<br/>FastAPI + REST adapters"]
        RG[REST Gateway]
    end

    subgraph ADAPTERS["Framework Adapters<br/>NEW: langgraph_adapter.py, langchain_adapter.py, autogen_adapter.py, crewai_adapter.py, openai_agents_adapter.py, rest_adapter.py"]
        LA[LangGraph Adapter]
        LC[LangChain Adapter]
        AG[AutoGen Adapter]
        CA[CrewAI Adapter]
        OA[OpenAI Agents SDK Adapter]
        RA[REST Adapter]
    end

    subgraph NAXI["Normalized Agent Execution Interface<br/>NEW: agent_interface.py"]
        NAI[Normalized Interface<br/>execute_tool(), delegate(), report_decision()]
    end

    subgraph CORE["AgentGuard Security Core (Framework-Independent)"]
        IM[Identity Management]
        TM[Trust Management]
        PM[Permission Management]
        PE[Deterministic Policy Engine<br/>ALLOW / BLOCK / REQUIRE_APPROVAL]
        REP[Runtime Execution Protection]
        RI[Risk Intelligence]
        BI[Behavioral Intelligence]
        A2A[Agent-to-Agent Communication Security]
        AI[Audit & Security Intelligence]
    end

    subgraph TOOLS["Protected Tool Execution"]
        PT[Protected Tools]
    end

    UI --> RG
    EXT --> RG
    RG --> ADAPTERS
    ADAPTERS --> NAI
    NAI --> CORE
    CORE --> PT

    classDef core fill:#00BFA5,stroke:#00897B,color:#fff;
    class IM,TM,PM,PE,REP,RI,BI,A2A,AI core;
    classDef adapter fill:#00D5FF,stroke:#087BFF,color:#fff;
    class LA,LC,AG,CA,OA,RA adapter;
```

---

## B. Current State File Map

| Layer | Files | Lines | Framework Coupling |
|-------|-------|-------|-------------------|
| Entry | `main.py` | 1-284 | FastAPI + uvicorn + subprocess Streamlit |
| API | `api/app.py` | 1-121 | FastAPI, lifespan, exception handlers |
| API Routes | `api/routes.py` | 1-422 | Workflow run endpoint, LangGraph `build_workflow_graph` |
| API External | `api/external_routes.py` | 1-1143 | External org/agent lifecycle, execute, audit |
| API Schemas | `api/schemas.py` | 1-92 | Workflow request/response |
| API External Schemas | `api/external_schemas.py` | 1-240 | External agent schemas |
| API Dependencies | `api/dependencies.py` | 1-428 | SecurityBaseline, per-request security context |
| Workflow Graph | `workflows/graph.py` | 1-129 | **LangGraph StateGraph** (hard coupling) |
| Workflow Nodes | `workflows/nodes.py` | 1-804 | **LangGraph node functions**, AgentState TypedDict |
| Workflow Tools | `workflows/tools.py` | 1-718 | Deterministic business tools (framework-agnostic logic) |
| Workflow Prompts | `workflows/prompts.py` | 1-334 | LLM prompt templates (framework-agnostic text) |
| Agent State | `agents/state.py` | 1-85 | **LangGraph TypedDict with add reducers** |
| Agent Registry | `agents/registry.py` | 1-179 | In-memory AgentRegistry (framework-agnostic) |
| Security Engine | `security/engine.py` | 1-564 | SecurityPolicyEngine (framework-agnostic) |
| Security Policy | `security/policy.py` | 1-295 | PolicyCondition, SecurityPolicy, PolicyRegistry |
| Security Identity | `security/identity.py` | 1-551 | IdentityVerifier, PermissionRegistry, Permission |
| Security Gateway | `security/gateway.py` | 1-198 | ToolExecutionGateway (framework-agnostic) |
| Security Delegation | `security/delegation.py` | 1-1060 | DelegationEngine (framework-agnostic) |
| Security Enums | `security/enums.py` | 1-29 | PolicyDecision, PermissionScope, ApprovalStatus |
| Security Exceptions | `security/exceptions.py` | 1-82 | SecurityError hierarchy |
| Database Audit | `database/audit_repository.py` | 1-321 | SQLiteAuditRepository |
| Database External Identity | `database/external_identity_repository.py` | 1-393 | SQLiteExternalIdentityRepository |
| Database Audit Models | `database/audit_models.py` | 1-241 | AuditEvent model |
| Core Config | `core/config.py` | 1-155 | Configuration loader, validation |
| Core Schemas | `core/schemas.py` | 1-180 | TransactionRecord, RiskAssessment, InvestigationFinding |
| Core Logging | `core/logging.py` | 1-32 | Logging utilities |
| Integrations | `integrations/groq_client.py` | 1-29 | **LangChain Groq** (LangChain coupling) |
| Dashboard | `dashboard/app.py` | 1-116 | Streamlit entry point |
| Dashboard Renderers | `dashboard/view_renderers.py` | 1-1669 | 9 page renderers |
| Dashboard Layout | `dashboard/components/layout.py` | 1-259 | Sidebar, header, KPI cards |
| Dashboard Theme | `dashboard/styles/theme.py` | 1-476 | CSS design system |
| Dashboard Charts | `dashboard/charts/diagrams.py` | 1-958 | Plotly charts |
| Dashboard API Client | `dashboard/services/api_client.py` | 1-332 | httpx client to FastAPI |
| External Integration Service | `external_integration/service.py` | 1-775 | External org/agent lifecycle |
| External Integration Registry | `external_integration/registry.py` | 1-430 | ExternalIdentityRegistry |
| External Integration Adapters | `external_integration/adapters.py` | 1-194 | ExternalToolAdapterRegistry |
| External Integration Models | `external_integration/models.py` | 1-172 | ExternalOrganization, ExternalAgentRecord |
| External Integration Policy Templates | `external_integration/policy_templates.py` | 1-44 | External agent allow policies |

**Total: 44 Python source files (~11,800 lines)**

---
