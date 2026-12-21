# Deliverable 08: Dependency Analysis

**Source:** Code inspection of imports across all 44 source files; `requirements.txt` (no automated tests or runtime execution used).

---

## A. Current Dependencies (`requirements.txt`)

| Package | Purpose | Usage in Codebase | Framework Coupling |
|---------|---------|-------------------|-------------------|
| `fastapi` | Web framework | `api/app.py`, `api/routes.py`, `api/external_routes.py` | None |
| `langgraph` | LangGraph StateGraph | `workflows/graph.py`, `workflows/nodes.py` | **LangGraph — HIGH** |
| `langchain-groq` | Groq LLM via LangChain | `integrations/groq_client.py` | **LangChain — HIGH** |
| `pydantic` | Data validation | `api/schemas.py`, `api/external_schemas.py`, `core/schemas.py`, `external_integration/models.py`, `security/*` | None |
| `python-dotenv` | Env var loading | `integrations/groq_client.py` (implicit), `core/config.py` | None |
| `networkx` | Graph algorithms | `dashboard/charts/diagrams.py` | None |
| `plotly` | Data visualization | `dashboard/charts/diagrams.py` | None |
| `pytest` | Testing | `tests/` (27 files) | None |
| `streamlit` | Dashboard UI | `dashboard/app.py`, `dashboard/view_renderers.py` | None |
| `uvicorn` | ASGI server | `main.py` | None |

---

## B. Import Dependency Graph (Code-Level)

### `workflows/graph.py` (LangGraph-coupled)
- `from langgraph.graph import StateGraph, END` (line 32)
- `from langgraph.types import Command` (line 33)
- `from agents.state import AgentState` (line 34)
- `from agents.registry import AgentRegistry` (line 35)
- `from security.engine import SecurityPolicyEngine` (line 36)
- `from security.gateway import ToolExecutionGateway` (line 37)
- `from security.identity import IdentityVerifier` (line 38)
- `from security.delegation import DelegationEngine` (line 39)
- `from security.enums import PolicyDecision` (line 40)
- `from workflows.tools import ...` (line 41)
- `from workflows.prompts import ...` (line 42)

### `workflows/nodes.py` (LangGraph-coupled)
- `from langgraph.types import Command` (line 1)
- `from agents.state import AgentState` (line 2)
- `from agents.registry import AgentRegistry` (line 3)
- `from security.engine import SecurityPolicyEngine` (line 4)
- `from security.gateway import ToolExecutionGateway` (line 5)
- `from security.identity import IdentityVerifier` (line 6)
- `from security.delegation import DelegationEngine` (line 7)
- `from security.enums import PolicyDecision` (line 8)
- `from workflows.tools import ...` (line 9)
- `from workflows.prompts import ...` (line 10)

### `security/identity.py` (Partially coupled)
- `from agents.registry import AgentRegistry` (line 4)
- All other imports from `security.*` and `core.*` (framework-independent)

### `security/delegation.py` (Partially coupled)
- `from agents.registry import AgentRegistry` (line 4)
- All other imports from `security.*` and `core.*` (framework-independent)

### `integrations/groq_client.py` (LangChain-coupled)
- `from langchain_groq import ChatGroq` (line 1)
- `from langchain_core.messages import HumanMessage, SystemMessage` (line 2)

### `api/routes.py` (Partially coupled)
- `from workflows.graph import build_workflow_graph` (line 31)
- All other imports from `api.*`, `security.*`, `core.*` (framework-independent)

### `api/dependencies.py` (Partially coupled)
- `from workflows.graph import build_workflow_graph` (line 13)
- All other imports from `api.*`, `security.*`, `core.*` (framework-independent)

### All Other Files (Framework-Independent)
- `security/enums.py`, `security/exceptions.py`, `security/policy.py`, `security/engine.py`, `security/gateway.py` — imports only from `security.*`, `core.*`, `agents.registry`
- `workflows/tools.py`, `workflows/prompts.py` — imports only from `core.*`, `pydantic`
- `agents/registry.py` — imports only from `pydantic`, `datetime`, `uuid`
- `core/config.py`, `core/schemas.py`, `core/logging.py` — standard library + `pydantic`, `python-dotenv`
- `database/*` — `sqlite3`, `pydantic`, `datetime`, `uuid`
- `external_integration/*` — `hashlib`, `secrets`, `datetime`, `uuid`, `pydantic`
- `dashboard/*` — `streamlit`, `plotly`, `networkx`, `httpx`
- `api/app.py`, `api/schemas.py`, `api/external_schemas.py`, `api/external_routes.py` — `fastapi`, `pydantic`, `security.*`, `core.*`

---

## C. New Dependencies Required for Target Platform

| Package | Purpose | Phase | Priority |
|---------|---------|-------|----------|
| `cryptography` | Signed tokens, message encryption/decryption | Phase 1 | HIGH |
| `jwt` (PyJWT) | Kernel execution token signing/validation | Phase 1 | HIGH |
| `bcrypt` or `argon2-cffi` | Credential hashing (upgrade from HMAC-SHA256) | Phase 1 | MEDIUM |
| `httpx` | HTTP client for REST adapter | Phase 2 | HIGH |
| `opentelemetry-api` / `opentelemetry-sdk` | Distributed tracing for A2A communication | Phase 3 | MEDIUM |
| `scikit-learn` | Behavioral anomaly detection (isolation forest, etc.) | Phase 3 | MEDIUM |
| `numpy` | Numerical computing for behavioral baselines | Phase 3 | MEDIUM |
| `pandas` | Risk correlation data analysis | Phase 3 | MEDIUM |

---

## D. Dependencies to Remove or Replace

| Package | Reason | Replacement |
|---------|--------|-------------|
| `langgraph` | Framework-specific; must be replaced by adapter layer | `adapters/langgraph_adapter.py` (internal) |
| `langchain-groq` | LangChain coupling; replace with direct Groq/OpenAI API | `integrations/groq_client.py` rewrite using `httpx` + `openai` SDK |
| `python-dotenv` | Can be replaced by standard `os.environ` | `os` (standard library) |

---

## E. Dependency Risk Summary

| Risk Level | Dependency | Reason |
|------------|-----------|--------|
| HIGH | `langgraph` | Tight coupling in `workflows/graph.py` and `workflows/nodes.py`; must be replaced |
| HIGH | `langchain-groq` | LangChain coupling in `integrations/groq_client.py`; must be replaced |
| MEDIUM | `cryptography` (new) | Required for signed tokens and message encryption |
| MEDIUM | `scikit-learn` (new) | Required for behavioral anomaly detection |
| LOW | `fastapi`, `pydantic`, `streamlit`, `plotly`, `networkx`, `pytest`, `uvicorn` | Framework-independent; reusable as-is |

---
