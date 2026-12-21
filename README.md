# AgentGuard — AI Agent Runtime Security & Delegation Intelligence Platform

![AgentGuard](https://img.shields.io/badge/AgentGuard-AI%20Agent%20Security-blue)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Tests](https://img.shields.io/badge/Tests-251%20passing-brightgreen)

AgentGuard is a **deterministic, fail-closed AI Agent Runtime Security Platform** that securely manages, monitors, authorizes, and audits AI agent tool execution. It provides a complete control plane for autonomous and multi-agent AI workflows with identity verification, scope-attenuated delegation, declarative policy evaluation, and tamper-evident audit logging.

## 🏗️ Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                      AgentGuard Platform                         │
├─────────────────────────────────────────────────────────────────┤
│  ┌─────────────────┐    ┌──────────────────────────────────┐   │
│  │  Internal       │    │  External Integration Gateway    │   │
│  │  Ecosystem      │    │  ┌────────────────────────────┐  │   │
│  │  (5 LangGraph   │    │  │ Organization Registry       │  │   │
│  │   Agents)       │    │  │ Agent Registry (per org)    │  │   │
│  │                 │    │  │ Credential Management       │  │   │
│  │ • Coordinator   │    │  │ Delegation Engine           │  │   │
│  │ • Transaction   │    │  │ Tool Adapter Registry       │  │   │
│  │ • Risk          │    │  └────────────────────────────┘  │   │
│  │ • Investigation │    │                                  │   │
│  │ • Report        │    │  ┌────────────────────────────┐  │   │
│  └────────┬────────┘    │  │ Security Engine (Shared)    │  │   │
│           │             │  │ • Identity Verification     │  │   │
│           ▼             │  │ • Policy Evaluation (ALLOW/ │  │   │
│  ┌─────────────────┐    │  │   BLOCK/REQUIRE_APPROVAL)   │  │   │
│  │ Tool Execution  │    │  │ • Tool Execution Gateway    │  │   │
│  │ Gateway         │◄───┤  │ • Delegation Controls       │  │   │
│  │ (Runtime Authz) │    │  │ • Audit Hooks               │  │   │
│  └────────┬────────┘    │  └────────────────────────────┘  │   │
│           │             └──────────────────────────────────┘   │
│           ▼                                                      │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │              SQLite Audit Repository                     │   │
│  │  • Tamper-evident event log                             │   │
│  │  • Secret redaction (credentials, tokens, PII)          │   │
│  │  • Query by request_id, agent_id, organization, decision│   │
│  └─────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

## ✨ Key Features

### 🔐 Security Engine
- **Default-deny authorization** — every tool invocation must be explicitly permitted
- **Identity verification** — agent registry with status, roles, and allowed tools
- **Policy evaluation** — declarative policies with `ALLOW`, `BLOCK`, `REQUIRE_APPROVAL` decisions
- **Fail-closed behavior** — any error results in authorization denial
- **Secret redaction** — credentials, API keys, and PII never persisted to audit logs

### 🔄 Delegation & Attenuation
- **Scope-attenuated delegation** — child agents receive only permissions explicitly granted
- **Depth & cycle protection** — max 5 delegation levels, circular delegation detection
- **Permission constraints** — parameter-level constraints preserved across delegation
- **Immutable delegation records** — tamper-evident delegation chain

### 🏢 External Organization Integration
- **Organization isolation** — complete data separation between tenants
- **HMAC-hashed credentials** — tokens never stored in plaintext
- **Credential rotation & revocation** — full lifecycle management
- **Server-side tool adapters** — no arbitrary client code execution
- **Replay protection** — nonce, timestamp, and request ID validation

### 📊 Professional Dashboard
- **6 KPI cards** — real-time metrics from SQLite audit data
- **Internal/External ecosystem selector** — seamless switching
- **Agent Ecosystem visualization** — topology + live activity
- **Live Agent Monitor** — recent security events
- **Delegation Graph** — observed parent-child relationships
- **Security Analytics** — timeline, distribution, agent/tool/org activity
- **Audit Logs** — searchable, filterable, paginated, CSV export
- **Security Alerts** — classified from real audit events

### 🧪 Internal Demo Agent Ecosystem
Five built-in LangGraph agents demonstrating the complete workflow:
1. **Coordinator Agent** — orchestrates delegation
2. **Transaction Agent** — account history & velocity checks
3. **Risk Agent** — risk scoring with keyword/amount analysis
4. **Investigation Agent** — synthetic sanctions screening
5. **Report Agent** — synthesizes investigation report

**Demo Scenarios:**
- ✅ Normal transaction (ALLOW)
- ⚠️ Suspicious high-value transaction
- 🚫 Sanctions match (BLOCK)
- 🔴 High-risk transaction
- ⛔ Policy violation
- 🛑 Blocked tool execution

## 🚀 Quick Start

### Prerequisites
- Python 3.11+
- Git

### Installation

```bash
# Clone the repository
git clone https://github.com/your-org/agentguard.git
cd agentguard

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy environment template and configure
cp .env.example .env
# Edit .env with your keys (Groq API key required for LLM)

# Start the platform
python main.py --dashboard
```

### Running Components Separately

```bash
# Terminal 1: FastAPI Backend
python -m uvicorn api.app:app --host 127.0.0.1 --port 8000 --reload

# Terminal 2: Streamlit Dashboard
streamlit run dashboard/app.py
```

### Access Points
- **API Documentation**: http://127.0.0.1:8000/docs
- **Dashboard**: http://localhost:8501
- **Health Check**: http://127.0.0.1:8000/health

## 🔧 Configuration

| Variable | Description | Required |
|----------|-------------|----------|
| `GROQ_API_KEY` | Groq API key for LLM access | Yes (for internal workflows) |
| `GROQ_MODEL` | Groq model to use | No (default: `openai/gpt-oss-20b`) |
| `AGENTGUARD_AUDIT_DB_PATH` | SQLite database path | No (default: `agentguard_audit.sqlite3`) |
| `AGENTGUARD_INTEGRATION_SECRET` | HMAC secret for credential hashing | **Yes** (min 32 chars) |
| `AGENTGUARD_EXTERNAL_ADMIN_KEY` | Admin key for external control plane | **Yes** (min 32 chars) |
| `AGENTGUARD_DEMO_EXECUTION_KEY` | Machine credential for internal demo | **Yes** (min 32 chars) |
| `AGENTGUARD_ENVIRONMENT` | `development` \| `production` | No (default: `development`) |
| `AGENTGUARD_API_URL` | Backend URL for dashboard | No (default: `http://127.0.0.1:8000`) |
| `AGENTGUARD_EXTERNAL_CREDENTIAL_TTL_SECONDS` | External credential expiry | No (default: 0 = no expiry) |

> ⚠️ **Security**: Never commit `.env` to version control. Use strong, unique secrets in production.

## 📚 API Reference

### Internal Workflow Execution
```bash
POST /api/v1/workflows/run
X-AgentGuard-Demo-Key: <demo_execution_key>
{
  "user_request": "Assess compliance risk",
  "transaction_data": {
    "transaction_id": "tx-001",
    "amount": 12000.0,
    "currency": "USD",
    "timestamp": "2024-01-15T10:30:00Z",
    "sender_account": "ACC-1001",
    "receiver_account": "ACC-2002",
    "description": "Consulting transfer"
  }
}
```

### External Agent Registration (Admin)
```bash
POST /api/v1/external/organizations
X-AgentGuard-Admin-Key: <admin_key>
{"organization_id": "acme-corp", "name": "Acme Corporation"}

POST /api/v1/external/agents/register
X-AgentGuard-Admin-Key: <admin_key>
{
  "organization_id": "acme-corp",
  "agent_id": "payment-agent-1",
  "name": "Payment Processor",
  "role": "payment_agent",
  "allowed_tools": ["sandbox_account_lookup"],
  "credential": "secure-random-credential"
}
```

### External Agent Execution
```bash
# Authenticate
POST /api/v1/external/agents/connect
Authorization: Bearer <credential>
{"organization_id": "acme-corp", "agent_id": "payment-agent-1"}

# Execute tool
POST /api/v1/external/execute
Authorization: Bearer <credential>
{
  "organization_id": "acme-corp",
  "agent_id": "payment-agent-1",
  "tool_name": "sandbox_account_lookup",
  "parameters": {"account_id": "EXT-ACC-100"}
}
```

### Audit & Monitoring
```bash
# Audit events (Admin)
GET /api/v1/audit/events
X-AgentGuard-Admin-Key: <admin_key>

# Ecosystem overview
GET /api/v1/ecosystem/overview?ecosystem=internal
GET /api/v1/ecosystem/overview?ecosystem=external&organization_id=acme-corp
```

## 🧪 Testing

```bash
# Run full test suite (250 tests)
python -m pytest tests/ -v

# Run specific test modules
python -m pytest tests/test_security_delegation.py -v
python -m pytest tests/test_workflow_e2e_security.py -v
python -m pytest tests/test_external_integration_gateway.py -v
```

## 📁 Project Structure

```
agentguard/
├── main.py                     # Unified entry point (FastAPI + Streamlit)
├── requirements.txt            # Python dependencies
├── .env.example                # Environment template
├── .env                        # Local configuration (not committed)
├── LICENSE                     # MIT License
├── README.md                   # This file
├── api/                        # FastAPI REST API
│   ├── app.py                  # FastAPI application factory
│   ├── routes.py               # Internal workflow endpoints
│   ├── external_routes.py      # External integration endpoints
│   ├── dependencies.py         # Request-scoped security contexts
│   ├── schemas.py              # Pydantic request/response models
│   └── external_schemas.py     # External integration models
├── agents/                     # Internal agent definitions
│   ├── registry.py             # AgentRegistry with 5 core agents
│   └── state.py                # LangGraph state schemas
├── workflows/                  # LangGraph workflow
│   ├── graph.py                # Workflow graph builder
│   ├── nodes.py                # Agent node implementations
│   ├── tools.py                # Secure tool functions (demo data)
│   └── prompts.py              # LLM prompt templates
├── security/                   # Core security engine
│   ├── engine.py               # SecurityPolicyEngine
│   ├── identity.py             # Agent/Permission models
│   ├── policy.py               # PolicyCondition, SecurityPolicy
│   ├── gateway.py              # ToolExecutionGateway
│   ├── delegation.py           # DelegationEngine with attenuation
│   ├── enums.py                # PolicyDecision, PermissionScope
│   └── exceptions.py           # SecurityError hierarchy
├── database/                   # Persistence layer
│   ├── audit_models.py         # AuditEvent, AuditStorageError
│   ├── audit_repository.py     # SQLiteAuditRepository
│   └── external_identity_repository.py
├── external_integration/       # External organization support
│   ├── models.py               # ExternalAgent, ExternalOrganization
│   ├── service.py              # ExternalIntegrationService
│   ├── registry.py             # ExternalIdentityRegistry
│   ├── adapters.py             # Server-side tool adapters
│   └── policy_templates.py     # Provisioning policy templates
├── dashboard/                  # Streamlit Dashboard
│   ├── app.py                  # Dashboard entry point
│   ├── view_renderers.py       # Page renderers (all views)
│   ├── components/
│   │   └── layout.py           # Sidebar, header, KPI cards, agent cards
│   ├── charts/
│   │   └── diagrams.py         # Plotly visualizations
│   ├── services/
│   │   └── api_client.py       # Backend HTTP client
│   └── styles/
│       └── theme.py            # CSS theme (dark navy)
└── tests/                      # Comprehensive test suite (250 tests)
    ├── test_api.py
    ├── test_security_*.py
    ├── test_workflow_*.py
    ├── test_external_*.py
    ├── test_audit_*.py
    ├── test_dashboard_*.py
    └── test_*.py
```

## 🔒 Security Guarantees

| Property | Implementation |
|----------|----------------|
| **Default Deny** | Every tool execution requires explicit ALLOW policy |
| **Fail Closed** | Any error → BLOCK; audit failure on ALLOW → 500 |
| **No Secret Leakage** | HMAC-hashed credentials; redaction in audit logs |
| **Replay Protection** | Nonce + timestamp + request ID validation |
| **Org Isolation** | Separate agent registries, audit scopes, delegation graphs |
| **Delegation Safety** | Max depth 5, cycle detection, constraint preservation |
| **Immutable Records** | Frozen dataclasses, deep copy on mutation |

## ⚠️ Known Limitations

- **Local MVP only** — SQLite single-file DB; no clustering or HA
- **No built-in auth** — Admin/API keys only; no OAuth/OIDC/RBAC
- **No TLS termination** — Requires reverse proxy (nginx, Traefik) in production
- **Demo data is synthetic** — `DEMO_ACCOUNT_HISTORY`, `DEMO_SANCTIONS_LIST` are clearly labeled
- **LLM required for internal workflows** — Groq API key needed for Coordinator/Report agents
- **Single-node dashboard** — Streamlit session state; not multi-user

## 📖 Documentation

- [Architecture Guide](docs/architecture.md) — System design & data flows
- [Security Model](docs/security.md) — Threat model & guarantees
- [API Reference](docs/api.md) — Complete endpoint documentation
- [Deployment Guide](docs/deployment.md) — Production hardening
- [Dashboard Guide](docs/dashboard.md) — UI walkthrough
- [Testing Guide](docs/testing.md) — Test organization & patterns

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Run tests: `python -m pytest tests/ -v`
4. Ensure all 250 tests pass
5. Submit a Pull Request

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

## 🙏 Acknowledgments

- Built with [FastAPI](https://fastapi.tiangolo.com/), [LangGraph](https://langchain-ai.github.io/langgraph/), [Streamlit](https://streamlit.io/), [Plotly](https://plotly.com/)
- Security patterns inspired by zero-trust architectures and capability-based security

---

**AgentGuard** — Secure. Monitor. Control. 🛡️