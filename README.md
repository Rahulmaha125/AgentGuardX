# AgentGuardX
### The Security and Governance Layer for Autonomous AI Agents

**Framework-Independent AI Agent Runtime Security & Governance Platform**

AgentGuardX is an open-source runtime security and governance platform designed to protect autonomous AI agents and multi-agent systems. It provides a centralized security layer for agent identity, authentication, authorization, delegation, policy enforcement, runtime monitoring, and security auditing.

AgentGuardX is designed to work alongside existing AI agent frameworks rather than replace them.

[GitHub Repository](https://github.com/Rahulmaha125/AgentGuardX)

---

## Table of Contents

- [Overview](#overview)
- [Problem Statement](#problem-statement)
- [Our Solution](#our-solution)
- [Architecture](#architecture)
- [Core Features](#core-features)
- [Supported Integrations](#supported-integrations)
- [Agent Ecosystem](#agent-ecosystem)
- [Security Decisions](#security-decisions)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [Installation](#installation)
- [Running AgentGuardX](#running-agentguardx)
- [Dashboard Guide](#dashboard-guide)
- [API Overview](#api-overview)
- [Testing](#testing)
- [Research Lab](#research-lab)
- [Security Limitations](#security-limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

AI agents are increasingly being used to automate business operations, interact with external tools, process sensitive information, and communicate with other agents.

However, autonomous execution introduces important security challenges:

- Unauthorized tool execution.
- Excessive agent permissions.
- Untrusted agent communication.
- Unsafe delegation between agents.
- Runtime manipulation and suspicious behavior.
- Lack of centralized monitoring and auditability.
- Difficulty managing agents across multiple frameworks.

AgentGuardX aims to address these challenges through a framework-independent security and governance layer.

**Important:** AgentGuardX is not an AI agent builder. It is designed to secure AI agents created using external frameworks and custom implementations.

---

## Problem Statement

Traditional application security is not always sufficient for autonomous AI workflows.

An AI agent may independently decide to call tools, delegate tasks, communicate with another agent, or perform operations with significant consequences.

Without a dedicated runtime security layer, organizations may struggle to answer:

- Who is executing an action?
- Is the agent trusted?
- Does it have permission?
- Is the requested operation allowed?
- Is the delegation legitimate?
- Should execution be blocked or require approval?
- Can the activity be investigated later?

AgentGuardX introduces centralized runtime governance to help answer these questions.

---

## Our Solution

AgentGuardX introduces a security control layer between AI agents and protected tool execution.

The platform focuses on:

1. Agent Identity and Authentication
2. Permission and Scope Management
3. Deterministic Policy Evaluation
4. Runtime Execution Enforcement
5. Secure Agent-to-Agent Delegation
6. Trust and Behavioral Intelligence
7. Security Event Auditing
8. Monitoring and Governance Dashboard

The authorization decision is deterministic and does not depend on an LLM response.

LLMs may assist with analysis, but they do not independently authorize protected execution.

---

## Architecture

```text
                 AI AGENT ECOSYSTEM
                          |
          +---------------+---------------+
          |               |               |
      LangGraph        LangChain       Custom Agents
          |               |               |
          +---------------+---------------+
                          |
                 Framework Adapters
                          |
                  Universal Python SDK
                          |
              AGENTGUARDX SECURITY LAYER
                          |
       +------------------+------------------+
       |                  |                  |
   Identity &          Trust &           Delegation
 Authentication       Permissions         Security
       |                  |                  |
       +------------------+------------------+
                          |
                 Policy Evaluation
                          |
                Runtime Enforcement
                          |
          +---------------+---------------+
          |               |               |
        ALLOW           BLOCK      REQUIRE_APPROVAL
          |               |               |
     Execution        Denied         Approval Flow
                          |
                   Audit Logging
                          |
                Security Intelligence
                          |
                  Dashboard & APIs
```

This architecture represents the intended security flow. Actual protection applies to operations routed through the AgentGuardX integration and enforcement layer.

---

## Core Features

### 1. Agent Identity and Authentication

- Agent identity management.
- HMAC-SHA256-based caller authentication.
- Timestamp and nonce validation.
- Replay protection.
- Credential rotation and revocation.
- Organization-level external agent identity.

### 2. Permission and Scope Management

- Least-privilege permission model.
- Scope-based access control.
- Permission validation before protected execution.
- Delegation scope attenuation.

### 3. Deterministic Policy Engine

Evaluates execution requests against security policies and produces one of three decisions:

| Decision | Meaning |
|---|---|
| ALLOW | Execution is authorized. |
| BLOCK | Execution is denied. |
| REQUIRE_APPROVAL | Execution requires approval before proceeding. |

### 4. Runtime Execution Protection

- Security checks before protected tool execution.
- Fail-closed behavior for specified authorization failures.
- Execution control based on policy decisions.
- Audit event generation.

### 5. Agent Trust Engine

Designed to evaluate agent trust and security-related behavior using available identity, permission, and behavioral information.

### 6. Behavioral Intelligence

- Agent behavior analysis.
- Behavioral baseline capabilities.
- Suspicious activity analysis.
- Anomaly-related security intelligence.

### 7. Agent-to-Agent Security

- Secure delegation workflows.
- Delegation identity validation.
- Scope attenuation.
- Agent communication security.

### 8. Security Auditing and Forensics

- Security event records.
- ALLOW, BLOCK, and REQUIRE_APPROVAL decisions.
- Audit event querying.
- CSV export through the dashboard where supported.
- Audit integrity and tamper-detection capabilities.

---

## Supported Integrations

AgentGuardX follows a framework-independent integration approach.

The project includes adapters and integration work for:

| Framework / Integration | Integration Type |
|---|---|
| LangGraph | Framework Adapter |
| LangChain | Framework Adapter |
| CrewAI | Framework Adapter |
| AutoGen | Framework Adapter |
| OpenAI Agents SDK | Framework Adapter |
| Custom Python Agents | Python Integration |
| REST-based Agents | API Integration |

Actual compatibility depends on the implemented adapter and its integration tests. Support should be considered verified only for integrations that pass the corresponding tests.

---

## Agent Ecosystem

AgentGuardX separates agents into two independent ecosystems.

### Internal Ecosystem

Includes five synthetic banking demonstration agents:

- Coordinator Agent
- Transaction Agent
- Risk Agent
- Investigation Agent
- Report Agent

These agents demonstrate security workflows and do not represent real banking customers or production banking data.

### External Ecosystem

Designed for organizations that want to connect their own AI agents.

The external ecosystem supports an organization-oriented registration and management model with authenticated agent communication.

External agents are managed separately from internal demonstration agents.

**Internal and External data are intentionally isolated.**

---

## Technology Stack

| Layer | Technologies |
|---|---|
| Programming Language | Python |
| Backend API | FastAPI |
| Frontend | React, TypeScript |
| Frontend Build | Vite |
| Styling | Tailwind CSS |
| Data Visualization | Recharts |
| Dashboard | React Dashboard and Streamlit |
| Database | SQLite |
| Authentication | HMAC-SHA256 |
| Testing | Pytest, Vitest |
| AI Framework Integrations | Multiple framework adapters |

---

## Project Structure

The following is a high-level logical structure. Exact filenames may vary with the current repository version.

```text
AgentGuardX/
│
├── agentguard/
│   ├── core/
│   ├── security/
│   ├── identity/
│   ├── policy/
│   ├── runtime/
│   ├── trust/
│   ├── delegation/
│   └── audit/
│
├── integrations/
│   ├── langgraph/
│   ├── langchain/
│   ├── crewai/
│   ├── autogen/
│   └── custom/
│
├── sdk/
│
├── api/
│
├── dashboard/
│   └── Streamlit dashboard
│
├── frontend/
│   └── React dashboard
│
├── research/
│   ├── datasets/
│   ├── experiments/
│   └── results/
│
├── tests/
│
├── docs/
│
├── main.py
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## Installation

### Prerequisites

Install the following:

- Python 3.11 or another version supported by the project's dependencies.
- Node.js and npm.
- Git.
- Windows, Linux, or macOS.

Check installations:

```bash
python --version
node --version
npm --version
git --version
```

### Step 1: Clone the Repository

```bash
git clone https://github.com/Rahulmaha125/AgentGuardX.git
```

```bash
cd AgentGuardX
```

### Step 2: Create a Python Virtual Environment

Windows PowerShell:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Step 3: Install Python Dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Configure Environment Variables

Create a local `.env` file from the example:

Windows:

```powershell
Copy-Item .env.example .env
```

Linux/macOS:

```bash
cp .env.example .env
```

Configure the required values using the variable names documented in `.env.example`.

Never commit real API keys, authentication keys, credentials, or secrets to GitHub.

---

## Running AgentGuardX

AgentGuardX has a backend and a React frontend.

Run them in separate terminals.

### Terminal 1: Start the Backend

From the project root:

```powershell
python main.py
```

Use the actual startup options documented by the current `main.py` if a particular service or port must be selected.

Verify the backend using its configured health endpoint:

```text
http://127.0.0.1:8000/health
```

If the backend uses a different port, use that configured port.

### Terminal 2: Start the React Dashboard

Open a second terminal:

```powershell
cd frontend
```

Install frontend dependencies:

```powershell
npm install
```

Start the development server:

```powershell
npm run dev
```

Open the local URL printed by Vite in your terminal.

### Optional: Build the React Dashboard

From the `frontend` directory:

```powershell
npm run build
```

This generates the production frontend build.

### Optional: Run the Streamlit Dashboard

The repository also retains its Streamlit dashboard.

If the current application entry point is `dashboard/app.py`, run:

```powershell
cd ..
streamlit run dashboard/app.py
```

Use the Streamlit entry point present in the current repository if its filename differs.

---

## Dashboard Guide

The React dashboard provides a centralized interface for monitoring and managing the AgentGuardX security ecosystem.

### Dashboard

Displays available system information, agent activity, security decisions, and operational metrics.

### Live Monitor

Provides a live-monitoring experience using periodic API polling where supported.

### Agents

Displays available internal or external agents.

### Delegation Graph

Visualizes available agent delegation and communication relationships using supported backend information.

### Identity and Trust

Provides access to available identity and trust information.

### Permissions

Displays permission-related information.

### Policy Engine

Provides visibility into policy decisions and enforcement information.

### Audit Logs

Supports viewing security events, filtering decisions, and pagination.

### Security Alerts

Displays alerts derived from available security event information.

### Analytics

Presents available event trends and security analytics.

Some analytics require historical risk and behavior data that may not yet be persisted by the backend.

### Research Lab

Provides access to available security research datasets and experiment results.

### Settings

Provides dashboard configuration options supported by the current application.

**Note:** The React dashboard does not imply that every backend capability is already available through an API. Features that depend on missing backend data or endpoints may be limited.

---

## API Overview

AgentGuardX exposes backend functionality through REST APIs.

The API documentation can be accessed through the FastAPI documentation interface when the backend is running:

```text
http://127.0.0.1:8000/docs
```

Example health request:

```bash
curl http://127.0.0.1:8000/health
```

Example audit request:

```bash
curl "http://127.0.0.1:8000/api/v1/audit/events"
```

Some protected endpoints require the appropriate authentication headers and organization scope.

Use the API documentation and current environment configuration to identify the required headers. Never expose administrative or demo credentials in public frontend code.

---

## Testing

AgentGuardX includes tests covering security behavior, runtime enforcement, integrations, and reliability.

Activate the Python virtual environment before running tests.

### Run the Complete Test Suite

```powershell
python -m pytest tests/ -v
```

### Run Tests with a Summary

```powershell
python -m pytest tests/ -q
```

### Run Frontend Tests

From the frontend directory:

```powershell
npm run test
```

### TypeScript Validation

```powershell
npx tsc --noEmit
```

### Frontend Production Build

```powershell
npm run build
```

Use the test results from your current checkout as the authoritative status. Test counts can change as the project evolves.

---

## Research Lab

AgentGuardX includes a research and experimentation area for evaluating security behavior.

The research work focuses on:

- Synthetic security scenarios.
- Threat detection evaluation.
- True Positives (TP).
- True Negatives (TN).
- False Positives (FP).
- False Negatives (FN).
- Precision.
- Recall.
- F1-score.
- Security profile comparisons.

Where available, experiments use ground-truth labels to compare expected outcomes with actual enforcement results.

### Run the Research Experiment Runner

From the project root:

```powershell
python -m research.experiments.runner
```

Research results are intended to support repeatable experimentation and evaluation.

**Research disclaimer:** Results from synthetic datasets are not proof of production-level security effectiveness. Real-world validation requires controlled experiments using real integrations and representative workloads.

---

## Security Limitations

AgentGuardX is an evolving open-source project.

The following considerations are important:

- Security enforcement applies to operations routed through AgentGuardX.
- Operations that bypass the integration and enforcement layer are not automatically protected.
- Production deployments require appropriate TLS, secure credential management, access controls, and infrastructure hardening.
- Some advanced trust, behavioral, and intelligence capabilities may use in-memory state.
- Historical risk analytics require persistent historical data.
- Live monitoring depends on the backend's available API capabilities.
- External integrations must be validated independently.
- Synthetic demonstration agents must not be treated as production banking systems.

Do not use this project as the sole security control for critical production systems without a complete security review and deployment hardening.

---

## Roadmap

AgentGuardX aims to evolve through the following development areas.

| Phase | Focus |
|---|---|
| Phase 1 | Security Core and Runtime Enforcement |
| Phase 2 | Framework Integrations and Universal SDK |
| Phase 3 | Advanced Runtime Security and Intelligence |
| Phase 4 | Testing, Reliability and Security Research |
| Phase 5 | Dashboard, Integration and Deployment |

### Future Development

- Advanced persistent security analytics.
- Historical behavioral intelligence.
- Expanded framework integrations.
- Enterprise-grade identity and access management.
- Production deployment architecture.
- Advanced threat detection and forensics.
- Scalable multi-organization governance.
- Real-world security benchmarking.

These are development goals, not claims that every capability is already production-ready.

---

## Contributing

Contributions are welcome.

You can contribute through:

- Bug reports.
- Security issue reports.
- Framework adapters.
- Test cases.
- Documentation improvements.
- Research experiments.
- Performance improvements.

### Contribution Workflow

1. Fork the repository.
2. Create a feature branch.
3. Implement your changes.
4. Add or update tests.
5. Run relevant test suites.
6. Submit a Pull Request.

Please avoid submitting real credentials, sensitive data, or private customer information.

---

## License

This project is licensed under the MIT License.

See the `LICENSE` file for details.

---

## Author

**Rahul Mahanavar**

GitHub: [Rahulmaha125](https://github.com/Rahulmaha125)

Project: [AgentGuardX](https://github.com/Rahulmaha125/AgentGuardX)

---

## Final Note

AgentGuardX is an open-source initiative focused on making autonomous AI agent execution more secure, controlled, observable, and accountable.

**The goal is simple:**

*Build AI agents with any framework. Govern and protect their execution through AgentGuardX.*

