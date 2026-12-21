# Deployment and Configuration

## Required environment variables

| Variable | Purpose | Production requirement |
|---|---|---|
| `AGENTGUARD_ENVIRONMENT` | `development`, `test`, or `production` | Set to `production` for a production deployment |
| `AGENTGUARD_EXTERNAL_ADMIN_KEY` | Protects external control-plane and audit/admin endpoints | Required; at least 32 characters; distinct from integration secret |
| `AGENTGUARD_INTEGRATION_SECRET` | HMAC key for external credential digests | Required; at least 32 characters; distinct from admin key; retain across restarts |
| `AGENTGUARD_AUDIT_DB_PATH` | SQLite audit and external identity database | Required; absolute path to persistent storage |
| `AGENTGUARD_API_URL` | FastAPI URL used by Streamlit | Required by dashboard in production; HTTPS required |

`GROQ_API_KEY` is used only when the configured LLM integration needs it. Never
put real values in `.env.example` or commit a local `.env`.

## Local development on Windows

Run from `D:\AgentGuard` using the existing virtual environment:

```powershell
.venv\Scripts\python.exe -m uvicorn api.app:app --host 127.0.0.1 --port 8000
```

In a second terminal:

```powershell
.venv\Scripts\python.exe -m streamlit run dashboard\app.py
```

The local dashboard default is `http://127.0.0.1:8000`. Configure a stable
integration secret before registering persistent external agents; otherwise
the operation fails closed.

## Production setup

1. Provision a supported Python runtime and install dependencies from the
   reviewed project manifest in an isolated environment.
2. Provide the five environment settings above through a secret manager or
   protected service configuration. Do not reuse example secrets.
3. Provision a persistent, access-restricted directory for the SQLite database
   and configure its absolute path.
4. Configure HTTPS termination and private network ingress for FastAPI and the
   dashboard. Set the dashboard API URL to the HTTPS API origin.
5. Start and health-check FastAPI before serving dashboard traffic.
6. Restrict access to the shared admin key and database file; establish backup,
   restore, monitoring, and incident-response procedures.

The repository does not include a Docker deployment or infrastructure
configuration. No specific production topology, TLS configuration, rate limit,
or backup policy is implied here.

## Health and smoke checks

- FastAPI liveness endpoint: `GET /health`, returning `{"status":"ok", ...}`.
- Open the dashboard and verify that it reports API connectivity and loads its
  views from the configured backend.
- Use an authorized admin key to verify external registry and audit endpoints.
- Verify external registration, connection, rotation, and revocation only in a
  controlled test database, then confirm that state survives API restart.

## Production boundary

Application configuration validation is not a substitute for deployment
security. This project has no built-in TLS termination, operator identity and
RBAC system, replay defense, distributed rate limiting, network policy, or
tamper-evident audit store. Do not expose it directly to an untrusted network
until those controls are supplied and tested externally.
