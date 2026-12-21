# API Reference

FastAPI serves interactive OpenAPI documentation at `/docs` in the local
development configuration. JSON bodies are validated with Pydantic. Error
responses use a status and request identifier; unexpected details and secrets
are not returned.

## Core API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Liveness response; does not expose configuration |
| `POST` | `/api/v1/workflows/run` | Run an internal security-controlled workflow |

Workflow decisions that block execution return HTTP 403. Human approval
requirements are returned as `approval_required`; they are not silently
executed.

## External Integration API

| Method | Path | Authorization | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/external/organizations` | `X-AgentGuard-Admin-Key` | Register an external organization |
| `POST` | `/api/v1/external/agents/register` | `X-AgentGuard-Admin-Key` | Register an agent and its server-side permissions |
| `POST` | `/api/v1/external/agents/connect` | `X-External-Token` | Authenticate and activate the registered agent |
| `POST` | `/api/v1/external/agents/revoke` | `X-AgentGuard-Admin-Key` | Revoke an agent |
| `POST` | `/api/v1/external/agents/rotate-credential` | `X-AgentGuard-Admin-Key` | Replace a credential; agent must reconnect |
| `GET` | `/api/v1/external/agents/{organization_id}/{agent_id}/status` | Admin key or that agent's `X-External-Token` | Read safe lifecycle state |
| `POST` | `/api/v1/external/execute` | `X-External-Token` | Request execution of a registered server-side adapter |
| `GET` | `/api/v1/external/adapters` | Public adapter metadata | List registered adapter schemas |
| `GET` | `/api/v1/external/organizations` | `X-AgentGuard-Admin-Key` | List external organizations and counts |
| `GET` | `/api/v1/external/agents` | Admin key or valid token plus matching organization and agent query parameters | List public external agent records |
| `GET` | `/api/v1/ecosystem/overview` | Internal summary is available; external view requires admin key or matching organization agent token | Read the selected, segregated ecosystem |
| `GET` | `/api/v1/audit/events` | `X-AgentGuard-Admin-Key` | Query persisted audit events and metrics |

The external execution body identifies `organization_id`, `agent_id`,
`tool_name`, validated `parameters`, and optional context/delegation fields.
Clients cannot submit executable code or grant themselves server-side
permissions.

## Audit query parameters

`/api/v1/audit/events` supports `request_id`, `agent_id`, `organization_id`,
`ecosystem`, `decision` (`ALLOW`, `BLOCK`, or `REQUIRE_APPROVAL`), `limit`,
`offset`, and `descending`. Results are from the SQLite audit repository.
Authorization denials are audited as blocked events where storage is available.
External audit reads require both `ecosystem=external` and an
`organization_id`; `organization_id` cannot be combined with
`ecosystem=internal`.

The ecosystem overview accepts an explicit `ecosystem` and, for external
views, an `organization_id`. `include_registered=true` is available only for
authorized external organization views; it rejects unknown or inactive
organizations and returns that organization's registered agents, including
their lifecycle status. The default connected-only view remains unchanged.

## Dashboard client

The Streamlit dashboard uses `AGENTGUARD_API_URL` (default
`http://127.0.0.1:8000`) and sends an admin key only for protected dashboard
features when an operator supplies one in Settings. It presents connection
and API errors rather than fabricating operational data. Ecosystem selection
is held in the individual Streamlit session and sent with each scoped API
request; it is not stored as server-wide selection state.

## Authentication notes

The admin key is a shared secret, not a per-user session or RBAC system.
External tokens are long-lived bearer credentials until rotated or revoked.
Use HTTPS in deployment and do not place secrets in URLs or logs.
