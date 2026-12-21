# AgentGuard Architecture

## Runtime shape

AgentGuard has three primary layers:

1. **Security-controlled application logic** — identity and permission
   registries, policy evaluation, delegation, and the tool execution gateway.
2. **FastAPI** — exposes the workflow and external-integration HTTP APIs.
3. **Streamlit dashboard** — reads operational data from FastAPI and submits
   user-initiated workflow or administrative requests.

The dashboard is a client, not a second source of operational state. It uses
`AGENTGUARD_API_URL` (default `http://127.0.0.1:8000`) and displays API errors
when the backend cannot supply data.

## Internal ecosystem

The internal ecosystem is built from AgentGuard's internal `AgentRegistry`,
permission registry, policy registry/engine, delegation engine, and
`ToolExecutionGateway`. The workflow endpoint constructs isolated request
context and runs the workflow through those security controls. A `BLOCK`
decision returns a blocked response; `REQUIRE_APPROVAL` returns an
approval-required response and is not converted into permission to execute.

## External Integration Gateway

The external gateway is a distinct boundary:

- `ExternalIdentityRegistry` tracks organizations, agent identities, lifecycle,
  permissions, and policies. It is not the internal `AgentRegistry`.
- `SQLiteExternalIdentityRepository` persists external state in tables alongside
  audit storage, using the configured audit database path.
- External credentials are stored as keyed HMAC-SHA256 digests. Stable-secret
  configuration is required for persistent credential operations.
- `ExternalToolAdapterRegistry` contains server-side tool adapters and input
  schemas. The API accepts a tool name and validated parameters, not executable
  code supplied by the caller.
- `ExternalIntegrationService` authenticates the external identity and routes
  the request through the security policy, delegation, and tool execution
  controls before calling an adapter.
- Organization-scoped authorization ensures an external identity is evaluated
  against its own organization. Admin-only views can inspect the broader
  external registry.

External organization/agent records and their registration, active, rotation,
and revocation lifecycle survive an API process restart when the same SQLite
database and integration secret are retained.

## Persistence

`SQLiteAuditRepository` stores audit events and `SQLiteExternalIdentityRepository`
stores external organizations, agent records, and organization policies. Both
repositories use `AGENTGUARD_AUDIT_DB_PATH`; absent a configured path, the
development default is `agentguard_audit.sqlite3` in the project root. The
external repository initializes a versioned schema and does not rewrite the
existing audit table.

The audit database is not tamper-evident. SQLite persistence does not itself
provide backups, replication, access-control isolation, or disaster recovery.

## Dashboard

The Streamlit app presents Dashboard, Live Monitor, Agents, Delegation Graph,
Audit Logs, Security Alerts, Analytics, Settings, and About views. Agent
subviews include Internal Agents, External Agents, Site Adapter, and Add
External Agents. Views are populated by API responses and SQLite audit data;
the application does not synthesize operational organizations or agents.

The selected ecosystem and external organization are stored in the browser's
Streamlit session state, so simultaneous Dashboard sessions do not share a
selection. Each scoped API request supplies its ecosystem and, for external
data, its organization ID. The API validates the selected external organization
and authorization on the request; no active ecosystem is kept in server-global
state. Internal Demo remains the default. Its five built-in agents and
workflow-backed audit records remain separate from organization-scoped
external agents and audit records.

## Request flow

1. FastAPI validates the request schema.
2. Internal or external identity and lifecycle checks run in the corresponding
   registry.
3. The security policy and delegation controls decide whether the action is
   allowed, blocked, or requires approval.
4. An allowed external tool request calls only the registered server-side
   adapter through the controlled execution path.
5. Security decisions and lifecycle events are persisted to SQLite when the
   audit store is available.

See [API reference](api.md) and [security notes](security.md) for endpoints,
authentication behavior, and limitations.
