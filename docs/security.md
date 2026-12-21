# Security Model and Limitations

## Implemented controls

- Internal and external identities use separate registries and separate
  authorization paths.
- External agent identity is bound to an organization. Token validation and
  external-agent views are scoped to that organization.
- Dashboard ecosystem and organization selection is isolated in each
  Streamlit session. Scoped API reads resolve the requested ecosystem on each
  request, and external Dashboard views require an authorized active
  organization; selection is not a server-global setting or a human account.
- The admin key is compared with constant-time `hmac.compare_digest`. Missing
  or invalid credentials fail closed for protected control-plane, audit, and
  administrative external views.
- External credentials are stored as HMAC-SHA256 digests, not plaintext.
  Persistent registration fails if a stable `AGENTGUARD_INTEGRATION_SECRET`
  is unavailable. Credential rotation replaces the digest, returns the agent
  to `registered`, and requires a new authentication; revoked agents cannot be
  reactivated by rotation.
- API responses and dashboard views use public agent models that omit the
  credential digest. Authentication denials are written as sanitized `BLOCK`
  audit events; credentials are not included in those events.
- Caller-provided reserved identity, permission, role, and credential context
  fields are stripped before external tool authorization. External clients
  submit adapter names and validated parameters, not executable code.
- Tool calls are controlled by server-side adapter registration and the
  security-controlled execution gateway.
- Workflow `BLOCK` and `REQUIRE_APPROVAL` outcomes remain non-allow decisions.
  Audit persistence errors do not turn a blocked workflow into an allowed
  workflow.

## Configuration protections

In production mode, the API requires distinct admin and integration secrets
with at least 32 characters and an absolute persistent SQLite path. The
dashboard requires `AGENTGUARD_API_URL` and HTTPS in production. Validation
errors identify missing settings but do not print secret values.

Use a secret manager or protected deployment environment to supply secrets.
Do not commit `.env`, use example values as real credentials, or send
credentials over untrusted plaintext connections.

## Not provided by this application

The repository does not implement a full user identity provider or granular
multi-user RBAC for dashboard operators. The admin key is a shared control-plane
secret, not an operator identity system. The application also does not provide
request replay protection, distributed rate limiting, TLS termination,
network-level access controls, or tamper-evident audit storage. These must be
designed and verified in the deployment environment before production use.

External bearer credentials do not expire automatically. Rotation is an
administrative operation; securely distributing the new credential and
protecting it in transit are the operator's responsibility.

## Operational guidance

- Terminate TLS at a trusted reverse proxy or ingress and expose the API only
  on required private networks.
- Apply rate limits and request-size limits at the edge.
- Keep admin and integration secrets distinct, strong, and access-controlled.
- Back up the shared SQLite database and test restore procedures.
- Restrict filesystem access to the database and environment configuration.
- Send logs and audit records to an appropriately protected monitoring system
  if retention integrity or incident response requirements demand it.
- Test authorization and denial behavior in the actual deployment topology.

See [deployment](deployment.md) for configuration and startup guidance.
