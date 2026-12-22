"""FastAPI routes for the External AI Agent Integration Gateway (Step 11)."""

from __future__ import annotations

import hmac
import os
import threading
import uuid
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import JSONResponse

from api.dependencies import SecurityBaseline, get_audit_repository, get_security_baseline
from api.external_schemas import (
    AuditEventsPageResponse,
    AuditMetricsSummary,
    EcosystemOverviewResponse,
    ExternalAdapterInfoResponse,
    ExternalAgentRegisterRequest,
    ExternalAgentRotateCredentialRequest,
    ExternalAgentView,
    ExternalBlockedResponse,
    ExternalConnectRequest,
    ExternalExecuteRequest,
    ExternalExecuteResponse,
    ExternalOrganizationCreateRequest,
    ExternalOrganizationResponse,
    ExternalOrganizationSummary,
    ExternalRevokeRequest,
)
from api.schemas import ErrorResponse
from core.config import get_audit_db_path, get_database_url
from core.logging import get_logger
from database.audit_models import AuditEvent, AuditStorageError
from database.external_identity_repository import SQLiteExternalIdentityRepository
from database.postgres_repositories import PostgresExternalIdentityRepository
from database.audit_repository import SQLiteAuditRepository
from external_integration.adapters import build_default_external_adapter_registry
from external_integration.models import ExternalConnectionStatus
from external_integration.policy_templates import build_external_agent_allow_policies
from external_integration.registry import ExternalIdentityRegistry
from external_integration.service import (
    ExternalAdapterExecutionError,
    ExternalAuthError,
    ExternalIntegrationService,
    ExternalLifecycleError,
    ExternalToolValidationError,
)
from security.enums import PermissionScope, PolicyDecision
from security.exceptions import AuthorizationBlockedError
from security.identity import Permission

logger = get_logger("api.external_routes")

external_router = APIRouter()
_SERVICE_INIT_LOCK = threading.Lock()


def get_external_integration_service(request: Request) -> ExternalIntegrationService:
    """Retrieve or lazily initialize the ExternalIntegrationService on app state."""
    service = getattr(request.app.state, "external_integration_service", None)
    if service is None:
        with _SERVICE_INIT_LOCK:
            service = getattr(request.app.state, "external_integration_service", None)
            if service is None:
                database_url = get_database_url()
                identity_repo = (
                    PostgresExternalIdentityRepository(database_url)
                    if database_url
                    else SQLiteExternalIdentityRepository(get_audit_db_path())
                )
                service = ExternalIntegrationService(
                    identity_registry=ExternalIdentityRegistry(
                        repository=identity_repo
                    ),
                    adapter_registry=build_default_external_adapter_registry(),
                )
                request.app.state.external_integration_service = service
    return service


def _extract_external_token(
    x_external_token: Optional[str],
    authorization: Optional[str],
) -> str:
    if isinstance(x_external_token, str) and x_external_token.strip():
        return x_external_token.strip()
    if isinstance(authorization, str):
        parts = authorization.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    return ""


def _require_admin_key(
    request: Request,
    x_agentguard_admin_key: Optional[str],
    audit_repository: Optional[SQLiteAuditRepository] = None,
) -> Optional[JSONResponse]:
    """Fail-closed admin control-plane authentication for registration/revocation."""
    expected = getattr(request.app.state, "external_admin_key", None) or os.getenv(
        "AGENTGUARD_EXTERNAL_ADMIN_KEY"
    )
    request_id = str(uuid.uuid4())
    if not expected or not str(expected).strip():
        _record_admin_auth_denial(request, audit_repository, request_id)
        return JSONResponse(
            status_code=403,
            content=ErrorResponse(
                request_id=request_id,
                status="admin_disabled",
                detail="External control-plane admin key is not configured.",
            ).model_dump(mode="json"),
        )
    provided = (x_agentguard_admin_key or "").strip()
    if not provided or not hmac.compare_digest(str(expected).strip(), provided):
        _record_admin_auth_denial(request, audit_repository, request_id)
        return JSONResponse(
            status_code=401,
            content=ErrorResponse(
                request_id=request_id,
                status="unauthorized",
                detail="Valid admin integration key is required.",
            ).model_dump(mode="json"),
        )
    return None


def _record_admin_auth_denial(
    request: Request,
    audit_repository: Optional[SQLiteAuditRepository],
    request_id: str,
) -> None:
    if audit_repository is None:
        return
    try:
        audit_repository.record_event(
            AuditEvent(
                request_id=request_id,
                agent_id="api-admin",
                event_type="admin_auth",
                action="authorize_admin",
                decision=PolicyDecision.BLOCK.value,
                status="blocked",
                reason="External admin authorization failed",
                metadata={
                    "ecosystem": "system",
                    "path": request.url.path,
                },
            )
        )
    except AuditStorageError:
        logger.error(
            "Failed to persist admin authorization denial request_id=%s",
            request_id,
        )


def _record_external_auth_denial(
    request: Request,
    audit_repository: SQLiteAuditRepository,
    *,
    organization_id: Optional[str],
    agent_id: str,
) -> None:
    request_id = str(uuid.uuid4())
    clean_org = (
        organization_id.strip()[:128]
        if isinstance(organization_id, str)
        else "unknown-org"
    )
    clean_agent = agent_id.strip()[:128] if isinstance(agent_id, str) else "unknown-agent"
    try:
        audit_repository.record_event(
            AuditEvent(
                request_id=request_id,
                agent_id=clean_agent or "unknown-agent",
                event_type="external_auth",
                action="read_external_identity",
                decision=PolicyDecision.BLOCK.value,
                status="blocked",
                reason="External identity authorization failed",
                metadata={
                    "ecosystem": "external",
                    "organization_id": clean_org or "unknown-org",
                    "path": request.url.path,
                },
            )
        )
    except AuditStorageError:
        logger.error(
            "Failed to persist external authorization denial request_id=%s",
            request_id,
        )


def _classify_audit_event_ecosystem(metadata: Any) -> Optional[str]:
    if not isinstance(metadata, dict):
        return None
    if "ecosystem" not in metadata:
        return "internal"
    ecosystem = metadata.get("ecosystem")
    if ecosystem in {"internal", "external", "system"}:
        return ecosystem
    return None


@external_router.post(
    "/api/v1/external/organizations",
    response_model=ExternalOrganizationResponse,
    status_code=201,
    tags=["external-integration"],
)
def register_external_organization(
    payload: ExternalOrganizationCreateRequest,
    request: Request,
    x_agentguard_admin_key: Optional[str] = Header(default=None),
    service: ExternalIntegrationService = Depends(get_external_integration_service),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Register an isolated external organization."""
    admin_err = _require_admin_key(request, x_agentguard_admin_key, audit_repository)
    if admin_err is not None:
        return admin_err
    try:
        org = service.identity_registry.register_organization(
            organization_id=payload.organization_id,
            name=payload.name,
        )
        return ExternalOrganizationResponse(
            organization_id=org.organization_id,
            name=org.name,
            active=org.active,
            created_at=org.created_at,
        )
    except ValueError as exc:
        return JSONResponse(
            status_code=409,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="conflict",
                detail=str(exc),
            ).model_dump(mode="json"),
        )


@external_router.post(
    "/api/v1/external/agents/register",
    response_model=ExternalAgentView,
    status_code=201,
    tags=["external-integration"],
)
def register_external_agent(
    payload: ExternalAgentRegisterRequest,
    request: Request,
    x_agentguard_admin_key: Optional[str] = Header(default=None),
    service: ExternalIntegrationService = Depends(get_external_integration_service),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Register an external agent identity (starts REGISTERED, never returns credentials)."""
    admin_err = _require_admin_key(request, x_agentguard_admin_key, audit_repository)
    if admin_err is not None:
        return admin_err

    # Reject tool names outside the server-side adapter registry. The external
    # caller cannot expand its tool ceiling beyond server registration.
    known_tools = set(service.adapter_registry.list_tool_names())
    unknown_tools = sorted(
        {
            tool.strip()
            for tool in payload.allowed_tools
            if isinstance(tool, str)
            and tool.strip()
            and tool.strip() not in known_tools
        }
    )
    if unknown_tools:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="invalid_request",
                detail=(
                    "Unknown server-side tool adapter(s): "
                    + ", ".join(unknown_tools)
                ),
            ).model_dump(mode="json"),
        )

    server_perms = tuple(
        Permission(
            permission_id=f"ext-{payload.organization_id}-{payload.agent_id}-{tool}",
            scope=PermissionScope.TOOL_EXECUTE,
            resource=tool,
        )
        for tool in payload.allowed_tools
        if tool in known_tools
    )
    server_policies = build_external_agent_allow_policies(
        organization_id=payload.organization_id,
        agent_id=payload.agent_id,
        allowed_tools=payload.allowed_tools,
    )

    try:
        record = service.identity_registry.register_agent(
            organization_id=payload.organization_id,
            agent_id=payload.agent_id,
            name=payload.name,
            role=payload.role,
            allowed_tools=payload.allowed_tools,
            permissions=server_perms,
            policies=server_policies,
            credential=payload.credential,
        )
        return record.to_public_view()
    except KeyError:
        return JSONResponse(
            status_code=404,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="not_found",
                detail="External organization not found.",
            ).model_dump(mode="json"),
        )
    except ValueError as exc:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="invalid_request",
                detail=str(exc),
            ).model_dump(mode="json"),
        )


@external_router.post(
    "/api/v1/external/agents/connect",
    response_model=ExternalAgentView,
    tags=["external-integration"],
)
def connect_external_agent(
    payload: ExternalConnectRequest,
    x_external_token: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    service: ExternalIntegrationService = Depends(get_external_integration_service),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Authenticate an external agent credential and activate its connection."""
    token = _extract_external_token(x_external_token, authorization)
    try:
        updated = service.connect_agent(
            organization_id=payload.organization_id,
            agent_id=payload.agent_id,
            credential=token,
            audit_repository=audit_repository,
        )
        return updated.to_public_view()
    except ExternalAuthError as exc:
        return JSONResponse(
            status_code=401,
            content=ExternalBlockedResponse(
                request_id=exc.request_id,
                organization_id=payload.organization_id,
                agent_id=payload.agent_id,
                decision=PolicyDecision.BLOCK.value,
                status="blocked",
                approval_required=False,
                detail="External agent authentication failed.",
            ).model_dump(mode="json"),
        )
    except AuditStorageError:
        return JSONResponse(
            status_code=500,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="audit_error",
                detail="Failed to persist external authentication audit event.",
            ).model_dump(mode="json"),
        )


@external_router.post(
    "/api/v1/external/agents/revoke",
    response_model=ExternalAgentView,
    tags=["external-integration"],
)
def revoke_external_agent(
    payload: ExternalRevokeRequest,
    request: Request,
    x_agentguard_admin_key: Optional[str] = Header(default=None),
    service: ExternalIntegrationService = Depends(get_external_integration_service),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Revoke/disconnect an external agent connection."""
    admin_err = _require_admin_key(request, x_agentguard_admin_key, audit_repository)
    if admin_err is not None:
        return admin_err
    try:
        updated = service.revoke_agent(
            organization_id=payload.organization_id,
            agent_id=payload.agent_id,
            audit_repository=audit_repository,
        )
        return updated.to_public_view()
    except KeyError:
        return JSONResponse(
            status_code=404,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="not_found",
                detail="External agent not found in organization.",
            ).model_dump(mode="json"),
        )
    except AuditStorageError:
        return JSONResponse(
            status_code=500,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="audit_error",
                detail="Agent revoked, but audit persistence failed.",
            ).model_dump(mode="json"),
        )


@external_router.post(
    "/api/v1/external/agents/rotate-credential",
    response_model=ExternalAgentView,
    tags=["external-integration"],
)
def rotate_external_agent_credential(
    payload: ExternalAgentRotateCredentialRequest,
    request: Request,
    x_agentguard_admin_key: Optional[str] = Header(default=None),
    service: ExternalIntegrationService = Depends(get_external_integration_service),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Replace an external agent credential; the agent must authenticate again."""
    admin_err = _require_admin_key(request, x_agentguard_admin_key, audit_repository)
    if admin_err is not None:
        return admin_err
    try:
        updated = service.rotate_agent_credential(
            organization_id=payload.organization_id,
            agent_id=payload.agent_id,
            credential=payload.credential,
            audit_repository=audit_repository,
        )
        return updated.to_public_view()
    except KeyError:
        return JSONResponse(
            status_code=404,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="not_found",
                detail="External agent not found in organization.",
            ).model_dump(mode="json"),
        )
    except PermissionError:
        return JSONResponse(
            status_code=409,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="invalid_lifecycle",
                detail="Revoked agents cannot be reactivated by credential rotation.",
            ).model_dump(mode="json"),
        )


@external_router.get(
    "/api/v1/external/agents/{organization_id}/{agent_id}/status",
    response_model=ExternalAgentView,
    tags=["external-integration"],
)
def get_external_agent_status(
    organization_id: str,
    agent_id: str,
    request: Request,
    x_external_token: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    x_agentguard_admin_key: Optional[str] = Header(default=None),
    service: ExternalIntegrationService = Depends(get_external_integration_service),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Inspect safe connection lifecycle status for an authenticated external agent or admin."""
    admin_authorized = False
    if x_agentguard_admin_key is not None:
        admin_err = _require_admin_key(
            request,
            x_agentguard_admin_key,
            audit_repository,
        )
        if admin_err is not None:
            return admin_err
        admin_authorized = True
    token = _extract_external_token(x_external_token, authorization)
    agent_authorized = bool(
        token
        and service.identity_registry.verify_credential(organization_id, agent_id, token)
    )
    if not admin_authorized and not agent_authorized:
        _record_external_auth_denial(
            request,
            audit_repository,
            organization_id=organization_id,
            agent_id=agent_id,
        )
        return JSONResponse(
            status_code=401,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="unauthorized",
                detail="Authentication required to inspect external agent status.",
            ).model_dump(mode="json"),
        )

    rec = service.identity_registry.get_agent(organization_id, agent_id)
    if rec is None:
        return JSONResponse(
            status_code=404,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="not_found",
                detail="External agent not found.",
            ).model_dump(mode="json"),
        )
    return rec.to_public_view()


@external_router.post(
    "/api/v1/external/execute",
    response_model=ExternalExecuteResponse,
    responses={
        401: {"model": ExternalBlockedResponse},
        403: {"model": ExternalBlockedResponse},
        404: {"model": ErrorResponse},
        422: {"model": ErrorResponse},
        500: {"model": ErrorResponse},
    },
    tags=["external-integration"],
)
def execute_external_tool_route(
    payload: ExternalExecuteRequest,
    x_external_token: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    service: ExternalIntegrationService = Depends(get_external_integration_service),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Authorize and execute a registered server-side adapter for an external agent."""
    token = _extract_external_token(x_external_token, authorization)

    try:
        outcome = service.execute_external_tool(
            organization_id=payload.organization_id,
            agent_id=payload.agent_id,
            credential=token,
            tool_name=payload.tool_name,
            parameters=payload.parameters,
            context=payload.context,
            delegated_from_agent_id=payload.delegated_from_agent_id,
            audit_repository=audit_repository,
            request_id=payload.request_id,
            timestamp=payload.timestamp,
            nonce=payload.nonce,
        )
        return ExternalExecuteResponse(
            request_id=outcome.request_id,
            organization_id=outcome.organization_id,
            agent_id=outcome.agent_id,
            tool_name=outcome.tool_name,
            decision=outcome.decision,
            status=outcome.status,
            result=outcome.result,
            delegation_id=outcome.delegation_id,
        )
    except ExternalAuthError as exc:
        return JSONResponse(
            status_code=401,
            content=ExternalBlockedResponse(
                request_id=exc.request_id,
                organization_id=payload.organization_id,
                agent_id=payload.agent_id,
                tool_name=payload.tool_name,
                decision=PolicyDecision.BLOCK.value,
                status="blocked",
                approval_required=False,
                detail="External agent authentication failed.",
            ).model_dump(mode="json"),
        )
    except ExternalLifecycleError as exc:
        return JSONResponse(
            status_code=403,
            content=ExternalBlockedResponse(
                request_id=exc.request_id,
                organization_id=payload.organization_id,
                agent_id=payload.agent_id,
                tool_name=payload.tool_name,
                decision=PolicyDecision.BLOCK.value,
                status="blocked",
                approval_required=False,
                detail=str(exc),
            ).model_dump(mode="json"),
        )
    except ExternalToolValidationError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content=ErrorResponse(
                request_id=exc.request_id,
                status="invalid_tool_request",
                detail=str(exc),
            ).model_dump(mode="json"),
        )
    except AuthorizationBlockedError as exc:
        dec_out = exc.decision_output
        is_approval = (
            dec_out is not None and dec_out.decision == PolicyDecision.REQUIRE_APPROVAL
        )
        req_id = dec_out.request_id if dec_out is not None else str(uuid.uuid4())
        return JSONResponse(
            status_code=403,
            content=ExternalBlockedResponse(
                request_id=req_id,
                organization_id=payload.organization_id,
                agent_id=payload.agent_id,
                tool_name=payload.tool_name,
                decision=(
                    PolicyDecision.REQUIRE_APPROVAL.value
                    if is_approval
                    else PolicyDecision.BLOCK.value
                ),
                status="approval_required" if is_approval else "blocked",
                approval_required=is_approval,
                detail=(
                    "External tool execution requires human security approval."
                    if is_approval
                    else "External tool execution blocked by security policy."
                ),
            ).model_dump(mode="json"),
        )
    except AuditStorageError:
        return JSONResponse(
            status_code=500,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="audit_error",
                detail="Failed to persist security audit event.",
            ).model_dump(mode="json"),
        )
    except ExternalAdapterExecutionError as exc:
        return JSONResponse(
            status_code=500,
            content=ErrorResponse(
                request_id=exc.request_id,
                status="adapter_error",
                detail="Registered tool adapter failed during execution.",
            ).model_dump(mode="json"),
        )
    except Exception:
        req_id = str(uuid.uuid4())
        logger.exception("Unexpected error on /api/v1/external/execute request_id=%s", req_id)
        return JSONResponse(
            status_code=500,
            content=ErrorResponse(
                request_id=req_id,
                status="internal_error",
                detail="An unexpected internal error occurred.",
            ).model_dump(mode="json"),
        )


@external_router.get(
    "/api/v1/ecosystem/overview",
    response_model=EcosystemOverviewResponse,
    tags=["ecosystem"],
)
def get_ecosystem_overview(
    request: Request,
    x_agentguard_admin_key: Optional[str] = Header(default=None),
    x_external_token: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    ecosystem: Literal["internal", "external"] = Query(default="internal"),
    organization_id: Optional[str] = Query(default=None),
    agent_id: Optional[str] = Query(default=None),
    include_registered: bool = Query(default=False),
    baseline: SecurityBaseline = Depends(get_security_baseline),
    service: ExternalIntegrationService = Depends(get_external_integration_service),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Return segregated ecosystem state; external details require admin authentication."""
    if include_registered and ecosystem != "external":
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="invalid_ecosystem_context",
                detail="Registered organization agents can only be requested for an external ecosystem.",
            ).model_dump(mode="json"),
        )

    admin_authorized = x_agentguard_admin_key is not None
    if admin_authorized:
        admin_err = _require_admin_key(
            request,
            x_agentguard_admin_key,
            audit_repository,
        )
        if admin_err is not None:
            return admin_err

    clean_org = organization_id.strip() if isinstance(organization_id, str) else ""
    token = _extract_external_token(x_external_token, authorization)
    agent_authorized = bool(
        ecosystem == "external"
        and token
        and clean_org
        and agent_id
        and service.identity_registry.verify_credential(
            clean_org,
            agent_id.strip(),
            token,
        )
    )
    if ecosystem == "external" and not admin_authorized and not agent_authorized:
        if x_agentguard_admin_key is not None:
            return _require_admin_key(
                request,
                x_agentguard_admin_key,
                audit_repository,
            )
        _record_external_auth_denial(
            request,
            audit_repository,
            organization_id=clean_org,
            agent_id=agent_id or "unknown-agent",
        )
        return JSONResponse(
            status_code=401,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="unauthorized",
                detail="Admin key or organization agent token required.",
            ).model_dump(mode="json"),
        )

    selected_organization = None
    if ecosystem == "external" and include_registered:
        if not clean_org:
            return JSONResponse(
                status_code=400,
                content=ErrorResponse(
                    request_id=str(uuid.uuid4()),
                    status="organization_required",
                    detail="organization_id is required for an external ecosystem view.",
                ).model_dump(mode="json"),
            )
        selected_organization = service.identity_registry.get_organization(clean_org)
        if selected_organization is None:
            return JSONResponse(
                status_code=404,
                content=ErrorResponse(
                    request_id=str(uuid.uuid4()),
                    status="organization_not_found",
                    detail="External organization was not found.",
                ).model_dump(mode="json"),
            )
        if not selected_organization.active:
            return JSONResponse(
                status_code=403,
                content=ErrorResponse(
                    request_id=str(uuid.uuid4()),
                    status="organization_inactive",
                    detail="External organization is inactive.",
                ).model_dump(mode="json"),
            )

    connected_orgs = [
        {"organization_id": org.organization_id, "name": org.name}
        for org in service.identity_registry.list_connected_organizations()
    ] if admin_authorized else []
    if agent_authorized and clean_org:
        organization = service.identity_registry.get_organization(clean_org)
        connected_orgs = (
            [{"organization_id": clean_org, "name": organization.name}]
            if organization is not None and organization.active
            else []
        )
    all_events = (
        audit_repository.list_events(limit=100, descending=True)
        if admin_authorized or agent_authorized
        else []
    )

    if ecosystem == "internal":
        internal_agents = [
            {
                "agent_id": a.agent_id,
                "name": a.name,
                "role": a.role,
                "status": a.status.value,
                "allowed_tools": list(a.allowed_tools),
                "ecosystem": "internal",
            }
            for a in baseline.agent_registry.list_agents()
        ]
        internal_events = [
            ev.model_dump(mode="json")
            for ev in all_events
            if _classify_audit_event_ecosystem(ev.metadata) == "internal"
        ]
        return EcosystemOverviewResponse(
            active_ecosystem="internal",
            default_ecosystem="internal",
            organization_id=None,
            connected=True,
            agents=internal_agents,
            connected_organizations=connected_orgs,
            recent_audit_events=internal_events if admin_authorized else [],
        )

    # External ecosystem view requested: never merge internal agents, never fabricate agents
    connected_ids = {item["organization_id"] for item in connected_orgs}
    if not include_registered and (not clean_org or clean_org not in connected_ids):
        return JSONResponse(
            status_code=404,
            content=EcosystemOverviewResponse(
                active_ecosystem="external",
                default_ecosystem="internal",
                organization_id=clean_org or None,
                connected=False,
                agents=[],
                connected_organizations=connected_orgs,
                recent_audit_events=[],
            ).model_dump(mode="json"),
        )

    ext_agents = [
        {
            **rec.to_public_view().model_dump(mode="json"),
            "ecosystem": "external",
        }
        for rec in service.identity_registry.list_agents_for_organization(
            clean_org,
            active_only=not include_registered,
        )
    ]
    organization_is_connected = clean_org in connected_ids or agent_authorized
    ext_events = [
        ev.model_dump(mode="json")
        for ev in all_events
        if _classify_audit_event_ecosystem(ev.metadata) == "external"
        and ev.metadata.get("organization_id") == clean_org
    ]
    return EcosystemOverviewResponse(
        active_ecosystem="external",
        default_ecosystem="internal",
        organization_id=clean_org,
        connected=organization_is_connected,
        agents=ext_agents,
        connected_organizations=connected_orgs,
        recent_audit_events=ext_events,
    )


@external_router.get(
    "/api/v1/external/adapters",
    response_model=List[ExternalAdapterInfoResponse],
    tags=["external-integration"],
)
def list_external_adapters(
    service: ExternalIntegrationService = Depends(get_external_integration_service),
) -> List[ExternalAdapterInfoResponse]:
    """Read-only listing of registered server-side external tool adapters and schemas."""
    items: List[ExternalAdapterInfoResponse] = []
    for tool_name in service.adapter_registry.list_tool_names():
        adapter = service.adapter_registry.get(tool_name)
        if adapter is None:
            continue
        items.append(
            ExternalAdapterInfoResponse(
                tool_name=adapter.tool_name,
                description=adapter.description,
                input_schema=adapter.param_model.model_json_schema(),
                allowed_organizations=(
                    sorted(adapter.allowed_organizations)
                    if adapter.allowed_organizations is not None
                    else None
                ),
                execution_status="registered",
            )
        )
    return items


@external_router.get(
    "/api/v1/external/organizations",
    response_model=List[ExternalOrganizationSummary],
    tags=["external-integration"],
)
def list_external_organizations(
    request: Request,
    x_agentguard_admin_key: Optional[str] = Header(default=None),
    service: ExternalIntegrationService = Depends(get_external_integration_service),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Admin-authenticated read-only listing of registered external organizations."""
    admin_err = _require_admin_key(request, x_agentguard_admin_key, audit_repository)
    if admin_err is not None:
        return admin_err

    summaries: List[ExternalOrganizationSummary] = []
    for org in service.identity_registry.list_organizations():
        all_agents = service.identity_registry.list_agents_for_organization(org.organization_id)
        active_agents = sum(
            1 for a in all_agents if a.connection_status == ExternalConnectionStatus.ACTIVE
        )
        summaries.append(
            ExternalOrganizationSummary(
                organization_id=org.organization_id,
                name=org.name,
                active=org.active,
                created_at=org.created_at,
                total_agents=len(all_agents),
                active_agents=active_agents,
            )
        )
    return summaries


@external_router.get(
    "/api/v1/external/agents",
    response_model=List[ExternalAgentView],
    tags=["external-integration"],
)
def list_external_agents(
    request: Request,
    organization_id: Optional[str] = Query(default=None),
    agent_id: Optional[str] = Query(default=None),
    x_agentguard_admin_key: Optional[str] = Header(default=None),
    x_external_token: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    service: ExternalIntegrationService = Depends(get_external_integration_service),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Authenticated read-only listing of external agents (no secrets returned)."""
    admin_authorized = False
    if x_agentguard_admin_key is not None:
        admin_err = _require_admin_key(
            request,
            x_agentguard_admin_key,
            audit_repository,
        )
        if admin_err is not None:
            return admin_err
        admin_authorized = True
    token = _extract_external_token(x_external_token, authorization)

    if admin_authorized:
        if organization_id and organization_id.strip():
            records = service.identity_registry.list_agents_for_organization(
                organization_id.strip()
            )
            return [r.to_public_view() for r in records]
        views: List[ExternalAgentView] = []
        for org in service.identity_registry.list_organizations():
            for rec in service.identity_registry.list_agents_for_organization(org.organization_id):
                views.append(rec.to_public_view())
        return views

    # Non-admin caller: must authenticate as a valid agent inside the requested organization
    if (
        token
        and organization_id
        and organization_id.strip()
        and agent_id
        and agent_id.strip()
        and service.identity_registry.verify_credential(
            organization_id.strip(), agent_id.strip(), token
        )
    ):
        records = service.identity_registry.list_agents_for_organization(
            organization_id.strip()
        )
        return [r.to_public_view() for r in records]

    _record_external_auth_denial(
        request,
        audit_repository,
        organization_id=organization_id,
        agent_id=agent_id or "unknown-agent",
    )
    return JSONResponse(
        status_code=401,
        content=ErrorResponse(
            request_id=str(uuid.uuid4()),
            status="unauthorized",
            detail="Valid admin key or organization agent token required.",
        ).model_dump(mode="json"),
    )


@external_router.get(
    "/api/v1/audit/events",
    response_model=AuditEventsPageResponse,
    tags=["audit"],
    responses={
        400: {
            "model": ErrorResponse,
            "description": "External audit queries require an organization_id.",
        }
    },
)
def list_audit_events_route(
    request: Request,
    request_id: Optional[str] = Query(default=None),
    agent_id: Optional[str] = Query(default=None),
    organization_id: Optional[str] = Query(default=None),
    ecosystem: Optional[Literal["internal", "external"]] = Query(default=None),
    decision: Optional[Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    descending: bool = Query(default=True),
    x_agentguard_admin_key: Optional[str] = Header(default=None),
    x_agentguard_demo_key: Optional[str] = Header(default=None),
    audit_repository: SQLiteAuditRepository = Depends(get_audit_repository),
) -> Any:
    """Admin-authenticated read-only audit query with scoped event aggregates.

    For internal ecosystem queries, the demo execution key (X-AgentGuard-Demo-Key)
    can be used as an alternative to the admin key.
    """
    # For internal ecosystem, allow demo key as alternative to admin key
    is_internal_ecosystem = ecosystem == "internal"
    demo_key = x_agentguard_demo_key.strip() if isinstance(x_agentguard_demo_key, str) else ""

    if is_internal_ecosystem and demo_key:
        # Validate demo key for internal ecosystem
        expected = (
            getattr(request.app.state, "demo_execution_key", None)
            or os.getenv("AGENTGUARD_DEMO_EXECUTION_KEY")
        )
        expected = expected.strip() if isinstance(expected, str) else ""
        if expected and not hmac.compare_digest(expected, demo_key):
            return JSONResponse(
                status_code=401,
                content=ErrorResponse(
                    request_id=str(uuid.uuid4()),
                    status="unauthorized",
                    detail="Invalid demo execution key for internal ecosystem.",
                ).model_dump(mode="json"),
            )
        # Demo key is valid or not configured - proceed
    else:
        # External ecosystem or no demo key - require admin key
        admin_err = _require_admin_key(
            request,
            x_agentguard_admin_key,
            audit_repository,
        )
        if admin_err is not None:
            return admin_err

    clean_org = organization_id.strip() if isinstance(organization_id, str) and organization_id.strip() else None
    if ecosystem == "internal" and clean_org:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="invalid_ecosystem_context",
                detail="organization_id cannot be used with the internal ecosystem.",
            ).model_dump(mode="json"),
        )
    if ecosystem == "external" and clean_org is None:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="organization_required",
                detail="organization_id is required for external audit queries.",
            ).model_dump(mode="json"),
        )

    try:
        rows = audit_repository.list_events(
            request_id=request_id.strip() if isinstance(request_id, str) and request_id.strip() else None,
            agent_id=agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None,
            decision=decision,
            limit=5000,
            offset=0,
            descending=descending,
        )
    except AuditStorageError:
        return JSONResponse(
            status_code=500,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="audit_error",
                detail="Failed to retrieve audit events.",
            ).model_dump(mode="json"),
        )

    filtered = []
    for ev in rows:
        ev_eco = _classify_audit_event_ecosystem(ev.metadata)
        ev_org = ev.metadata.get("organization_id")
        if ecosystem is not None and ev_eco is None:
            continue
        if ecosystem == "internal" and ev_eco != "internal":
            continue
        if ecosystem == "external" and ev_eco != "external":
            continue
        if clean_org is not None and (ev_eco != "external" or ev_org != clean_org):
            continue
        filtered.append(ev)

    allowed_count = sum(1 for e in filtered if e.decision == PolicyDecision.ALLOW.value)
    blocked_count = sum(1 for e in filtered if e.decision == PolicyDecision.BLOCK.value)
    approval_count = sum(
        1 for e in filtered if e.decision == PolicyDecision.REQUIRE_APPROVAL.value
    )
    error_count = sum(1 for e in filtered if e.status == "error")
    alerts_count = sum(
        1
        for e in filtered
        if e.decision in {PolicyDecision.BLOCK.value, PolicyDecision.REQUIRE_APPROVAL.value}
        or e.status in {"blocked", "approval_required", "error", "revoked"}
    )
    decision_total = allowed_count + blocked_count + approval_count
    success_rate = (
        round((allowed_count / decision_total) * 100.0, 2)
        if decision_total > 0
        else None
    )

    page = filtered[offset : offset + limit]
    return AuditEventsPageResponse(
        total_count=len(filtered),
        limit=limit,
        offset=offset,
        metrics=AuditMetricsSummary(
            total_events=len(filtered),
            allowed_count=allowed_count,
            blocked_count=blocked_count,
            approval_required_count=approval_count,
            error_count=error_count,
            security_alerts_count=alerts_count,
            success_rate=success_rate,
        ),
        events=[ev.model_dump(mode="json") for ev in page],
    )
