"""FastAPI routes for the AgentGuard Minimal Core API."""

from __future__ import annotations

import hmac
import os
import uuid
from datetime import datetime, timezone
from typing import Any, List, Mapping, Optional, Sequence

from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse

from agents.state import initial_state
from api.dependencies import get_audit_repository, get_request_security_context
from api.schemas import (
    ErrorResponse,
    HealthResponse,
    WorkflowBlockedResponse,
    WorkflowRunRequest,
    WorkflowRunResponse,
)
from core.logging import get_logger
from database.audit_models import AuditEvent, AuditStorageError
from database.audit_repository import SQLiteAuditRepository
from security.enums import PolicyDecision
from security.exceptions import AuthorizationBlockedError, SecurityError
from workflows.graph import build_workflow_graph
from workflows.nodes import WorkflowSecurityContext

logger = get_logger("api.routes")

router = APIRouter()


def _require_demo_execution_key(
    request: Request,
    x_agentguard_demo_key: Optional[str],
) -> Optional[JSONResponse]:
    """Protect internal demo execution with a machine credential when configured."""
    environment = os.getenv("AGENTGUARD_ENVIRONMENT", "development").strip().lower()
    expected = (
        getattr(request.app.state, "demo_execution_key", None)
        or os.getenv("AGENTGUARD_DEMO_EXECUTION_KEY")
    )
    expected = expected.strip() if isinstance(expected, str) else ""
    provided = x_agentguard_demo_key.strip() if isinstance(x_agentguard_demo_key, str) else ""

    if environment == "production" and not expected:
        return JSONResponse(
            status_code=403,
            content=ErrorResponse(
                request_id=None,
                status="demo_execution_disabled",
                detail="Internal demo execution is not configured.",
            ).model_dump(mode="json"),
        )
    if expected:
        if not provided or not hmac.compare_digest(expected, provided):
            return JSONResponse(
                status_code=401,
                content=ErrorResponse(
                    request_id=None,
                    status="unauthorized",
                    detail="Valid demo execution machine credential is required.",
                ).model_dump(mode="json"),
            )
    return None


def _parse_event_timestamp(raw_ts: Any) -> datetime:
    if isinstance(raw_ts, datetime):
        return raw_ts if raw_ts.tzinfo else raw_ts.replace(tzinfo=timezone.utc)
    if isinstance(raw_ts, str) and raw_ts.strip():
        try:
            dt = datetime.fromisoformat(raw_ts.strip())
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _persist_non_hook_workflow_events(
    audit_repository: Optional[SQLiteAuditRepository],
    context: WorkflowSecurityContext,
    request_id: str,
    security_events: Sequence[Mapping[str, Any]],
) -> None:
    """Persist workflow events not already captured by Gateway/Delegation hooks.

    Avoids duplicate audit records when Gateway and DelegationEngine already have
    ``audit_hook`` wired, while still recording pre-delegation identity checks and
    supporting custom contexts without hooks.
    """
    if audit_repository is None or not security_events:
        return

    gateway_has_hook = getattr(context.gateway, "_audit_hook", None) is not None
    delegation_has_hook = getattr(context.delegation_engine, "_audit_hook", None) is not None

    to_persist: List[AuditEvent] = []
    for ev in security_events:
        action = ev.get("action")
        if action == "execute_tool" and gateway_has_hook:
            continue
        if action == "delegate" and delegation_has_hook:
            continue

        decision = ev.get("decision")
        status = str(ev.get("status") or "unknown")
        if decision is None and status == "blocked":
            decision = PolicyDecision.BLOCK.value
        elif decision is None and status == "allowed":
            decision = PolicyDecision.ALLOW.value

        event_type = (
            "identity_check"
            if action == "identity_check"
            else "delegation"
            if action == "delegate"
            else "tool_execution"
            if action == "execute_tool"
            else "workflow_event"
        )
        to_persist.append(
            AuditEvent(
                request_id=str(ev.get("request_id") or request_id),
                agent_id=str(ev.get("agent_id") or "unknown-agent"),
                event_type=event_type,
                action=str(action) if action else None,
                tool_name=str(ev.get("tool")) if ev.get("tool") else None,
                decision=decision,
                status="approval_required"
                if decision == PolicyDecision.REQUIRE_APPROVAL.value
                else status,
                reason=str(ev.get("reason")) if ev.get("reason") else None,
                delegation_id=str(ev.get("delegation_id")) if ev.get("delegation_id") else None,
                child_agent_id=str(ev.get("target_child")) if ev.get("target_child") else None,
                timestamp=_parse_event_timestamp(ev.get("timestamp")),
                metadata={
                    "ecosystem": "internal",
                    "synthetic_demo": True,
                },
            )
        )

    if to_persist:
        audit_repository.record_events(to_persist)


def _persist_safe_error_event(
    audit_repository: Optional[SQLiteAuditRepository],
    *,
    request_id: str,
    event_type: str,
    error_message: str,
    agent_id: str = "api-gateway",
    decision: Optional[str] = None,
    status: str = "error",
) -> None:
    """Attempt to record a safe non-sensitive workflow failure event."""
    if audit_repository is None:
        return
    try:
        audit_repository.record_event(
            AuditEvent(
                request_id=request_id,
                agent_id=agent_id,
                event_type=event_type,
                action="workflow_run",
                decision=decision,
                status=status,
                error_message=error_message,
                metadata={
                    "ecosystem": "internal",
                    "synthetic_demo": True,
                },
            )
        )
    except Exception as exc:
        logger.error(
            "Failed to persist workflow error audit event for request_id=%s (%s)",
            request_id,
            type(exc).__name__,
        )


def _blocked_json_response(
    request_id: str,
    approval_required: bool,
) -> JSONResponse:
    """Build a fail-closed HTTP 403 response without exposing internal security state."""
    if approval_required:
        payload = WorkflowBlockedResponse(
            request_id=request_id,
            workflow_status="approval_required",
            approval_required=True,
            detail=(
                "Workflow halted: human security approval is required before "
                "protected tool execution."
            ),
            final_report=None,
        )
    else:
        payload = WorkflowBlockedResponse(
            request_id=request_id,
            workflow_status="blocked",
            approval_required=False,
            detail="Workflow halted: security authorization blocked the request.",
            final_report=None,
        )
    return JSONResponse(status_code=403, content=payload.model_dump(mode="json"))


@router.get("/health", response_model=HealthResponse, tags=["system"])
def health_check() -> HealthResponse:
    """Minimal health check endpoint exposing no configuration or secrets."""
    return HealthResponse(status="ok", service="agentguard-api")


@router.post(
    "/api/v1/workflows/run",
    response_model=WorkflowRunResponse,
    responses={
        400: {"model": ErrorResponse},
        403: {"model": WorkflowBlockedResponse},
        500: {"model": ErrorResponse},
    },
    tags=["workflows"],
)
def run_workflow(
    payload: WorkflowRunRequest,
    request: Request,
    x_agentguard_demo_key: Optional[str] = Header(default=None),
    context: WorkflowSecurityContext = Depends(get_request_security_context),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> Any:
    """Execute the AgentGuard LangGraph workflow inside an isolated request context."""
    auth_error = _require_demo_execution_key(request, x_agentguard_demo_key)
    if auth_error is not None:
        return auth_error

    request_id = str(uuid.uuid4())

    try:
        state = initial_state(
            request_id=request_id,
            user_request=payload.user_request,
            transaction_data=payload.transaction_data,
        )
        runner = build_workflow_graph(context)
        final_state = runner.invoke(state)

        if not isinstance(final_state, Mapping):
            logger.error("Workflow returned unexpected non-mapping output for request_id=%s", request_id)
            _persist_safe_error_event(
                audit_repository,
                request_id=request_id,
                event_type="workflow_error",
                error_message="Unexpected workflow state type",
            )
            return JSONResponse(
                status_code=500,
                content=ErrorResponse(
                    request_id=request_id,
                    status="internal_error",
                    detail="An unexpected internal error occurred.",
                ).model_dump(mode="json"),
            )

        security_events = final_state.get("security_events") or []
        workflow_status = str(final_state.get("workflow_status", "error"))

        has_block_event = any(ev.get("status") == "blocked" for ev in security_events)
        approval_required = any(
            ev.get("status") in ("blocked", "require_approval")
            and ev.get("decision") == PolicyDecision.REQUIRE_APPROVAL.value
            for ev in security_events
        )

        if workflow_status == "blocked" or has_block_event:
            try:
                _persist_non_hook_workflow_events(
                    audit_repository, context, request_id, security_events
                )
            except AuditStorageError:
                # Never convert BLOCK/REQUIRE_APPROVAL into ALLOW or mask HTTP 403.
                logger.error(
                    "Audit persistence failed on blocked workflow request_id=%s",
                    request_id,
                )
            return _blocked_json_response(
                request_id=request_id,
                approval_required=approval_required,
            )

        if workflow_status == "error":
            _persist_safe_error_event(
                audit_repository,
                request_id=request_id,
                event_type="workflow_error",
                error_message="Workflow rejected invalid input",
            )
            return JSONResponse(
                status_code=400,
                content=ErrorResponse(
                    request_id=request_id,
                    status="invalid_request",
                    detail="Workflow could not process the supplied request.",
                ).model_dump(mode="json"),
            )

        if workflow_status != "complete":
            logger.error(
                "Workflow ended in unexpected status '%s' for request_id=%s",
                workflow_status,
                request_id,
            )
            _persist_safe_error_event(
                audit_repository,
                request_id=request_id,
                event_type="workflow_error",
                error_message="Workflow terminated with unexpected status",
            )
            return JSONResponse(
                status_code=500,
                content=ErrorResponse(
                    request_id=request_id,
                    status="internal_error",
                    detail="An unexpected internal error occurred.",
                ).model_dump(mode="json"),
            )

        _persist_non_hook_workflow_events(
            audit_repository, context, request_id, security_events
        )

        return WorkflowRunResponse(
            request_id=str(final_state.get("request_id", request_id)),
            workflow_status=workflow_status,
            final_report=final_state.get("final_report"),
            risk_assessment=final_state.get("risk_assessment"),
            investigation_findings=list(final_state.get("investigation_findings") or []),
            delegation_chain=list(final_state.get("delegation_chain") or []),
            approval_required=False,
            errors=list(final_state.get("errors") or []),
            synthetic_demo=True,
        )

    except AuthorizationBlockedError as exc:
        is_approval = (
            exc.decision_output is not None
            and exc.decision_output.decision == PolicyDecision.REQUIRE_APPROVAL
        )
        if getattr(context.gateway, "_audit_hook", None) is None and exc.decision_output is not None:
            _persist_safe_error_event(
                audit_repository,
                request_id=request_id,
                event_type="tool_execution",
                agent_id=exc.decision_output.agent_id,
                decision=exc.decision_output.decision.value,
                status="approval_required" if is_approval else "blocked",
                error_message=exc.decision_output.reason,
            )
        return _blocked_json_response(
            request_id=request_id,
            approval_required=is_approval,
        )
    except SecurityError:
        _persist_safe_error_event(
            audit_repository,
            request_id=request_id,
            event_type="security_error",
            error_message="Workflow halted by AgentGuard security controls",
            decision=PolicyDecision.BLOCK.value,
            status="blocked",
        )
        return _blocked_json_response(
            request_id=request_id,
            approval_required=False,
        )
    except AuditStorageError:
        logger.error("Audit storage failure during workflow request_id=%s", request_id)
        return JSONResponse(
            status_code=500,
            content=ErrorResponse(
                request_id=request_id,
                status="audit_error",
                detail="Failed to persist security audit record.",
            ).model_dump(mode="json"),
        )
    except ValueError:
        _persist_safe_error_event(
            audit_repository,
            request_id=request_id,
            event_type="workflow_error",
            error_message="Invalid workflow request parameters",
        )
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=request_id,
                status="invalid_request",
                detail="Invalid workflow request parameters.",
            ).model_dump(mode="json"),
        )
    except Exception:
        logger.exception("Unexpected error while executing workflow request_id=%s", request_id)
        _persist_safe_error_event(
            audit_repository,
            request_id=request_id,
            event_type="workflow_error",
            error_message="Unexpected internal workflow error",
        )
        return JSONResponse(
            status_code=500,
            content=ErrorResponse(
                request_id=request_id,
                status="internal_error",
                detail="An unexpected internal error occurred.",
            ).model_dump(mode="json"),
        )
