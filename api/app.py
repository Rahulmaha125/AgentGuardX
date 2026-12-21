"""FastAPI application factory for the AgentGuard Minimal Core API (local MVP).

Security Notice:
----------------
This MVP application is intended for local development and testing only.
Production deployment requires authentication, authorization/RBAC, rate limiting,
TLS termination, and network access controls.
"""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from api.dependencies import SecurityBaseline, build_default_security_baseline
from api.external_routes import external_router
from api.routes import router
from api.security_routes import security_router
from api.schemas import ErrorResponse
from core.config import validate_server_configuration
from core.logging import get_logger
from database.audit_repository import SQLiteAuditRepository
from database.external_identity_repository import (
    ExternalIdentityConflictError,
    ExternalIdentityStorageError,
)
from external_integration.registry import ExternalIdentityConfigurationError
from external_integration.service import ExternalIntegrationService

logger = get_logger("api.app")


@asynccontextmanager
async def _application_lifespan(application: FastAPI):
    del application
    validate_server_configuration()
    yield


async def _external_storage_error(
    request: Request,
    exc: ExternalIdentityStorageError,
) -> JSONResponse:
    del request, exc
    return JSONResponse(
        status_code=503,
        content=ErrorResponse(
            request_id=str(uuid.uuid4()),
            status="external_identity_storage_error",
            detail="External identity storage is unavailable.",
        ).model_dump(mode="json"),
    )


async def _external_configuration_error(
    request: Request,
    exc: ExternalIdentityConfigurationError,
) -> JSONResponse:
    del request, exc
    return JSONResponse(
        status_code=503,
        content=ErrorResponse(
            request_id=str(uuid.uuid4()),
            status="external_identity_configuration_error",
            detail="Persistent external integration is not configured.",
        ).model_dump(mode="json"),
    )


async def _external_conflict_error(
    request: Request,
    exc: ExternalIdentityConflictError,
) -> JSONResponse:
    del request, exc
    return JSONResponse(
        status_code=409,
        content=ErrorResponse(
            request_id=str(uuid.uuid4()),
            status="external_identity_conflict",
            detail="External identity state changed; retry the request.",
        ).model_dump(mode="json"),
    )


def create_app(
    baseline: Optional[SecurityBaseline] = None,
    audit_repository: Optional[SQLiteAuditRepository] = None,
    external_integration_service: Optional[ExternalIntegrationService] = None,
    external_admin_key: Optional[str] = None,
    demo_execution_key: Optional[str] = None,
) -> FastAPI:
    """Create and configure a FastAPI instance for AgentGuard."""
    application = FastAPI(
        title="AgentGuard Core API",
        version="0.1.0",
        description="Local MVP REST interface for the AgentGuard security-controlled workflow.",
        docs_url="/docs",
        redoc_url=None,
        lifespan=_application_lifespan,
    )
    application.add_exception_handler(
        ExternalIdentityStorageError, _external_storage_error
    )
    application.add_exception_handler(
        ExternalIdentityConfigurationError,
        _external_configuration_error,
    )
    application.add_exception_handler(
        ExternalIdentityConflictError, _external_conflict_error
    )
    application.state.security_baseline = baseline or build_default_security_baseline()
    application.state.audit_repository = audit_repository
    if audit_repository is not None:
        try:
            audit_repository.initialize_phase3_tables()
        except Exception as exc:  # pragma: no cover - best-effort schema init
            logger.warning(
                "Phase 3 table initialization failed: %s", type(exc).__name__
            )
    application.state.external_integration_service = external_integration_service
    application.state.external_admin_key = external_admin_key
    application.state.demo_execution_key = demo_execution_key
    application.include_router(router)
    application.include_router(external_router)
    application.include_router(security_router)
    return application


app = create_app()
