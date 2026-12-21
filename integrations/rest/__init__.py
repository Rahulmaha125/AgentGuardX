"""REST integration for AgentGuard Phase 2."""

from .client import (
    RestAgentClient,
    RestAuthMiddleware,
    build_rest_auth_middleware,
    compute_request_body_hash,
    extract_signature_headers,
)

__all__ = [
    "RestAgentClient",
    "RestAuthMiddleware",
    "build_rest_auth_middleware",
    "compute_request_body_hash",
    "extract_signature_headers",
]
