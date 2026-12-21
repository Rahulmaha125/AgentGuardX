"""AgentGuard Python SDK configuration.

Configuration values are read from constructor arguments or environment
variables. No secrets are ever logged.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class AgentGuardConfig:
    """Configuration for the AgentGuard SDK.

    Attributes:
        api_url: Optional base URL for remote AgentGuard API (REST integration).
        agent_id: Unique agent identifier.
        organization_id: Owning organization identifier.
        credential_id: Credential/key ID used for HMAC-SHA256 signing.
        credential_secret: Plaintext credential secret (never stored or logged).
        request_timeout_seconds: Default timeout for SDK operations.
        max_timestamp_skew_seconds: Maximum allowed timestamp skew for auth.
        replay_window_seconds: Nonce replay protection window in seconds.
        correlation_id: Optional correlation ID for request tracing.
        extra_headers: Optional additional headers for remote requests.
    """

    api_url: Optional[str] = None
    agent_id: Optional[str] = None
    organization_id: Optional[str] = None
    credential_id: Optional[str] = None
    credential_secret: Optional[str] = None
    request_timeout_seconds: int = 30
    max_timestamp_skew_seconds: int = 300
    replay_window_seconds: int = 300
    correlation_id: Optional[str] = None
    extra_headers: Dict[str, str] = field(default_factory=dict)

    def validate(self) -> None:
        """Validate required configuration for in-process mode.

        Raises AgentGuardConfigurationError if required fields are missing.
        """
        errors: list[str] = []
        if not self.agent_id or not self.agent_id.strip():
            errors.append("agent_id is required")
        if not self.organization_id or not self.organization_id.strip():
            errors.append("organization_id is required")
        if not self.credential_id or not self.credential_id.strip():
            errors.append("credential_id is required")
        if not self.credential_secret or not self.credential_secret.strip():
            errors.append("credential_secret is required")
        if errors:
            raise AgentGuardConfigurationError(
                "Invalid SDK configuration: " + "; ".join(errors)
            )

    @classmethod
    def from_env(cls) -> "AgentGuardConfig":
        """Build configuration from environment variables."""
        return cls(
            api_url=os.getenv("AGENTGUARD_API_URL"),
            agent_id=os.getenv("AGENTGUARD_AGENT_ID"),
            organization_id=os.getenv("AGENTGUARD_ORGANIZATION_ID"),
            credential_id=os.getenv("AGENTGUARD_CREDENTIAL_ID"),
            credential_secret=os.getenv("AGENTGUARD_CREDENTIAL_SECRET"),
            request_timeout_seconds=int(
                os.getenv("AGENTGUARD_REQUEST_TIMEOUT_SECONDS", "30")
            ),
            max_timestamp_skew_seconds=int(
                os.getenv("AGENTGUARD_MAX_TIMESTAMP_SKEW_SECONDS", "300")
            ),
            replay_window_seconds=int(
                os.getenv("AGENTGUARD_REPLAY_WINDOW_SECONDS", "300")
            ),
            correlation_id=os.getenv("AGENTGUARD_CORRELATION_ID"),
        )
