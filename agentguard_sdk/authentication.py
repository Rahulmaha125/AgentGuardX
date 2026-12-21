"""SDK authentication wrapping Phase 1 Authenticator.

Provides HMAC-SHA256 request signing and verification using Phase 1
cryptographic primitives. Never logs credentials or secrets.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Optional

from security.auth import (
    Authenticator,
    CredentialStore,
    NonceStore,
    canonical_request,
)
from security.contracts import SecurityPrincipal
from security.identity_provider import AgentIdentityProvider

from .config import AgentGuardConfig
from .exceptions import AgentGuardAuthenticationError
from .models import AgentGuardPrincipal


class SDKAuthenticator:
    """SDK-facing authentication client.

    Wraps Phase 1 Authenticator to authenticate signed requests and produce
    AgentGuardPrincipal objects for downstream authorization.
    """

    def __init__(
        self,
        *,
        config: AgentGuardConfig,
        credential_store,
        nonce_store,
        identity_provider: AgentIdentityProvider,
    ) -> None:
        self._config = config
        self._authenticator = Authenticator(
            credential_store=credential_store,
            nonce_store=nonce_store,
            identity_provider=identity_provider,
            max_timestamp_skew_seconds=config.max_timestamp_skew_seconds,
            replay_window_seconds=config.replay_window_seconds,
        )

    def authenticate(
        self,
        *,
        agent_id: str,
        organization_id: str,
        credential_id: str,
        plaintext_credential: str,
        request_id: str,
    ) -> AgentGuardPrincipal:
        """Authenticate using HMAC-SHA256 signed request.

        Builds a canonical request, signs it with the credential secret,
        and verifies against Phase 1 Authenticator. Returns an
        AgentGuardPrincipal on success.

        Raises AgentGuardAuthenticationError on any failure (fail-closed).
        """
        try:
            from security.auth import Authenticator as _Auth

            nonce = self._generate_nonce(request_id)
            timestamp = self._utc_now_iso()
            body_hash = self._compute_body_hash(b"")

            canonical = canonical_request(
                http_method="POST",
                request_path="/authorize",
                timestamp=timestamp,
                nonce=nonce,
                body_hash=body_hash,
                agent_id=agent_id,
                organization_id=organization_id,
                credential_id=credential_id,
            )

            signature = self._sign(canonical, plaintext_credential)

            principal = self._authenticator.authenticate_request(
                http_method="POST",
                request_path="/authorize",
                timestamp=timestamp,
                nonce=nonce,
                body_hash=body_hash,
                agent_id=agent_id,
                organization_id=organization_id,
                credential_id=credential_id,
                signature=signature,
                body=b"",
            )

            return AgentGuardPrincipal(
                agent_id=principal.agent_id,
                organization_id=principal.organization_id,
                agent_name=principal.agent_name,
                agent_role=principal.agent_role,
                identity_status=principal.identity_status.value,
                credential_id=principal.credential_id,
                authenticated_at=principal.authenticated_at,
                auth_method=principal.auth_method,
            )
        except AgentGuardAuthenticationError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise AgentGuardAuthenticationError(
                f"Authentication failed: {type(exc).__name__}",
                reason_code="authentication_failed",
            ) from exc

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _generate_nonce(request_id: str) -> str:
        import secrets

        return f"{request_id}:{secrets.token_urlsafe(16)}"

    @staticmethod
    def _utc_now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _compute_body_hash(body: bytes) -> str:
        import hashlib

        return hashlib.sha256(body).hexdigest()

    def _sign(self, canonical: str, secret: str) -> str:
        import hashlib
        import hmac

        digest = hmac.new(
            secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256
        ).digest()
        return base64.b64encode(digest).decode("ascii")
