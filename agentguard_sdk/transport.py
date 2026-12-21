"""SDK HTTP transport for remote AgentGuard REST integration.

Provides signed HTTP requests to a remote AgentGuard API endpoint.
Never logs credentials or secrets.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from .config import AgentGuardConfig
from .exceptions import (
    AgentGuardConnectionError,
    AgentGuardTimeoutError,
)


class SDKTransport:
    """HTTP transport for remote AgentGuard API integration.

    Signs requests using HMAC-SHA256 canonical request format matching
    Phase 1 security.auth.canonical_request.
    """

    def __init__(self, *, config: AgentGuardConfig) -> None:
        self._config = config

    def post_signed(
        self,
        *,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        credential_id: str,
        credential_secret: str,
        agent_id: str,
        organization_id: str,
        timeout_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Send a signed POST request to the remote AgentGuard API.

        Raises AgentGuardConnectionError on connection failure.
        Raises AgentGuardTimeoutError on timeout.
        """
        if self._config.api_url is None:
            raise AgentGuardConnectionError(
                "api_url is not configured; cannot make remote requests"
            )

        url = self._config.api_url.rstrip("/") + path
        timestamp = datetime.now(timezone.utc).isoformat()
        import secrets

        nonce = f"{timestamp}:{secrets.token_urlsafe(16)}"

        body_bytes = json.dumps(body or {}).encode("utf-8")
        body_hash = hashlib.sha256(body_bytes).hexdigest()

        canonical = (
            "1\n"
            "POST\n"
            + path
            + "\n"
            + timestamp
            + "\n"
            + nonce
            + "\n"
            + body_hash
            + "\n"
            + agent_id
            + "\n"
            + organization_id
            + "\n"
            + credential_id
        )

        signature = base64.b64encode(
            hmac.new(
                credential_secret.encode("utf-8"),
                canonical.encode("utf-8"),
                hashlib.sha256,
            ).digest()
        ).decode("ascii")

        headers = {
            "Content-Type": "application/json",
            "X-AgentGuard-Timestamp": timestamp,
            "X-AgentGuard-Nonce": nonce,
            "X-AgentGuard-Agent-Id": agent_id,
            "X-AgentGuard-Organization-Id": organization_id,
            "X-AgentGuard-Credential-Id": credential_id,
            "X-AgentGuard-Signature": signature,
        }
        headers.update(self._config.extra_headers)

        req = urllib.request.Request(
            url,
            data=body_bytes,
            headers=headers,
            method="POST",
        )

        timeout = timeout_seconds or self._config.request_timeout_seconds
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                if not raw:
                    return {}
                return json.loads(raw.decode("utf-8"))
        except urllib.error.URLError as exc:
            raise AgentGuardConnectionError(
                f"Connection failed: {exc}"
            ) from exc
        except Exception as exc:  # noqa: BLE001
            raise AgentGuardConnectionError(
                f"Request failed: {type(exc).__name__}"
            ) from exc
