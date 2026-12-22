"""Configuration loader for AgentGuard.

Uses ``python-dotenv`` to read environment variables from a ``.env`` file.
The ``.env.example`` file in the repository documents the required keys.
"""

import os
import secrets
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from dotenv import load_dotenv

# Load .env from project root (one level up from this file)
PROJECT_ROOT = Path(__file__).resolve().parents[1]
ENV_PATH = PROJECT_ROOT / ".env"
if ENV_PATH.exists():
    load_dotenv(dotenv_path=ENV_PATH)

_EPHEMERAL_INTEGRATION_SECRET = secrets.token_hex(32)
_VALID_ENVIRONMENTS = {"development", "test", "production"}


class AgentGuardConfigurationError(ValueError):
    """Raised when required runtime configuration is invalid."""


def get_audit_db_path() -> Path:
    """Return configured SQLite audit database path without exposing secrets."""
    raw_path = os.getenv("AGENTGUARD_AUDIT_DB_PATH")
    if raw_path and raw_path.strip():
        return Path(raw_path.strip())
    return PROJECT_ROOT / "agentguard_audit.sqlite3"


def get_database_url() -> Optional[str]:
    """Return validated PostgreSQL connection URL when configured, else None.

    Accepts ``postgres://`` or ``postgresql://`` URLs via ``DATABASE_URL`` and
    normalizes ``postgres://`` to ``postgresql://`` without exposing credentials.
    """
    raw = os.getenv("DATABASE_URL", "").strip()
    if not raw:
        return None
    parsed = urlsplit(raw)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
        raise AgentGuardConfigurationError(
            "DATABASE_URL must be a valid postgres:// or postgresql:// URL."
        )
    if parsed.scheme == "postgres":
        return "postgresql://" + raw[len("postgres://"):]
    return raw


def get_external_integration_secret(*, require_configured: bool = False) -> str:
    """Return server-side HMAC key for external integration credential hashing.

    Reads ``AGENTGUARD_INTEGRATION_SECRET`` from the environment when set;
    otherwise uses a process-local random ephemeral secret for in-memory development.
    """
    raw = os.getenv("AGENTGUARD_INTEGRATION_SECRET")
    if raw and raw.strip():
        return raw.strip()
    if require_configured:
        raise ValueError("AGENTGUARD_INTEGRATION_SECRET is required for persistent external identities")
    return _EPHEMERAL_INTEGRATION_SECRET


def get_external_credential_ttl_seconds() -> int:
    """Return optional server-configured external credential lifetime."""
    raw = os.getenv("AGENTGUARD_EXTERNAL_CREDENTIAL_TTL_SECONDS", "").strip()
    if not raw:
        return 0
    try:
        ttl = int(raw)
    except ValueError as exc:
        raise AgentGuardConfigurationError(
            "AGENTGUARD_EXTERNAL_CREDENTIAL_TTL_SECONDS must be a non-negative integer."
        ) from exc
    if ttl < 0:
        raise AgentGuardConfigurationError(
            "AGENTGUARD_EXTERNAL_CREDENTIAL_TTL_SECONDS must be a non-negative integer."
        )
    return ttl


def validate_server_configuration() -> None:
    """Validate production secrets and persistent storage without exposing values."""
    environment = os.getenv("AGENTGUARD_ENVIRONMENT", "development").strip().lower()
    if environment not in _VALID_ENVIRONMENTS:
        raise AgentGuardConfigurationError(
            "AGENTGUARD_ENVIRONMENT must be development, test, or production."
        )

    integration_secret = os.getenv("AGENTGUARD_INTEGRATION_SECRET", "").strip()
    demo_key = os.getenv("AGENTGUARD_DEMO_EXECUTION_KEY", "").strip()
    if integration_secret and len(integration_secret) < 32:
        raise AgentGuardConfigurationError(
            "AGENTGUARD_INTEGRATION_SECRET must contain at least 32 characters."
        )
    if demo_key and len(demo_key) < 32:
        raise AgentGuardConfigurationError(
            "AGENTGUARD_DEMO_EXECUTION_KEY must contain at least 32 characters."
        )
    ttl = os.getenv("AGENTGUARD_EXTERNAL_CREDENTIAL_TTL_SECONDS", "").strip()
    if ttl:
        try:
            ttl_seconds = int(ttl)
        except ValueError as exc:
            raise AgentGuardConfigurationError(
                "AGENTGUARD_EXTERNAL_CREDENTIAL_TTL_SECONDS must be a non-negative integer."
            ) from exc
        if ttl_seconds < 0:
            raise AgentGuardConfigurationError(
                "AGENTGUARD_EXTERNAL_CREDENTIAL_TTL_SECONDS must be a non-negative integer."
            )

    # Validate DATABASE_URL format whenever provided (never log or echo value).
    database_url = get_database_url()

    if environment != "production":
        return

    required = [
        "AGENTGUARD_EXTERNAL_ADMIN_KEY",
        "AGENTGUARD_INTEGRATION_SECRET",
        "AGENTGUARD_DEMO_EXECUTION_KEY",
    ]
    if database_url is None:
        required.append("AGENTGUARD_AUDIT_DB_PATH")
    missing = [name for name in required if not os.getenv(name, "").strip()]
    if missing:
        raise AgentGuardConfigurationError(
            "Production configuration is missing: " + ", ".join(missing) + "."
        )

    admin_key = os.getenv("AGENTGUARD_EXTERNAL_ADMIN_KEY", "").strip()
    if len(admin_key) < 32:
        raise AgentGuardConfigurationError(
            "AGENTGUARD_EXTERNAL_ADMIN_KEY must contain at least 32 characters."
        )
    if len(integration_secret) < 32:
        raise AgentGuardConfigurationError(
            "AGENTGUARD_INTEGRATION_SECRET must contain at least 32 characters."
        )
    if admin_key == integration_secret:
        raise AgentGuardConfigurationError(
            "AGENTGUARD_EXTERNAL_ADMIN_KEY and AGENTGUARD_INTEGRATION_SECRET must differ."
        )
    if admin_key == demo_key or integration_secret == demo_key:
        raise AgentGuardConfigurationError(
            "AGENTGUARD_DEMO_EXECUTION_KEY must differ from the admin and integration secrets."
        )

    if database_url is None:
        audit_path = os.getenv("AGENTGUARD_AUDIT_DB_PATH", "").strip()
        if audit_path == ":memory:" or not Path(audit_path).is_absolute():
            raise AgentGuardConfigurationError(
                "Production AGENTGUARD_AUDIT_DB_PATH must be an absolute persistent path."
            )


def validate_dashboard_api_url(api_url: str, *, production: bool = False) -> str:
    """Validate the configured API URL, requiring HTTPS in production mode."""
    parsed = urlsplit(api_url.strip())
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise AgentGuardConfigurationError(
            "AGENTGUARD_API_URL must be an HTTP(S) URL without embedded credentials."
        )
    if production and parsed.scheme != "https":
        raise AgentGuardConfigurationError(
            "AGENTGUARD_API_URL must use HTTPS in production."
        )
    return api_url.strip().rstrip("/")
