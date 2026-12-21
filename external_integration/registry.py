"""Isolated External Identity & Organization Registry for Step 11.

Maintains external organizations, external agent credentials (stored solely as
HMAC-SHA256 digests), lifecycle statuses, and server-side permission/policy
definitions completely separate from AgentGuard's internal ``AgentRegistry``.
"""

from __future__ import annotations

import hashlib
import hmac
import threading
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from core.config import (
    get_external_credential_ttl_seconds,
    get_external_integration_secret,
)
from database.external_identity_repository import (
    ExternalIdentityConflictError,
    ExternalIdentityStorageError,
    SQLiteExternalIdentityRepository,
)
from external_integration.models import (
    ExternalAgentRecord,
    ExternalConnectionStatus,
    ExternalOrganization,
)
from security.identity import Permission
from security.policy import SecurityPolicy


class ExternalIdentityConfigurationError(RuntimeError):
    """Raised when a persistent credential operation lacks a stable HMAC secret."""


def _hash_credential(raw_token: str, *, require_configured: bool = False) -> str:
    """Compute keyed HMAC-SHA256 digest of a raw integration credential."""
    try:
        secret = get_external_integration_secret(
            require_configured=require_configured
        ).encode("utf-8")
    except ValueError as exc:
        raise ExternalIdentityConfigurationError(
            "Persistent external identities require AGENTGUARD_INTEGRATION_SECRET"
        ) from exc
    return hmac.new(secret, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()


class ExternalIdentityRegistry:
    """Thread-safe external identity registry with optional SQLite persistence."""

    def __init__(
        self,
        repository: Optional[SQLiteExternalIdentityRepository] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._organizations: Dict[str, ExternalOrganization] = {}
        self._agents: Dict[Tuple[str, str], ExternalAgentRecord] = {}
        self._org_policies: Dict[str, List[SecurityPolicy]] = {}
        self._repository = repository
        self._replay_markers: set[Tuple[str, str, str, str]] = set()
        with self._lock:
            self._refresh_from_repository()

    def _refresh_from_repository(self) -> None:
        if self._repository is None:
            return
        organizations, agents, policies = self._repository.load_all()
        self._organizations = {org.organization_id: org for org in organizations}
        self._agents = {
            (agent.organization_id, agent.agent_id): agent for agent in agents
        }
        self._org_policies = policies

    def _credential_hash(self, credential: str) -> str:
        return _hash_credential(
            credential,
            require_configured=self._repository is not None,
        )

    # ------------------------------------------------------------------
    # Organization Lifecycle
    # ------------------------------------------------------------------
    def register_organization(
        self,
        organization_id: str,
        name: str,
        *,
        active: bool = True,
        policies: Sequence[SecurityPolicy] = (),
    ) -> ExternalOrganization:
        org = ExternalOrganization(organization_id=organization_id, name=name, active=active)
        with self._lock:
            self._refresh_from_repository()
            if org.organization_id in self._organizations:
                raise ValueError(
                    f"External organization '{org.organization_id}' is already registered"
                )
            org_policies = [p.model_copy(deep=True) for p in policies]
            if self._repository is not None:
                self._repository.insert_organization(org, org_policies)
            self._organizations[org.organization_id] = org
            self._org_policies[org.organization_id] = org_policies
            return org.model_copy(deep=True)

    def get_organization(self, organization_id: str) -> Optional[ExternalOrganization]:
        if not isinstance(organization_id, str) or not organization_id.strip():
            return None
        with self._lock:
            self._refresh_from_repository()
            org = self._organizations.get(organization_id.strip())
            return org.model_copy(deep=True) if org is not None else None

    def list_organizations(self) -> List[ExternalOrganization]:
        with self._lock:
            self._refresh_from_repository()
            return [org.model_copy(deep=True) for org in self._organizations.values()]

    def deactivate_organization(self, organization_id: str) -> ExternalOrganization:
        clean_org = organization_id.strip()
        with self._lock:
            self._refresh_from_repository()
            org = self._organizations.get(clean_org)
            if org is None:
                raise KeyError(f"Unknown external organization '{clean_org}'")
            updated = org.model_copy(update={"active": False})
            policies = self._org_policies.get(clean_org, [])
            if self._repository is not None:
                self._repository.update_organization(
                    updated,
                    policies,
                    expected_organization=org,
                    expected_policies=policies,
                )
            self._organizations[clean_org] = updated
            return updated.model_copy(deep=True)

    def add_organization_policy(self, organization_id: str, policy: SecurityPolicy) -> None:
        clean_org = organization_id.strip()
        with self._lock:
            self._refresh_from_repository()
            if clean_org not in self._organizations:
                raise KeyError(f"Unknown external organization '{clean_org}'")
            current_policies = self._org_policies[clean_org]
            existing_ids = {p.policy_id for p in current_policies}
            if policy.policy_id in existing_ids:
                raise ValueError(
                    f"Policy '{policy.policy_id}' already registered for organization '{clean_org}'"
                )
            updated_policies = [
                p.model_copy(deep=True) for p in current_policies
            ] + [policy.model_copy(deep=True)]
            org = self._organizations[clean_org]
            if self._repository is not None:
                self._repository.update_organization(
                    org,
                    updated_policies,
                    expected_organization=org,
                    expected_policies=current_policies,
                )
            self._org_policies[clean_org] = updated_policies

    def get_organization_policies(self, organization_id: str) -> List[SecurityPolicy]:
        clean_org = organization_id.strip()
        with self._lock:
            self._refresh_from_repository()
            return [
                p.model_copy(deep=True)
                for p in self._org_policies.get(clean_org, [])
            ]

    # ------------------------------------------------------------------
    # External Agent Lifecycle
    # ------------------------------------------------------------------
    def register_agent(
        self,
        *,
        organization_id: str,
        agent_id: str,
        name: str,
        credential: str,
        role: str = "external_agent",
        allowed_tools: Sequence[str] = (),
        permissions: Sequence[Permission] = (),
        policies: Sequence[SecurityPolicy] = (),
    ) -> ExternalAgentRecord:
        if not isinstance(credential, str) or not credential.strip():
            raise ValueError("credential must be a non-empty string")
        clean_org = organization_id.strip() if isinstance(organization_id, str) else ""
        clean_agent = agent_id.strip() if isinstance(agent_id, str) else ""
        if not clean_org or not clean_agent:
            raise ValueError("organization_id and agent_id must be non-empty strings")

        with self._lock:
            self._refresh_from_repository()
            org = self._organizations.get(clean_org)
            if org is None:
                raise KeyError(f"Unknown external organization '{clean_org}'")
            if not org.active:
                raise ValueError(f"External organization '{clean_org}' is inactive")
            key = (clean_org, clean_agent)
            if key in self._agents:
                raise ValueError(
                    f"External agent '{clean_agent}' already registered in organization '{clean_org}'"
                )

            record = ExternalAgentRecord(
                agent_id=clean_agent,
                organization_id=clean_org,
                name=name,
                role=role,
                allowed_tools=tuple(allowed_tools),
                permissions=tuple(p.model_copy(deep=True) for p in permissions),
                policies=tuple(p.model_copy(deep=True) for p in policies),
                credential_hash=self._credential_hash(credential.strip()),
                connection_status=ExternalConnectionStatus.REGISTERED,
                credential_expires_at=(
                    datetime.now(timezone.utc)
                    + timedelta(seconds=get_external_credential_ttl_seconds())
                    if get_external_credential_ttl_seconds() > 0
                    else None
                ),
            )
            if self._repository is not None:
                self._repository.insert_agent(record)
            self._agents[key] = record
            return record.model_copy(deep=True)

    def consume_replay_marker(
        self,
        *,
        organization_id: str,
        agent_id: str,
        marker_type: str,
        marker_value: str,
        request_timestamp: datetime,
    ) -> bool:
        """Atomically consume a replay marker through persistent storage."""
        with self._lock:
            if self._repository is None:
                key = (
                    organization_id,
                    agent_id,
                    marker_type,
                    marker_value,
                )
                if key in self._replay_markers:
                    return False
                self._replay_markers.add(key)
                return True
            return self._repository.consume_replay_marker(
                organization_id=organization_id,
                agent_id=agent_id,
                marker_type=marker_type,
                marker_value=marker_value,
                request_timestamp=request_timestamp,
            )

    def get_agent(self, organization_id: str, agent_id: str) -> Optional[ExternalAgentRecord]:
        if (
            not isinstance(organization_id, str)
            or not organization_id.strip()
            or not isinstance(agent_id, str)
            or not agent_id.strip()
        ):
            return None
        with self._lock:
            self._refresh_from_repository()
            rec = self._agents.get((organization_id.strip(), agent_id.strip()))
            return rec.model_copy(deep=True) if rec is not None else None

    def verify_credential(
        self,
        organization_id: str,
        agent_id: str,
        credential: str,
    ) -> bool:
        if not isinstance(credential, str) or not credential.strip():
            return False
        with self._lock:
            self._refresh_from_repository()
            rec = self._agents.get((organization_id.strip(), agent_id.strip()))
            if rec is None:
                return False
            if (
                rec.credential_expires_at is not None
                and datetime.now(timezone.utc) >= rec.credential_expires_at
            ):
                return False
            candidate_hash = self._credential_hash(credential.strip())
            return hmac.compare_digest(rec.credential_hash, candidate_hash)

    def connect_agent(
        self,
        organization_id: str,
        agent_id: str,
        credential: str,
    ) -> ExternalAgentRecord:
        """Authenticate an external agent and transition it to ACTIVE (connected)."""
        clean_org = organization_id.strip() if isinstance(organization_id, str) else ""
        clean_agent = agent_id.strip() if isinstance(agent_id, str) else ""
        with self._lock:
            self._refresh_from_repository()
            org = self._organizations.get(clean_org)
            if org is None or not org.active:
                raise PermissionError("Organization is unknown or inactive")
            key = (clean_org, clean_agent)
            rec = self._agents.get(key)
            if rec is None:
                raise PermissionError("Unknown external agent")
            if (
                rec.credential_expires_at is not None
                and datetime.now(timezone.utc) >= rec.credential_expires_at
            ):
                raise PermissionError("External integration credential has expired")
            if rec.connection_status == ExternalConnectionStatus.REVOKED:
                raise PermissionError("External agent connection has been revoked")
            if not isinstance(credential, str) or not credential.strip():
                raise PermissionError("Missing external integration credential")
            candidate_hash = self._credential_hash(credential.strip())
            if not hmac.compare_digest(rec.credential_hash, candidate_hash):
                raise PermissionError("Invalid external integration credential")

            now = datetime.now(timezone.utc)
            updated = rec.model_copy(
                update={
                    "connection_status": ExternalConnectionStatus.ACTIVE,
                    "last_authenticated_at": now,
                }
            )
            if self._repository is not None:
                self._repository.update_agent(updated, expected_record=rec)
            self._agents[key] = updated
            return updated.model_copy(deep=True)

    def revoke_agent(self, organization_id: str, agent_id: str) -> ExternalAgentRecord:
        """Revoke/disconnect an external agent so future executions fail closed."""
        clean_org = organization_id.strip() if isinstance(organization_id, str) else ""
        clean_agent = agent_id.strip() if isinstance(agent_id, str) else ""
        with self._lock:
            self._refresh_from_repository()
            key = (clean_org, clean_agent)
            rec = self._agents.get(key)
            if rec is None:
                raise KeyError(
                    f"External agent '{clean_agent}' not found in organization '{clean_org}'"
                )
            updated = rec.model_copy(
                update={
                    "connection_status": ExternalConnectionStatus.REVOKED,
                    "revoked_at": datetime.now(timezone.utc),
                }
            )
            if self._repository is not None:
                self._repository.update_agent(updated, expected_record=rec)
            self._agents[key] = updated
            return updated.model_copy(deep=True)

    def rotate_agent_credential(
        self,
        organization_id: str,
        agent_id: str,
        credential: str,
    ) -> ExternalAgentRecord:
        """Replace an agent credential and require a new authenticated connection."""
        if not isinstance(credential, str) or not credential.strip():
            raise ValueError("credential must be a non-empty string")
        clean_org = organization_id.strip() if isinstance(organization_id, str) else ""
        clean_agent = agent_id.strip() if isinstance(agent_id, str) else ""
        with self._lock:
            self._refresh_from_repository()
            key = (clean_org, clean_agent)
            record = self._agents.get(key)
            if record is None:
                raise KeyError(
                    f"External agent '{clean_agent}' not found in organization '{clean_org}'"
                )
            if record.connection_status == ExternalConnectionStatus.REVOKED:
                raise PermissionError("A revoked external agent cannot be reactivated by credential rotation")
            updated = record.model_copy(
                update={
                    "credential_hash": self._credential_hash(credential.strip()),
                    "connection_status": ExternalConnectionStatus.REGISTERED,
                    "last_authenticated_at": None,
                    "credential_expires_at": (
                        datetime.now(timezone.utc)
                        + timedelta(seconds=get_external_credential_ttl_seconds())
                        if get_external_credential_ttl_seconds() > 0
                        else None
                    ),
                }
            )
            if self._repository is not None:
                self._repository.update_agent(updated, expected_record=record)
            self._agents[key] = updated
            return updated.model_copy(deep=True)

    def list_agents_for_organization(
        self,
        organization_id: str,
        *,
        active_only: bool = False,
    ) -> List[ExternalAgentRecord]:
        clean_org = organization_id.strip() if isinstance(organization_id, str) else ""
        with self._lock:
            self._refresh_from_repository()
            agents = [
                rec.model_copy(deep=True)
                for (org_id, _), rec in self._agents.items()
                if org_id == clean_org
                and (not active_only or rec.connection_status == ExternalConnectionStatus.ACTIVE)
            ]
            return agents

    def list_connected_organizations(self) -> List[ExternalOrganization]:
        """Return only active organizations that have at least one ACTIVE connected agent."""
        with self._lock:
            self._refresh_from_repository()
            active_org_ids = {
                org_id
                for (org_id, _), rec in self._agents.items()
                if rec.connection_status == ExternalConnectionStatus.ACTIVE
            }
            return [
                org.model_copy(deep=True)
                for org_id, org in self._organizations.items()
                if org.active and org_id in active_org_ids
            ]
