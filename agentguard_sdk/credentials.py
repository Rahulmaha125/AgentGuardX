"""SDK credential management wrapping Phase 1 CredentialStore.

Provides credential creation, rotation, revocation, and verification.
Plaintext credentials are never stored or returned.
"""

from __future__ import annotations

from typing import Optional

from security.auth import CredentialStore
from security.contracts import AgentCredential, CredentialStatus


class CredentialManager:
    """Thin wrapper around Phase 1 CredentialStore for SDK use."""

    def __init__(self, store: Optional[CredentialStore] = None) -> None:
        self._store = store or CredentialStore()

    def create_credential(
        self,
        *,
        agent_id: str,
        organization_id: str,
        plaintext_credential: str,
        expires_in_seconds: Optional[int] = None,
    ) -> AgentCredential:
        """Create a new HMAC-SHA256 credential for an agent.

        Returns the AgentCredential record (digest only). The caller is
        responsible for delivering the plaintext credential out-of-band.
        """
        return self._store.create_credential(
            agent_id=agent_id,
            organization_id=organization_id,
            plaintext_credential=plaintext_credential,
            expires_in_seconds=expires_in_seconds,
        )

    def rotate_credential(
        self,
        *,
        credential_id: str,
        new_plaintext_credential: str,
    ) -> AgentCredential:
        """Rotate a credential secret. Old secret is immediately invalidated."""
        return self._store.rotate_credential(
            credential_id=credential_id,
            new_plaintext_credential=new_plaintext_credential,
        )

    def revoke_credential(self, credential_id: str) -> AgentCredential:
        """Revoke a credential so it can never be used again."""
        return self._store.revoke_credential(credential_id)

    def get_credential(self, credential_id: str) -> Optional[AgentCredential]:
        """Retrieve a credential record (digest only, never plaintext)."""
        return self._store.get_credential(credential_id)

    def is_active(self, credential_id: str) -> bool:
        """Return True if the credential exists and is ACTIVE."""
        cred = self._store.get_credential(credential_id)
        return cred is not None and cred.status == CredentialStatus.ACTIVE
