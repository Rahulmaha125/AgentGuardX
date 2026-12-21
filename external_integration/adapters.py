"""Controlled server-side Tool Adapter Registry for External AI Agents.

External agents may only invoke explicitly registered server-side adapters by
tool name and validated Pydantic parameters. Arbitrary client-supplied code,
callables, or dynamic imports are strictly prohibited.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, Mapping, Optional, Type

from pydantic import BaseModel, Field, ValidationError, field_validator


@dataclass(frozen=True)
class RegisteredToolAdapter:
    """Immutable server-side binding from tool name to validated adapter handler."""

    tool_name: str
    description: str
    param_model: Type[BaseModel]
    handler: Callable[[BaseModel], Dict[str, Any]]
    allowed_organizations: Optional[FrozenSet[str]] = None


class ExternalToolAdapterRegistry:
    """Thread-safe registry mapping approved tool names to server-side adapters."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._adapters: Dict[str, RegisteredToolAdapter] = {}

    def register(self, adapter: RegisteredToolAdapter) -> None:
        """Register a server-side tool adapter."""
        if not isinstance(adapter, RegisteredToolAdapter):
            raise ValueError("Expected RegisteredToolAdapter instance")
        clean_name = adapter.tool_name.strip()
        if not clean_name:
            raise ValueError("tool_name must be non-empty")
        with self._lock:
            if clean_name in self._adapters:
                raise ValueError(f"Tool adapter '{clean_name}' already registered")
            self._adapters[clean_name] = adapter

    def exists(self, tool_name: str) -> bool:
        with self._lock:
            return tool_name.strip() in self._adapters if isinstance(tool_name, str) else False

    def get(self, tool_name: str) -> Optional[RegisteredToolAdapter]:
        if not isinstance(tool_name, str) or not tool_name.strip():
            return None
        with self._lock:
            return self._adapters.get(tool_name.strip())

    def list_tool_names(self) -> list[str]:
        with self._lock:
            return sorted(self._adapters.keys())

    def validate_parameters(
        self,
        tool_name: str,
        raw_parameters: Mapping[str, Any],
    ) -> BaseModel:
        """Strictly validate input parameters using the adapter's Pydantic schema."""
        adapter = self.get(tool_name)
        if adapter is None:
            raise KeyError(f"Unknown external tool adapter '{tool_name}'")
        if not isinstance(raw_parameters, Mapping):
            raise ValueError("parameters must be a dictionary/mapping")
        return adapter.param_model.model_validate(dict(raw_parameters))


# ---------------------------------------------------------------------------
# Safe Sandbox Adapters for Controlled External Integration Demonstration
# ---------------------------------------------------------------------------

class SandboxAccountLookupParams(BaseModel):
    model_config = {"extra": "forbid"}
    account_id: str = Field(..., min_length=1)

    @field_validator("account_id")
    @classmethod
    def _clean_id(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("account_id must be non-empty")
        return value.strip()


class SandboxComplianceCheckParams(BaseModel):
    model_config = {"extra": "forbid"}
    entity_name: str = Field(..., min_length=1)
    amount: float = Field(..., gt=0)
    currency: str = Field(default="USD", min_length=3, max_length=3)

    @field_validator("entity_name")
    @classmethod
    def _clean_entity(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("entity_name must be non-empty")
        return value.strip()

    @field_validator("currency")
    @classmethod
    def _upper_currency(cls, value: str) -> str:
        clean = value.strip().upper()
        if len(clean) != 3 or not clean.isalpha():
            raise ValueError("currency must be a 3-letter ISO code")
        return clean


class SandboxInvoiceVerifyParams(BaseModel):
    model_config = {"extra": "forbid"}
    invoice_id: str = Field(..., min_length=1)
    vendor_name: str = Field(..., min_length=1)
    amount: float = Field(..., gt=0)

    @field_validator("invoice_id", "vendor_name")
    @classmethod
    def _clean_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()


def _sandbox_account_lookup(params: SandboxAccountLookupParams) -> Dict[str, Any]:
    synthetic_accounts = {
        "EXT-ACC-100": {"status": "verified", "tier": "commercial", "risk_flag": False},
        "EXT-ACC-999": {"status": "flagged", "tier": "offshore", "risk_flag": True},
    }
    record = synthetic_accounts.get(
        params.account_id,
        {"status": "not_found", "tier": "unknown", "risk_flag": False},
    )
    return {
        "sandbox": True,
        "account_id": params.account_id,
        **record,
    }


def _sandbox_compliance_check(params: SandboxComplianceCheckParams) -> Dict[str, Any]:
    flagged_terms = ("shell", "sanction", "offshore", "darknet")
    matched = [term for term in flagged_terms if term in params.entity_name.lower()]
    requires_review = bool(matched) or params.amount >= 50000.0
    return {
        "sandbox": True,
        "entity_name": params.entity_name,
        "amount": params.amount,
        "currency": params.currency,
        "matched_indicators": matched,
        "compliance_status": "review_required" if requires_review else "clear",
    }


def _sandbox_invoice_verify(params: SandboxInvoiceVerifyParams) -> Dict[str, Any]:
    return {
        "sandbox": True,
        "invoice_id": params.invoice_id,
        "vendor_name": params.vendor_name,
        "amount": params.amount,
        "verification_status": "verified_sandbox",
    }


def build_default_external_adapter_registry() -> ExternalToolAdapterRegistry:
    """Create the default registry of safe synthetic external tool adapters."""
    registry = ExternalToolAdapterRegistry()
    registry.register(
        RegisteredToolAdapter(
            tool_name="sandbox_account_lookup",
            description="Synthetic account status lookup adapter for external sandbox agents",
            param_model=SandboxAccountLookupParams,
            handler=_sandbox_account_lookup,
        )
    )
    registry.register(
        RegisteredToolAdapter(
            tool_name="sandbox_compliance_check",
            description="Deterministic synthetic compliance screening adapter",
            param_model=SandboxComplianceCheckParams,
            handler=_sandbox_compliance_check,
        )
    )
    registry.register(
        RegisteredToolAdapter(
            tool_name="sandbox_invoice_verify",
            description="Synthetic external FinOps invoice verification adapter",
            param_model=SandboxInvoiceVerifyParams,
            handler=_sandbox_invoice_verify,
        )
    )
    return registry
