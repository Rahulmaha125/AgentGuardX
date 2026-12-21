"""HTTP service client connecting the Streamlit Dashboard to the FastAPI backend."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional

import httpx


@dataclass(frozen=True)
class ApiResult:
    """Normalized backend API response wrapper without leaking tracebacks or secrets."""

    ok: bool
    status_code: Optional[int]
    data: Any = None
    error: Optional[str] = None


class AgentGuardApiClient:
    """Stateless FastAPI client with strict timeouts and safe error handling."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        timeout: float = 5.0,
        transport: Optional[httpx.BaseTransport] = None,
        demo_key: Optional[str] = None,
    ) -> None:
        clean_url = (base_url or "http://127.0.0.1:8000").strip().rstrip("/")
        self.base_url = clean_url
        self.timeout = float(timeout)
        self._transport = transport
        self.demo_key = demo_key.strip() if isinstance(demo_key, str) else None

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        json_body: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
    ) -> ApiResult:
        clean_params = (
            {k: v for k, v in params.items() if v is not None and v != ""}
            if params
            else None
        )
        req_headers = {k: v for k, v in (headers or {}).items() if v}

        try:
            client_kwargs: Dict[str, Any] = {
                "base_url": self.base_url,
                "timeout": self.timeout,
            }
            if self._transport is not None:
                client_kwargs["transport"] = self._transport

            with httpx.Client(**client_kwargs) as client:
                resp = client.request(
                    method=method,
                    url=path,
                    params=clean_params,
                    json=dict(json_body) if json_body is not None else None,
                    headers=req_headers or None,
                )
        except httpx.TimeoutException:
            return ApiResult(
                ok=False,
                status_code=None,
                error="Backend request timed out.",
            )
        except httpx.RequestError:
            return ApiResult(
                ok=False,
                status_code=None,
                error="Unable to connect to AgentGuard FastAPI backend.",
            )

        try:
            payload = resp.json()
        except ValueError:
            payload = None

        if 200 <= resp.status_code < 300:
            return ApiResult(ok=True, status_code=resp.status_code, data=payload)

        detail = "Backend returned an error."
        if isinstance(payload, Mapping):
            raw_detail = payload.get("detail")
            if isinstance(raw_detail, str) and raw_detail.strip():
                detail = raw_detail.strip()
        return ApiResult(
            ok=False,
            status_code=resp.status_code,
            data=payload,
            error=detail,
        )

    def health(self) -> ApiResult:
        return self._request("GET", "/health")

    def get_ecosystem_overview(
        self,
        *,
        ecosystem: str = "internal",
        organization_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        include_registered: bool = False,
        admin_key: Optional[str] = None,
        external_token: Optional[str] = None,
    ) -> ApiResult:
        headers: Dict[str, str] = {}
        if admin_key:
            headers["X-AgentGuard-Admin-Key"] = admin_key
        if external_token:
            headers["X-External-Token"] = external_token
        return self._request(
            "GET",
            "/api/v1/ecosystem/overview",
            params={
                "ecosystem": ecosystem,
                "organization_id": organization_id,
                "agent_id": agent_id,
                "include_registered": include_registered,
            },
            headers=headers or None,
        )

    def list_adapters(self) -> ApiResult:
        return self._request("GET", "/api/v1/external/adapters")

    def list_organizations(self, *, admin_key: Optional[str] = None) -> ApiResult:
        headers = {"X-AgentGuard-Admin-Key": admin_key} if admin_key else None
        return self._request("GET", "/api/v1/external/organizations", headers=headers)

    def list_agents(
        self,
        *,
        organization_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        admin_key: Optional[str] = None,
        external_token: Optional[str] = None,
    ) -> ApiResult:
        headers: Dict[str, str] = {}
        if admin_key:
            headers["X-AgentGuard-Admin-Key"] = admin_key
        if external_token:
            headers["X-External-Token"] = external_token
        return self._request(
            "GET",
            "/api/v1/external/agents",
            params={"organization_id": organization_id, "agent_id": agent_id},
            headers=headers or None,
        )

    def register_organization(
        self,
        *,
        organization_id: str,
        name: str,
        admin_key: Optional[str] = None,
    ) -> ApiResult:
        headers = {"X-AgentGuard-Admin-Key": admin_key} if admin_key else None
        return self._request(
            "POST",
            "/api/v1/external/organizations",
            json_body={"organization_id": organization_id, "name": name},
            headers=headers,
        )

    def register_agent(
        self,
        *,
        organization_id: str,
        agent_id: str,
        name: str,
        role: str,
        allowed_tools: list[str],
        credential: str,
        admin_key: Optional[str] = None,
    ) -> ApiResult:
        headers = {"X-AgentGuard-Admin-Key": admin_key} if admin_key else None
        return self._request(
            "POST",
            "/api/v1/external/agents/register",
            json_body={
                "organization_id": organization_id,
                "agent_id": agent_id,
                "name": name,
                "role": role,
                "allowed_tools": allowed_tools,
                "credential": credential,
            },
            headers=headers,
        )

    def connect_agent(
        self,
        *,
        organization_id: str,
        agent_id: str,
        external_token: str,
    ) -> ApiResult:
        headers = {"X-External-Token": external_token} if external_token else None
        return self._request(
            "POST",
            "/api/v1/external/agents/connect",
            json_body={"organization_id": organization_id, "agent_id": agent_id},
            headers=headers,
        )

    def revoke_agent(
        self,
        *,
        organization_id: str,
        agent_id: str,
        admin_key: Optional[str] = None,
    ) -> ApiResult:
        headers = {"X-AgentGuard-Admin-Key": admin_key} if admin_key else None
        return self._request(
            "POST",
            "/api/v1/external/agents/revoke",
            json_body={"organization_id": organization_id, "agent_id": agent_id},
            headers=headers,
        )

    def rotate_agent_credential(
        self,
        *,
        organization_id: str,
        agent_id: str,
        credential: str,
        admin_key: Optional[str] = None,
    ) -> ApiResult:
        headers = {"X-AgentGuard-Admin-Key": admin_key} if admin_key else None
        return self._request(
            "POST",
            "/api/v1/external/agents/rotate-credential",
            json_body={
                "organization_id": organization_id,
                "agent_id": agent_id,
                "credential": credential,
            },
            headers=headers,
        )

    def execute_external_tool(
        self,
        *,
        organization_id: str,
        agent_id: str,
        tool_name: str,
        parameters: Mapping[str, Any],
        external_token: str,
        context: Optional[Mapping[str, Any]] = None,
        delegated_from_agent_id: Optional[str] = None,
    ) -> ApiResult:
        headers = {"X-External-Token": external_token} if external_token else None
        body: Dict[str, Any] = {
            "organization_id": organization_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "parameters": dict(parameters),
            "context": dict(context or {}),
        }
        if delegated_from_agent_id:
            body["delegated_from_agent_id"] = delegated_from_agent_id
        return self._request(
            "POST",
            "/api/v1/external/execute",
            json_body=body,
            headers=headers,
        )

    def run_internal_workflow(
        self,
        *,
        user_request: str,
        transaction_data: Mapping[str, Any],
    ) -> ApiResult:
        headers = (
            {"X-AgentGuard-Demo-Key": self.demo_key}
            if self.demo_key
            else None
        )
        return self._request(
            "POST",
            "/api/v1/workflows/run",
            json_body={
                "user_request": user_request,
                "transaction_data": dict(transaction_data),
            },
            headers=headers,
        )

    def list_audit_events(
        self,
        *,
        request_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        ecosystem: Optional[str] = None,
        decision: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
        descending: bool = True,
        admin_key: Optional[str] = None,
    ) -> ApiResult:
        headers: Dict[str, str] = {}
        if admin_key:
            headers["X-AgentGuard-Admin-Key"] = admin_key
        # For internal ecosystem, also send demo key if available
        if ecosystem == "internal" and self.demo_key:
            headers["X-AgentGuard-Demo-Key"] = self.demo_key
        return self._request(
            "GET",
            "/api/v1/audit/events",
            params={
                "request_id": request_id,
                "agent_id": agent_id,
                "organization_id": organization_id,
                "ecosystem": ecosystem,
                "decision": decision,
                "limit": limit,
                "offset": offset,
                "descending": descending,
            },
            headers=headers or None,
        )
