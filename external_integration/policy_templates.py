"""Server-controlled security policy templates for external adapter capabilities."""

from __future__ import annotations

from typing import Iterable, Sequence

from security.enums import PermissionScope, PolicyDecision
from security.policy import SecurityPolicy


def build_external_agent_allow_policies(
    *,
    organization_id: str,
    agent_id: str,
    allowed_tools: Sequence[str],
) -> tuple[SecurityPolicy, ...]:
    """Create allow policies for server-approved adapter names only."""
    clean_org = organization_id.strip()
    clean_agent = agent_id.strip()
    policies: list[SecurityPolicy] = []
    seen: set[str] = set()
    for tool_name in allowed_tools:
        clean_tool = str(tool_name).strip()
        if not clean_tool or clean_tool in seen:
            continue
        seen.add(clean_tool)
        policies.append(
            SecurityPolicy(
                policy_id=f"ext-{clean_org}-{clean_agent}-{clean_tool}",
                name=f"Allow external agent {clean_agent} for {clean_tool}",
                description=(
                    "Server-provisioned external adapter policy; "
                    "external callers cannot create or override this rule."
                ),
                priority=100,
                enabled=True,
                target_agents=(clean_agent,),
                target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
                target_resources=(clean_tool,),
                conditions=(),
                decision=PolicyDecision.ALLOW,
            )
        )
    return tuple(policies)
