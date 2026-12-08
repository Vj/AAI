"""Tenant context. Every data operation takes one; an empty client_id is a hard error."""

from __future__ import annotations

from dataclasses import dataclass


class TenantError(PermissionError):
    pass


@dataclass(frozen=True)
class TenantContext:
    client_id: str
    actor: str = "system"
    role: str = "consultant"  # consultant | reviewer | admin
    mfa_verified: bool = False
    auth_method: str = "dev"

    def require(self) -> TenantContext:
        if not self.client_id or not self.client_id.strip():
            raise TenantError("client_id is required for every data operation")
        return self


def qdrant_tenant_filter(ctx: TenantContext, domain: str, include_org_shared: bool = False):
    """The ONLY way to build a Qdrant filter. Refuses to build one without client_id + domain."""
    from qdrant_client.http import models

    ctx.require()
    if not domain:
        raise TenantError("domain is required")
    if include_org_shared:
        return models.Filter(
            must=[models.FieldCondition(key="domain", match=models.MatchValue(value=domain))],
            should=[
                models.FieldCondition(key="client_id", match=models.MatchValue(value=ctx.client_id)),
                models.FieldCondition(key="client_id", match=models.MatchValue(value="org_shared")),
            ],
        )
    return models.Filter(
        must=[
            models.FieldCondition(key="client_id", match=models.MatchValue(value=ctx.client_id)),
            models.FieldCondition(key="domain", match=models.MatchValue(value=domain)),
        ]
    )
