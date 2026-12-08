"""Auth & RBAC dependency. DEV ONLY: bearer tokens from AAI_DEV_TOKENS map to client_id + role.
Replace with internal OIDC / SSO before shared production use."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, Header, HTTPException

from aai.core.config import get_settings
from aai.core.tenancy import TenantContext


def get_tenant(authorization: str = Header(default="")) -> TenantContext:
    token = authorization.removeprefix("Bearer ").strip()
    entry = get_settings().token_entries().get(token)
    if isinstance(entry, dict):
        client_id = str(entry.get("client_id", "")).strip()
        role = str(entry.get("role", "consultant")).strip().lower()
        actor = str(entry.get("actor") or f"token:{token[:6]}")
    else:
        client_id = str(entry).strip() if entry else ""
        role = "consultant"
        actor = f"token:{token[:6]}"
    if not client_id:
        raise HTTPException(status_code=401, detail="Invalid or missing token")
    return TenantContext(client_id=client_id, actor=actor, role=role)


def require_roles(*allowed: str) -> Callable[[TenantContext], TenantContext]:
    allowed_set = {r.lower() for r in allowed}

    def _check(ctx: Annotated[TenantContext, Depends(get_tenant)]) -> TenantContext:
        if ctx.role.lower() not in allowed_set:
            raise HTTPException(
                status_code=403,
                detail=f"Role {ctx.role!r} is not permitted; required: {sorted(allowed_set)}",
            )
        return ctx

    return _check
