"""Auth dependency. DEV ONLY: static bearer tokens from AAI_DEV_TOKENS map to a client_id.
Replace with real auth (OIDC / SSO) before anyone else uses this."""
from __future__ import annotations

from fastapi import Header, HTTPException

from aai.core.config import get_settings
from aai.core.tenancy import TenantContext


def get_tenant(authorization: str = Header(default="")) -> TenantContext:
    token = authorization.removeprefix("Bearer ").strip()
    client_id = get_settings().token_map().get(token)
    if not client_id:
        raise HTTPException(status_code=401, detail="Invalid or missing token")
    return TenantContext(client_id=client_id, actor=f"token:{token[:6]}")
