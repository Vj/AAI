"""Auth & RBAC dependency: OIDC/JWT validation (production) with optional dev-token fallback."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated

import jwt
from fastapi import Depends, Header, HTTPException

from aai.core.config import get_settings
from aai.core.tenancy import TenantContext

_MFA_AMR_VALUES = {"mfa", "otp", "totp", "hwk", "webauthn", "fido2", "swk"}


def _decode_jwt_token(token: str) -> TenantContext:
    s = get_settings()
    verifier = s.effective_jwt_verifier()
    if not verifier:
        raise HTTPException(
            status_code=401,
            detail="OIDC/JWT authentication configured without jwt_secret or jwt_public_key_path",
        )
    key, algs = verifier
    kwargs: dict = {"algorithms": algs, "options": {"verify_signature": True, "verify_exp": True}}
    if s.jwt_issuer:
        kwargs["issuer"] = s.jwt_issuer
    if s.jwt_audience:
        kwargs["audience"] = s.jwt_audience
    try:
        claims = jwt.decode(token, key, **kwargs)
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid OIDC/JWT token: {type(exc).__name__}") from exc

    client_id = str(claims.get("client_id") or claims.get("tenant_id") or claims.get("org_id") or "").strip()
    if not client_id:
        raise HTTPException(status_code=401, detail="JWT token missing client_id/tenant_id claim")

    role_claim = claims.get("role")
    if not role_claim and isinstance(claims.get("roles"), list):
        for candidate in ("admin", "reviewer", "consultant"):
            if candidate in {str(r).lower() for r in claims["roles"]}:
                role_claim = candidate
                break
    role = str(role_claim or "consultant").strip().lower()
    actor = str(
        claims.get("preferred_username") or claims.get("email") or claims.get("sub") or "oidc-user"
    ).strip()

    amr = {str(x).lower() for x in (claims.get("amr") or [])}
    mfa_ok = bool(claims.get("mfa") is True or (amr & _MFA_AMR_VALUES))
    return TenantContext(
        client_id=client_id,
        actor=actor,
        role=role,
        mfa_verified=mfa_ok,
        auth_method="oidc",
    )


def get_tenant(authorization: str = Header(default="")) -> TenantContext:
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise HTTPException(status_code=401, detail="Invalid or missing token")

    s = get_settings()
    verifier = s.effective_jwt_verifier()

    if s.auth_mode == "oidc":
        return _decode_jwt_token(token)

    if s.auth_mode == "auto" and verifier and token.count(".") == 2:
        return _decode_jwt_token(token)

    if s.auth_mode in {"auto", "dev"}:
        entry = s.token_entries().get(token)
        if isinstance(entry, dict):
            client_id = str(entry.get("client_id", "")).strip()
            role = str(entry.get("role", "consultant")).strip().lower()
            actor = str(entry.get("actor") or f"token:{token[:6]}")
            mfa = bool(entry.get("mfa_verified", False))
        else:
            client_id = str(entry).strip() if entry else ""
            role = "consultant"
            actor = f"token:{token[:6]}"
            mfa = False
        if client_id:
            return TenantContext(
                client_id=client_id,
                actor=actor,
                role=role,
                mfa_verified=mfa,
                auth_method="dev",
            )

    raise HTTPException(status_code=401, detail="Invalid or missing token")


def require_roles(*allowed: str, require_mfa: bool = False) -> Callable[[TenantContext], TenantContext]:
    allowed_set = {r.lower() for r in allowed}

    def _check(ctx: Annotated[TenantContext, Depends(get_tenant)]) -> TenantContext:
        if ctx.role.lower() not in allowed_set:
            raise HTTPException(
                status_code=403,
                detail=f"Role {ctx.role!r} is not permitted; required: {sorted(allowed_set)}",
            )
        s = get_settings()
        if (
            require_mfa or (s.require_mfa_for_approval and ctx.auth_method == "oidc")
        ) and not ctx.mfa_verified:
            raise HTTPException(
                status_code=403,
                detail="MFA verification claim is required for this privileged operation",
            )
        return ctx

    return _check
