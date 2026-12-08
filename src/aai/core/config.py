"""Central settings. Everything comes from environment variables / .env (prefix AAI_)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[3]  # .../AAI


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", env_prefix="AAI_", extra="ignore")

    offline: bool = True
    allow_lan_llm: bool = True
    database_url: str = "postgresql://aai_app:change_me_app@127.0.0.1:5432/aai"
    admin_database_url: str = "postgresql://aai_admin:change_me_admin@127.0.0.1:5432/aai"
    qdrant_url: str = "http://127.0.0.1:6333"
    redis_url: str = "redis://127.0.0.1:6379/0"

    llm_base_url: str = "http://127.0.0.1:4000/v1"
    llm_api_key: str = "sk-aai-local-change-me"
    llm_timeout_s: float = 300.0
    llm_json_schema_mode: bool = True
    llm_cache_enabled: bool = True
    llm_max_context_chars: int = 24000

    dev_tokens: str = Field(default="{}", description="JSON {token: client_id}. Dev only.")
    auth_mode: Literal["auto", "dev", "oidc"] = "auto"
    jwt_secret: str = ""
    jwt_public_key_path: Path | None = None
    jwt_issuer: str = ""
    jwt_audience: str = ""
    require_mfa_for_approval: bool = False
    orchestrator_backend: Literal["json", "postgres"] = "json"
    retention_days: int = 365
    audit_backend: Literal["jsonl", "postgres", "both"] = "jsonl"
    enforce_four_eyes: bool = True
    scrub_evidence_secrets: bool = True

    data_dir: Path = ROOT / "data"
    configs_dir: Path = ROOT / "configs"
    templates_dir: Path = ROOT / "templates"
    audit_jsonl: Path = ROOT / "data" / "outputs" / "audit.jsonl"
    llm_telemetry_jsonl: Path = ROOT / "data" / "outputs" / "llm_telemetry.jsonl"
    fastembed_cache_dir: Path | None = None

    @property
    def intel_dir(self) -> Path:
        return self.data_dir / "intel"

    def effective_fastembed_cache(self) -> Path:
        return self.fastembed_cache_dir or (self.data_dir / "models" / "fastembed")

    def token_map(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for tok, val in self.token_entries().items():
            cid = val.get("client_id") if isinstance(val, dict) else val
            if isinstance(cid, str) and cid:
                out[tok] = cid
        return out

    def token_entries(self) -> dict[str, str | dict]:
        try:
            data = json.loads(self.dev_tokens)
            return data if isinstance(data, dict) else {}
        except json.JSONDecodeError:
            return {}

    def effective_jwt_verifier(self) -> tuple[str, list[str]] | None:
        if self.jwt_public_key_path and Path(self.jwt_public_key_path).exists():
            return Path(self.jwt_public_key_path).read_text(encoding="utf-8"), ["RS256", "RS512", "ES256"]
        if self.jwt_secret:
            return self.jwt_secret, ["HS256", "HS384", "HS512"]
        return None


@lru_cache
def get_settings() -> Settings:
    return Settings()
