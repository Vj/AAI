"""Central settings. Everything comes from environment variables / .env (prefix AAI_)."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[3]  # .../AAI


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT / ".env", env_prefix="AAI_", extra="ignore")

    database_url: str = "postgresql://aai_app:change_me_app@127.0.0.1:5432/aai"
    admin_database_url: str = "postgresql://aai_admin:change_me_admin@127.0.0.1:5432/aai"
    qdrant_url: str = "http://127.0.0.1:6333"
    redis_url: str = "redis://127.0.0.1:6379/0"

    llm_base_url: str = "http://127.0.0.1:4000/v1"
    llm_api_key: str = "sk-aai-local-change-me"
    llm_timeout_s: float = 300.0

    dev_tokens: str = Field(default="{}", description="JSON {token: client_id}. Dev only.")

    data_dir: Path = ROOT / "data"
    configs_dir: Path = ROOT / "configs"
    templates_dir: Path = ROOT / "templates"
    audit_jsonl: Path = ROOT / "data" / "outputs" / "audit.jsonl"

    def token_map(self) -> dict[str, str]:
        try:
            return json.loads(self.dev_tokens)
        except json.JSONDecodeError:
            return {}


@lru_cache
def get_settings() -> Settings:
    return Settings()
