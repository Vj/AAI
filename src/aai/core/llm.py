"""
Tier-based LLM client. Code asks for a *tier* ("fast" / "reason"), never a model name.
LiteLLM proxy maps tiers to local Ollama/vLLM models (see docker/litellm/config.yaml).

`structured()` = ask for JSON, validate with Pydantic, feed validation errors back and retry.
Small local models need this loop; do not skip it.
"""
from __future__ import annotations

import json
import re
from typing import Protocol, TypeVar

import yaml
from pydantic import BaseModel, ValidationError

from aai.core.config import get_settings

T = TypeVar("T", bound=BaseModel)


class LLM(Protocol):
    def chat(self, tier: str, system: str, user: str) -> str: ...
    def structured(self, tier: str, schema: type[T], system: str, user: str, retries: int = 2) -> T: ...


def _extract_json(text: str) -> str:
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        return text[start : end + 1]
    return text


class LiteLLMClient:
    def __init__(self):
        from openai import OpenAI

        s = get_settings()
        self._client = OpenAI(base_url=s.llm_base_url, api_key=s.llm_api_key, timeout=s.llm_timeout_s)
        cfg = yaml.safe_load((s.configs_dir / "models.yaml").read_text(encoding="utf-8"))
        self._tiers = cfg["tiers"]

    def _tier(self, tier: str) -> dict:
        if tier not in self._tiers:
            raise KeyError(f"Unknown tier {tier!r}; defined: {list(self._tiers)}")
        return self._tiers[tier]

    def chat(self, tier: str, system: str, user: str) -> str:
        t = self._tier(tier)
        resp = self._client.chat.completions.create(
            model=t["model"],
            temperature=t.get("temperature", 0.0),
            max_tokens=t.get("max_tokens", 2000),
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        )
        return resp.choices[0].message.content or ""

    def structured(self, tier: str, schema: type[T], system: str, user: str, retries: int = 2) -> T:
        schema_json = json.dumps(schema.model_json_schema(), indent=1)
        sys_full = (
            f"{system}\n\nRespond with ONE JSON object only, no prose, no markdown fences, "
            f"matching this JSON Schema:\n{schema_json}"
        )
        prompt, last_err = user, ""
        for _attempt in range(retries + 1):
            raw = self.chat(tier, sys_full, prompt)
            try:
                return schema.model_validate_json(_extract_json(raw))
            except (ValidationError, ValueError) as e:
                last_err = str(e)[:1500]
                prompt = (
                    f"{user}\n\nYour previous answer was invalid:\n{last_err}\n"
                    "Return corrected JSON only."
                )
        raise ValueError(f"LLM failed schema validation after {retries + 1} attempts: {last_err}")


def get_llm() -> LLM:
    return LiteLLMClient()


class StubLLM:
    """Deterministic offline stand-in for tests / CI / eval baseline. Returns the vetted library baseline
    (found via the 'LIBRARY_ID:' line the prompt builder emits) so the whole pipeline runs with no model."""

    def chat(self, tier: str, system: str, user: str) -> str:
        return "stub"

    def structured(self, tier: str, schema: type[T], system: str, user: str, retries: int = 2) -> T:
        from aai.agents.vapt.library import FindingLibrary
        from aai.agents.vapt.summary import SummaryDraft
        from aai.schemas.vapt import EnrichedFields

        if schema is SummaryDraft:
            return SummaryDraft(  # type: ignore[return-value]
                overview="Testing identified the issues listed in this report.",
                key_risks=["See findings summary"], recommendation_themes=["Remediate by severity"])
        if schema is EnrichedFields:
            m = re.search(r"LIBRARY_ID:\s*(\S+)", user)
            lib = FindingLibrary.load().get(m.group(1)) if m else None
            if lib:
                return EnrichedFields(  # type: ignore[return-value]
                    description=lib.description, business_impact=lib.business_impact,
                    steps_to_reproduce=["Send the request shown in the evidence.", "Observe the response."],
                    remediation=lib.remediation, remediation_code=lib.remediation_code,
                    remediation_code_lang=lib.remediation_code_lang, cvss_vector=lib.default_cvss_vector,
                    finding_library_id=lib.id, confidence="high")
            return EnrichedFields(  # type: ignore[return-value]
                description="(stub) no library entry", business_impact="(stub)",
                steps_to_reproduce=["(stub)"], remediation="(stub)",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", confidence="low")
        raise NotImplementedError(f"StubLLM cannot produce {schema}")
