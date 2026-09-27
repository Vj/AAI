# AAI: Staarken agentic AI

Self-hosted, multi-tenant, human-gated report automation. Phase 1 = VAPT.

```bash
cp .env.example .env            # change all passwords
make install && source .venv/bin/activate
make test                       # offline; no model or docker needed
make up && make pull-models     # postgres, qdrant, redis, litellm + Ollama models
aai llm ping
aai vapt run tests/fixtures/burp_sample.xml -e tests/fixtures/engagement.json --stub
```
See docs/architecture.md and docs/runbook.md.
