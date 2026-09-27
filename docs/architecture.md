# AAI architecture (Phase 1: VAPT)

```
scan file -> ingestion (defusedxml, dedupe) -> [per finding]
   redact -> wrap untrusted -> LLM (schema-validated) -> restore -> deterministic guards
   -> CVSS by code -> sort + IDs -> HUMAN REVIEW GATE -> exec summary (stats only) -> Report -> docxtpl -> .docx
```

Principles
1. LLM authors text only. Code computes scores, severities, counts, ordering, release gates.
2. Untrusted data (scans, uploads) is redacted, wrapped, and never given tools.
3. Tenant isolation is enforced in three places: Qdrant filter, Postgres RLS, and TenantContext.require().
4. Rules (deadlines, playbooks) live in versioned YAML, marked needs_legal_verification until a person signs off.
5. Nothing ships without reviewer approval (Report.release_blockers()).
