"""Contract extraction, clause classification, and deterministic playbook evaluation (Phase 2)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from docx import Document

from aai.agents.contracts.pdf_extract import extract_text_from_pdf
from aai.agents.contracts.rules import BreachRuleSet, ContractPlaybook
from aai.core.documents import compare_documents
from aai.core.llm import LLM
from aai.core.redaction import Redactor
from aai.schemas.contracts import Clause, ClauseRisk, ContractReviewReport, Deviation

_PATTERNS: dict[str, tuple[str, ...]] = {
    "payment_terms": ("payment", "invoice", "net ", "fee", "payable"),
    "breach_notification": ("breach", "security incident", "cyber incident", "notify", "notification"),
    "limitation_of_liability": (
        "limitation of liability",
        "aggregate liability",
        "capped at",
        "liability cap",
    ),
}

_NUMBER_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s*(hours?|hrs?|days?|calendar days?|business days?)\b", re.I)


def extract_clauses_from_text(
    text: str, playbook_keys: Iterable[str] | None = None, llm: LLM | None = None
) -> list[Clause]:
    keys = list(playbook_keys or _PATTERNS.keys())
    clauses: list[Clause] = []
    section = "General"
    for idx, raw_para in enumerate(text.splitlines(), start=1):
        para = raw_para.strip()
        if not para:
            continue
        if len(para) < 90 and not para.endswith(".") and para[0].isupper():
            section = para
        ctype = classify_clause_type(para, keys, llm=llm)
        if ctype:
            clauses.append(Clause(clause_type=ctype, section=section, text=para, page=1 + (idx // 35)))
    return clauses


def extract_clauses_from_docx(
    path: str | Path, playbook_keys: Iterable[str] | None = None, llm: LLM | None = None
) -> list[Clause]:
    keys = list(playbook_keys or _PATTERNS.keys())
    doc = Document(str(path))
    clauses: list[Clause] = []
    section = "Document Body"
    for idx, para in enumerate(doc.paragraphs, start=1):
        txt = para.text.strip()
        if not txt:
            continue
        style_name = (para.style.name or "").lower() if para.style else ""
        if "heading" in style_name:
            section = txt
            continue
        ctype = classify_clause_type(txt, keys, llm=llm)
        if ctype:
            clauses.append(Clause(clause_type=ctype, section=section, text=txt, page=1 + (idx // 35)))
    return clauses


def classify_clause_type(text: str, playbook_keys: Iterable[str], llm: LLM | None = None) -> str | None:
    low = text.lower()
    for key in playbook_keys:
        kws = _PATTERNS.get(key, (key.replace("_", " "),))
        if any(kw in low for kw in kws):
            return key
    if llm is not None:
        red = Redactor()
        opts = ", ".join(playbook_keys)
        ans = (
            llm.chat(
                "fast",
                f"Classify the contract paragraph into ONE of [{opts}] or 'none'. Reply with only that key.",
                red.redact(text[:1500]),
            )
            .strip()
            .lower()
        )
        if ans in set(playbook_keys):
            return ans
    return None


def _to_target_unit(val: float, raw_unit: str, target_field: str | None) -> float:
    u = raw_unit.lower()
    if target_field == "hours":
        return val * 24.0 if "day" in u else val
    if target_field == "days":
        return val / 24.0 if ("hour" in u or "hr" in u) else val
    return val


def evaluate_contract(
    clauses: list[Clause],
    document_name: str,
    playbook: ContractPlaybook | None = None,
    breach_rules: BreachRuleSet | None = None,
) -> ContractReviewReport:
    pb = playbook or ContractPlaybook.load()
    br = breach_rules or BreachRuleSet.load()
    deviations: list[Deviation] = []
    legal_blockers: list[str] = []
    seen_types = {c.clause_type for c in clauses}

    for key, rule in pb.clauses.items():
        if rule.check.type == "required_present" and key not in seen_types:
            deviations.append(
                Deviation(
                    clause=Clause(clause_type=key, section="Missing Clause", text=""),
                    risk=rule.severity_if_breached,
                    rule_ref=f"{key} (playbook v{pb.version})",
                    finding=f"Required clause '{key}' is absent from the contract.",
                    fallback_text=rule.fallback,
                    evidence="No evidence found",
                )
            )

    for clause in clauses:
        rule = pb.clauses.get(clause.clause_type)
        if rule is None:
            continue
        check = rule.check

        if check.type in ("max_number", "max_number_from_rule"):
            limit = float(check.limit) if check.limit is not None else None
            ref = f"{clause.clause_type} (playbook v{pb.version})"
            needs_legal = False

            if check.type == "max_number_from_rule" and check.rule_id:
                brule = br.get(check.rule_id)
                if brule is None:
                    legal_blockers.append(
                        f"Referenced rule '{check.rule_id}' missing in breach_notification.yaml"
                    )
                    continue
                ref = f"{clause.clause_type} -> {brule.id} (rule v{br.version}, playbook v{pb.version})"
                if brule.status == "needs_legal_verification":
                    needs_legal = True
                    msg = f"{brule.id} ({brule.source}) has status 'needs_legal_verification'"
                    if msg not in legal_blockers:
                        legal_blockers.append(msg)
                if brule.deadline_hours is None:
                    msg = f"{brule.id} has no verified deadline_hours configured"
                    if msg not in legal_blockers:
                        legal_blockers.append(msg)
                    continue
                limit = float(brule.deadline_hours)

            if limit is None:
                continue

            for m in _NUMBER_RE.finditer(clause.text):
                raw_num, raw_unit = float(m.group(1)), m.group(2)
                converted = _to_target_unit(raw_num, raw_unit, check.field)
                if converted > limit:
                    unit_label = check.field or raw_unit
                    limit_str = f"{int(limit) if limit.is_integer() else limit} {unit_label}"
                    deviations.append(
                        Deviation(
                            clause=clause,
                            risk=rule.severity_if_breached,
                            rule_ref=ref,
                            finding=(
                                f"Specified window '{m.group(0)}' ({converted:g} {unit_label}) exceeds "
                                f"maximum allowed {limit_str}."
                            ),
                            fallback_text=limit_str
                            if len(m.group(0)) < len(rule.fallback)
                            else rule.fallback,
                            suggested_replace_target=m.group(0),
                            needs_legal_verification=needs_legal,
                            evidence=clause.text,
                        )
                    )
                    break

    counts = {r.value: 0 for r in ClauseRisk}
    for d in deviations:
        counts[d.risk.value] += 1
    summary = (
        f"Reviewed {len(clauses)} classified clauses against playbook v{pb.version}; "
        f"found {len(deviations)} deviation(s) "
        f"(critical={counts['critical']}, high={counts['high']}, medium={counts['medium']})."
    )
    return ContractReviewReport(
        document_name=document_name,
        playbook_version=pb.version,
        clauses_reviewed=len(clauses),
        deviations=deviations,
        legal_blockers=legal_blockers,
        summary=summary,
    )


def review_contract_file(path: str | Path, llm: LLM | None = None) -> ContractReviewReport:
    p = Path(path)
    pb = ContractPlaybook.load()
    suffix = p.suffix.lower()
    if suffix == ".docx":
        clauses = extract_clauses_from_docx(p, playbook_keys=pb.clauses.keys(), llm=llm)
    elif suffix == ".pdf":
        clauses = extract_clauses_from_text(
            extract_text_from_pdf(p), playbook_keys=pb.clauses.keys(), llm=llm
        )
    else:
        clauses = extract_clauses_from_text(
            p.read_text(encoding="utf-8"), playbook_keys=pb.clauses.keys(), llm=llm
        )
    return evaluate_contract(clauses, document_name=p.name, playbook=pb)


def compare_contract_versions(path_v1: str | Path, path_v2: str | Path) -> dict:
    """Compare two contract versions on both text diffs and playbook deviation deltas."""
    r1 = review_contract_file(path_v1)
    r2 = review_contract_file(path_v2)
    diff = compare_documents(path_v1, path_v2)

    sigs1 = {(d.clause.clause_type, d.finding) for d in r1.deviations}
    sigs2 = {(d.clause.clause_type, d.finding) for d in r2.deviations}
    return {
        "document_diff": diff.model_dump(mode="json"),
        "v1_deviations": len(r1.deviations),
        "v2_deviations": len(r2.deviations),
        "resolved_deviations": sorted(f"{t}: {f}" for t, f in (sigs1 - sigs2)),
        "new_deviations": sorted(f"{t}: {f}" for t, f in (sigs2 - sigs1)),
        "v2_report": r2.model_dump(mode="json"),
    }
