"""
Tracked changes (real Word revisions: <w:del>/<w:ins>) for contract redlines.

replace_in_paragraph() rewrites one occurrence of `old` as a tracked deletion + tracked insertion,
preserving the surrounding run formatting. Word shows it as an author-attributed revision you can accept/reject.
Validate output with the docx skill's validate.py --author before shipping (see docs/runbook.md).
"""

from __future__ import annotations

import copy
from datetime import UTC, datetime
from itertools import count
from pathlib import Path

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.text.paragraph import Paragraph

from aai.core.dlp import verify_docx_dlp
from aai.schemas.contracts import ContractReviewReport

_ids = count(9000)
_XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"


class ContractReleaseBlocked(Exception):
    pass


def _run_text(r) -> str:
    return "".join(t.text or "" for t in r.findall(qn("w:t")))


def _set_run_text(r, text: str, tag: str = "w:t") -> None:
    for old in list(r):
        if old.tag in (qn("w:t"), qn("w:delText")):
            r.remove(old)
    t = OxmlElement(tag)
    t.text = text
    t.set(_XML_SPACE, "preserve")
    r.append(t)


def _split_at(runs: list, pos: int) -> None:
    """Ensure a run boundary exists at character offset `pos` in the concatenated run text."""
    acc = 0
    for r in runs:
        n = len(_run_text(r))
        if acc < pos < acc + n:
            text = _run_text(r)
            left = pos - acc
            clone = copy.deepcopy(r)
            _set_run_text(r, text[:left])
            _set_run_text(clone, text[left:])
            r.addnext(clone)
            return
        acc += n


def replace_in_paragraph(
    paragraph: Paragraph, old: str, new: str, author: str = "AAI", date: datetime | None = None
) -> bool:
    """Tracked replace of the first occurrence of `old`. Returns False if not found."""
    p = paragraph._p
    runs = [r for r in p.findall(qn("w:r")) if _run_text(r)]
    full = "".join(_run_text(r) for r in runs)
    start = full.find(old)
    if start == -1 or not old:
        return False
    end = start + len(old)
    _split_at(runs, start)
    runs = [r for r in p.findall(qn("w:r")) if _run_text(r)]
    _split_at(runs, end)
    runs = [r for r in p.findall(qn("w:r")) if _run_text(r)]

    acc, targets = 0, []
    for r in runs:
        n = len(_run_text(r))
        if acc >= start and acc + n <= end:
            targets.append(r)
        acc += n
    if not targets:
        return False

    stamp = (date or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
    d = OxmlElement("w:del")
    d.set(qn("w:id"), str(next(_ids)))
    d.set(qn("w:author"), author)
    d.set(qn("w:date"), stamp)
    targets[0].addprevious(d)
    for r in targets:
        _set_run_text(r, _run_text(r), tag="w:delText")
        d.append(r)  # moves the run inside <w:del>

    if new:
        ins = OxmlElement("w:ins")
        ins.set(qn("w:id"), str(next(_ids)))
        ins.set(qn("w:author"), author)
        ins.set(qn("w:date"), stamp)
        nr = OxmlElement("w:r")
        rpr = targets[0].find(qn("w:rPr"))
        if rpr is not None:
            nr.append(copy.deepcopy(rpr))
        _set_run_text(nr, new)
        ins.append(nr)
        d.addnext(ins)
    return True


def _insert_tracked_paragraph(doc: Document, label: str, text: str, author: str, stamp: str) -> Paragraph:
    para = doc.add_paragraph()
    para.add_run(label)
    ins = OxmlElement("w:ins")
    ins.set(qn("w:id"), str(next(_ids)))
    ins.set(qn("w:author"), author)
    ins.set(qn("w:date"), stamp)
    nr = OxmlElement("w:r")
    _set_run_text(nr, text)
    ins.append(nr)
    para._p.append(ins)
    return para


def apply_redlines(
    docx_path: str | Path,
    report: ContractReviewReport,
    out_path: str | Path,
    author: str = "AAI",
    allow_unverified: bool = False,
    date: datetime | None = None,
) -> Path:
    """Apply tracked changes and review comments for each Deviation into a redlined .docx."""
    blockers = report.release_blockers(allow_unverified=allow_unverified)
    if blockers:
        raise ContractReleaseBlocked("Contract redline blocked:\n  - " + "\n  - ".join(blockers))

    doc = Document(str(docx_path))
    stamp_dt = date or datetime.now(UTC)
    stamp = stamp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    for dev in report.deviations:
        comment_body = f"[{dev.risk.value.upper()}] {dev.rule_ref}\n{dev.finding}"
        if dev.suggested_replace_target and dev.fallback_text:
            for para in doc.paragraphs:
                if (
                    dev.clause.text
                    and dev.clause.text in para.text
                    and dev.suggested_replace_target in para.text
                ):
                    if para.runs:
                        doc.add_comment(para.runs, text=comment_body, author=author)
                    replace_in_paragraph(
                        para,
                        dev.suggested_replace_target,
                        dev.fallback_text,
                        author=author,
                        date=stamp_dt,
                    )
                    break
        elif not dev.clause.text and dev.fallback_text:
            added = _insert_tracked_paragraph(
                doc,
                f"[Proposed {dev.clause.clause_type}]: ",
                dev.fallback_text,
                author=author,
                stamp=stamp,
            )
            if added.runs:
                doc.add_comment(added.runs, text=comment_body, author=author)

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out))
    if not allow_unverified:
        dlp_issues = verify_docx_dlp(out)
        if dlp_issues:
            out.unlink(missing_ok=True)
            raise ContractReleaseBlocked("Outbound DLP blocked:\n  - " + "\n  - ".join(dlp_issues))
    return out
