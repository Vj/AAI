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

from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.text.paragraph import Paragraph

_ids = count(9000)
_XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"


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


def replace_in_paragraph(paragraph: Paragraph, old: str, new: str, author: str = "AAI",
                         date: datetime | None = None) -> bool:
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
        d.append(r)                      # moves the run inside <w:del>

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
