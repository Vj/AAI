"""Render a validated Report into templates/vapt_master.docx via docxtpl."""
from __future__ import annotations

from pathlib import Path

from docx.shared import Mm
from docxtpl import DocxTemplate, InlineImage

from aai.core.config import get_settings
from aai.schemas.vapt import Report


class ReleaseBlocked(Exception):
    pass


def _blank_none(o):
    """Word templates should show empty cells, not the string 'None'."""
    if o is None:
        return ""
    if isinstance(o, dict):
        return {k: _blank_none(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_blank_none(v) for v in o]
    return o


def build_context(report: Report, tpl: DocxTemplate) -> dict:
    ctx = report.model_dump(mode="python")  # includes computed fields; enums remain Enum objects
    for f_model, f_ctx in zip(report.findings, ctx["findings"], strict=True):
        rendered = []
        for ev in f_model.evidence:
            item = ev.model_dump()
            img = None
            if ev.screenshot_path and Path(ev.screenshot_path).exists():
                img = InlineImage(tpl, ev.screenshot_path, width=Mm(150))
            item["image"] = img
            rendered.append(item)
        f_ctx["evidence_render"] = rendered
    return _blank_none(ctx)


def render_docx(report: Report, out_path: str | Path, force: bool = False,
                template: Path | None = None) -> Path:
    blockers = report.release_blockers()
    if blockers and not force:
        raise ReleaseBlocked("Release blocked:\n  - " + "\n  - ".join(blockers))
    tpl = DocxTemplate(str(template or (get_settings().templates_dir / "vapt_master.docx")))
    tpl.render(build_context(report, tpl))
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tpl.save(str(out))
    return out
