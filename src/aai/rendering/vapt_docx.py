"""Render a validated Report into templates/vapt_master.docx via docxtpl."""

from __future__ import annotations

import tempfile
from pathlib import Path

from docx.shared import Mm
from docxtpl import DocxTemplate, InlineImage

from aai.core.config import get_settings
from aai.core.dlp import verify_docx_dlp
from aai.rendering.charts import render_severity_chart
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


def _inject_visuals(tpl: DocxTemplate, chart_path: Path | None, brand_logo: Path | None) -> None:
    doc = tpl.docx
    if brand_logo and brand_logo.exists():
        for para in doc.paragraphs:
            if "[ COMPANY LOGO ]" in para.text:
                para.text = ""
                para.add_run().add_picture(str(brand_logo), width=Mm(50))
                break
    if chart_path and chart_path.exists():
        for para in doc.paragraphs:
            if "Findings by severity" in para.text:
                chart_para = para.insert_paragraph_before()
                chart_para.add_run().add_picture(str(chart_path), width=Mm(145))
                break


def render_docx(
    report: Report,
    out_path: str | Path,
    force: bool = False,
    template: Path | None = None,
    include_chart: bool = True,
    brand_logo: Path | None = None,
) -> Path:
    blockers = report.release_blockers()
    if blockers and not force:
        raise ReleaseBlocked("Release blocked:\n  - " + "\n  - ".join(blockers))
    tpl = DocxTemplate(str(template or (get_settings().templates_dir / "vapt_master.docx")))
    tpl.render(build_context(report, tpl))

    tmp_chart: Path | None = None
    try:
        if include_chart:
            tmp = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
            tmp_chart = Path(tmp.name)
            tmp.close()
            render_severity_chart(report, tmp_chart)
        _inject_visuals(tpl, tmp_chart, brand_logo)
        out = Path(out_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        tpl.save(str(out))
    finally:
        if tmp_chart is not None:
            tmp_chart.unlink(missing_ok=True)

    if not force:
        dlp_issues = verify_docx_dlp(out)
        if dlp_issues:
            out.unlink(missing_ok=True)
            raise ReleaseBlocked("Outbound DLP blocked:\n  - " + "\n  - ".join(dlp_issues))
    return out
