"""Excel checklist renderer (compliance, Phase 3). Uses openpyxl if installed, with pure-stdlib OOXML fallback."""

from __future__ import annotations

import html
import zipfile
from pathlib import Path

from aai.schemas.compliance import ComplianceAssessment


def _col_letter(idx: int) -> str:
    res = ""
    while idx > 0:
        idx, rem = divmod(idx - 1, 26)
        res = chr(65 + rem) + res
    return res


def _build_sheets(assessment: ComplianceAssessment) -> list[tuple[str, list[list[str | float | int]]]]:
    summary_rows: list[list[str | float | int]] = [
        ["Staarken AAI - Compliance Crosswalk Report", ""],
        ["Client ID", assessment.client_id],
        ["Catalog Version", assessment.catalog_version],
        ["Summary", assessment.summary],
        [],
        ["Framework", "Covered Controls", "Total Controls", "Coverage %"],
    ]
    for fw in assessment.frameworks:
        summary_rows.append([fw.framework, fw.covered_controls, fw.total_controls, fw.coverage_pct])

    control_rows: list[list[str | float | int]] = [
        [
            "Control ID",
            "Title",
            "Category",
            "Status",
            "Evidence Count",
            "Verified Count",
            "ISO 27001:2022",
            "SOC 2",
            "DPDP",
            "CERT-In",
            "Related Findings",
            "Gap Reason",
        ]
    ]
    for ca in assessment.controls:
        m = ca.control.mappings
        control_rows.append(
            [
                ca.control.id,
                ca.control.title,
                ca.control.category,
                ca.status.value,
                ca.evidence_count,
                ca.verified_evidence_count,
                ", ".join(m.get("iso27001_2022", [])),
                ", ".join(m.get("soc2", [])),
                ", ".join(m.get("dpdp", [])),
                ", ".join(m.get("cert_in", [])),
                "; ".join(ca.related_findings),
                ca.gap_reason or "",
            ]
        )

    ev_rows: list[list[str | float | int]] = [["Control ID", "Description", "Artifact Path", "Verified"]]
    for ev in assessment.evidence_items:
        ev_rows.append(
            [ev.control_id, ev.description, ev.artifact_path or "", "Yes" if ev.verified else "No"]
        )

    return [("Summary", summary_rows), ("Controls Crosswalk", control_rows), ("Evidence", ev_rows)]


def _render_with_openpyxl(sheets: list[tuple[str, list[list]]], out: Path) -> Path:
    import openpyxl
    from openpyxl.styles import Font, PatternFill

    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    hdr_fill = PatternFill(start_color="1F3A5F", end_color="1F3A5F", fill_type="solid")
    hdr_font = Font(color="FFFFFF", bold=True)

    for title, rows in sheets:
        ws = wb.create_sheet(title=title[:31])
        for r_idx, row in enumerate(rows, start=1):
            for c_idx, val in enumerate(row, start=1):
                cell = ws.cell(row=r_idx, column=c_idx, value=val)
                if r_idx == 1 and title != "Summary":
                    cell.fill = hdr_fill
                    cell.font = hdr_font
        for col in ws.columns:
            width = max((len(str(c.value or "")) for c in col), default=10)
            ws.column_dimensions[col[0].column_letter].width = min(width + 4, 52)
    wb.save(str(out))
    return out


def _sheet_xml(rows: list[list[str | float | int]]) -> str:
    row_xml: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cells: list[str] = []
        for c_idx, val in enumerate(row, start=1):
            ref = f"{_col_letter(c_idx)}{r_idx}"
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                cells.append(f'<c r="{ref}"><v>{val}</v></c>')
            else:
                esc = html.escape(str(val), quote=False)
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{esc}</t></is></c>')
        row_xml.append(f'<row r="{r_idx}">{"".join(cells)}</row>')
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData>{''.join(row_xml)}</sheetData>"
        "</worksheet>"
    )


def _render_stdlib_xlsx(sheets: list[tuple[str, list[list]]], out: Path) -> Path:
    sheet_entries = []
    rel_entries = []
    ct_overrides = []
    for i, (name, _) in enumerate(sheets, start=1):
        safe_name = html.escape(name[:31])
        sheet_entries.append(f'<sheet name="{safe_name}" sheetId="{i}" r:id="rId{i}"/>')
        rel_entries.append(
            f'<Relationship Id="rId{i}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{i}.xml"/>'
        )
        ct_overrides.append(
            f'<Override PartName="/xl/worksheets/sheet{i}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
    rel_entries.append(
        f'<Relationship Id="rId{len(sheets) + 1}" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>'
    )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        f"{''.join(ct_overrides)}"
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<sheets>{''.join(sheet_entries)}</sheets>"
        "</workbook>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f"{''.join(rel_entries)}"
        "</Relationships>"
    )
    styles = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts>'
        '<fills count="1"><fill><patternFill patternType="none"/></fill></fills>'
        '<borders count="1"><border/></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs>'
        "</styleSheet>"
    )

    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/styles.xml", styles)
        for i, (_, rows) in enumerate(sheets, start=1):
            zf.writestr(f"xl/worksheets/sheet{i}.xml", _sheet_xml(rows))
    return out


def render_compliance_xlsx(assessment: ComplianceAssessment, out_path: str | Path) -> Path:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    sheets = _build_sheets(assessment)
    try:
        return _render_with_openpyxl(sheets, out)
    except ImportError:
        return _render_stdlib_xlsx(sheets, out)
