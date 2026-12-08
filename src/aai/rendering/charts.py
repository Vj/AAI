"""Offline chart generation (Pillow) and headless LibreOffice DOCX->PDF conversion."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from aai.schemas.vapt import SEVERITY_COLOR, Report, Severity


def _hex_rgb(hex_str: str) -> tuple[int, int, int]:
    h = hex_str.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def render_severity_chart(report: Report, out_path: str | Path) -> Path:
    """Render a clean offline horizontal severity bar chart PNG using Pillow."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    width, height = 960, 380
    img = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default()

    draw.text(
        (28, 18), f"Findings by Severity (Total: {report.counts['Total']})", fill=(31, 58, 95), font=font
    )
    max_count = max([report.counts[s.value] for s in Severity] + [1])
    bar_left, bar_max_w = 180, 660
    y = 64
    row_h, bar_h = 56, 32

    for sev in Severity:
        cnt = report.counts[sev.value]
        color = _hex_rgb(SEVERITY_COLOR[sev])
        draw.text((28, y + 8), sev.value, fill=(35, 45, 60), font=font)
        # Track background
        draw.rectangle([bar_left, y, bar_left + bar_max_w, y + bar_h], fill=(242, 244, 247))
        fill_w = int((cnt / max_count) * bar_max_w) if cnt > 0 else 0
        if fill_w > 0:
            draw.rectangle([bar_left, y, bar_left + max(fill_w, 8), y + bar_h], fill=color)
        draw.text((bar_left + bar_max_w + 18, y + 8), str(cnt), fill=(35, 45, 60), font=font)
        y += row_h

    img.save(str(out), format="PNG")
    return out


def find_libreoffice() -> str | None:
    for cmd in ("soffice", "libreoffice"):
        found = shutil.which(cmd)
        if found:
            return found
    candidates = [
        Path(r"C:\Program Files\LibreOffice\program\soffice.exe"),
        Path(r"C:\Program Files (x86)\LibreOffice\program\soffice.exe"),
        Path("/Applications/LibreOffice.app/Contents/MacOS/soffice"),
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    return None


def convert_docx_to_pdf(docx_path: str | Path, out_dir: str | Path | None = None) -> Path:
    """Convert a rendered .docx to PDF offline using headless LibreOffice."""
    soffice = find_libreoffice()
    if not soffice:
        raise RuntimeError(
            "LibreOffice (soffice) was not found. Install LibreOffice offline on Windows/macOS to export PDF."
        )
    src = Path(docx_path).resolve()
    target_dir = Path(out_dir).resolve() if out_dir else src.parent
    target_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [soffice, "--headless", "--convert-to", "pdf", "--outdir", str(target_dir), str(src)],
        check=True,
        capture_output=True,
        text=True,
    )
    pdf = target_dir / f"{src.stem}.pdf"
    if not pdf.exists():
        raise RuntimeError(f"LibreOffice did not produce expected PDF at {pdf}")
    return pdf
