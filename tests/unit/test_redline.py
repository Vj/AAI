import io

from docx import Document

from aai.rendering.redline import replace_in_paragraph


def test_tracked_change_elements():
    doc = Document()
    p = doc.add_paragraph("Payment is due within 60 days of invoice.")
    assert replace_in_paragraph(p, "60 days", "30 days", author="AAI")
    buf = io.BytesIO()
    doc.save(buf)
    xml = Document(io.BytesIO(buf.getvalue())).element.xml
    assert "<w:del " in xml and "<w:ins " in xml and "w:delText" in xml
    assert 'w:author="AAI"' in xml
