// Builds vapt_master.docx: a docxtpl template. Every {{ }} / {% %} tag sits in ONE TextRun
// so Word never splits it across runs. Run: node build_template.js
const fs = require("fs");
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, Header, Footer,
  AlignmentType, HeadingLevel, BorderStyle, WidthType, ShadingType, PageNumber,
  TableOfContents, PageBreak, LevelFormat,
} = require("docx");

const FONT = "Arial";
const NAVY = "1F3A5F";
const GREY = "F2F4F7";
const W = 9026; // A4 content width (DXA) with 1" margins

// ---------- helpers
const p = (text, o = {}) =>
  new Paragraph({
    spacing: { after: 120, ...(o.spacing || {}) },
    alignment: o.align,
    heading: o.heading,
    keepNext: o.keepNext,
    shading: o.shade ? { type: ShadingType.CLEAR, fill: o.shade } : undefined,
    children: [new TextRun({ text, font: FONT, size: o.size || 21, bold: o.bold, color: o.color, italics: o.italics })],
  });
const tag = (t) => p(t, { spacing: { after: 0 }, size: 2 }); // control-tag paragraph (vanishes on render)
const h1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun({ text: t, font: FONT })] });
const h2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, keepNext: true, children: [new TextRun({ text: t, font: FONT })] });
const h3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, keepNext: true, children: [new TextRun({ text: t, font: FONT })] });
const code = (t) =>
  new Paragraph({
    spacing: { after: 80 },
    shading: { type: ShadingType.CLEAR, fill: "F5F5F5" },
    border: { left: { style: BorderStyle.SINGLE, size: 12, color: "B0B7C3", space: 6 } },
    children: [new TextRun({ text: t, font: "Consolas", size: 18 })],
  });
const bullet = (t) =>
  new Paragraph({ numbering: { reference: "bullets", level: 0 }, spacing: { after: 60 },
    children: [new TextRun({ text: t, font: FONT, size: 21 })] });

const border = { style: BorderStyle.SINGLE, size: 4, color: "C9CED6" };
const borders = { top: border, bottom: border, left: border, right: border };
const cell = (text, w, o = {}) =>
  new TableCell({
    width: { size: w, type: WidthType.DXA },
    borders,
    margins: { top: 70, bottom: 70, left: 110, right: 110 },
    shading: o.fill ? { type: ShadingType.CLEAR, fill: o.fill } : undefined,
    children: [new Paragraph({ spacing: { after: 0 }, alignment: o.align,
      children: [new TextRun({ text, font: FONT, size: 19, bold: o.bold, color: o.color })] })],
  });
const hdrCell = (text, w) => cell(text, w, { fill: NAVY, bold: true, color: "FFFFFF" });
const tbl = (widths, rows) =>
  new Table({ width: { size: W, type: WidthType.DXA }, columnWidths: widths, rows });
const row = (cells) => new TableRow({ children: cells });
// {%tr %} control rows: tag lives in first cell, rest empty. The entire row is removed on render.
const ctrlRow = (t, widths) => row(widths.map((w, i) => cell(i === 0 ? t : "", w)));
const sevCell = (colorExpr, textExpr, w) =>
  // cellbg sets the cell fill from the variable; white bold text for contrast
  cell(`{% cellbg ${colorExpr} %}${textExpr}`, w, { bold: true, color: "FFFFFF", align: AlignmentType.CENTER });

// ---------- COVER
const cover = [
  p("[ COMPANY LOGO ]", { align: AlignmentType.CENTER, color: "888888", spacing: { before: 1200, after: 1200 } }),
  p("{{ engagement.title }}", { align: AlignmentType.CENTER, size: 48, bold: true, color: NAVY, spacing: { after: 240 } }),
  p("{{ engagement.test_type }}", { align: AlignmentType.CENTER, size: 30, color: "555555", spacing: { after: 900 } }),
  p("Prepared for", { align: AlignmentType.CENTER, size: 22, color: "888888", spacing: { after: 60 } }),
  p("{{ client.name }}", { align: AlignmentType.CENTER, size: 36, bold: true, spacing: { after: 900 } }),
  p("Report date: {{ engagement.report_date }}", { align: AlignmentType.CENTER }),
  p("Version {{ engagement.version }}  |  {{ engagement.classification }}", { align: AlignmentType.CENTER }),
  p("Prepared by Staarken InfoSec LLP", { align: AlignmentType.CENTER, spacing: { before: 900 }, color: "555555" }),
  new Paragraph({ children: [new PageBreak()] }),
];

// ---------- DOCUMENT CONTROL + TOC
const docControl = [
  h1("Document Control"),
  tbl([2600, W - 2600], [
    row([cell("Engagement ID", 2600, { fill: GREY, bold: true }), cell("{{ engagement.id }}", W - 2600)]),
    row([cell("Version", 2600, { fill: GREY, bold: true }), cell("{{ engagement.version }}", W - 2600)]),
    row([cell("Testing period", 2600, { fill: GREY, bold: true }), cell("{{ engagement.start_date }} to {{ engagement.end_date }}", W - 2600)]),
    row([cell("Report date", 2600, { fill: GREY, bold: true }), cell("{{ engagement.report_date }}", W - 2600)]),
    row([cell("Tested by", 2600, { fill: GREY, bold: true }), cell("{{ engagement.tester_names | join(', ') }}", W - 2600)]),
    row([cell("Reviewed by", 2600, { fill: GREY, bold: true }), cell("{{ engagement.reviewer_name }}", W - 2600)]),
    row([cell("Classification", 2600, { fill: GREY, bold: true }), cell("{{ engagement.classification }}", W - 2600)]),
  ]),
  p("", {}),
  p("Table of Contents", { bold: true, size: 28, color: NAVY, spacing: { before: 240 } }),
  new TableOfContents("Contents", { hyperlink: true, headingStyleRange: "1-2" }),
  new Paragraph({ children: [new PageBreak()] }),
];

// ---------- 1. EXECUTIVE SUMMARY
const sw = [3000, 1500];
const execSummary = [
  h1("1. Executive Summary"),
  p("{{ executive_summary.overview }}"),
  p("Overall risk rating: {{ overall_rating }}", { bold: true }),
  h3("Findings by severity"),
  tbl([3000, 1500], [
    row([hdrCell("Severity", 3000), hdrCell("Count", 1500)]),
    ctrlRow("{%tr for r in summary_rows %}", sw),
    row([sevCell("r.color", "{{ r.severity }}", 3000), cell("{{ r.count }}", 1500, { align: AlignmentType.CENTER })]),
    ctrlRow("{%tr endfor %}", sw),
    row([cell("Total", 3000, { bold: true, fill: GREY }), cell("{{ counts['Total'] }}", 1500, { bold: true, fill: GREY, align: AlignmentType.CENTER })]),
  ]),
  p("", {}),
  h3("Key risks"),
  tag("{%p for k in executive_summary.key_risks %}"),
  bullet("{{ k }}"),
  tag("{%p endfor %}"),
  h3("Recommended priorities"),
  tag("{%p for t in executive_summary.recommendation_themes %}"),
  bullet("{{ t }}"),
  tag("{%p endfor %}"),
  new Paragraph({ children: [new PageBreak()] }),
];

// ---------- 2. SCOPE & METHODOLOGY
const scw = [4200, 1500, 3326];
const scope = [
  h1("2. Scope and Methodology"),
  h2("2.1 Scope"),
  tbl(scw, [
    row([hdrCell("Target", 4200), hdrCell("Type", 1500), hdrCell("Notes", 3326)]),
    ctrlRow("{%tr for s in scope %}", scw),
    row([cell("{{ s.target }}", 4200), cell("{{ s.asset_type.value }}", 1500), cell("{{ s.notes }}", 3326)]),
    ctrlRow("{%tr endfor %}", scw),
  ]),
  h2("2.2 Methodology"),
  tag("{%p for m in engagement.methodology %}"),
  bullet("{{ m }}"),
  tag("{%p endfor %}"),
  h2("2.3 Limitations"),
  tag("{%p for l in limitations %}"),
  bullet("{{ l }}"),
  tag("{%p endfor %}"),
  new Paragraph({ children: [new PageBreak()] }),
];

// ---------- 3. FINDINGS SUMMARY
const fw = [1100, 3726, 1400, 1000, 1800];
const findingsSummary = [
  h1("3. Summary of Findings"),
  tbl(fw, [
    row([hdrCell("ID", 1100), hdrCell("Title", 3726), hdrCell("Severity", 1400), hdrCell("CVSS", 1000), hdrCell("Status", 1800)]),
    ctrlRow("{%tr for f in findings %}", fw),
    row([
      cell("{{ f.id }}", 1100),
      cell("{{ f.title }}", 3726),
      sevCell("f.severity_color", "{{ f.severity }}", 1400),
      cell("{{ f.cvss.score }}", 1000, { align: AlignmentType.CENTER }),
      cell("{{ f.status.value }}", 1800),
    ]),
    ctrlRow("{%tr endfor %}", fw),
  ]),
  new Paragraph({ children: [new PageBreak()] }),
];

// ---------- 4. DETAILED FINDINGS (one block per finding)
const mw = [1900, 2613, 1900, 2613];
const aw = [4200, 1500, 3326];
const detailed = [
  h1("4. Detailed Findings"),
  tag("{%p for f in findings %}"),
  h2("{{ f.id }}: {{ f.title }}"),
  tbl(mw, [
    row([cell("Severity", 1900, { fill: GREY, bold: true }), sevCell("f.severity_color", "{{ f.severity }}", 2613),
         cell("CVSS score", 1900, { fill: GREY, bold: true }), cell("{{ f.cvss.score }}", 2613)]),
    row([cell("CVSS vector", 1900, { fill: GREY, bold: true }), cell("{{ f.cvss.vector }}", 2613),
         cell("OWASP", 1900, { fill: GREY, bold: true }), cell("{{ f.owasp }}", 2613)]),
    row([cell("CWE", 1900, { fill: GREY, bold: true }), cell("{{ f.cwe_str }}", 2613),
         cell("CVE", 1900, { fill: GREY, bold: true }), cell("{{ f.cve_str }}", 2613)]),
    row([cell("Status", 1900, { fill: GREY, bold: true }), cell("{{ f.status.value }}", 2613),
         cell("Source", 1900, { fill: GREY, bold: true }), cell("{{ f.raw.source_tool.value }}", 2613)]),
  ]),

  h3("Description"),
  p("{{ f.enriched.description }}"),
  h3("Business impact"),
  p("{{ f.enriched.business_impact }}"),

  h3("Affected assets"),
  tbl(aw, [
    row([hdrCell("Asset", 4200), hdrCell("Type", 1500), hdrCell("Detail", 3326)]),
    ctrlRow("{%tr for a in f.affected_assets %}", aw),
    row([cell("{{ a.identifier }}", 4200), cell("{{ a.asset_type.value }}", 1500), cell("{{ a.detail }}", 3326)]),
    ctrlRow("{%tr endfor %}", aw),
  ]),
  p("", {}),

  h3("Steps to reproduce"),
  tag("{%p for s in f.enriched.steps_to_reproduce %}"),
  p("{{ loop.index }}. {{ s }}"),
  tag("{%p endfor %}"),

  h3("Evidence"),
  tag("{%p for ev in f.evidence_render %}"),
  p("{{ ev.caption }}", { bold: true, size: 19, keepNext: true }),
  tag("{%p if ev.request %}"),
  code("{{ ev.request }}"),
  tag("{%p endif %}"),
  tag("{%p if ev.response %}"),
  code("{{ ev.response }}"),
  tag("{%p endif %}"),
  tag("{%p if ev.output %}"),
  code("{{ ev.output }}"),
  tag("{%p endif %}"),
  tag("{%p if ev.image %}"),
  p("{{ ev.image }}", { align: AlignmentType.CENTER }),
  tag("{%p endif %}"),
  tag("{%p endfor %}"),

  h3("Remediation"),
  p("{{ f.enriched.remediation }}"),
  tag("{%p if f.enriched.remediation_code %}"),
  p("Example fix:", { italics: true, size: 19 }),
  code("{{ f.enriched.remediation_code }}"),
  tag("{%p endif %}"),

  tag("{%p if f.retest_notes %}"),
  h3("Retest result"),
  p("{{ f.retest_notes }}"),
  tag("{%p endif %}"),
  new Paragraph({ children: [new PageBreak()] }),
  tag("{%p endfor %}"),
];

// ---------- APPENDIX
const rw = [1600, 1600, 5826];
const appendix = [
  h1("Appendix A: Severity Ratings"),
  tbl(rw, [
    row([hdrCell("Severity", 1600), hdrCell("CVSS range", 1600), hdrCell("Meaning", 5826)]),
    row([cell("Critical", 1600, { bold: true }), cell("9.0 to 10.0", 1600), cell("Trivially exploitable with severe impact; fix immediately.", 5826)]),
    row([cell("High", 1600, { bold: true }), cell("7.0 to 8.9", 1600), cell("Exploitable with significant impact; fix within days.", 5826)]),
    row([cell("Medium", 1600, { bold: true }), cell("4.0 to 6.9", 1600), cell("Exploitable under conditions or with moderate impact.", 5826)]),
    row([cell("Low", 1600, { bold: true }), cell("0.1 to 3.9", 1600), cell("Limited impact or hard to exploit.", 5826)]),
    row([cell("Informational", 1600, { bold: true }), cell("0.0", 1600), cell("No direct risk; hardening or best-practice note.", 5826)]),
  ]),
  h1("Appendix B: References"),
  tag("{%p for r in appendix_references %}"),
  bullet("{{ r.label }} {{ r.url }}"),
  tag("{%p endfor %}"),
];

// ---------- DOCUMENT
const doc = new Document({
  creator: "Staarken InfoSec LLP",
  title: "VAPT Master Template",
  styles: {
    default: { document: { run: { font: FONT, size: 21 } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 34, bold: true, font: FONT, color: NAVY },
        paragraph: { spacing: { before: 360, after: 200 }, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 26, bold: true, font: FONT, color: NAVY },
        paragraph: { spacing: { before: 280, after: 140 }, outlineLevel: 1 } },
      { id: "Heading3", name: "Heading 3", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { size: 22, bold: true, font: FONT, color: "3C4F6B" },
        paragraph: { spacing: { before: 200, after: 80 }, outlineLevel: 2 } },
    ],
  },
  numbering: {
    config: [{ reference: "bullets", levels: [{ level: 0, format: LevelFormat.BULLET, text: "\u2022",
      alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] }],
  },
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1440, right: 1440, bottom: 1440, left: 1440 } } },
    headers: { default: new Header({ children: [
      new Paragraph({ alignment: AlignmentType.RIGHT,
        border: { bottom: { style: BorderStyle.SINGLE, size: 4, color: "C9CED6", space: 4 } },
        children: [new TextRun({ text: "{{ engagement.classification }}  |  {{ client.name }}  |  {{ engagement.id }}", font: FONT, size: 16, color: "777777" })] }),
    ] }) },
    footers: { default: new Footer({ children: [
      new Paragraph({ alignment: AlignmentType.CENTER, children: [
        new TextRun({ text: "Staarken InfoSec LLP  |  Page ", font: FONT, size: 16, color: "777777" }),
        new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 16, color: "777777" }),
      ] }),
    ] }) },
    children: [...cover, ...docControl, ...execSummary, ...scope, ...findingsSummary, ...detailed, ...appendix],
  }],
});

Packer.toBuffer(doc).then((b) => { fs.writeFileSync("vapt_master.docx", b); console.log("vapt_master.docx written"); });
