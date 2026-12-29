// Writes the browser tests' sample files into e2e/.out/samples. Every one is
// generated here (the drawings, plan.dxf and plan.dwg, by make-plan.py, and
// kept beside this script, which copies them), so the tests carry nobody's
// work and nobody's data. The Playwright setup runs it.
//
//     node e2e/fixtures/make-samples.mjs
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const here = path.dirname(fileURLToPath(import.meta.url));
const out = path.join(here, "..", ".out", "samples");
fs.mkdirSync(out, { recursive: true });
const write = (name, data) => fs.writeFileSync(path.join(out, name), data);

// ── zip (stored) ────────────────────────────────────────────────────────────
const CRC = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (const b of buf) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
function zip(files) {
  const parts = [];
  const central = [];
  let offset = 0;
  for (const [name, content] of files) {
    const data = Buffer.from(content);
    const fname = Buffer.from(name);
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(fname.length, 26);
    parts.push(local, fname, data);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(data.length, 20);
    cd.writeUInt32LE(data.length, 24);
    cd.writeUInt16LE(fname.length, 28);
    cd.writeUInt32LE(offset, 42);
    central.push(cd, fname);
    offset += 30 + fname.length + data.length;
  }
  const cdBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(cdBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, cdBuf, end]);
}

// ── PDF, with an outline (ISO 32000-1, 12.3.3) and links (12.5.6.5) ──────────
function pdf() {
  const objects = [];
  const add = (body) => objects.push(body) && objects.length;
  const esc = (s) => s.replace(/[\\()]/g, (c) => `\\${c}`);
  const font = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  const bold = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>");
  // Each page is written after its content stream.
  const third = objects.length + 2 * 3;
  const link = (y, action) => `<< /Type /Annot /Subtype /Link /Rect [56 ${y - 4} 300 ${y + 12}] /Border [0 0 0] ${action} >>`;
  const pages = [
    [
      "Inspection report",
      ["1. Scope", "The north facade, the roof and the stairwell were inspected.", "", "2. Findings", "Render cracked above the second-floor windows.", "", "See 3. Actions for what follows.", "Guide: https://example.com/guide"],
      // Over the last two lines: to the third page's heading, and to an address.
      [link(610, `/Dest [${third} 0 R /XYZ 0 790 0]`), link(590, "/A << /S /URI /URI (https://example.com/guide) >>")],
    ],
    ["2. Findings (continued)", ["Gutter joint leaking at the north-east corner.", "Handrail loose on the third flight."], []],
    ["3. Actions", ["Repoint the render before winter.", "Replace the gutter joint.", "Refix the handrail."], []],
  ];
  const pagesId = objects.length + 1 + pages.length * 2 + 4;
  const pageIds = [];
  for (const [title, lines, annots] of pages) {
    const ops = [`BT /F2 22 Tf 56 770 Td (${esc(title)}) Tj ET`];
    lines.forEach((l, i) => ops.push(`BT /F1 12 Tf 56 ${730 - i * 20} Td (${esc(l)}) Tj ET`));
    ops.push("0.2 0.4 0.8 RG 2 w 56 750 m 539 750 l S");
    const stream = ops.join("\n");
    const content = add(`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);
    const links = annots.length ? ` /Annots [${annots.join(" ")}]` : "";
    pageIds.push(add(`<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 595 842] /Contents ${content} 0 R /Resources << /Font << /F1 ${font} 0 R /F2 ${bold} 0 R >> >>${links} >>`));
  }
  if (pageIds[2] !== third) throw new Error("the third page is not where its link says");
  // Outline: three entries, each landing on its heading (XYZ with a top).
  const outlineId = objects.length + 4;
  const e1 = objects.length + 1;
  add(`<< /Title (Scope) /Parent ${outlineId} 0 R /Next ${e1 + 1} 0 R /Dest [${pageIds[0]} 0 R /XYZ 0 790 0] >>`);
  add(`<< /Title (Findings) /Parent ${outlineId} 0 R /Prev ${e1} 0 R /Next ${e1 + 2} 0 R /Dest [${pageIds[1]} 0 R /XYZ 0 790 0] >>`);
  add(`<< /Title (Actions) /Parent ${outlineId} 0 R /Prev ${e1 + 1} 0 R /Dest [${pageIds[2]} 0 R /XYZ 0 790 0] >>`);
  add(`<< /Type /Outlines /First ${e1} 0 R /Last ${e1 + 2} 0 R /Count 3 >>`);
  add(`<< /Type /Pages /Kids [${pageIds.map((p) => `${p} 0 R`).join(" ")}] /Count ${pageIds.length} >>`);
  const catalog = add(`<< /Type /Catalog /Pages ${pagesId} 0 R /Outlines ${outlineId} 0 R /PageMode /UseOutlines >>`);
  let body = "%PDF-1.7\n";
  const xref = [];
  objects.forEach((o, i) => {
    xref.push(body.length);
    body += `${i + 1} 0 obj\n${o}\nendobj\n`;
  });
  const start = body.length;
  body += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${xref.map((x) => `${String(x).padStart(10, "0")} 00000 n \n`).join("")}`;
  body += `trailer\n<< /Size ${objects.length + 1} /Root ${catalog} 0 R >>\nstartxref\n${start}\n%%EOF\n`;
  return Buffer.from(body, "latin1");
}

// ── images ──────────────────────────────────────────────────────────────────
const W = 640;
const H = 420;
function pixels() {
  const px = Buffer.alloc(W * H * 3);
  for (let y = 0; y < H; y++)
    for (let x = 0; x < W; x++) {
      const i = (y * W + x) * 3;
      const sky = y < H * 0.6;
      const sun = (x - 480) ** 2 + (y - 110) ** 2 < 55 ** 2;
      const hill = y > H * 0.55 + 40 * Math.sin(x / 70);
      const [r, g, b] = sun ? [250, 200, 80] : hill ? [70, 120 + (x % 40), 60] : sky ? [120 + y / 4, 170 + y / 6, 235] : [90, 140, 70];
      px[i] = r;
      px[i + 1] = g;
      px[i + 2] = b;
    }
  return px;
}
function png(px, w = W, h = H) {
  const raw = Buffer.alloc((w * 3 + 1) * h);
  for (let y = 0; y < h; y++) px.copy(raw, y * (w * 3 + 1) + 1, y * w * 3, (y + 1) * w * 3);
  const chunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type), data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(td));
    return Buffer.concat([len, td, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr.set([8, 2, 0, 0, 0], 8);
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", ihdr), chunk("IDAT", zlib.deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
}
/** A PNG of one colour: the texture of the textured models. */
const solid = (rgb, w = 4, h = 4) => png(Buffer.from(Array.from({ length: w * h }, () => rgb).flat()), w, h);
/** TIFF, Deflate-compressed RGB in one strip: what most browsers do not draw. */
function tiff(px) {
  const strip = zlib.deflateSync(px);
  const entries = [
    [256, 3, 1, W],
    [257, 3, 1, H],
    [258, 3, 3, 0], // BitsPerSample: three shorts, at an offset filled below
    [259, 3, 1, 8],
    [262, 3, 1, 2],
    [273, 4, 1, 0], // StripOffsets, filled below
    [277, 3, 1, 3],
    [278, 3, 1, H],
    [279, 4, 1, strip.length],
    [284, 3, 1, 1],
    [339, 3, 1, 1],
  ];
  const ifdAt = 8;
  const bpsAt = ifdAt + 2 + entries.length * 12 + 4;
  const dataAt = bpsAt + 6;
  const head = Buffer.alloc(dataAt);
  head.write("II", 0);
  head.writeUInt16LE(42, 2);
  head.writeUInt32LE(ifdAt, 4);
  head.writeUInt16LE(entries.length, ifdAt);
  entries.forEach(([tag, type, count, value], i) => {
    const at = ifdAt + 2 + i * 12;
    head.writeUInt16LE(tag, at);
    head.writeUInt16LE(type, at + 2);
    head.writeUInt32LE(count, at + 4);
    const v = tag === 258 ? bpsAt : tag === 273 ? dataAt : value;
    if (type === 3 && count === 1) head.writeUInt16LE(v, at + 8);
    else head.writeUInt32LE(v, at + 8);
  });
  head.writeUInt32LE(0, ifdAt + 2 + entries.length * 12);
  head.writeUInt16LE(8, bpsAt);
  head.writeUInt16LE(8, bpsAt + 2);
  head.writeUInt16LE(8, bpsAt + 4);
  return Buffer.concat([head, strip]);
}

// ── Office ──────────────────────────────────────────────────────────────────
const rels = (target, type) =>
  `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/${type}" Target="${target}"/></Relationships>`;
function docx() {
  const run = (text, bold = false) => `<w:r>${bold ? "<w:rPr><w:b/><w:sz w:val=\"32\"/></w:rPr>" : ""}<w:t xml:space="preserve">${text}</w:t></w:r>`;
  const para = (text, bold = false) => `<w:p>${run(text, bold)}</w:p>`;
  const body = [
    para("Meeting notes", true),
    para("Present: the client, the contractor, the engineer."),
    para("1. The schedule is confirmed for the spring."),
    para("2. Samples of the facade render are expected next week."),
    para("3. Next meeting in two weeks."),
    // Links: to the heading of the second page, and to an address.
    `<w:p><w:hyperlink w:anchor="actions">${run("See the actions on the next page.")}</w:hyperlink></w:p>`,
    `<w:p><w:hyperlink r:id="rIdMinutes">${run("Minutes: https://example.com/minutes")}</w:hyperlink></w:p>`,
    `<w:p><w:r><w:br w:type="page"/></w:r></w:p>`,
    `<w:p><w:bookmarkStart w:id="0" w:name="actions"/>${run("Actions", true)}<w:bookmarkEnd w:id="0"/></w:p>`,
    para("The contractor sends the render samples."),
  ].join("");
  const REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
  return zip([
    ["[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`],
    ["_rels/.rels", rels("word/document.xml", "officeDocument")],
    ["word/_rels/document.xml.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdMinutes" Type="${REL}/hyperlink" Target="https://example.com/minutes" TargetMode="External"/></Relationships>`],
    ["word/document.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="${REL}"><w:body>${body}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="708" w:footer="708" w:gutter="0"/></w:sectPr></w:body></w:document>`],
  ]);
}
// Two slides (ECMA-376 Part 1, 19), on the least a PresentationML package
// needs: a master, a layout and a theme.
/** `notes`: speaker notes on the first slide. */
function pptx({ notes = false } = {}) {
  const R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
  const NS = `xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="${R}" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"`;
  const XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
  const relsOf = (list) =>
    `${XML}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${list
      .map(([id, type, target, external]) => `<Relationship Id="${id}" Type="${R}/${type}" Target="${target}"${external ? ' TargetMode="External"' : ""}/>`)
      .join("")}</Relationships>`;
  const tree = (shapes) =>
    `<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>${shapes}</p:spTree></p:cSld>`;
  // A text box at (x, y) cm, w by h cm, one paragraph per entry, each a list of [text, size in pt, link rel id?].
  const EMU = 360000;
  const box = (id, x, y, w, h, paragraphs) =>
    `<p:sp><p:nvSpPr><p:cNvPr id="${id}" name="Text ${id}"/><p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm><a:off x="${x * EMU}" y="${y * EMU}"/><a:ext cx="${w * EMU}" cy="${h * EMU}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr><p:txBody><a:bodyPr wrap="square"/><a:lstStyle/>${paragraphs
      .map(
        (runs) =>
          `<a:p>${runs
            .map(([text, size, link, jump]) => `<a:r><a:rPr lang="en-GB" sz="${size * 100}">${link ? `<a:hlinkClick r:id="${link}"${jump ? ' action="ppaction://hlinksldjump"' : ""}/>` : ""}</a:rPr><a:t>${text}</a:t></a:r>`)
            .join("")}</a:p>`,
      )
      .join("")}</p:txBody></p:sp>`;
  const slide = (shapes) => `${XML}<p:sld ${NS}>${tree(shapes)}<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>`;
  const scheme = ["dk1", "lt1", "dk2", "lt2", "accent1", "accent2", "accent3", "accent4", "accent5", "accent6", "hlink", "folHlink"];
  const colours = ["000000", "FFFFFF", "1F2937", "F3F4F6", "0F766E", "B45309", "1D4ED8", "BE123C", "4D7C0F", "7C3AED", "0563C1", "954F72"];
  const solid = '<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>';
  const line = `<a:ln w="9525">${solid}</a:ln>`;
  const theme = `${XML}<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="Plain"><a:themeElements><a:clrScheme name="Plain">${scheme
    .map((s, i) => `<a:${s}><a:srgbClr val="${colours[i]}"/></a:${s}>`)
    .join("")}</a:clrScheme><a:fontScheme name="Plain"><a:majorFont><a:latin typeface="Arial"/><a:ea typeface=""/><a:cs typeface=""/></a:majorFont><a:minorFont><a:latin typeface="Arial"/><a:ea typeface=""/><a:cs typeface=""/></a:minorFont></a:fontScheme><a:fmtScheme name="Plain"><a:fillStyleLst>${solid.repeat(3)}</a:fillStyleLst><a:lnStyleLst>${line.repeat(3)}</a:lnStyleLst><a:effectStyleLst>${"<a:effectStyle><a:effectLst/></a:effectStyle>".repeat(3)}</a:effectStyleLst><a:bgFillStyleLst>${solid.repeat(3)}</a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>`;
  const master = `${XML}<p:sldMaster ${NS}>${tree("")}<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/><p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst></p:sldMaster>`;
  const layout = `${XML}<p:sldLayout ${NS}>${tree("")}<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>`;
  const presentation = `${XML}<p:presentation ${NS}><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst><p:sldIdLst><p:sldId id="256" r:id="rId2"/><p:sldId id="257" r:id="rId3"/></p:sldIdLst><p:sldSz cx="${32 * EMU}" cy="${18 * EMU}"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>`;
  const types = `${XML}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>${[
    ["/ppt/presentation.xml", "presentationml.presentation.main"],
    ["/ppt/slides/slide1.xml", "presentationml.slide"],
    ["/ppt/slides/slide2.xml", "presentationml.slide"],
    ["/ppt/slideMasters/slideMaster1.xml", "presentationml.slideMaster"],
    ["/ppt/slideLayouts/slideLayout1.xml", "presentationml.slideLayout"],
    ["/ppt/theme/theme1.xml", "theme"],
  ]
    .map(([part, type]) => `<Override PartName="${part}" ContentType="application/vnd.openxmlformats-officedocument.${type}+xml"/>`)
    .join("")}</Types>`;
  return zip([
    ["[Content_Types].xml", types],
    ["_rels/.rels", rels("ppt/presentation.xml", "officeDocument")],
    ["ppt/presentation.xml", presentation],
    ["ppt/_rels/presentation.xml.rels", relsOf([["rId1", "slideMaster", "slideMasters/slideMaster1.xml"], ["rId2", "slide", "slides/slide1.xml"], ["rId3", "slide", "slides/slide2.xml"], ["rId4", "theme", "theme/theme1.xml"]])],
    ["ppt/slideMasters/slideMaster1.xml", master],
    ["ppt/slideMasters/_rels/slideMaster1.xml.rels", relsOf([["rId1", "slideLayout", "../slideLayouts/slideLayout1.xml"], ["rId2", "theme", "../theme/theme1.xml"]])],
    ["ppt/slideLayouts/slideLayout1.xml", layout],
    ["ppt/slideLayouts/_rels/slideLayout1.xml.rels", relsOf([["rId1", "slideMaster", "../slideMasters/slideMaster1.xml"]])],
    ["ppt/theme/theme1.xml", theme],
    [
      "ppt/slides/slide1.xml",
      slide(
        box(2, 2, 1.5, 28, 2.5, [[["Site visit", 36]]]) +
          box(3, 2, 5, 28, 6, [[["Roof inspected.", 24]], [["Gutter replaced.", 24]]]) +
          // Links: to the second slide, and to an address.
          box(4, 2, 12, 28, 4, [[["See the actions", 20, "rId3", true]], [["Photos: https://example.com/photos", 20, "rId2"]]]),
      ),
    ],
    ["ppt/slides/_rels/slide1.xml.rels", relsOf([["rId1", "slideLayout", "../slideLayouts/slideLayout1.xml"], ["rId2", "hyperlink", "https://example.com/photos", true], ["rId3", "slide", "slide2.xml"], ...(notes ? [["rId4", "notesSlide", "../notesSlides/notesSlide1.xml"]] : [])])],
    ...(notes
      ? [
          [
            "ppt/notesSlides/notesSlide1.xml",
            `${XML}<p:notes ${NS}>${tree(`<p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:p><a:r><a:t>Thank the roofer.</a:t></a:r></a:p><a:p><a:r><a:t>Then the photos.</a:t></a:r></a:p></p:txBody></p:sp>`)}</p:notes>`,
          ],
          ["ppt/notesSlides/_rels/notesSlide1.xml.rels", relsOf([["rId1", "slide", "../slides/slide1.xml"]])],
        ]
      : []),
    ["ppt/slides/slide2.xml", slide(box(2, 2, 1.5, 28, 2.5, [[["Actions", 36]]]) + box(3, 2, 5, 28, 6, [[["Book the roofer for spring.", 24]]]))],
    ["ppt/slides/_rels/slide2.xml.rels", relsOf([["rId1", "slideLayout", "../slideLayouts/slideLayout1.xml"]])],
  ]);
}
/** `notes`: a second sheet, "Notes", after "Quote". */
function xlsx({ notes = false } = {}) {
  const rows = [
    ["Item", "Quantity", "Unit price", "Total"],
    ["Render", 120, 18.5, 2220],
    ["Gutter joint", 1, 95, 95],
    ["Handrail fixings", 12, 4.2, 50.4],
  ];
  const cell = (v, r, c) => {
    const ref = `${"ABCD"[c]}${r + 1}`;
    return typeof v === "number" ? `<c r="${ref}"><v>${v}</v></c>` : `<c r="${ref}" t="inlineStr"><is><t>${v}</t></is></c>`;
  };
  const sheetData = (data) => data.map((row, r) => `<row r="${r + 1}">${row.map((v, c) => cell(v, r, c)).join("")}</row>`).join("");
  const sheet = sheetData(rows);
  const REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
  const WORKSHEET = "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml";
  const worksheet = (data) => `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cols><col min="1" max="1" width="22" customWidth="1"/><col min="2" max="4" width="12" customWidth="1"/></cols><sheetData>${data}</sheetData></worksheet>`;
  return zip([
    ["[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="${WORKSHEET}"/>${notes ? `<Override PartName="/xl/worksheets/sheet2.xml" ContentType="${WORKSHEET}"/>` : ""}<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>`],
    ["_rels/.rels", rels("xl/workbook.xml", "officeDocument")],
    ["xl/workbook.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="${REL}"><sheets><sheet name="Quote" sheetId="1" r:id="rId1"/>${notes ? '<sheet name="Notes" sheetId="2" r:id="rId3"/>' : ""}</sheets></workbook>`],
    ["xl/_rels/workbook.xml.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="${REL}/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="${REL}/styles" Target="styles.xml"/>${notes ? `<Relationship Id="rId3" Type="${REL}/worksheet" Target="worksheets/sheet2.xml"/>` : ""}</Relationships>`],
    ["xl/worksheets/sheet1.xml", worksheet(sheet)],
    ...(notes ? [["xl/worksheets/sheet2.xml", worksheet(sheetData([["Note"], ["Access by the north gate"]]))]] : []),
    ["xl/styles.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="1"><font><sz val="11"/><name val="Arial"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs></styleSheet>`],
  ]);
}

// ── STL: a small house, two boxes and a gable ───────────────────────────────
function stl() {
  const facets = [];
  const quad = (a, b, c, d) => facets.push([a, b, c], [a, c, d]);
  const box = (x0, y0, z0, x1, y1, z1) => {
    const p = (x, y, z) => [x, y, z];
    const v = [p(x0, y0, z0), p(x1, y0, z0), p(x1, y1, z0), p(x0, y1, z0), p(x0, y0, z1), p(x1, y0, z1), p(x1, y1, z1), p(x0, y1, z1)];
    quad(v[0], v[3], v[2], v[1]);
    quad(v[4], v[5], v[6], v[7]);
    quad(v[0], v[1], v[5], v[4]);
    quad(v[1], v[2], v[6], v[5]);
    quad(v[2], v[3], v[7], v[6]);
    quad(v[3], v[0], v[4], v[7]);
  };
  box(0, 0, 0, 40, 30, 25);
  box(40, 5, 0, 60, 25, 15);
  const r = (x, y, z) => [x, y, z];
  facets.push([r(0, 0, 25), r(40, 0, 25), r(20, 0, 40)], [r(0, 30, 25), r(20, 30, 40), r(40, 30, 25)]);
  quad(r(0, 0, 25), r(20, 0, 40), r(20, 30, 40), r(0, 30, 25));
  quad(r(40, 0, 25), r(40, 30, 25), r(20, 30, 40), r(20, 0, 40));
  const f = (n) => n.toFixed(4);
  return `solid house\n${facets.map((t) => `facet normal 0 0 0\n outer loop\n${t.map((v) => `  vertex ${v.map(f).join(" ")}`).join("\n")}\n endloop\nendfacet`).join("\n")}\nendsolid house\n`;
}

// ── OBJ, PLY, glTF: the same house, in two parts, Y up ─────────────────────
// Thirty triangles as the STL has: the main part's 18 and the annex's 12,
// written as the polygons they are drawn from.
const ANNEX_AT = [40, 0, -5];
function houseParts({ local = false } = {}) {
  const up = (x, y, z) => [x, z, -y];
  const box = (x0, y0, z0, x1, y1, z1) => {
    const v = [[x0, y0, z0], [x1, y0, z0], [x1, y1, z0], [x0, y1, z0], [x0, y0, z1], [x1, y0, z1], [x1, y1, z1], [x0, y1, z1]].map((p) => up(...p));
    return [[v[0], v[3], v[2], v[1]], [v[4], v[5], v[6], v[7]], [v[0], v[1], v[5], v[4]], [v[1], v[2], v[6], v[5]], [v[2], v[3], v[7], v[6]], [v[3], v[0], v[4], v[7]]];
  };
  const r = up;
  const gable = [
    [r(0, 0, 25), r(40, 0, 25), r(20, 0, 40)],
    [r(0, 30, 25), r(20, 30, 40), r(40, 30, 25)],
    [r(0, 0, 25), r(20, 0, 40), r(20, 30, 40), r(0, 30, 25)],
    [r(40, 0, 25), r(40, 30, 25), r(20, 30, 40), r(20, 0, 40)],
  ];
  const annex = box(40, 5, 0, 60, 25, 15);
  const shift = (polygons) => polygons.map((poly) => poly.map((p) => p.map((v, k) => v - ANNEX_AT[k])));
  return [
    { name: "main", color: [0.85, 0.6, 0.4], polygons: [...box(0, 0, 0, 40, 30, 25), ...gable] },
    { name: "annex", color: [0.4, 0.6, 0.85], polygons: local ? shift(annex) : annex },
  ];
}

/** Vertices shared inside a part, and each polygon as indices into them. */
function indexed(parts) {
  const vertices = [];
  const faces = [];
  parts.forEach((part, p) => {
    const seen = new Map();
    for (const polygon of part.polygons) {
      faces.push({ part: p, ids: polygon.map((v) => {
        const key = v.join(",");
        if (!seen.has(key)) {
          seen.set(key, vertices.length);
          vertices.push({ v, part: p });
        }
        return seen.get(key);
      }) });
    }
  });
  return { vertices, faces };
}

function obj() {
  const parts = houseParts();
  const { vertices, faces } = indexed(parts);
  // It names no material library: it is opened alone, and a library it named
  // that is not given with it would be said missing.
  const lines = ["# exav sample: a small house, Y up", "o house"];
  for (const { v } of vertices) lines.push(`v ${v.join(" ")}`);
  parts.forEach((part, p) => {
    lines.push(`g ${part.name}`, `usemtl ${part.name}`);
    for (const f of faces.filter((f) => f.part === p)) lines.push(`f ${f.ids.map((i) => i + 1).join(" ")}`);
  });
  return lines.join("\n") + "\n";
}

/**
 * textured.obj, textured.mtl and texture.png: a box of 2 x 1 x 2 whose faces
 * name the one material of the library, which is blue (`Kd`) and has a red
 * image (`map_Kd`). With the image given beside it the box is red, without it
 * blue, and without the library grey, as a box with no material.
 */
function texturedObj() {
  const corners = [[0, 0, 0], [2, 0, 0], [2, 1, 0], [0, 1, 0], [0, 0, 2], [2, 0, 2], [2, 1, 2], [0, 1, 2]];
  const quads = [[0, 3, 2, 1], [4, 5, 6, 7], [0, 1, 5, 4], [1, 2, 6, 5], [2, 3, 7, 6], [3, 0, 4, 7]];
  const lines = ["# exav sample: a textured box, Y up", "mtllib textured.mtl", "o box"];
  for (const c of corners) lines.push(`v ${c.join(" ")}`);
  lines.push("vt 0 0", "vt 1 0", "vt 1 1", "vt 0 1", "usemtl skin");
  for (const q of quads) lines.push(`f ${q.map((i, k) => `${i + 1}/${k + 1}`).join(" ")}`);
  return lines.join("\n") + "\n";
}

function ply() {
  const parts = houseParts();
  const { vertices, faces } = indexed(parts);
  const header = `ply\nformat binary_little_endian 1.0\ncomment exav sample: a small house, Y up\nelement vertex ${vertices.length}\nproperty float x\nproperty float y\nproperty float z\nproperty uchar red\nproperty uchar green\nproperty uchar blue\nelement face ${faces.length}\nproperty list uchar int vertex_indices\nend_header\n`;
  const body = Buffer.alloc(vertices.length * 15 + faces.reduce((n, f) => n + 1 + 4 * f.ids.length, 0));
  let at = 0;
  for (const { v, part } of vertices) {
    for (const c of v) at = body.writeFloatLE(c, at);
    for (const c of parts[part].color) at = body.writeUInt8(Math.round(c * 255), at);
  }
  for (const f of faces) {
    at = body.writeUInt8(f.ids.length, at);
    for (const i of f.ids) at = body.writeInt32LE(i, at);
  }
  return Buffer.concat([Buffer.from(header), body]);
}

/**
 * A PLY with no faces: 40 by 40 points on a wavy square, Y up, red, green and
 * blue in thirds along X. A point cloud is drawn as points.
 */
function cloud() {
  const n = 40;
  const rows = [];
  for (let i = 0; i < n; i++)
    for (let j = 0; j < n; j++) {
      const y = 4 + 3 * Math.sin(i / 6) * Math.cos(j / 6);
      const colour = i < n / 3 ? [255, 0, 0] : i < (2 * n) / 3 ? [0, 255, 0] : [0, 0, 255];
      rows.push(`${i} ${y.toFixed(3)} ${j} ${colour.join(" ")}`);
    }
  const header = `ply\nformat ascii 1.0\ncomment exav sample: a cloud of points, Y up\nelement vertex ${rows.length}\nproperty float x\nproperty float y\nproperty float z\nproperty uchar red\nproperty uchar green\nproperty uchar blue\nend_header\n`;
  return header + rows.join("\n") + "\n";
}

/** The glTF document and its binary buffer; the annex is a node of its own, moved. */
function gltfParts() {
  const parts = houseParts({ local: true });
  const chunks = [];
  const views = [];
  const accessors = [];
  const meshes = [];
  let length = 0;
  const add = (data, target) => {
    views.push({ buffer: 0, byteOffset: length, byteLength: data.length, target });
    chunks.push(data);
    length += data.length;
    return views.length - 1;
  };
  parts.forEach((part) => {
    const { vertices, faces } = indexed([part]);
    const positions = Buffer.alloc(vertices.length * 12);
    vertices.forEach(({ v }, i) => v.forEach((c, k) => positions.writeFloatLE(c, i * 12 + k * 4)));
    const triangles = faces.flatMap((f) => f.ids.slice(2).map((_, k) => [f.ids[0], f.ids[k + 1], f.ids[k + 2]])).flat();
    const indices = Buffer.alloc(triangles.length * 2);
    triangles.forEach((i, k) => indices.writeUInt16LE(i, k * 2));
    const lo = [0, 1, 2].map((k) => Math.min(...vertices.map(({ v }) => v[k])));
    const hi = [0, 1, 2].map((k) => Math.max(...vertices.map(({ v }) => v[k])));
    accessors.push({ bufferView: add(positions, 34962), componentType: 5126, count: vertices.length, type: "VEC3", min: lo, max: hi });
    accessors.push({ bufferView: add(indices, 34963), componentType: 5123, count: triangles.length, type: "SCALAR" });
    meshes.push({ name: part.name, primitives: [{ attributes: { POSITION: accessors.length - 2 }, indices: accessors.length - 1, material: meshes.length }] });
    if (indices.length % 4) chunks.push(Buffer.alloc(4 - (indices.length % 4))), (length += 4 - (indices.length % 4));
  });
  const bin = Buffer.concat(chunks);
  const json = {
    asset: { version: "2.0", generator: "exav test samples" },
    scene: 0,
    scenes: [{ nodes: [0, 1] }],
    nodes: [
      { name: "main", mesh: 0 },
      { name: "annex", mesh: 1, translation: ANNEX_AT },
    ],
    meshes,
    materials: parts.map((p) => ({ pbrMetallicRoughness: { baseColorFactor: [...p.color.map((c) => c ** 2.2), 1] } })),
    accessors,
    bufferViews: views,
    buffers: [{ byteLength: bin.length }],
  };
  return { json, bin };
}

function glb() {
  const { json, bin } = gltfParts();
  const text = Buffer.from(JSON.stringify(json));
  const jsonChunk = Buffer.concat([text, Buffer.alloc((4 - (text.length % 4)) % 4, 0x20)]);
  const binChunk = Buffer.concat([bin, Buffer.alloc((4 - (bin.length % 4)) % 4)]);
  const head = Buffer.alloc(12);
  head.write("glTF", 0);
  head.writeUInt32LE(2, 4);
  head.writeUInt32LE(12 + 8 + jsonChunk.length + 8 + binChunk.length, 8);
  const chunk = (type, data) => {
    const h = Buffer.alloc(8);
    h.writeUInt32LE(data.length, 0);
    h.writeUInt32LE(type, 4);
    return Buffer.concat([h, data]);
  };
  return Buffer.concat([head, chunk(0x4e4f534a, jsonChunk), chunk(0x004e4942, binChunk)]);
}

/** The same house with its buffer embedded, or, when `external`, left in a file that is not fetched. */
function gltf({ external = false } = {}) {
  const { json, bin } = gltfParts();
  json.buffers = [{ byteLength: bin.length, uri: external ? "house.bin" : `data:application/octet-stream;base64,${bin.toString("base64")}` }];
  return JSON.stringify(json, null, 1);
}

// ── WAV: a two-second chime ─────────────────────────────────────────────────
function wav() {
  const rate = 22050;
  const n = rate * 2;
  const data = Buffer.alloc(n * 2);
  for (let i = 0; i < n; i++) {
    const t = i / rate;
    const s = Math.exp(-2 * t) * (Math.sin(2 * Math.PI * 660 * t) + 0.5 * Math.sin(2 * Math.PI * 990 * t));
    data.writeInt16LE(Math.round(s * 12000), i * 2);
  }
  const h = Buffer.alloc(44);
  h.write("RIFF", 0);
  h.writeUInt32LE(36 + data.length, 4);
  h.write("WAVEfmt ", 8);
  h.writeUInt32LE(16, 16);
  h.writeUInt16LE(1, 20);
  h.writeUInt16LE(1, 22);
  h.writeUInt32LE(rate, 24);
  h.writeUInt32LE(rate * 2, 28);
  h.writeUInt16LE(2, 32);
  h.writeUInt16LE(16, 34);
  h.write("data", 36);
  h.writeUInt32LE(data.length, 40);
  return Buffer.concat([h, data]);
}

// ── IFC4: a storey with four walls and a slab ───────────────────────────────
// `stray`: four posts at the corners too, and a beam left 1.2 km away, as
// exports sometimes leave one. `props`: the ground slab has a type, a
// material, property sets and a quantity set, some of the texts hostile.
function ifc({ stray = false, props = false } = {}) {
  let id = 0;
  const lines = [];
  const e = (s) => {
    lines.push(`#${++id}=${s};`);
    return `#${id}`;
  };
  const guid = () => {
    const chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_$";
    let s = "";
    for (let i = 0; i < 22; i++) s += chars[(id * 7 + i * 13 + s.length * 3) % 64];
    return `'${s}'`;
  };
  const owner = e(`IFCOWNERHISTORY(${e(`IFCPERSONANDORGANIZATION(${e("IFCPERSON($,'Demo',$,$,$,$,$,$)")},${e("IFCORGANIZATION($,'exav',$,$,$)")},$)`)},${e(`IFCAPPLICATION(#3,'1.0','exav demo','exav')`)},$,.ADDED.,$,$,$,0)`);
  const origin = e("IFCCARTESIANPOINT((0.,0.,0.))");
  const z = e("IFCDIRECTION((0.,0.,1.))");
  const x = e("IFCDIRECTION((1.,0.,0.))");
  const world = e(`IFCAXIS2PLACEMENT3D(${origin},${z},${x})`);
  const context = e(`IFCGEOMETRICREPRESENTATIONCONTEXT($,'Model',3,1.E-05,${world},$)`);
  const body = e(`IFCGEOMETRICREPRESENTATIONSUBCONTEXT('Body','Model',*,*,*,*,${context},$,.MODEL_VIEW.,$)`);
  const units = e(`IFCUNITASSIGNMENT((${e("IFCSIUNIT(*,.LENGTHUNIT.,$,.METRE.)")},${e("IFCSIUNIT(*,.AREAUNIT.,$,.SQUARE_METRE.)")},${e("IFCSIUNIT(*,.VOLUMEUNIT.,$,.CUBIC_METRE.)")}))`);
  const project = e(`IFCPROJECT(${guid()},${owner},'Demo house',$,$,$,$,(${context}),${units})`);
  const place = (rel, px, py, pz) => e(`IFCLOCALPLACEMENT(${rel},${e(`IFCAXIS2PLACEMENT3D(${e(`IFCCARTESIANPOINT((${px},${py},${pz}))`)},${z},${x})`)})`);
  const sitePl = place("$", "0.", "0.", "0.");
  const site = e(`IFCSITE(${guid()},${owner},'Site',$,$,${sitePl},$,$,.ELEMENT.,$,$,$,$,$)`);
  const bldgPl = place(sitePl, "0.", "0.", "0.");
  const building = e(`IFCBUILDING(${guid()},${owner},'House',$,$,${bldgPl},$,$,.ELEMENT.,$,$,$)`);
  const storeyPl = place(bldgPl, "0.", "0.", "0.");
  const storey = e(`IFCBUILDINGSTOREY(${guid()},${owner},'Ground floor',$,$,${storeyPl},$,$,.ELEMENT.,0.)`);
  e(`IFCRELAGGREGATES(${guid()},${owner},$,$,${project},(${site}))`);
  e(`IFCRELAGGREGATES(${guid()},${owner},$,$,${site},(${building}))`);
  e(`IFCRELAGGREGATES(${guid()},${owner},$,$,${building},(${storey}))`);
  const solid = (dx, dy, dz) => {
    const profile = e(`IFCRECTANGLEPROFILEDEF(.AREA.,$,${e(`IFCAXIS2PLACEMENT2D(${e(`IFCCARTESIANPOINT((${dx / 2},${dy / 2}))`)},$)`)},${dx},${dy})`);
    const extruded = e(`IFCEXTRUDEDAREASOLID(${profile},${e(`IFCAXIS2PLACEMENT3D(${origin},$,$)`)},${z},${dz})`);
    return e(`IFCPRODUCTDEFINITIONSHAPE($,$,(${e(`IFCSHAPEREPRESENTATION(${body},'Body','SweptSolid',(${extruded}))`)}))`);
  };
  const elements = [];
  const wall = (name, px, py, dx, dy) => elements.push(e(`IFCWALL(${guid()},${owner},'${name}',$,$,${place(storeyPl, px, py, "0.")},${solid(dx, dy, 3)},$,.STANDARD.)`));
  wall("North wall", "0.", "7.8", 12, 0.2);
  wall("South wall", "0.", "0.", 12, 0.2);
  wall("East wall", "11.8", "0.2", 0.2, 7.6);
  wall("West wall", "0.", "0.2", 0.2, 7.6);
  elements.push(e(`IFCSLAB(${guid()},${owner},'Ground slab',$,$,${place(storeyPl, "0.", "0.", "-0.3")},${solid(12, 8, 0.3)},$,.FLOOR.)`));
  if (stray) {
    for (const [px, py] of [["0.", "0."], ["11.8", "0."], ["0.", "7.8"], ["11.8", "7.8"]]) {
      elements.push(e(`IFCCOLUMN(${guid()},${owner},'Post',$,$,${place(storeyPl, px, py, "3.")},${solid(0.2, 0.2, 0.5)},$,.COLUMN.)`));
    }
    elements.push(e(`IFCBEAM(${guid()},${owner},'Stray beam',$,$,${place(storeyPl, "1200.", "150.", "0.")},${solid(2, 0.3, 0.3)},$,.BEAM.)`));
  }
  if (props) {
    // The slab, which is under the middle of the view from above.
    const slab = elements[4];
    const single = (name, value, unit = "$") => e(`IFCPROPERTYSINGLEVALUE('${name}',$,${value},${unit})`);
    const hostile = "<img src=x onerror=alert(1)> \\X2\\202E\\X0\\gnp.exe";
    const common = e(
      `IFCPROPERTYSET(${guid()},${owner},'Pset_SlabCommon',$,(${[
        single("FireRating", "IFCLABEL('2HR')"),
        single("IsExternal", "IFCBOOLEAN(.F.)"),
        single("Thickness", "IFCPOSITIVELENGTHMEASURE(0.3)"),
        single("Note", `IFCTEXT('${hostile}')`),
        single("Report", `IFCTEXT('${"long text ".repeat(600)}')`),
      ].join(",")}))`,
    );
    e(`IFCRELDEFINESBYPROPERTIES(${guid()},${owner},$,$,(${slab}),${common})`);
    const quantities = e(
      `IFCELEMENTQUANTITY(${guid()},${owner},'Qto_SlabBaseQuantities',$,$,(${[
        e("IFCQUANTITYLENGTH('Perimeter',$,$,40.,$)"),
        e("IFCQUANTITYAREA('GrossArea',$,$,96.,$)"),
        e("IFCQUANTITYVOLUME('GrossVolume',$,$,28.8,$)"),
        e("IFCQUANTITYCOUNT('Openings',$,$,0.,$)"),
      ].join(",")}))`,
    );
    e(`IFCRELDEFINESBYPROPERTIES(${guid()},${owner},$,$,(${slab}),${quantities})`);
    const typeSet = e(`IFCPROPERTYSET(${guid()},${owner},'Pset_SlabTypeCommon',$,(${single("Reference", "IFCIDENTIFIER('S-300')")}))`);
    const type = e(`IFCSLABTYPE(${guid()},${owner},'Floor slab 300',$,$,(${typeSet}),$,$,$,.FLOOR.)`);
    e(`IFCRELDEFINESBYTYPE(${guid()},${owner},$,$,(${slab}),${type})`);
    const layers = ["Screed", "Concrete"].map((name, i) => e(`IFCMATERIALLAYER(${e(`IFCMATERIAL('${name}',$,$)`)},${i ? 250 : 50}.,$,$,$,$,$)`));
    const layerSet = e(`IFCMATERIALLAYERSET((${layers.join(",")}),'Slab 300',$)`);
    e(`IFCRELASSOCIATESMATERIAL(${guid()},${owner},$,$,(${slab}),${e(`IFCMATERIALLAYERSETUSAGE(${layerSet},.AXIS3.,.POSITIVE.,0.,$)`)})`);
  }
  e(`IFCRELCONTAINEDINSPATIALSTRUCTURE(${guid()},${owner},$,$,(${elements.join(",")}),${storey})`);
  return `ISO-10303-21;\nHEADER;\nFILE_DESCRIPTION(('ViewDefinition [ReferenceView]'),'2;1');\nFILE_NAME('house.ifc','2026-01-01T00:00:00',(''),(''),'exav','exav demo','');\nFILE_SCHEMA(('IFC4'));\nENDSEC;\nDATA;\n${lines.join("\n")}\nENDSEC;\nEND-ISO-10303-21;\n`;
}

// ── 3MF: two boxes of 1 x 2 x 3 inches, side by side ────────────────────────
// A box with a red and a blue face pair, as object 1; object 2 holds it twice,
// the second 2 inches along x, and the build item is object 2: 3 x 2 x 3
// inches, 12 cubic inches in two pieces, 24 triangles. `unit` is the model's
// unit attribute.
function threemf({ unit = "inch" } = {}) {
  const NS = "http://schemas.microsoft.com/3dmanufacturing/core/2015/02";
  const corners = [[0, 0, 0], [1, 0, 0], [1, 2, 0], [0, 2, 0], [0, 0, 3], [1, 0, 3], [1, 2, 3], [0, 2, 3]];
  const quads = [[0, 3, 2, 1], [4, 5, 6, 7], [0, 1, 5, 4], [1, 2, 6, 5], [2, 3, 7, 6], [3, 0, 4, 7]];
  const triangles = quads
    .flatMap(([a, b, c, d], face) => [[a, b, c, face], [a, c, d, face]])
    .map(([a, b, c, face]) => `<triangle v1="${a}" v2="${b}" v3="${c}" pid="5" p1="${face % 2}"/>`);
  const model = `<?xml version="1.0" encoding="UTF-8"?>
<model unit="${unit}" xml:lang="en-US" xmlns="${NS}">
  <resources>
    <basematerials id="5"><base name="Red" displaycolor="#C03030"/><base name="Blue" displaycolor="#3050C0"/></basematerials>
    <object id="1" name="Box" type="model"><mesh>
      <vertices>${corners.map(([x, y, z]) => `<vertex x="${x}" y="${y}" z="${z}"/>`).join("")}</vertices>
      <triangles>${triangles.join("")}</triangles>
    </mesh></object>
    <object id="2" name="Pair"><components>
      <component objectid="1"/>
      <component objectid="1" transform="1 0 0 0 1 0 0 0 1 2 0 0"/>
    </components></object>
  </resources>
  <build><item objectid="2"/></build>
</model>
`;
  const rels = `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/></Relationships>`;
  const types = `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/></Types>`;
  return zip([["[Content_Types].xml", types], ["_rels/.rels", rels], ["3D/3dmodel.model", model]]);
}

// ── 3MF as a slicer writes it, and with colour groups ───────────────────────
// slicer.3mf: the production extension, as slicers use it. The root model has
// one object of two components, each naming object 1 of 3D/Objects/part.model
// (a box of 10 x 20 x 30 mm, with the UUIDs and metadata slicers add), the
// second 20 mm along x; the build item moves it. 30 x 20 x 30 mm, 12,000 cubic
// millimetres in two pieces, 24 triangles. With `other`, a third component
// names an object of type other, as Bambu Studio writes them: not drawn, and
// said.
function threemfSlicer({ other = false } = {}) {
  const NS = "http://schemas.microsoft.com/3dmanufacturing/core/2015/02";
  const P = "http://schemas.microsoft.com/3dmanufacturing/production/2015/06";
  const corners = [[0, 0, 0], [10, 0, 0], [10, 20, 0], [0, 20, 0], [0, 0, 30], [10, 0, 30], [10, 20, 30], [0, 20, 30]];
  const quads = [[0, 3, 2, 1], [4, 5, 6, 7], [0, 1, 5, 4], [1, 2, 6, 5], [2, 3, 7, 6], [3, 0, 4, 7]];
  const triangles = quads.flatMap(([a, b, c, d]) => [[a, b, c], [a, c, d]]).map(([a, b, c]) => `<triangle v1="${a}" v2="${b}" v3="${c}"/>`);
  const part = `<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xml:lang="en-US" xmlns="${NS}" xmlns:p="${P}" xmlns:Slicer="http://example.org/package/2021" requiredextensions="p">
 <metadata name="Slicer:3mfVersion">1</metadata>
 <resources>
  <object id="1" p:UUID="00010000-81cb-4c03-9d28-80fed5dfa1dc" type="model"><mesh>
   <vertices>${corners.map(([x, y, z]) => `<vertex x="${x}" y="${y}" z="${z}"/>`).join("")}</vertices>
   <triangles>${triangles.join("")}</triangles>
  </mesh></object>${other ? `
  <object id="3" p:UUID="00010001-81cb-4c03-9d28-80fed5dfa1dc" type="other"><mesh>
   <vertices>${corners.map(([x, y, z]) => `<vertex x="${x}" y="${y}" z="${z}"/>`).join("")}</vertices>
   <triangles>${triangles.join("")}</triangles>
  </mesh></object>` : ""}
 </resources>
 <build/>
</model>
`;
  const root = `<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xml:lang="en-US" xmlns="${NS}" xmlns:p="${P}" xmlns:Slicer="http://example.org/package/2021" requiredextensions="p">
 <metadata name="Application">Slicer-1.0</metadata>
 <resources>
  <object id="2" p:UUID="00000001-61cb-4c03-9d28-80fed5dfa1dc" type="model"><components>
   <component p:path="/3D/Objects/part.model" objectid="1" p:UUID="00010000-b206-40ff-9872-83e8017abed1" transform="1 0 0 0 1 0 0 0 1 0 0 0"/>
   <component p:path="/3D/Objects/part.model" objectid="1" p:UUID="00010001-b206-40ff-9872-83e8017abed1" transform="1 0 0 0 1 0 0 0 1 20 0 0"/>${other ? `
   <component p:path="/3D/Objects/part.model" objectid="3" p:UUID="00010002-b206-40ff-9872-83e8017abed1" transform="1 0 0 0 1 0 0 0 1 0 40 0"/>` : ""}
  </components></object>
 </resources>
 <build p:UUID="2c7c17d8-22b5-4d84-8a50-afdf3ec1c3ab">
  <item objectid="2" p:UUID="00000003-b1ec-4553-aec9-835e5b724bb4" transform="1 0 0 0 1 0 0 0 1 100 100 0" printable="1"/>
 </build>
</model>
`;
  const rel = (target, id) => `<Relationship Target="${target}" Id="${id}" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/>`;
  const rels = (r) => `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${r}</Relationships>`;
  const types = `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/></Types>`;
  return zip([
    ["[Content_Types].xml", types],
    ["_rels/.rels", rels(rel("/3D/3dmodel.model", "rel0"))],
    ["3D/_rels/3dmodel.model.rels", rels(rel("/3D/Objects/part.model", "rel-1"))],
    ["3D/3dmodel.model", root],
    ["3D/Objects/part.model", part],
    ["Metadata/model_settings.config", "<config/>"],
  ]);
}

// colors.3mf: the materials extension's colour group. A box of 2 x 2 x 2 mm
// with a colour at each of its eight corners, which every triangle names by
// its corners' own numbers (p1 p2 p3): red, green and blue among them, blended
// over the faces.
function threemfColors() {
  const NS = "http://schemas.microsoft.com/3dmanufacturing/core/2015/02";
  const M = "http://schemas.microsoft.com/3dmanufacturing/material/2015/02";
  const corners = [[0, 0, 0], [2, 0, 0], [2, 2, 0], [0, 2, 0], [0, 0, 2], [2, 0, 2], [2, 2, 2], [0, 2, 2]];
  const colors = ["#FF0000", "#00FF00", "#0000FF", "#FFFF00", "#FF00FF", "#00FFFF", "#FF8000", "#8000FF"];
  const quads = [[0, 3, 2, 1], [4, 5, 6, 7], [0, 1, 5, 4], [1, 2, 6, 5], [2, 3, 7, 6], [3, 0, 4, 7]];
  const triangles = quads
    .flatMap(([a, b, c, d]) => [[a, b, c], [a, c, d]])
    .map(([a, b, c]) => `<triangle v1="${a}" v2="${b}" v3="${c}" pid="4" p1="${a}" p2="${b}" p3="${c}"/>`);
  const model = `<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xml:lang="en-US" xmlns="${NS}" xmlns:m="${M}">
  <resources>
    <m:colorgroup id="4">${colors.map((c) => `<m:color color="${c}FF"/>`).join("")}</m:colorgroup>
    <object id="1" name="Colours" type="model"><mesh>
      <vertices>${corners.map(([x, y, z]) => `<vertex x="${x}" y="${y}" z="${z}"/>`).join("")}</vertices>
      <triangles>${triangles.join("")}</triangles>
    </mesh></object>
  </resources>
  <build><item objectid="1"/></build>
</model>
`;
  const rels = `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/></Relationships>`;
  const types = `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/></Types>`;
  return zip([["[Content_Types].xml", types], ["_rels/.rels", rels], ["3D/3dmodel.model", model]]);
}

// textured.3mf: the materials extension's texture. A box of 2 x 2 x 2 mm whose
// triangles name the four coordinates of a texture group, on a red PNG that is
// a part of the package.
function threemfTextured() {
  const NS = "http://schemas.microsoft.com/3dmanufacturing/core/2015/02";
  const M = "http://schemas.microsoft.com/3dmanufacturing/material/2015/02";
  const corners = [[0, 0, 0], [2, 0, 0], [2, 2, 0], [0, 2, 0], [0, 0, 2], [2, 0, 2], [2, 2, 2], [0, 2, 2]];
  const quads = [[0, 3, 2, 1], [4, 5, 6, 7], [0, 1, 5, 4], [1, 2, 6, 5], [2, 3, 7, 6], [3, 0, 4, 7]];
  const triangles = quads
    .flatMap(([a, b, c, d]) => [[a, b, c, 0, 1, 2], [a, c, d, 0, 2, 3]])
    .map(([a, b, c, p, q, r]) => `<triangle v1="${a}" v2="${b}" v3="${c}" pid="4" p1="${p}" p2="${q}" p3="${r}"/>`);
  const model = `<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xml:lang="en-US" xmlns="${NS}" xmlns:m="${M}">
  <resources>
    <m:texture2d id="3" path="/3D/Textures/red.png" contenttype="image/png"/>
    <m:texture2dgroup id="4" texid="3"><m:tex2coord u="0" v="0"/><m:tex2coord u="1" v="0"/><m:tex2coord u="1" v="1"/><m:tex2coord u="0" v="1"/></m:texture2dgroup>
    <object id="1" name="Textured" type="model"><mesh>
      <vertices>${corners.map(([x, y, z]) => `<vertex x="${x}" y="${y}" z="${z}"/>`).join("")}</vertices>
      <triangles>${triangles.join("")}</triangles>
    </mesh></object>
  </resources>
  <build><item objectid="1"/></build>
</model>
`;
  const rel = (target, id, type) => `<Relationship Target="${target}" Id="${id}" Type="${type}"/>`;
  const rels = (...all) => `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${all.join("")}</Relationships>`;
  const types = `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/><Default Extension="png" ContentType="image/png"/></Types>`;
  return zip([
    ["[Content_Types].xml", types],
    ["_rels/.rels", rels(rel("/3D/3dmodel.model", "rel0", "http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"))],
    ["3D/_rels/3dmodel.model.rels", rels(rel("/3D/Textures/red.png", "rel1", "http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodeltexture"))],
    ["3D/3dmodel.model", model],
    ["3D/Textures/red.png", solid([255, 0, 0])],
  ]);
}

const px = pixels();
const report = pdf();
write("report.pdf", report);
write("landscape.png", png(px));
write("landscape.tif", tiff(px));
write("quote.csv", "Item;Quantity;Unit price;Total\nRender;120;18,50;2220,00\nGutter joint;1;95,00;95,00\nHandrail fixings;12;4,20;50,40\n");
write("notes.docx", docx());
// Text: Markdown with a link, a hostile Markdown, JSON with a number a parse would round, XML, UTF-16, a binary named .txt, a file past the size limit.
write("notes.txt", "Site visit, north facade\n\tRender cracked above the windows.\n\nNext visit: Monday <b>not bold</b> & more\n");
write(
  "survey.md",
  [
    "# Site survey",
    "",
    "The **north facade** needs *repointing*; see the [guide](https://example.com/guide).",
    "",
    "- render",
    "- gutter joint",
    "  - north-east corner",
    "",
    "| Item | Qty |",
    "|:-----|----:|",
    "| Render | 120 |",
    "",
    "```",
    "make survey",
    "```",
    "",
  ].join("\n"),
);
write(
  "hostile.md",
  [
    "# Hostile <img src=x onerror=\"document.title='pwned'\">",
    "",
    "<script>document.title = 'pwned'</script>",
    "",
    "[run](javascript:document.title='pwned') and [data](data:text/html,x) and [relative](/etc/passwd)",
    "",
    "![tracker](https://evil.example/pixel.png)",
    "",
    "<iframe src=\"https://evil.example/frame\"></iframe>",
    "",
    "Safe: [site](https://example.com/site)",
    "",
  ].join("\n"),
);
write("data.json", '{"id":12345678901234567890,"price":1.10,"items":[{"name":"render","qty":120},{"name":"gutter","qty":1}],"empty":{}}');
write("feed.xml", '<?xml version="1.0"?><feed><entry id="1"><title>Render</title><summary>Cracked &amp; loose</summary></entry><entry id="2"/></feed>');
{
  const text = "Zażółć gęślą jaźń\nsecond line\n";
  const body = Buffer.alloc(text.length * 2);
  for (let i = 0; i < text.length; i++) body.writeUInt16LE(text.charCodeAt(i), i * 2);
  write("utf16.txt", Buffer.concat([Buffer.from([0xff, 0xfe]), body]));
}
write("photo.txt", png(px));
write("page.html", '<!doctype html><html><body onload="document.title=\'pwned\'"><script src="https://evil.example/x.js"></script><img src="https://evil.example/p.png"><p>Hello</p></body></html>');
write("fix.patch", "--- a/walls.txt\n+++ b/walls.txt\n@@ -1,2 +1,2 @@\n north\n-cracked\n+repointed\n");
write("huge.log", Array.from({ length: 120_000 }, (_, i) => `line ${i + 1}: inspection entry for the north facade`).join("\n") + "\n");
write("visit.pptx", pptx());
write("talk.pptx", pptx({ notes: true }));
write("quote.xlsx", xlsx());
write("book.xlsx", xlsx({ notes: true }));
// An SVG with only a viewBox, a script and an image from elsewhere: drawn, neither run nor fetched.
write(
  "logo.svg",
  '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 200 100"><script>parent.postMessage("pwned", "*")</script><rect width="200" height="100" fill="#0a7"/><circle cx="100" cy="50" r="30" fill="#fff"/><image href="https://evil.example/p.png" width="10" height="10"/></svg>',
);
write("house.stl", stl());
write("house.obj", obj());
// A material library with a blue colour and a red image, and the image: beside
// the OBJ, the box is red.
write("textured.obj", texturedObj());
write("textured.mtl", "newmtl skin\nKd 0 0 1\nmap_Kd texture.png\n");
write("texture.png", solid([255, 0, 0]));
write("house.ply", ply());
write("house.glb", glb());
write("house.gltf", gltf());
// Files that must show the error state: a glTF whose buffer is another file,
// an OBJ that is a binary file.
write("external.gltf", gltf({ external: true }));
// Its buffer: given beside it, the model is drawn.
write("house.bin", gltfParts().bin);
write("cloud.ply", cloud());
write("object.obj", Buffer.from([0x4c, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2e, 0x74, 0x65, 0x78, 0x74, 0x00, 0x00, 0x00]));
write("chime.wav", wav());
write("house.ifc", ifc());
write("stray.ifc", ifc({ stray: true }));
// The demo's STEP assembly (demo/examples/generate/make-step.py).
write("bracket.step", fs.readFileSync(path.join(here, "..", "..", "demo", "examples", "files", "step", "bracket.step")));
// The demo's CT phantom (demo/examples/generate/make-dicom.py).
write("phantom-ct.dcm", fs.readFileSync(path.join(here, "..", "..", "demo", "examples", "files", "dicom", "phantom-ct.dcm")));

// The demo's UBL invoice (demo/examples/generate/make-invoice.py).
write("studio-supplies.xml", fs.readFileSync(path.join(here, "..", "..", "demo", "examples", "files", "invoice", "studio-supplies.xml")));
write("props.ifc", ifc({ props: true }));
write("pair.3mf", threemf());
write("slicer.3mf", threemfSlicer());
write("slicer-other.3mf", threemfSlicer({ other: true }));
write("colors.3mf", threemfColors());
write("textured.3mf", threemfTextured());
const plan = fs.readFileSync(path.join(here, "plan.dwg"));
write("plan.dxf", fs.readFileSync(path.join(here, "plan.dxf")));
write("plan.dwg", plan);
// exav-render's drawings of what the renderer draws its own way (cad.spec.ts),
// generated by its tests/fixtures/dwg/make.py.
const engineDrawings = path.join(here, "..", "..", "..", "exav-render", "tests", "fixtures", "dwg");
for (const name of ["wide", "sheets", "viewport_text", "transparency", "not_drawn", "solid_only", "text_many", "halo", "circle", "colours", "xref_sheet", "xref_title", "xref_part", "wipeout_triangle"]) {
  write(`cad-${name}.dxf`, zlib.gunzipSync(fs.readFileSync(path.join(engineDrawings, `${name}.dxf.gz`))));
}
// Split archives (volumes.spec.ts): RAR sets written by the official tool
// (exav-unpack's fixtures; their members are noise.bin and text.txt), a ZIP cut
// in two at a byte, and, where `zip` exists, one it spans over three files.
const rarSets = path.join(here, "..", "..", "..", "exav-unpack", "tests", "fixtures", "rar_volumes");
for (const f of fs.readdirSync(rarSets)) write(f, fs.readFileSync(path.join(rarSets, f)));
const pair = zip([
  ["one.txt", "hello"],
  ["two.txt", "world"],
]);
write("docs.zip.001", pair.subarray(0, pair.length >> 1));
write("docs.zip.002", pair.subarray(pair.length >> 1));
{
  const scratch = fs.mkdtempSync(path.join(out, "span-"));
  try {
    // Incompressible, so that three parts come of it.
    let x = 0x9e3779b9;
    const big = Buffer.alloc(300_000).map(() => ((x = (Math.imul(x, 1664525) + 1013904223) >>> 0), x >>> 24));
    fs.writeFileSync(path.join(scratch, "big.bin"), big);
    fs.writeFileSync(path.join(scratch, "small.txt"), "hello\n");
    execFileSync("zip", ["-q", "-s", "100k", "span.zip", "big.bin", "small.txt"], { cwd: scratch, stdio: "ignore" });
    for (const f of ["span.z01", "span.z02", "span.zip"]) write(f, fs.readFileSync(path.join(scratch, f)));
  } catch {
    console.warn("no zip: the spanned ZIP sample is not written");
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
}
// A drawing and the files it refers to, in an archive (cad.spec.ts): the
// references are found among the members, below the drawing's own folder.
write(
  "project.zip",
  zip([
    ["plans/sheet.dxf", fs.readFileSync(path.join(out, "cad-xref_sheet.dxf"))],
    ["plans/xrefs/title.dwg", fs.readFileSync(path.join(out, "cad-xref_title.dxf"))],
    ["plans/xrefs/part.dwg", fs.readFileSync(path.join(out, "cad-xref_part.dxf"))],
  ]),
);
// A glTF and the buffer it names, in an archive (meshes.spec.ts): in folders,
// the buffer below the document's own.
write(
  "models.zip",
  zip([
    ["models/scene.gltf", gltf({ external: true }).replace('"house.bin"', '"data/house.bin"')],
    ["models/data/house.bin", gltfParts().bin],
  ]),
);
const inner = zip([["photos/landscape.tif", tiff(px)]]);
write(
  "delivery.zip",
  zip([
    ["documents/report.pdf", report],
    ["documents/quote.csv", fs.readFileSync(path.join(out, "quote.csv"))],
    ["drawings/plan.dwg", plan],
    ["photos.zip", inner],
  ]),
);
console.log(`samples written to ${out}`);
