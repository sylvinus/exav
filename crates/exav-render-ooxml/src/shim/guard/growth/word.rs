//! Documents of one repetition each.

use super::package::{Package, png, times};
use super::{Case, Kind};

const NAMESPACES: &str = r#"xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture" xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:dgm="http://schemas.openxmlformats.org/drawingml/2006/diagram" xmlns:v="urn:schemas-microsoft-com:vml""#;
const DOCUMENT: &str = "word/document.xml";
const MAIN: &str = "wordprocessingml.document.main";
const PLAIN: &str = "<w:p><w:r><w:t>word</w:t></w:r></w:p>";
const SIZE: &str = r#"<wp:extent cx="914400" cy="914400"/><wp:docPr id="1" name="d"/>"#;

fn document(body: &str) -> Package {
    Package::default()
        .part(
            DOCUMENT,
            MAIN,
            &format!("<w:document {NAMESPACES}><w:body>{body}</w:body></w:document>"),
        )
        .relation("", "rId1", "officeDocument", DOCUMENT)
}

/// `document` with one more part, called `name` in its relationship.
fn with(document: Package, name: &str, root: &str, content: &str) -> Package {
    document
        .part(
            &format!("word/{name}.xml"),
            &format!("wordprocessingml.{name}"),
            &format!("<w:{root} {NAMESPACES}>{content}</w:{root}>"),
        )
        .relation(DOCUMENT, name, name, &format!("{name}.xml"))
}

fn body(body: &str) -> Vec<u8> {
    document(body).zip()
}

fn paragraph(runs: &str) -> Vec<u8> {
    body(&format!("<w:p>{runs}</w:p>"))
}

fn table(rows: &str) -> Vec<u8> {
    body(&format!("<w:tbl><w:tblPr/>{rows}</w:tbl><w:p/>"))
}

fn row(properties: &str, cells: &str) -> String {
    format!("<w:tr><w:trPr>{properties}</w:trPr>{cells}</w:tr>")
}

fn cell(content: &str) -> String {
    format!("<w:tc><w:tcPr/>{content}</w:tc>")
}

fn drawing(uri: &str, content: &str) -> String {
    format!(
        r#"<w:p><w:r><w:drawing><wp:inline>{SIZE}<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/{uri}">{content}</a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#
    )
}

fn nested_tables(n: usize) -> Vec<u8> {
    let open = r#"<w:tbl><w:tblPr/><w:tr><w:trPr><w:trHeight w:val="300"/></w:trPr><w:tc><w:tcPr><w:vMerge w:val="restart"/><w:textDirection w:val="btLr"/></w:tcPr>"#;
    let close =
        "<w:p/></w:tc></w:tr><w:tr><w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc></w:tr></w:tbl>";
    body(&format!("{}{}<w:p/>", open.repeat(n), close.repeat(n)))
}

fn sections_with_a_header(n: usize) -> Vec<u8> {
    let first = r#"<w:p><w:pPr><w:sectPr><w:headerReference w:type="default" r:id="header"/></w:sectPr></w:pPr></w:p>"#;
    let next = "<w:p><w:pPr><w:sectPr/></w:pPr></w:p>";
    with(
        document(&format!("{first}{}", next.repeat(n))),
        "header",
        "hdr",
        &PLAIN.repeat(n),
    )
    .zip()
}

fn header_references(n: usize) -> Vec<u8> {
    let reference = r#"<w:headerReference w:type="default" r:id="header"/>"#.repeat(n);
    let next = "<w:p><w:pPr><w:sectPr/></w:pPr></w:p>".repeat(n);
    with(
        document(&format!(
            "<w:p><w:pPr><w:sectPr>{reference}</w:sectPr></w:pPr></w:p>{next}"
        )),
        "header",
        "hdr",
        PLAIN,
    )
    .zip()
}

fn uses_of_a_picture(n: usize) -> Vec<u8> {
    let picture = drawing(
        "picture",
        r#"<pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="p"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="image"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="914400" cy="914400"/></a:xfrm><a:prstGeom prst="rect"/></pic:spPr></pic:pic>"#,
    );
    document(&picture.repeat(n))
        .data("word/media/image1.png", png(2000 * n))
        .relation(DOCUMENT, "image", "image", "media/image1.png")
        .zip()
}

fn vml_pictures(n: usize) -> Vec<u8> {
    let shape =
        r#"<w:p><w:r><w:pict><v:shape><v:imagedata r:id="image"/></v:shape></w:pict></w:r></w:p>"#;
    document(&shape.repeat(n))
        .data("word/media/image1.png", png(2000 * n))
        .relation(DOCUMENT, "image", "image", "media/image1.png")
        .zip()
}

fn uses_of_a_chart(n: usize) -> Vec<u8> {
    // Much to read and little to draw.
    let unknown = "<c:ext/>".repeat(n);
    let chart = format!(
        r#"<c:chartSpace {NAMESPACES}><c:chart><c:plotArea><c:layout/><c:lineChart><c:grouping val="standard"/><c:ser><c:idx val="0"/><c:order val="0"/><c:val><c:numRef><c:f>A</c:f><c:numCache><c:ptCount val="1"/><c:pt idx="0"><c:v>1</c:v></c:pt></c:numCache></c:numRef></c:val></c:ser><c:axId val="1"/><c:axId val="2"/></c:lineChart></c:plotArea></c:chart><c:extLst>{unknown}</c:extLst></c:chartSpace>"#
    );
    document(&drawing("chart", r#"<c:chart r:id="chart"/>"#).repeat(n / 10 + 1))
        .part("word/charts/chart1.xml", "drawingml.chart", &chart)
        .relation(DOCUMENT, "chart", "chart", "charts/chart1.xml")
        .zip()
}

fn uses_of_a_smart_art(n: usize) -> Vec<u8> {
    let points = times(n, |i| {
        format!(
            r#"<dgm:pt modelId="{i}"><dgm:t><a:bodyPr/><a:p><a:r><a:t>p</a:t></a:r></a:p></dgm:t></dgm:pt>"#
        )
    });
    let data =
        format!("<dgm:dataModel {NAMESPACES}><dgm:ptLst>{points}</dgm:ptLst></dgm:dataModel>");
    let layout = format!("<dgm:layoutDef {NAMESPACES}><dgm:layoutNode/></dgm:layoutDef>");
    let frame = drawing(
        "diagram",
        r#"<dgm:relIds r:dm="data" r:lo="layout" r:qs="layout" r:cs="layout"/>"#,
    );
    document(&frame.repeat(n / 10 + 1))
        .part("word/diagrams/data1.xml", "drawingml.diagramData", &data)
        .part(
            "word/diagrams/layout1.xml",
            "drawingml.diagramLayout",
            &layout,
        )
        .relation(DOCUMENT, "data", "diagramData", "diagrams/data1.xml")
        .relation(DOCUMENT, "layout", "diagramLayout", "diagrams/layout1.xml")
        .zip()
}

fn numbered_paragraphs(n: usize) -> Vec<u8> {
    let definitions = times(n, |i| {
        format!(
            r#"<w:num w:numId="{}"><w:abstractNumId w:val="0"/></w:num>"#,
            i + 1
        )
    });
    let marker = "a".repeat(n);
    let numbering = format!(
        r#"<w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="{marker}"/></w:lvl></w:abstractNum>{definitions}"#
    );
    let paragraph =
        r#"<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr></w:p>"#;
    with(
        document(&paragraph.repeat(n)),
        "numbering",
        "numbering",
        &numbering,
    )
    .zip()
}

fn styles_with_tabs(n: usize) -> Vec<u8> {
    let tabs = times(n, |i| {
        format!(r#"<w:tab w:val="left" w:pos="{}"/>"#, i * 10)
    });
    let styles = times(n, |i| {
        format!(
            r#"<w:style w:type="paragraph" w:styleId="s{i}"><w:name w:val="s{i}"/><w:basedOn w:val="base"/></w:style>"#
        )
    });
    let base = format!(
        r#"<w:style w:type="paragraph" w:styleId="base"><w:name w:val="base"/><w:pPr><w:tabs>{tabs}</w:tabs></w:pPr></w:style>"#
    );
    with(
        document(PLAIN),
        "styles",
        "styles",
        &format!("{base}{styles}"),
    )
    .zip()
}

fn styles_and_runs(n: usize) -> Vec<u8> {
    let styles = times(n, |i| {
        format!(r#"<w:style w:type="character" w:styleId="s{i}"><w:name w:val="s{i}"/></w:style>"#)
    });
    let runs = times(n, |i| {
        format!(r#"<w:r><w:rPr><w:rStyle w:val="s{i}"/></w:rPr><w:t>word </w:t></w:r>"#)
    });
    with(
        document(&format!("<w:p>{runs}</w:p>")),
        "styles",
        "styles",
        &styles,
    )
    .zip()
}

/// Notes or comments, all of them referred to.
fn notes(n: usize, kind: &str, reference: &str) -> Vec<u8> {
    let ids = 1..=n;
    let notes: String = ids
        .clone()
        .map(|i| format!(r#"<w:{kind} w:id="{i}">{PLAIN}</w:{kind}>"#))
        .collect();
    let runs: String = ids
        .map(|i| format!(r#"<w:p><w:r><w:{reference} w:id="{i}"/></w:r></w:p>"#))
        .collect();
    let part = format!("{kind}s");
    with(document(&runs), &part, &part, &notes).zip()
}

fn footnotes(n: usize) -> Vec<u8> {
    notes(n, "footnote", "footnoteReference")
}

fn endnotes(n: usize) -> Vec<u8> {
    notes(n, "endnote", "endnoteReference")
}

fn long_endnote(n: usize) -> Vec<u8> {
    let run = r#"<w:p><w:r><w:endnoteReference w:id="1"/></w:r></w:p>"#;
    let note = format!(r#"<w:endnote w:id="1">{}</w:endnote>"#, PLAIN.repeat(n));
    with(document(run), "endnotes", "endnotes", &note).zip()
}

fn open_comments(n: usize) -> Vec<u8> {
    let starts = times(n, |i| format!(r#"<w:commentRangeStart w:id="{i}"/>"#));
    let ends = times(n, |i| format!(r#"<w:commentRangeEnd w:id="{i}"/>"#));
    let comments = times(n, |i| {
        format!(r#"<w:comment w:id="{i}" w:author="a">{PLAIN}</w:comment>"#)
    });
    let runs = "<w:r><w:t>word </w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>word </w:t></w:r>";
    let text = format!("<w:p>{starts}{}{ends}</w:p>", runs.repeat(n));
    with(document(&text), "comments", "comments", &comments).zip()
}

fn header_with_page_fields(n: usize) -> Vec<u8> {
    let field = r#"<w:p><w:fldSimple w:instr="PAGE"><w:r><w:t>1</w:t></w:r></w:fldSimple></w:p>"#;
    let pages = r#"<w:p><w:r><w:br w:type="page"/></w:r></w:p>"#.repeat(n);
    let section = r#"<w:sectPr><w:headerReference w:type="default" r:id="header"/></w:sectPr>"#;
    with(
        document(&format!("{pages}{section}")),
        "header",
        "hdr",
        &field.repeat(n / 10 + 1),
    )
    .zip()
}

fn fallback_shapes(n: usize) -> Vec<u8> {
    let path = r#"<a:path w="1" h="1"/>"#.repeat(n);
    let guides = times(256, |i| format!(r#"<a:gd name="g{i}" fmla="val x{i}"/>"#));
    body(&format!(
        r#"<w:p><w:r><w:drawing><wp:inline>{SIZE}<a:graphic><a:graphicData uri="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"><wps:wsp xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"><wps:cNvSpPr/><wps:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="9" cy="9"/></a:xfrm><a:custGeom><a:gdLst>{guides}</a:gdLst><a:pathLst>{path}</a:pathLst></a:custGeom></wps:spPr><wps:bodyPr/></wps:wsp></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#
    ))
}

fn floating_shapes(n: usize) -> Vec<u8> {
    let shape = r#"<w:p><w:r><w:pict><v:rect style="position:absolute;margin-left:9pt;margin-top:9pt;width:20pt;height:20pt"/></w:pict></w:r></w:p>"#;
    body(&shape.repeat(n))
}

fn deleted_controls(n: usize) -> Vec<u8> {
    // The depth and the content each grow.
    let depth = (n as f64).sqrt() as usize / 4;
    let runs = "<w:r><w:delText>x</w:delText></w:r>".repeat(n);
    paragraph(&format!(
        r#"<w:del w:id="1" w:author="a">{}{runs}{}</w:del>"#,
        "<w:sdt><w:sdtContent>".repeat(depth),
        "</w:sdtContent></w:sdt>".repeat(depth)
    ))
}

const fn case(name: &'static str, n: usize, make: fn(usize) -> Vec<u8>) -> Case {
    Case {
        name,
        kind: Kind::Word,
        n,
        make,
    }
}

pub const CASES: &[Case] = &[
    case("word-paragraphs", 5000, |n| body(&PLAIN.repeat(n))),
    case("word-runs", 5000, |n| {
        paragraph(
            &"<w:r><w:t>word </w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>word </w:t></w:r>"
                .repeat(n),
        )
    }),
    case("word-text", 5000, |n| {
        paragraph(&format!("<w:r><w:t>{}</w:t></w:r>", "word ".repeat(n)))
    }),
    case("word-tabs", 5000, |n| {
        paragraph(&format!("<w:r>{}</w:r>", "<w:tab/>".repeat(n)))
    }),
    case("word-tab-leaders", 2000, |n| {
        let stop = r#"<w:tab w:val="right" w:leader="dot" w:pos="31680"/>"#;
        let line = r#"<w:r><w:rPr><w:sz w:val="2"/></w:rPr><w:tab/><w:br/></w:r>"#;
        paragraph(&format!(
            "<w:pPr><w:tabs>{stop}</w:tabs></w:pPr>{}",
            line.repeat(n)
        ))
    }),
    case("word-long-paragraphs", 100, |n| {
        let text = "word ".repeat(1000);
        body(&format!("<w:p><w:r><w:t>{text}</w:t></w:r></w:p>").repeat(n))
    }),
    case("word-line-breaks", 10_000, |n| {
        paragraph(&format!("<w:r>{}</w:r>", "<w:br/>".repeat(n)))
    }),
    case("word-page-breaks", 5000, |n| {
        body(&r#"<w:p><w:r><w:br w:type="page"/></w:r></w:p>"#.repeat(n))
    }),
    case("word-short-pages", 1000, |n| {
        let section = r#"<w:sectPr><w:pgSz w:w="20000" w:h="300"/><w:pgMar w:top="10" w:right="10" w:bottom="10" w:left="10" w:header="0" w:footer="0"/></w:sectPr>"#;
        body(&format!("{}{section}", PLAIN.repeat(n)))
    }),
    case("word-kept-with-next", 1000, |n| {
        body(&"<w:p><w:pPr><w:keepNext/></w:pPr><w:r><w:t>word</w:t></w:r></w:p>".repeat(n))
    }),
    case("word-table-rows", 3000, |n| {
        table(&row("", &cell(PLAIN)).repeat(n))
    }),
    case("word-table-cells", 3000, |n| {
        table(&row("", &cell(PLAIN).repeat(n.min(60))).repeat(n / 60 + 1))
    }),
    case("word-table-grid", 1000, |n| {
        let cells = r#"<w:tc><w:tcPr><w:gridSpan w:val="1000"/></w:tcPr><w:p/></w:tc>"#;
        table(&row("", cells).repeat(n))
    }),
    case("word-table-paragraphs", 2000, |n| {
        table(&row("", &cell(&PLAIN.repeat(n))))
    }),
    case("word-table-header-rows", 200, |n| {
        table(&format!(
            "{}{}",
            row("<w:tblHeader/>", &cell(PLAIN)).repeat(n),
            row("", &cell(PLAIN)).repeat(n)
        ))
    }),
    case("word-nested-tables", 8, nested_tables),
    case("word-sections", 500, |n| {
        let section =
            r#"<w:p><w:pPr><w:sectPr><w:type w:val="continuous"/></w:sectPr></w:pPr></w:p>"#;
        body(&section.repeat(n))
    }),
    case("word-sections-with-header", 200, sections_with_a_header),
    case("word-header-references", 300, header_references),
    case("word-header-page-fields", 200, header_with_page_fields),
    case("word-picture-uses", 50, uses_of_a_picture),
    case("word-vml-picture-uses", 50, vml_pictures),
    case("word-chart-uses", 200, uses_of_a_chart),
    case("word-smart-art-uses", 200, uses_of_a_smart_art),
    case("word-open-fields", 500, |n| {
        body(&r#"<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r></w:p>"#.repeat(n))
    }),
    case("word-numbered-paragraphs", 1000, numbered_paragraphs),
    case("word-styles-with-tabs", 500, styles_with_tabs),
    case("word-styles-and-runs", 1000, styles_and_runs),
    case("word-footnotes", 300, footnotes),
    case("word-endnotes", 300, endnotes),
    case("word-long-endnote", 2000, long_endnote),
    case("word-open-comments", 300, open_comments),
    case("word-property-changes", 500, |n| {
        let caption = "c".repeat(20 * n);
        let changes = r#"<w:tblPrChange w:id="1" w:author="a"><w:tblPr/></w:tblPrChange>"#;
        body(&format!(
            r#"<w:tbl><w:tblPr><w:tblCaption w:val="{caption}"/>{}</w:tblPr>{}</w:tbl><w:p/>"#,
            changes.repeat(n),
            row("", &cell(PLAIN))
        ))
    }),
    case("word-deleted-controls", 2000, deleted_controls),
    case("word-link-tips", 1000, |n| {
        let runs = "<w:r><w:t>word </w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>word </w:t></w:r>";
        paragraph(&format!(
            r#"<w:hyperlink w:anchor="a" w:tooltip="{}">{}</w:hyperlink>"#,
            "t".repeat(10 * n),
            runs.repeat(n)
        ))
    }),
    case("word-floating-shapes", 500, floating_shapes),
    case("word-shape-paths", 500, fallback_shapes),
    case("word-vml-namespaces", 200, |n| {
        let names = times(n, |i| format!(r#" xmlns:a{i}="u{i}""#));
        body(&format!(
            "<w:p{names}>{}</w:p>",
            "<w:r><w:pict><v:rect/></w:pict></w:r>".repeat(n)
        ))
    }),
    case("word-ampersands", 20_000, |n| {
        paragraph(&format!("<w:r><w:t>{}</w:t></w:r>", "&".repeat(n)))
    }),
    case("word-element-names", 2000, |n| {
        paragraph(&times(n, |i| format!("<w:u{i}/>")))
    }),
    case("word-nested-namespaces", 2000, |n| {
        let open = times(n, |i| format!(r#"<w:x xmlns:n{i}="u">"#));
        paragraph(&format!("{open}{}", "</w:x>".repeat(n)))
    }),
    case("word-nested-elements", 100_000, |n| {
        paragraph(&format!("{}{}", "<w:x>".repeat(n), "</w:x>".repeat(n)))
    }),
];
