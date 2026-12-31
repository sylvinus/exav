//! Presentations of one repetition each.

use super::package::{Package, png, times};
use super::{Case, Kind};

const NAMESPACES: &str = r#"xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:dgm="http://schemas.openxmlformats.org/drawingml/2006/diagram""#;
const DECK: &str = "ppt/presentation.xml";
const SLIDE: &str = "ppt/slides/slide1.xml";
const GROUP: &str =
    r#"<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>"#;
const MAP: &str = r#"<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>"#;
const PLACE: &str =
    r#"<a:xfrm><a:off x="100000" y="100000"/><a:ext cx="5000000" cy="3000000"/></a:xfrm>"#;
const RECT: &str = r#"<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>"#;
const FILL: &str = r#"<a:solidFill><a:srgbClr val="808080"/></a:solidFill>"#;

struct Deck {
    /// The `p:sldId` elements.
    slides: String,
    font: String,
    /// The shapes of the slide.
    shapes: String,
}

fn theme(font: &str) -> String {
    let colors = [
        "dk1", "lt1", "dk2", "lt2", "accent1", "accent2", "accent3", "accent4", "accent5",
        "accent6", "hlink", "folHlink",
    ]
    .map(|name| format!(r#"<a:{name}><a:srgbClr val="406080"/></a:{name}>"#))
    .concat();
    let fonts = format!(r#"<a:latin typeface="{font}"/><a:ea typeface=""/><a:cs typeface=""/>"#);
    let fill = r#"<a:solidFill><a:schemeClr val="phClr"/></a:solidFill>"#;
    let line = format!("<a:ln>{fill}</a:ln>").repeat(3);
    let effects = "<a:effectStyle><a:effectLst/></a:effectStyle>".repeat(3);
    let fills = fill.repeat(3);
    format!(
        r#"<a:theme {NAMESPACES} name="t"><a:themeElements><a:clrScheme name="c">{colors}</a:clrScheme><a:fontScheme name="f"><a:majorFont>{fonts}</a:majorFont><a:minorFont>{fonts}</a:minorFont></a:fontScheme><a:fmtScheme name="s"><a:fillStyleLst>{fills}</a:fillStyleLst><a:lnStyleLst>{line}</a:lnStyleLst><a:effectStyleLst>{effects}</a:effectStyleLst><a:bgFillStyleLst>{fills}</a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>"#
    )
}

fn package(deck: &Deck) -> Package {
    let empty = format!("<p:cSld><p:spTree>{GROUP}</p:spTree></p:cSld>");
    let layouts =
        r#"<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="layout"/></p:sldLayoutIdLst>"#;
    Package::default()
        .part(
            DECK,
            "presentationml.presentation.main",
            &format!(
                r#"<p:presentation {NAMESPACES}><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="master"/></p:sldMasterIdLst><p:sldIdLst>{}</p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>"#,
                deck.slides
            ),
        )
        .part(
            "ppt/slideMasters/slideMaster1.xml",
            "presentationml.slideMaster",
            &format!("<p:sldMaster {NAMESPACES}>{empty}{MAP}{layouts}</p:sldMaster>"),
        )
        .part(
            "ppt/slideLayouts/slideLayout1.xml",
            "presentationml.slideLayout",
            &format!("<p:sldLayout {NAMESPACES}>{empty}</p:sldLayout>"),
        )
        .part("ppt/theme/theme1.xml", "theme", &theme(&deck.font))
        .part(SLIDE, "presentationml.slide", &slide(&deck.shapes))
        .relation("", "rId1", "officeDocument", DECK)
        .relation(DECK, "master", "slideMaster", "slideMasters/slideMaster1.xml")
        .relation(DECK, "slide", "slide", "slides/slide1.xml")
        .relation("ppt/slideMasters/slideMaster1.xml", "layout", "slideLayout", "../slideLayouts/slideLayout1.xml")
        .relation("ppt/slideMasters/slideMaster1.xml", "theme", "theme", "../theme/theme1.xml")
        .relation("ppt/slideLayouts/slideLayout1.xml", "master", "slideMaster", "../slideMasters/slideMaster1.xml")
        .relation(SLIDE, "layout", "slideLayout", "../slideLayouts/slideLayout1.xml")
}

fn slide(shapes: &str) -> String {
    format!("<p:sld {NAMESPACES}><p:cSld><p:spTree>{GROUP}{shapes}</p:spTree></p:cSld></p:sld>")
}

fn one_slide(shapes: String) -> Package {
    package(&Deck {
        slides: r#"<p:sldId id="256" r:id="slide"/>"#.into(),
        font: "Arial".into(),
        shapes,
    })
}

fn shapes(shapes: String) -> Vec<u8> {
    one_slide(shapes).zip()
}

fn shape(name: &str, properties: &str, body: &str, paragraphs: &str) -> String {
    let text = if paragraphs.is_empty() {
        String::new()
    } else {
        format!("<p:txBody>{body}{paragraphs}</p:txBody>")
    };
    format!(
        r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="{name}"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr>{PLACE}{properties}</p:spPr>{text}</p:sp>"#
    )
}

fn filled(fill: &str) -> String {
    shape("s", &format!("{RECT}{fill}"), "", "")
}

fn text(paragraphs: &str) -> Vec<u8> {
    shapes(shape("s", RECT, "<a:bodyPr/>", paragraphs))
}

fn run(text: &str) -> String {
    format!("<a:r><a:t>{text}</a:t></a:r>")
}

fn paragraph(runs: &str) -> String {
    format!("<a:p>{runs}</a:p>")
}

fn picture(effects: &str) -> String {
    format!(
        r#"<p:pic><p:nvPicPr><p:cNvPr id="3" name="p"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed="image">{effects}</a:blip><a:stretch><a:fillRect/></a:stretch></p:blipFill><p:spPr>{PLACE}{RECT}</p:spPr></p:pic>"#
    )
}

fn with_image(shapes: String, size: usize) -> Vec<u8> {
    one_slide(shapes)
        .data("ppt/media/image1.png", png(size))
        .relation(SLIDE, "image", "image", "../media/image1.png")
        .zip()
}

fn frame(uri: &str, content: &str) -> String {
    format!(
        r#"<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="4" name="f"/><p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr><p:xfrm><a:off x="0" y="0"/><a:ext cx="5000000" cy="3000000"/></p:xfrm><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/{uri}">{content}</a:graphicData></a:graphic></p:graphicFrame>"#
    )
}

fn different_slides(n: usize) -> Vec<u8> {
    let list = times(n, |i| {
        format!(r#"<p:sldId id="{}" r:id="slide{i}"/>"#, 256 + i)
    });
    let mut deck = package(&Deck {
        slides: list,
        font: "Arial".into(),
        shapes: String::new(),
    });
    for i in 0..n {
        let name = format!("ppt/slides/slide{}.xml", i + 2);
        deck = deck
            .part(&name, "presentationml.slide", &slide(&filled(FILL)))
            .relation(
                &name,
                "layout",
                "slideLayout",
                "../slideLayouts/slideLayout1.xml",
            )
            .relation(
                DECK,
                &format!("slide{i}"),
                "slide",
                &format!("slides/slide{}.xml", i + 2),
            );
    }
    deck.zip()
}

fn one_slide_many_times(n: usize) -> Vec<u8> {
    package(&Deck {
        slides: times(n, |i| {
            format!(r#"<p:sldId id="{}" r:id="slide"/>"#, 256 + i)
        }),
        font: "Arial".into(),
        shapes: filled(FILL).repeat(n),
    })
    .zip()
}

fn long_theme_font(n: usize) -> Vec<u8> {
    let words = run(&"word ".repeat(n));
    package(&Deck {
        slides: r#"<p:sldId id="256" r:id="slide"/>"#.into(),
        font: "A".repeat(20 * n),
        shapes: shape("s", RECT, "<a:bodyPr/>", &paragraph(&words)),
    })
    .zip()
}

fn group_fill(n: usize) -> Vec<u8> {
    let stops = times(n, |i| {
        format!(
            r#"<a:gs pos="{}"><a:srgbClr val="102030"/></a:gs>"#,
            i * 100_000 / n
        )
    });
    let children = filled("<a:grpFill/>").repeat(n);
    shapes(format!(
        r#"<p:grpSp><p:nvGrpSpPr><p:cNvPr id="5" name="g"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:gradFill><a:gsLst>{stops}</a:gsLst><a:lin ang="0"/></a:gradFill></p:grpSpPr>{children}</p:grpSp>"#
    ))
}

fn table(columns: usize, rows: usize) -> Vec<u8> {
    let grid = r#"<a:gridCol w="100000"/>"#.repeat(columns);
    let cell =
        "<a:tc><a:txBody><a:bodyPr/><a:p><a:r><a:t>c</a:t></a:r></a:p></a:txBody><a:tcPr/></a:tc>";
    let row = format!(r#"<a:tr h="100000">{}</a:tr>"#, cell.repeat(columns));
    shapes(frame(
        "table",
        &format!(
            "<a:tbl><a:tblPr/><a:tblGrid>{grid}</a:tblGrid>{}</a:tbl>",
            row.repeat(rows)
        ),
    ))
}

fn chart(content: &str, uses: usize) -> Vec<u8> {
    let xml = format!(
        r#"<c:chartSpace {NAMESPACES}><c:chart><c:plotArea><c:layout/>{content}<c:catAx><c:axId val="1"/><c:delete val="0"/><c:crossAx val="2"/></c:catAx><c:valAx><c:axId val="2"/><c:delete val="0"/><c:crossAx val="1"/></c:valAx></c:plotArea></c:chart></c:chartSpace>"#
    );
    one_slide(frame("chart", r#"<c:chart r:id="chart"/>"#).repeat(uses))
        .part("ppt/charts/chart1.xml", "drawingml.chart", &xml)
        .relation(SLIDE, "chart", "chart", "../charts/chart1.xml")
        .zip()
}

fn series(index: usize, points: usize, extra: &str) -> String {
    let values = times(points, |i| {
        format!(r#"<c:pt idx="{i}"><c:v>{i}</c:v></c:pt>"#)
    });
    format!(
        r#"<c:ser><c:idx val="{index}"/><c:order val="{index}"/>{extra}<c:val><c:numRef><c:f>A</c:f><c:numCache><c:ptCount val="{points}"/>{values}</c:numCache></c:numRef></c:val></c:ser>"#
    )
}

fn lines(series: &str) -> String {
    format!(
        r#"<c:lineChart><c:grouping val="stacked"/>{series}<c:axId val="1"/><c:axId val="2"/></c:lineChart>"#
    )
}

fn chart_label_lines(n: usize) -> Vec<u8> {
    let label = format!("a{}a", "\n".repeat(n));
    let category = format!(
        r#"<c:cat><c:strRef><c:f>A</c:f><c:strCache><c:ptCount val="1"/><c:pt idx="0"><c:v>{label}</c:v></c:pt></c:strCache></c:strRef></c:cat>"#
    );
    chart(
        &format!(
            r#"<c:barChart><c:barDir val="col"/><c:grouping val="clustered"/>{}<c:axId val="1"/><c:axId val="2"/></c:barChart>"#,
            series(0, 1, &category)
        ),
        1,
    )
}

fn chart_number_format(n: usize) -> Vec<u8> {
    let code = format!("{}{}", "#".repeat(n), ".".repeat(n));
    let labels = format!(
        r#"<c:dLbls><c:numFmt formatCode="{code}" sourceLinked="0"/><c:showVal val="1"/></c:dLbls>"#
    );
    chart(&lines(&series(0, 20, &labels)), 1)
}

fn chart_label_overrides(n: usize) -> Vec<u8> {
    let points = "<c:dPt><c:spPr/></c:dPt>".repeat(n);
    let labels = times(n, |i| {
        format!(r#"<c:dLbl><c:idx val="{i}"/><c:showVal val="1"/></c:dLbl>"#)
    });
    chart(
        &lines(&series(
            0,
            5,
            &format!("{points}<c:dLbls>{labels}</c:dLbls>"),
        )),
        1,
    )
}

fn uses_of_a_smart_art(n: usize) -> Vec<u8> {
    let points = times(n, |i| format!(r#"<dgm:pt modelId="{i}"/>"#));
    let data =
        format!("<dgm:dataModel {NAMESPACES}><dgm:ptLst>{points}</dgm:ptLst></dgm:dataModel>");
    let layout = format!("<dgm:layoutDef {NAMESPACES}><dgm:layoutNode/></dgm:layoutDef>");
    let reference = r#"<dgm:relIds r:dm="data" r:lo="layout" r:qs="layout" r:cs="layout"/>"#;
    one_slide(frame("diagram", reference).repeat(n / 10 + 1))
        .part("ppt/diagrams/data1.xml", "drawingml.diagramData", &data)
        .part(
            "ppt/diagrams/layout1.xml",
            "drawingml.diagramLayout",
            &layout,
        )
        .relation(SLIDE, "data", "diagramData", "../diagrams/data1.xml")
        .relation(SLIDE, "layout", "diagramLayout", "../diagrams/layout1.xml")
        .zip()
}

/// Each reference names the same large part and one that is missing.
fn smart_art_without_drawing(n: usize) -> Vec<u8> {
    let points = times(n, |i| format!(r#"<dgm:pt modelId="{i}"/>"#));
    let data =
        format!("<dgm:dataModel {NAMESPACES}><dgm:ptLst>{points}</dgm:ptLst></dgm:dataModel>");
    let mut frames = String::new();
    let mut deck = one_slide(String::new());
    for i in 0..n / 10 + 1 {
        frames += &frame(
            "diagram",
            &format!(r#"<dgm:relIds r:aa="data" r:dm="missing{i}"/>"#),
        );
        deck = deck.relation(
            SLIDE,
            &format!("missing{i}"),
            "diagramData",
            &format!("../diagrams/missing{i}.xml"),
        );
    }
    deck.replace(SLIDE, &slide(&frames))
        .part("ppt/diagrams/data1.xml", "drawingml.diagramData", &data)
        .relation(SLIDE, "data", "diagramData", "../diagrams/data1.xml")
        .zip()
}

fn relationships(n: usize) -> Vec<u8> {
    let mut deck = one_slide(times(n, |i| {
        shape(
            "s",
            RECT,
            "<a:bodyPr/>",
            &format!(
                r#"<a:p><a:r><a:rPr><a:hlinkClick r:id="x{i}"/></a:rPr><a:t>w</a:t></a:r></a:p>"#
            ),
        )
    }));
    for i in 0..n {
        deck = deck.relation(SLIDE, &format!("x{i}"), "slide", "slide1.xml");
    }
    deck.zip()
}

fn far_curves(n: usize) -> Vec<u8> {
    let curve =
        r#"<a:cubicBezTo><a:pt x="1" y="9"/><a:pt x="9" y="1"/><a:pt x="5" y="5"/></a:cubicBezTo>"#;
    let geometry = format!(
        r#"<a:custGeom><a:pathLst><a:path w="10" h="10"><a:moveTo><a:pt x="0" y="0"/></a:moveTo>{}<a:lnTo><a:pt x="100000000" y="0"/></a:lnTo></a:path></a:pathLst></a:custGeom><a:ln w="12700">{FILL}</a:ln>"#,
        curve.repeat(n)
    );
    shapes(shape("s", &geometry, "", ""))
}

fn dashes(n: usize) -> Vec<u8> {
    let width = 1_000_000 * n;
    let line = format!(
        r#"<a:xfrm><a:off x="0" y="0"/><a:ext cx="{width}" cy="0"/></a:xfrm><a:prstGeom prst="line"/><a:ln w="1000" cap="rnd">{FILL}<a:prstDash val="sysDot"/></a:ln>"#
    );
    shapes(format!(
        r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="l"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr>{line}</p:spPr></p:sp>"#
    ))
}

const fn case(name: &'static str, n: usize, make: fn(usize) -> Vec<u8>) -> Case {
    Case {
        name,
        kind: Kind::Slides,
        n,
        make,
    }
}

pub const CASES: &[Case] = &[
    case("slides-slides", 50, different_slides),
    case("slides-slide-uses", 20, one_slide_many_times),
    case("slides-shapes", 1000, |n| shapes(filled(FILL).repeat(n))),
    case("slides-nested-groups", 40, |n| {
        let open = format!("<p:grpSp>{GROUP}");
        shapes(format!(
            "{}{}{}",
            open.repeat(n),
            filled(FILL),
            "</p:grpSp>".repeat(n)
        ))
    }),
    case("slides-placeholders", 500, |n| {
        let one = shape("s", RECT, "<a:bodyPr/>", &paragraph(&run("w")));
        shapes(
            one.replace(
                "<p:nvPr/>",
                r#"<p:nvPr><p:ph type="body" idx="9"/></p:nvPr>"#,
            )
            .repeat(n),
        )
    }),
    case("slides-long-names", 500, |n| {
        let one = shape(&"n".repeat(20 * n), &format!("{RECT}{FILL}"), "", "");
        let others = filled(FILL).repeat(n);
        shapes(format!("{one}{others}"))
    }),
    case("slides-paragraphs", 1000, |n| {
        text(&paragraph(&run("word")).repeat(n))
    }),
    case("slides-runs", 1000, |n| {
        let bold = r#"<a:r><a:rPr b="1" i="1" sz="900"/><a:t>w</a:t></a:r>"#;
        text(&paragraph(&format!("{}{bold}", run("w")).repeat(n)))
    }),
    case("slides-text", 5000, |n| {
        text(&paragraph(&run(&"word ".repeat(n))))
    }),
    case("slides-hyphens", 2000, |n| {
        text(&paragraph(&run(&"a-1 ".repeat(n))))
    }),
    case("slides-both-directions", 1000, |n| {
        let words = run(&"a\u{5d0}".repeat(n));
        let line = format!(r#"<a:p><a:pPr rtl="1"/>{words}</a:p>"#);
        shapes(shape("s", RECT, r#"<a:bodyPr wrap="none"/>"#, &line))
    }),
    case("slides-number-fields", 500, |n| {
        text(&paragraph(
            &r#"<a:fld id="{0}" type="slidenum"><a:t>1</a:t></a:fld>"#.repeat(n),
        ))
    }),
    case("slides-theme-font", 1000, long_theme_font),
    case("slides-gradient-stops", 1000, |n| {
        let stops = times(n, |i| {
            format!(
                r#"<a:gs pos="{}"><a:srgbClr val="102030"/></a:gs>"#,
                i * 100_000 / n
            )
        });
        shapes(filled(&format!(
            r#"<a:gradFill><a:gsLst>{stops}</a:gsLst><a:lin ang="0"/></a:gradFill>"#
        )))
    }),
    case("slides-group-fill", 200, group_fill),
    case("slides-color-changes", 1000, |n| {
        let changes = r#"<a:tint val="99000"/>"#.repeat(n);
        let fill =
            format!(r#"<a:solidFill><a:srgbClr val="808080">{changes}</a:srgbClr></a:solidFill>"#);
        shapes(filled(&fill))
    }),
    case("slides-table-columns", 500, |n| table(n, 1)),
    case("slides-table-rows", 500, |n| table(1, n)),
    case("slides-picture-uses", 50, |n| {
        with_image(picture("").repeat(n), 2000 * n)
    }),
    case("slides-picture-effects", 100, |n| {
        with_image(picture(&"<a:grayscl/>".repeat(n)), 1000 * n)
    }),
    case("slides-tiles", 50, |n| {
        let tile = r#"<a:blipFill><a:blip r:embed="image"/><a:tile tx="0" ty="0" sx="1000" sy="1000" algn="tl"/></a:blipFill>"#;
        with_image(filled(tile).repeat(n), 2500)
    }),
    case("slides-shadows", 50, |n| {
        let shadow = r#"<a:effectLst><a:outerShdw blurRad="300000" dist="100000"><a:srgbClr val="000000"/></a:outerShdw></a:effectLst>"#;
        shapes(filled(&format!("{FILL}{shadow}")).repeat(n))
    }),
    case("slides-chart-uses", 100, |n| {
        // Much to read and little to draw.
        let unknown = format!("<c:extLst>{}</c:extLst>", "<c:ext/>".repeat(n));
        chart(&lines(&series(0, 1, &unknown)), n / 10 + 1)
    }),
    case("slides-chart-points", 1000, |n| {
        chart(&lines(&series(0, n, "")), 1)
    }),
    case("slides-chart-series", 50, |n| {
        chart(&lines(&times(n, |i| series(i, 10, ""))), 1)
    }),
    case("slides-chart-plot-groups", 10, |n| {
        chart(&lines(&series(0, 200, "")).repeat(n), 1)
    }),
    case("slides-chart-label-lines", 5000, chart_label_lines),
    case("slides-chart-number-format", 5000, chart_number_format),
    case("slides-chart-label-overrides", 500, chart_label_overrides),
    case("slides-smart-art-uses", 200, uses_of_a_smart_art),
    case(
        "slides-smart-art-without-drawing",
        200,
        smart_art_without_drawing,
    ),
    case("slides-relationships", 500, relationships),
    case("slides-far-curves", 500, far_curves),
    case("slides-dashes", 100, dashes),
    case("slides-attributes", 5000, |n| {
        shapes(r#"<a:x b=""/>"#.repeat(n))
    }),
];
