//! Each test has a thread, and so a worker, of its own. Pages are 100 by 100
//! points unless said.

use exav_render::draw::{DrawLimits, View, draw};
use exav_render::pdf::{Document, Use, load};

use super::*;

mod by_pieces;

const WHITE: f64 = 0xFFFF_FFFFu32 as f64;

/// A document of pages with these contents, and the objects `extra`, numbered
/// after them.
fn pdf(catalog: &str, contents: &[&str], page_extra: &str, extra: &[String]) -> Vec<u8> {
    let kids: Vec<String> = (0..contents.len())
        .map(|i| format!("{} 0 R", 3 + 2 * i))
        .collect();
    let mut objects = vec![
        format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>"),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            contents.len()
        ),
    ];
    for (i, content) in contents.iter().enumerate() {
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents {} 0 R {page_extra} >>",
            4 + 2 * i
        ));
        objects.push(format!(
            "<< /Length {} >>\nstream\n{content}\nendstream",
            content.len()
        ));
    }
    objects.extend_from_slice(extra);
    let mut out = "%PDF-1.7\n".to_string();
    let mut table = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for (i, object) in objects.iter().enumerate() {
        table.push_str(&format!("{:010} 00000 n \n", out.len()));
        out.push_str(&format!("{} 0 obj\n{object}\nendobj\n", i + 1));
    }
    let start = out.len();
    out.push_str(&table);
    out.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n",
        objects.len() + 1
    ));
    out.into_bytes()
}

/// Squares, a clip, saved states: enough instructions to be cut anywhere.
fn drawing() -> Vec<u8> {
    let content = "q 1 0 0 rg 5 5 40 40 re f Q q 10 10 70 70 re W n 0 0 1 rg \
30 30 60 60 re f q 0 g 8 w 0 0 m 100 100 l S Q Q 0 1 0 rg 60 5 30 20 re f";
    pdf("", &[content, "0 g 10 10 20 20 re f"], "", &[])
}

/// The standard fonts no test waits for: the module keeps what one thread gave
/// for all.
const NOT_GIVEN: [&str; 2] = ["FoxitFixedBoldItalic.pfb", "FoxitDingbats.pfb"];

fn font_file(name: &str) -> Vec<u8> {
    let assets = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../exav-render-pdf/src/hayro/font/assets/"
    );
    std::fs::read(format!("{assets}{name}")).unwrap()
}

fn open(data: Vec<u8>) {
    for name in handed::FILES {
        if !NOT_GIVEN.contains(&name) {
            handed::set(name, font_file(name));
        }
    }
    open_document(data, None).unwrap();
}

fn tile_of(page: f64, x: f64, y: f64, side: f64) -> Result<Drawn, Kind> {
    opened(|o| o.tile(page, 1.0, x, y, side, side, WHITE, None, None))
}

/// The page as exav-render draws it, without the worker.
fn native(data: Vec<u8>, page: u32) -> Vec<u8> {
    let limits = DrawLimits::default();
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    let scene = document.scene(page, Use::Screen).unwrap();
    draw(&scene, &View::page(scene.size, 1.0), &limits, &|| false)
        .unwrap()
        .pixels
}

#[test]
fn open_says_the_pages_or_why_not() {
    let fail = |data: &[u8], password| open_document(data.to_vec(), password).err().unwrap();
    assert_eq!(fail(b"%PDF-1.7\nnothing", None), Kind::Damaged);
    let locked = include_bytes!("../../../exav-unpack/test_data/pdf/aes256_encrypted.pdf");
    assert_eq!(fail(locked, None), Kind::Password);
    assert_eq!(fail(locked, Some("wrong")), Kind::WrongPassword);
    let unread = String::from_utf8_lossy(&drawing())
        .replace(
            "/Root 1 0 R",
            "/Root 1 0 R /ID [<00> <00>] /Encrypt << /Filter /Other /V 1 /R 2 >>",
        )
        .into_bytes();
    assert_eq!(fail(&unread, None), Kind::Unsupported);
    assert_eq!(opened(|o| o.page_size(0.0)).err(), Some(Kind::State));
    let pages = open_document(locked.to_vec(), Some("user123")).unwrap();
    assert_eq!(pages, "{\"pages\":1,\"warnings\":[]}");
    assert_eq!(fail(&drawing(), None), Kind::State);
}

#[test]
fn a_picture_may_take_512_mib_unless_told_otherwise() {
    assert_eq!(Worker::default().limits.max_buffer_bytes, Some(512 << 20));
}

#[test]
fn a_tile_is_the_page_as_exav_render_draws_it() {
    open(drawing());
    let whole = tile_of(0.0, 0.0, 0.0, 100.0).unwrap();
    assert_eq!(whole.pixels, native(drawing(), 0));
    assert_eq!(whole.gaps, []);
    let part = tile_of(0.0, 20.0, 30.0, 50.0).unwrap();
    for row in 0..50 {
        let from = ((30 + row) * 100 + 20) * 4;
        assert_eq!(
            part.pixels[row * 200..][..200],
            whole.pixels[from..][..200],
            "row {row}"
        );
    }
    assert_eq!(opened(|o| o.page_size(1.0)).unwrap(), [100.0, 100.0]);
}

#[test]
fn slices_of_no_time_end_with_the_same_picture() {
    open(drawing());
    assert!(!opened(|o| o.begin(0.0, "screen", 0.0)).unwrap());
    let mut slices = 1;
    while !opened(|o| o.resume(0.0)).unwrap() {
        slices += 1;
        assert!(slices < 100);
    }
    assert!(slices > 10, "{slices}");
    let cut = tile_of(0.0, 0.0, 0.0, 100.0).unwrap();
    assert_eq!(cut.pixels, native(drawing(), 0));
    assert_eq!(cut.gaps, []);
    assert_eq!(opened(|o| o.resume(0.0)).err(), Some(Kind::State));
}

#[test]
fn a_cancelled_or_unfinished_page_is_drawn_whole() {
    open(drawing());
    assert!(!opened(|o| o.begin(0.0, "screen", 0.0)).unwrap());
    opened(|o| {
        o.run = None;
        Ok(())
    })
    .unwrap();
    assert_eq!(opened(|o| o.resume(0.0)).err(), Some(Kind::State));
    assert_eq!(
        tile_of(0.0, 0.0, 0.0, 100.0).unwrap().pixels,
        native(drawing(), 0)
    );
    // A page begun over an unfinished one, and a tile of one not finished.
    opened(|o| o.begin(1.0, "print", 0.0)).unwrap();
    opened(|o| o.begin(0.0, "print", 0.0)).unwrap();
    let print = opened(|o| o.tile(0.0, 1.0, 0.0, 0.0, 100.0, 100.0, WHITE, None, Some("print")));
    assert_eq!(print.unwrap().pixels, native(drawing(), 0));
    opened(|o| {
        assert!(o.run.is_none(), "the tile finished the run");
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_page_out_of_time_says_so_in_its_tiles() {
    set_limits(1e8, 1e8, 1e8, 1e8, 0.0, 1e8).unwrap();
    open(drawing());
    assert!(opened(|o| o.begin(0.0, "screen", f64::INFINITY)).unwrap());
    let late = tile_of(0.0, 0.0, 0.0, 100.0).unwrap();
    assert_eq!(late.gaps, [Gap::Time]);
    opened(|o| {
        assert!(o.held.as_ref().unwrap().scene.gaps.contains(&Gap::Time));
        Ok(())
    })
    .unwrap();
}

#[test]
fn limits_are_those_given_before_open() {
    set_limits(100.0, 1e8, 1e8, 1e8, f64::INFINITY, 1e8).unwrap();
    open(drawing());
    assert_eq!(tile_of(0.0, 0.0, 0.0, 11.0).err(), Some(Kind::Limit));
    assert!(tile_of(0.0, 0.0, 0.0, 10.0).is_ok());
    assert_eq!(
        set_limits(1.0, 1.0, 1.0, 1.0, 1.0, 1.0).err(),
        Some(Kind::State)
    );
}

/// A page whose only mark is the icon of a sticky note, and the page without it.
fn noted() -> (Vec<u8>, Vec<u8>) {
    let note = "/Annots [<< /Type /Annot /Subtype /Text /Rect [40 40 60 60] >>]";
    (pdf("", &[""], note, &[]), pdf("", &[""], "", &[]))
}

#[test]
fn a_sticky_note_has_its_icon() {
    let (with, blank) = noted();
    open(with);
    let tile = tile_of(0.0, 0.0, 0.0, 100.0).unwrap();
    assert_ne!(tile.pixels, native(blank, 0));
}

#[test]
fn notes_turned_off_before_open_have_no_icon() {
    let (with, blank) = noted();
    show_notes(false).unwrap();
    open(with);
    let tile = tile_of(0.0, 0.0, 0.0, 100.0).unwrap();
    assert_eq!(tile.pixels, native(blank, 0));
    assert_eq!(show_notes(true).err(), Some(Kind::State));
}

#[test]
fn pictures_kept_are_bounded_as_said_before_open() {
    // A grey JPEG of 64 by 64.
    let jpeg = "ffd8ffe000104a46494600010100000100010000ffdb0043001b12141714111b17\
16171e1c1b2028422b28252528513a3d3042605565645f555d5b6a7899816a7190735b5d85b586\
909ea3abadab6780bcc9baa6c799a8aba4ffc0000b080040004001011100ffc400150001010000\
0000000000000000000000000006ffc40014100100000000000000000000000000000000ffda00\
08010100003f009900000000000000000000000000000001ffd9";
    let image = format!(
        "<< /Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray \
/BitsPerComponent 8 /Filter [/ASCIIHexDecode /DCTDecode] /Length {} >>\nstream\n{jpeg}>\nendstream",
        jpeg.len() + 1
    );
    let resources = "/Resources << /XObject << /I 5 0 R >> >>";
    keep_pictures(0.0).unwrap();
    open(pdf(
        "",
        &["q 100 0 0 100 0 0 cm /I Do Q"],
        resources,
        &[image],
    ));
    tile_of(0.0, 0.0, 0.0, 100.0).unwrap();
    assert_eq!(opened(|o| Ok(o.document.kept_pictures().0)), Ok(0));
    assert_eq!(keep_pictures(1.0).err(), Some(Kind::State));
}

#[test]
fn a_file_over_its_limit_is_not_opened() {
    set_limits(1e8, 1e8, 1e8, 1e8, 20.0, 10.0).unwrap();
    assert_eq!(open_document(drawing(), None).err(), Some(Kind::Limit));
}

#[test]
fn bad_numbers_are_refused() {
    for bad in [f64::NAN, -1.0, f64::NEG_INFINITY] {
        for at in 0..6 {
            let mut v = [1.0; 6];
            v[at] = bad;
            let got = set_limits(v[0], v[1], v[2], v[3], v[4], v[5]);
            assert_eq!(got, Err(Kind::Argument), "limit {at} {bad}");
        }
    }
    open(drawing());
    for (page, kind) in [
        (f64::NAN, Kind::Argument),
        (f64::INFINITY, Kind::Argument),
        (-1.0, Kind::Argument),
        (0.5, Kind::Argument),
        (1e300, Kind::Argument),
        (2.0, Kind::Page),
    ] {
        assert_eq!(opened(|o| o.page_size(page)).err(), Some(kind), "{page}");
        assert_eq!(opened(|o| o.links(page)).err(), Some(kind), "{page}");
    }
    // page, scale, x, y, width, height, background
    let good = [0.0, 1.0, 0.0, 0.0, 10.0, 10.0, WHITE];
    let tile = |v: [f64; 7], layers: Option<&str>, use_: Option<&str>| {
        opened(|o| o.tile(v[0], v[1], v[2], v[3], v[4], v[5], v[6], layers, use_)).map(|_| ())
    };
    assert_eq!(tile(good, None, None), Ok(()));
    for (at, bad) in [
        (1, 0.0),
        (1, -1.0),
        (1, f64::NAN),
        (1, f64::INFINITY),
        (1, 1e7),
        (2, f64::NAN),
        (2, 1e300),
        (3, f64::NEG_INFINITY),
        (4, 0.0),
        (4, 65536.0),
        (4, 1.5),
        (5, 0.0),
        (5, 65536.0),
        (6, -1.0),
        (6, 4_294_967_296.0),
        (6, f64::NAN),
    ] {
        let mut v = good;
        v[at] = bad;
        assert_eq!(tile(v, None, None), Err(Kind::Argument), "{at} {bad}");
    }
    // The ends of what is accepted.
    for (at, edge) in [(1, 1e6), (1, 1e-9), (2, -1e9), (3, 1e9)] {
        let mut v = good;
        v[at] = edge;
        assert_eq!(tile(v, None, None), Ok(()), "{at} {edge}");
    }
    let wide = [0.0, 1.0, 0.0, 0.0, 65535.0, 65535.0, WHITE];
    assert_eq!(tile(wide, None, None), Err(Kind::Limit));
    for layers in ["x", "1", "1.x", "-1.0", "1.0,,y"] {
        assert_eq!(
            tile(good, Some(layers), None),
            Err(Kind::Argument),
            "{layers}"
        );
    }
    assert_eq!(tile(good, Some(""), Some("paper")), Err(Kind::Argument));
    assert_eq!(opened(|o| o.begin(0.0, "paper", 0.0)), Err(Kind::Argument));
    assert_eq!(
        opened(|o| o.begin(0.0, "screen", f64::NAN)),
        Err(Kind::Argument)
    );
    assert_eq!(opened(|o| o.resume(-1.0)), Err(Kind::Argument));
    assert_eq!(opened(|o| o.find(0.0, "a", 8.0)), Err(Kind::Argument));
    assert_eq!(opened(|o| o.outline(f64::NAN, 1.0)), Err(Kind::Argument));
    assert_eq!(opened(|o| o.outline(1.0, -1.0)), Err(Kind::Argument));
    for id in ["", "d", "d0", "x0", "d-1", "d99999999999999999999"] {
        assert_eq!(opened(|o| Ok(o.destination(id))), Ok(None), "{id}");
    }
}

#[test]
fn hidden_layers_are_those_named() {
    let extra = ["<< /Type /OCG /Name (Top) >>".to_string()];
    open(pdf(
        "/OCProperties << /OCGs [5 0 R] /D << /Order [5 0 R] >> >>",
        &["/OC /L BDC 0 g 0 0 100 100 re f EMC"],
        "/Resources << /Properties << /L 5 0 R >> >>",
        &extra,
    ));
    let layers = opened(|o| Ok(o.layers())).unwrap();
    assert_eq!(
        layers,
        "{\"layers\":[{\"id\":\"5.0\",\"name\":\"Top\",\"view\":true,\"print\":true}],\
\"order\":[{\"level\":0,\"layer\":0}],\"radioGroups\":[]}"
    );
    let first = |hidden: Option<&str>| {
        opened(|o| o.tile(0.0, 1.0, 0.0, 0.0, 4.0, 4.0, WHITE, hidden, None))
            .unwrap()
            .pixels[0]
    };
    assert_eq!(first(None), 0);
    assert_eq!(first(Some("")), 0);
    assert_eq!(first(Some("5.0")), 255);
}

#[test]
fn text_is_one_string_with_offsets() {
    let font =
        "/Resources << /Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>";
    open(pdf(
        "",
        &["BT /F 10 Tf 10 50 Td (Hello) Tj 0 -20 Td (World) Tj ET"],
        font,
        &[],
    ));
    let page = opened(|o| o.text(0.0)).unwrap();
    let data = text_data(page);
    assert_eq!(data.text, "HelloWorld");
    assert_eq!(data.starts, [0, 5, 10]);
    assert_eq!(data.runs.len(), 2 * RUN_STRIDE);
    assert_eq!(data.edges.len(), 20);
    assert_eq!(data.order, [0, 1]);
    // Where the first run starts, its size, and no marked content.
    assert_eq!(&data.runs[4..7], [10.0, 50.0, 10.0]);
    assert_eq!(data.runs[9], -1.0);
    let found = opened(|o| o.find(0.0, "world", 3.0)).unwrap();
    assert!(found.starts_with("{\"matches\":[[[10,62,"), "{found}");
    assert_eq!(
        opened(|o| o.find(0.0, "world", 0.0)).unwrap(),
        "{\"matches\":[],\"gaps\":[]}"
    );
}

/// Offsets count as JavaScript counts a string.
#[test]
fn offsets_are_in_utf16_units() {
    let map = "1 begincodespacerange <00> <FF> endcodespacerange \
1 beginbfchar <41> <D835DC00> endbfchar";
    let cmap = format!("<< /Length {} >>\nstream\n{map}\nendstream", map.len());
    let font = "/Resources << /Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica \
/ToUnicode 5 0 R >> >> >>";
    open(pdf("", &["BT /F 10 Tf 10 50 Td (AA) Tj ET"], font, &[cmap]));
    let data = text_data(opened(|o| o.text(0.0)).unwrap());
    assert_eq!(data.text, "\u{1D400}\u{1D400}");
    assert_eq!(data.starts, [0, 4]);
    assert_eq!(data.edges.len(), 4);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An outline whose root and only entry are in an object stream that decodes
/// to more than 300 bytes.
fn outline_in_an_object_stream() -> Vec<u8> {
    let root = "<< /Type /Outlines /First 5 0 R /Last 5 0 R >>";
    let item = "<< /Title (One) /Parent 4 0 R >>";
    let header = format!("4 0 5 {} ", root.len() + 1);
    let packed = format!("{header}{root} {item}{}", " ".repeat(300));
    let in_file = [
        "<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>".to_string(),
    ];
    let mut out = "%PDF-1.7\n".to_string();
    let entry = |kind: u8, at: usize, index: u8| {
        let mut entry = vec![kind];
        entry.extend((at as u32).to_be_bytes());
        entry.push(index);
        entry
    };
    let mut table = entry(0, 0, 0);
    for (i, object) in in_file.iter().enumerate() {
        table.extend(entry(1, out.len(), 0));
        out.push_str(&format!("{} 0 obj\n{object}\nendobj\n", i + 1));
    }
    table.extend([entry(2, 6, 0), entry(2, 6, 1), entry(1, out.len(), 0)].concat());
    let data = hex(packed.as_bytes());
    out.push_str(&format!(
        "6 0 obj\n<< /Type /ObjStm /N 2 /First {} /Filter /ASCIIHexDecode /Length {} >>\n\
stream\n{data}\nendstream\nendobj\n",
        header.len(),
        data.len()
    ));
    let start = out.len();
    table.extend(entry(1, start, 0));
    let data = hex(&table);
    out.push_str(&format!(
        "7 0 obj\n<< /Type /XRef /Size 8 /Root 1 0 R /W [1 4 1] /Filter /ASCIIHexDecode \
/Length {} >>\nstream\n{data}\nendstream\nendobj\nstartxref\n{start}\n%%EOF\n",
        data.len()
    ));
    out.into_bytes()
}

#[test]
fn the_object_size_limit_holds_before_any_page() {
    set_limits(1e8, 1e8, 300.0, 1e8, 20.0, 1e8).unwrap();
    open(outline_in_an_object_stream());
    let outline = opened(|o| o.outline(3.0, 200.0)).unwrap();
    assert!(!outline.contains("One"), "{outline}");
}

#[test]
fn an_object_stream_within_the_limit_is_read() {
    open(outline_in_an_object_stream());
    let outline = opened(|o| o.outline(3.0, 200.0)).unwrap();
    assert!(outline.contains("One"), "{outline}");
}

/// A turned page, an outline, links, a note, labels and a tagged paragraph.
fn answers() -> Vec<u8> {
    let catalog = "/Outlines 5 0 R /PageLabels << /Nums [0 << /S /r >>] >> \
/StructTreeRoot 9 0 R /Lang (en)";
    let extra = [
        "<< /Type /Outlines /First 6 0 R /Last 6 0 R >>".to_string(),
        "<< /Title (One) /Parent 5 0 R /Dest [3 0 R /XYZ 10 90 null] /First 7 0 R /Last 7 0 R >>"
            .to_string(),
        "<< /Title (Two) /Parent 6 0 R /A << /S /URI /URI (https://example.org/) >> >>".to_string(),
        "<< /Type /Annot /Subtype /Link /Rect [10 20 30 40] /Dest [3 0 R /FitH 90] >>".to_string(),
        "<< /Type /StructTreeRoot /K 10 0 R >>".to_string(),
        "<< /Type /StructElem /S /Document /P 9 0 R /K 11 0 R >>".to_string(),
        "<< /Type /StructElem /S /P /P 10 0 R /Pg 3 0 R /Alt (words) /K 0 >>".to_string(),
        "<< /Type /Annot /Subtype /Text /Rect [0 0 10 10] /Contents (note) /T (me) \
/M (D:20260102030405+01'00') >>"
            .to_string(),
    ];
    pdf(
        catalog,
        &["/P << /MCID 0 >> BDC 0 g 0 0 1 1 re f EMC"],
        "/Rotate 90 /Annots [8 0 R 12 0 R]",
        &extra,
    )
}

#[test]
fn what_the_file_says_about_itself() {
    open(answers());
    let outline = opened(|o| o.outline(3.0, 200.0)).unwrap();
    assert_eq!(
        outline,
        "{\"entries\":[{\"level\":0,\"title\":\"One\",\"dest\":\"d0\"},\
{\"level\":1,\"title\":\"Two\",\"url\":\"https://example.org/\"}]}"
    );
    let top = opened(|o| o.outline(1.0, f64::INFINITY)).unwrap();
    assert!(
        !top.contains("Two") && top.ends_with("\"cut\":true}"),
        "{top}"
    );
    assert_eq!(opened(|o| o.outline(0.0, 200.0)).unwrap().find("One"), None);
    // The page is turned: user space's x runs down the page as shown, its y to
    // the right.
    assert_eq!(
        opened(|o| Ok(o.destination("d0"))).unwrap().unwrap(),
        "{\"page\":0,\"fit\":\"XYZ\",\"x\":90,\"y\":10}"
    );
    assert_eq!(
        opened(|o| o.links(0.0)).unwrap(),
        "{\"links\":[{\"areas\":[[20,10,20,20]],\"dest\":\"d1\"}]}"
    );
    assert_eq!(
        opened(|o| Ok(o.destination("d1"))).unwrap().unwrap(),
        "{\"page\":0,\"fit\":\"FitH\",\"x\":90}"
    );
    assert_eq!(opened(|o| Ok(o.labels())).unwrap(), "{\"labels\":[\"i\"]}");
    let notes = opened(|o| o.notes(0.0)).unwrap();
    // The sticky note's place holds its icon, 20 a side from the rectangle's
    // upper left corner, upright on the turned page.
    assert!(
        notes.contains("\"type\":\"Text\",\"area\":[10,0,20,20]")
            && notes.contains("\"author\":\"me\",\"contents\":\"note\"")
            && notes.contains("\"date\":\"2026-01-02T03:04:05+01:00\""),
        "{notes}"
    );
    assert_eq!(
        opened(|o| o.structure(0.0)).unwrap(),
        "{\"elements\":[{\"role\":\"Document\"},{\"role\":\"P\",\"parent\":0,\"alt\":\"words\"}],\
\"content\":[[0,1]],\"lang\":\"en\"}"
    );
    let info = opened(|o| Ok(o.info())).unwrap();
    assert_eq!(info, "{\"pages\":1,\"language\":\"en\"}");
}

/// `/F 16` is `NoRotate`: the box turns about its upper left corner with the
/// icon drawn there, and stays with the page without the flag.
#[test]
fn a_link_that_does_not_rotate_keeps_its_box_upright() {
    // The same box twice, the second with `NoRotate`.
    let link = |flags: u32| {
        format!("<< /Subtype /Link /Rect [10 20 30 40] /F {flags} /A << /S /URI /URI (u) >> >> ")
    };
    let annots = format!("/Rotate 90 /Annots [{}{}]", link(0), link(16));
    open(pdf("", &[""], &annots, &[]));
    let links = opened(|o| o.links(0.0)).unwrap();
    let at = |area: &str| links.find(area);
    // A turn of a quarter leaves a last digit.
    let (turned, upright) = (at("[20,10,20,20]"), at("[40,10,20,20"));
    assert!(turned.is_some() && turned < upright, "{links}");
}

/// `/F 2` is `Hidden`, `/F 32` `NoView`. A reply is flagged so by the programs
/// that make it, and is read all the same.
#[test]
fn a_note_not_to_be_viewed_is_hidden_and_a_reply_is_not() {
    let annots = "/Annots [\
<< /Subtype /Text /Rect [0 0 9 9] /Contents (seen) /F 4 >> \
<< /Subtype /Text /Rect [0 0 9 9] /Contents (off) /F 2 >> \
<< /Subtype /Text /Rect [0 0 9 9] /Contents (away) /F 32 >> \
<< /Subtype /Text /Rect [0 0 9 9] /Contents (reply) /F 30 /IRT 2 0 R >>]";
    open(pdf("", &[""], annots, &[]));
    let notes = opened(|o| o.notes(0.0)).unwrap();
    let hidden: Vec<bool> = notes
        .split("\"type\"")
        .skip(1)
        .map(|note| note.contains("\"hidden\":true"))
        .collect();
    assert_eq!(hidden, [false, true, true, false], "{notes}");
}

#[test]
fn a_font_the_page_lacks_is_said_and_drawn_with_once_given() {
    let font = "/Resources << /Font << /F << /Type /Font /Subtype /Type0 /BaseFont /Unknown \
/Encoding /UniJIS-UCS2-H /DescendantFonts [<< /Type /Font /Subtype /CIDFontType0 \
/BaseFont /Unknown /CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 6 >> \
/FontDescriptor << /Type /FontDescriptor /FontName /Unknown /Flags 4 >> >>] >> >> >>";
    let data = pdf("", &["BT /F 80 Tf 10 20 Td <3042> Tj ET"], font, &[]);
    let latin = br#"{"fonts":[{"file":"latin","family":"Arimo","weight":400}]}"#;
    let package = br#"{"fonts":[{"file":"sans","family":"Noto Sans JP","weight":400}]}"#;
    assert_eq!(set_fonts(latin, Some(package)), Ok(true));
    open(data);
    let record = || opened(|o| o.begin(0.0, "screen", f64::INFINITY)).unwrap();
    record();
    assert_eq!(wanted_fonts(), ["sans"]);
    assert!(lacks_fonts());
    let sans = include_bytes!("../../../exav-render/tests/fixtures/fonts/sans-jp.ttf");
    assert_eq!(add_font("sans", sans.to_vec()), Ok(true));
    apply_fonts().unwrap();
    record();
    assert!(wanted_fonts().is_empty() && !lacks_fonts());
}

#[test]
fn a_picture_of_a_glyph_is_taken_for_a_character_listed() {
    let font = "/Resources << /Font << /F << /Type /Font /Subtype /Type0 /BaseFont /Unknown \
/Encoding /UniJIS-UCS2-H /DescendantFonts [<< /Type /Font /Subtype /CIDFontType0 \
/BaseFont /Unknown /CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 6 >> \
/FontDescriptor << /Type /FontDescriptor /FontName /Unknown /Flags 6 >> >>] >> >> >>";
    let data = pdf("", &["BT /F 10 Tf 10 20 Td <3042> Tj ET"], font, &[]);
    let latin = br#"{"fonts":[{"file":"latin","family":"Arimo","weight":400}]}"#;
    assert_eq!(set_fonts(latin, None), Ok(true));
    open(data);
    let record = || opened(|o| o.begin(0.0, "screen", f64::INFINITY)).unwrap();
    record();
    // U+3042, serif and of Adobe-Japan1, at 8 pixels a point of 10.
    assert_eq!(missing_glyphs(), [0x3042, 1 | 1 << 4, 128]);
    assert!(lacks_fonts());
    let alpha = vec![255; 16];
    assert_eq!(
        add_glyph(0x3042, 1 | 1 << 4, 128, 4, 4, 0, 4, 128.0, alpha),
        Ok(true)
    );
    apply_fonts().unwrap();
    record();
    assert!(missing_glyphs().is_empty() && !lacks_fonts());
}

/// Layer 5 is on and does not print; layer 6 is off. Each has a square on its
/// half of the page, a word on it and a link.
#[test]
fn layers_switched_are_followed_by_the_drawing_the_text_and_the_links() {
    let catalog = "/OCProperties << /OCGs [5 0 R 6 0 R] /D << /OFF [6 0 R] \
/AS [<< /Event /Print /Category [/Print] /OCGs [5 0 R] >>] >> >>";
    let content = "/OC /A BDC 0 g 0 0 50 100 re f BT /F 10 Tf 1 g 10 50 Td (first) Tj ET EMC \
/OC /B BDC 0 g 50 0 50 100 re f BT /F 10 Tf 1 g 60 50 Td (second) Tj ET EMC";
    let page = "/Resources << /Properties << /A 5 0 R /B 6 0 R >> \
/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> \
/Annots [<< /Subtype /Link /Rect [0 0 9 9] /OC 6 0 R /A << /S /URI /URI (https://a.example/) >> >>]";
    let extra = [
        "<< /Type /OCG /Name (A) /Usage << /Print << /PrintState /OFF >> >> >>".to_string(),
        "<< /Type /OCG /Name (B) >>".to_string(),
    ];
    open(pdf(catalog, &[content], page, &extra));
    // The corner of each half, away from the words: is it black?
    let black = |use_: &str| {
        let tile = opened(|o| o.tile(0.0, 1.0, 0.0, 0.0, 100.0, 100.0, WHITE, None, Some(use_)))
            .unwrap()
            .pixels;
        [tile[(5 * 100 + 5) * 4] == 0, tile[(5 * 100 + 95) * 4] == 0]
    };
    let words = |query: &str| {
        let found = opened(|o| o.find(0.0, query, 0.0)).unwrap();
        !found.starts_with("{\"matches\":[]")
    };
    let link_hidden = || {
        opened(|o| o.links(0.0))
            .unwrap()
            .contains("\"hidden\":true")
    };
    assert_eq!(black("screen"), [true, false]);
    assert_eq!(black("print"), [false, false]);
    assert!(words("first") && !words("second") && link_hidden());

    opened(|o| o.set_layers("5.0")).unwrap();
    assert_eq!(black("screen"), [false, true]);
    // A has a print state of its own, B prints as it is chosen.
    assert_eq!(black("print"), [false, true]);
    assert!(!words("first") && words("second") && !link_hidden());

    opened(|o| o.set_layers("6.0")).unwrap();
    assert_eq!(black("screen"), [true, false]);
    assert_eq!(black("print"), [false, false]);
    assert!(words("first") && !words("second") && link_hidden());

    assert_eq!(opened(|o| o.set_layers("x")), Err(Kind::Argument));
}

/// On the left, content of layer 6 inside layer 5; on the right, content that
/// shows when layer 6 is off.
#[test]
fn nested_layers_and_rules_over_several_follow_a_switch() {
    let content = "/OC /A BDC /OC /B BDC 0 g 0 0 50 100 re f BT /F 10 Tf 1 g 10 50 Td (nested) Tj ET \
EMC EMC /OC /R BDC 0 g 50 0 50 100 re f BT /F 10 Tf 1 g 60 50 Td (ruled) Tj ET EMC";
    let page = "/Resources << /Properties << /A 5 0 R /B 6 0 R /R 7 0 R >> \
/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>";
    let extra = [
        "<< /Type /OCG /Name (A) >>".to_string(),
        "<< /Type /OCG /Name (B) >>".to_string(),
        "<< /Type /OCMD /P /AllOff /OCGs [6 0 R] >>".to_string(),
    ];
    open(pdf(
        "/OCProperties << /OCGs [5 0 R 6 0 R] /D << /OFF [5 0 R] >> >>",
        &[content],
        page,
        &extra,
    ));
    let shown = || {
        let tile = opened(|o| o.tile(0.0, 1.0, 0.0, 0.0, 100.0, 100.0, WHITE, None, None))
            .unwrap()
            .pixels;
        let drawn = [tile[(5 * 100 + 5) * 4] == 0, tile[(5 * 100 + 95) * 4] == 0];
        let read = ["nested", "ruled"].map(|word| {
            let found = opened(|o| o.find(0.0, word, 0.0)).unwrap();
            !found.starts_with("{\"matches\":[]")
        });
        assert_eq!(drawn, read);
        drawn
    };
    assert_eq!(shown(), [false, false]);
    for (off, expected) in [
        ("", [true, false]),
        ("5.0", [false, false]),
        ("6.0", [false, true]),
        ("5.0,6.0", [false, true]),
    ] {
        opened(|o| o.set_layers(off)).unwrap();
        assert_eq!(shown(), expected, "{off}");
    }
}

#[test]
fn the_structure_says_the_language_and_what_cells_span() {
    let extra = [
        "<< /Type /StructTreeRoot /K [6 0 R] >>".to_string(),
        "<< /Type /StructElem /S /TH /P 5 0 R /Pg 3 0 R /K 0 /Lang (fr) \
/A << /O /Table /Scope /Row /ColSpan 2 /RowSpan 3 >> >>"
            .to_string(),
    ];
    let content = "/TH << /MCID 0 >> BDC 0 g 0 0 5 5 re f EMC";
    open(pdf(
        "/StructTreeRoot 5 0 R /Lang (en-GB)",
        &[content],
        "",
        &extra,
    ));
    assert_eq!(
        opened(|o| o.structure(0.0)).unwrap(),
        "{\"elements\":[{\"role\":\"TH\",\"lang\":\"fr\",\"scope\":\"row\",\"colSpan\":2,\"rowSpan\":3}],\
\"content\":[[0,0]],\"lang\":\"en-GB\"}"
    );
}

/// A page of one word in a standard font the file does not hold. The fonts
/// given are kept by the module, so each test names one no other does.
fn word_in(font: &str) -> Vec<u8> {
    let resources = format!(
        "/Resources << /Font << /F << /Type /Font /Subtype /Type1 /BaseFont /{font} >> >> >>"
    );
    pdf("", &["BT /F 40 Tf 10 40 Td (Ab) Tj ET"], &resources, &[])
}

fn dark_pixels() -> usize {
    let drawn = tile_of(0.0, 0.0, 0.0, 100.0).unwrap();
    drawn
        .pixels
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|p| p[0] < 128)
        .count()
}

fn record() {
    opened(|o| o.begin(0.0, "screen", f64::INFINITY)).unwrap();
}

fn font_gap() -> bool {
    tile_of(0.0, 0.0, 0.0, 100.0)
        .unwrap()
        .gaps
        .contains(&Gap::Font)
}

#[test]
fn a_standard_font_is_asked_for_then_drawn_with() {
    const FILE: &str = "FoxitFixedBoldItalic.pfb";
    open(word_in("Courier-BoldOblique"));
    record();
    assert_eq!(wanted_fonts(), [FILE]);
    // Another font stands in until the engine draws again.
    assert!(font_gap());
    let stand_in = tile_of(0.0, 0.0, 0.0, 100.0).unwrap().pixels;
    assert!(text_lacked().is_empty());
    opened(|o| o.text(0.0)).unwrap();
    assert_eq!(text_lacked(), [FILE]);

    assert_eq!(add_font(FILE, font_file(FILE)), Ok(true));
    apply_fonts().unwrap();
    record();
    assert!(wanted_fonts().is_empty());
    assert!(!font_gap() && dark_pixels() > 100);
    assert!(tile_of(0.0, 0.0, 0.0, 100.0).unwrap().pixels != stand_in);
    let text = opened(|o| o.text(0.0)).unwrap();
    assert!(text_lacked().is_empty());
    assert_eq!(text_data(text).text, "Ab");

    // Nothing lacks now: the page is not recorded again.
    let scene = || opened(|o| o.scene(0, Use::Screen)).unwrap();
    let before = scene();
    record();
    assert!(Rc::ptr_eq(&before, &scene()));
}

/// Two files in the name tree under a kid, the first also attached to page 1,
/// which attaches a third.
fn with_files() -> Vec<u8> {
    let spec = |name: &str, stream: u32| {
        format!("<< /Type /Filespec /UF ({name}) /EF << /UF {stream} 0 R >> >>")
    };
    let embedded = |params: &str, data: &str| {
        format!(
            "<< /Type /EmbeddedFile {params} /Length {} >>\nstream\n{data}\nendstream",
            data.len()
        )
    };
    let annot = |spec: u32| {
        format!("<< /Type /Annot /Subtype /FileAttachment /Rect [0 0 10 10] /FS {spec} 0 R >>")
    };
    pdf(
        "/Names << /EmbeddedFiles << /Kids [5 0 R] >> >>",
        &["0 g"],
        "/Annots [10 0 R 11 0 R]",
        &[
            "<< /Names [(a.xml) 6 0 R (b.txt) 8 0 R] >>".into(),
            spec("a.xml", 7),
            embedded("/Params << /Size 5 >>", "hello"),
            spec("b.txt", 9),
            embedded("", "world!"),
            annot(12),
            annot(6),
            spec("c.txt", 13),
            embedded("", "note"),
        ],
    )
}

#[test]
fn the_files_inside_a_document_are_listed_once_and_read() {
    open(with_files());
    let list = |page: f64, max: f64| opened(|o| o.attachments(page, max)).unwrap();
    let a = r#"{"id":"7.0","name":"a.xml","size":5}"#;
    let b = r#"{"id":"9.0","name":"b.txt"}"#;
    let c = r#"{"id":"13.0","name":"c.txt"}"#;
    assert_eq!(list(-1.0, 0.0), format!(r#"{{"files":[{a},{b}]}}"#));
    assert_eq!(list(0.0, 0.0), format!(r#"{{"files":[{c},{a}]}}"#));
    assert_eq!(list(-2.0, 0.0), format!(r#"{{"files":[{a},{b},{c}]}}"#));
    assert_eq!(list(-2.0, 1.0), format!(r#"{{"files":[{a}],"cut":true}}"#));
    let read = |id: &str, max: f64| opened(|o| o.attachment(id, max));
    assert_eq!(read("7.0", 0.0), Ok(b"hello".to_vec()));
    assert_eq!(read("9.0", 6.0), Ok(b"world!".to_vec()));
    // Past the bound: by what the file declares, and by what is decoded.
    assert_eq!(read("7.0", 4.0), Err(Kind::Limit));
    assert_eq!(read("9.0", 5.0), Err(Kind::Limit));
}

#[test]
fn a_standard_font_that_cannot_be_had_is_said_and_not_asked_again() {
    const FILE: &str = "FoxitDingbats.pfb";
    open(word_in("ZapfDingbats"));
    record();
    assert_eq!(wanted_fonts(), [FILE]);
    assert_eq!(add_font(FILE, Vec::new()), Ok(false));
    apply_fonts().unwrap();
    for _ in 0..2 {
        record();
        assert!(wanted_fonts().is_empty());
        assert!(font_gap());
    }
    // The fonts are read anew for a text between two slices.
    while !opened(|o| {
        if o.run.is_none() {
            return o.begin(0.0, "screen", 0.001);
        }
        o.text(0.0)?;
        o.resume(0.001)
    })
    .unwrap()
    {}
    assert!(font_gap());
    record();
    assert!(font_gap());
}
