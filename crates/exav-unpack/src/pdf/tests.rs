use std::collections::HashSet;

use super::*;

/// A file of the objects `1 0 obj` and on, the first being the catalog.
/// `trailer` is added to the trailer dictionary.
fn file(objects: &[String], trailer: &str) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut at = Vec::new();
    for (i, object) in objects.iter().enumerate() {
        at.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{object}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for o in at {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Root 1 0 R /Size {} {trailer} >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// A catalog with `catalog` added, a page tree of two pages (objects 3 and 4,
/// with `first` and `second` added), then `rest` from object 5.
fn doc(catalog: &str, first: &str, second: &str, rest: &[&str]) -> Vec<u8> {
    let mut objects = vec![
        format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>"),
        "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 600 800] >>".into(),
        format!("<< /Type /Page /Parent 2 0 R {first} >>"),
        format!("<< /Type /Page /Parent 2 0 R {second} >>"),
    ];
    objects.extend(rest.iter().map(|s| (*s).to_owned()));
    file(&objects, "")
}

fn with<T>(data: &[u8], f: impl FnOnce(&Model<'_>) -> T) -> T {
    let pdf = open(data, "", Some(1 << 20)).expect("a PDF");
    f(&Model::new(&pdf))
}

fn all() -> Bounds {
    Bounds::default()
}

/// The tree lists page 3 three times, once under a second node, and itself.
#[test]
fn a_page_listed_several_times_is_shown_each_time() {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R 4 0 R 3 0 R 5 0 R 2 0 R] /Count 5 >>",
        "<< /Type /Page /MediaBox [0 0 300 300] >>",
        "<< /Type /Page /MediaBox [0 0 400 400] /Annots [ \
         << /Subtype /Link /Rect [0 0 1 1] /Dest [3 0 R /Fit] >> ] >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    ];
    let data = file(&objects.map(str::to_owned), "");
    let pdf = open(&data, "", Some(1 << 20)).expect("a PDF");
    let pages = pdf.pages();
    let widths: Vec<_> = (0..pages.count())
        .map(|n| pages.shown(n).unwrap().media_box().width())
        .collect();
    assert_eq!(widths, [300.0, 400.0, 300.0, 300.0]);
    assert!(pages.shown(4).is_none());
    assert_eq!(pages.len(), 2, "each page object once");
    let links = with(&data, |m| m.links(1, &all()));
    let shown = format!("{:?}", links.value);
    assert!(shown.contains("page: Some(0)"), "{shown}");
}

#[test]
fn links_have_targets_quads_and_layers() {
    let data = doc(
        "/URI << /Base (https://example.org/docs/a.html) >> \
         /Names << /Dests << /Kids [5 0 R] >> >> /Dests << /old [4 0 R /Fit] >>",
        "/Annots [ \
         << /Subtype /Link /Rect [10 40 110 20] /A << /S /URI /URI (../b.html#x) >> >> \
         << /Subtype /Link /Rect [0 0 1 1] /QuadPoints [1 2 3 4 5 6 7 8] \
            /A << /S /URI /URI (mailto:a@b.c) >> /OC 6 0 R >> \
         << /Subtype /Link /Rect [0 0 1 1] /Dest (chapter) >> \
         << /Subtype /Link /Rect [0 0 1 1] /A << /S /GoTo /D /old >> >> \
         << /Subtype /Link /Rect [0 0 1 1] /A << /S /GoToR /F (other.pdf) /D [2 /FitB] >> >> \
         << /Subtype /Link /Rect [0 0 1 1] /A << /S /Named /N /NextPage >> >> \
         << /Subtype /Link /Rect [0 0 1 1] /A << /S /Launch /F (cmd) >> >> \
         << /Subtype /Text /Rect [0 0 1 1] >> ]",
        "",
        &[
            "<< /Limits [(a) (z)] /Names [(chapter) << /D [4 0 R /FitH 700] >>] >>",
            "<< /Type /OCG /Name (L) >>",
        ],
    );
    let links = with(&data, |m| m.links(0, &all()));
    assert!(!links.cut.any());
    let links = links.value;
    let actions: Vec<_> = links.iter().map(|l| l.action.clone().unwrap()).collect();
    assert_eq!(links[0].rect, [10.0, 20.0, 110.0, 40.0]);
    assert_eq!(
        actions[0],
        Action::Uri {
            uri: "https://example.org/b.html#x".into(),
            is_map: false
        }
    );
    assert_eq!(links[1].quads, [[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]]);
    assert_eq!(
        links[1].layer,
        Some(Membership::Group(ObjectIdentifier::new(6, 0)))
    );
    assert!(matches!(&actions[1], Action::Uri { uri, .. } if uri == "mailto:a@b.c"));
    let to = |page, fit, name: &str| {
        Action::GoTo(Destination {
            page: Some(page),
            fit: Some(fit),
            name: Some(name.into()),
        })
    };
    assert_eq!(actions[2], to(1, Fit::FitH { top: Some(700.0) }, "chapter"));
    assert_eq!(actions[3], to(1, Fit::Fit, "old"));
    assert_eq!(
        actions[4],
        Action::GoToRemote {
            file: "other.pdf".into(),
            dest: Destination {
                page: Some(2),
                fit: Some(Fit::FitB),
                name: None
            },
            new_window: None
        }
    );
    assert_eq!(actions[5], Action::Named("NextPage".into()));
    assert_eq!(actions[6], Action::Other("Launch".into()));
    assert_eq!(links.len(), 7);
}

#[test]
fn destinations_keep_every_form() {
    let forms = [
        "[4 0 R /XYZ 10 null 2]",
        "[4 0 R /Fit]",
        "[4 0 R /FitH 1]",
        "[4 0 R /FitV 2]",
        "[4 0 R /FitR 1 2 3 4]",
        "[4 0 R /FitB]",
        "[4 0 R /FitBH 5]",
        "[4 0 R /FitBV 6]",
    ];
    let annots: String = forms
        .iter()
        .map(|d| format!("<< /Subtype /Link /Rect [0 0 1 1] /Dest {d} >> "))
        .collect();
    let data = doc("", &format!("/Annots [{annots}]"), "", &[]);
    let fits: Vec<Fit> = with(&data, |m| m.links(0, &all()))
        .value
        .into_iter()
        .map(|l| match l.action {
            Some(Action::GoTo(d)) => {
                assert_eq!(d.page, Some(1));
                d.fit.unwrap()
            }
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        fits,
        [
            Fit::Xyz {
                left: Some(10.0),
                top: None,
                zoom: Some(2.0)
            },
            Fit::Fit,
            Fit::FitH { top: Some(1.0) },
            Fit::FitV { left: Some(2.0) },
            Fit::FitR {
                left: 1.0,
                bottom: 2.0,
                right: 3.0,
                top: 4.0
            },
            Fit::FitB,
            Fit::FitBH { top: Some(5.0) },
            Fit::FitBV { left: Some(6.0) },
        ]
    );
}

#[test]
fn name_trees_skip_by_limits_and_end_on_loops() {
    let data = doc(
        "/Names << /Dests 5 0 R >>",
        "",
        "",
        &[
            "<< /Kids [5 0 R 6 0 R 7 0 R] >>",
            // Its limits say it has no `k`: the entry is not read.
            "<< /Limits [(a) (b)] /Names [(k) [3 0 R /Fit]] >>",
            "<< /Limits [(c) (z)] /Names [(k) [4 0 R /Fit]] >>",
        ],
    );
    let (found, missing) = with(&data, |m| {
        (
            m.named_destination(b"k", &all()),
            m.named_destination(b"zz", &all()),
        )
    });
    assert_eq!(found.value.unwrap().page, Some(1));
    assert!(found.cut.loops);
    assert!(missing.value.is_none() && missing.cut.loops);
}

#[test]
fn a_deep_name_tree_is_cut_by_depth() {
    let mut rest: Vec<String> = (5..2005)
        .map(|n| format!("<< /Kids [{} 0 R] >>", n + 1))
        .collect();
    rest.push("<< /Names [(k) [3 0 R /Fit]] >>".into());
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let data = doc("/Names << /Dests 5 0 R >>", "", "", &rest);
    let (bounded, whole) = with(&data, |m| {
        (
            m.named_destination(b"k", &all()),
            m.named_destination(b"k", &Bounds::NONE),
        )
    });
    assert!(bounded.value.is_none() && bounded.cut.depth);
    assert!(whole.value.is_some() && !whole.cut.any());
}

#[test]
fn outline_has_titles_styles_and_levels() {
    let data = doc(
        "/Outlines << /First 5 0 R >>",
        "",
        "",
        &[
            "<< /Title <FEFF00E9> /Dest [4 0 R /Fit] /First 6 0 R /Next 7 0 R /Count 1 \
             /F 3 /C [1 0 0] >>",
            "<< /Title (child) /A << /S /URI /URI (http://a/) >> >>",
            "<< /Title (second) /Count -1 /First 6 0 R /Next 5 0 R >>",
        ],
    );
    let outline = with(&data, |m| m.outline(&all()));
    let shown: Vec<_> = outline
        .value
        .iter()
        .map(|i| (i.level, i.title.as_str(), i.open))
        .collect();
    // Both the second reading of the child and the way back to the first are
    // loops.
    assert_eq!(
        shown,
        [
            (0, "\u{e9}", true),
            (1, "child", false),
            (0, "second", false)
        ]
    );
    assert!(outline.cut.loops);
    let first = &outline.value[0];
    assert!(first.bold && first.italic);
    assert_eq!(first.color, Some([1.0, 0.0, 0.0]));
    assert!(matches!(&first.action, Some(Action::GoTo(d)) if d.page == Some(1)));
}

#[test]
fn a_deep_outline_is_cut_by_depth_and_items() {
    let rest: Vec<String> = (5..5005)
        .map(|n| format!("<< /Title (t) /First {} 0 R >>", n + 1))
        .collect();
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let data = doc("/Outlines << /First 5 0 R >>", "", "", &rest);
    let (deep, few, whole) = with(&data, |m| {
        let few = Bounds {
            max_items: Some(10),
            ..Bounds::NONE
        };
        (m.outline(&all()), m.outline(&few), m.outline(&Bounds::NONE))
    });
    assert_eq!(deep.value.len(), 65);
    assert!(deep.cut.depth);
    assert_eq!(few.value.len(), 10);
    assert!(few.cut.items);
    assert_eq!(whole.value.len(), 5000);
}

#[test]
fn text_read_again_and_again_is_bounded() {
    let title = "x".repeat(1000);
    let rest: Vec<String> = (5..105)
        .map(|n| format!("<< /Title 106 0 R /Next {} 0 R >>", n + 1))
        .chain(["<< /Title (end) >>".into(), format!("({title})")])
        .collect();
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let data = doc("/Outlines << /First 5 0 R >>", "", "", &rest);
    let bounds = Bounds {
        max_bytes: Some(10_000),
        ..Bounds::NONE
    };
    let outline = with(&data, |m| m.outline(&bounds));
    assert!(outline.cut.bytes);
    assert!(outline.value.len() < 12, "{}", outline.value.len());
}

#[test]
fn page_labels_in_every_style() {
    let data = doc(
        "/PageLabels << /Nums [0 << /S /r >> 2 << /S /R /St 4 >> 4 << /S /D /P (A-) /St 7 >> \
         6 << /S /A /St 27 >> 8 << /S /a /St 2 >> 10 << /P (end) >>] >>",
        "",
        "",
        &[],
    );
    let labels = with(&data, |m| m.page_labels(&all())).value.unwrap();
    let shown: Vec<String> = (0..11).map(|p| labels.label(p)).collect();
    assert_eq!(
        shown,
        [
            "i", "ii", "IV", "V", "A-7", "A-8", "AA", "BB", "b", "c", "end"
        ]
    );
    assert!(
        with(&doc("", "", "", &[]), |m| m.page_labels(&all()))
            .value
            .is_none()
    );
}

fn layered() -> Vec<u8> {
    doc(
        "/OCProperties << /OCGs [5 0 R 6 0 R 7 0 R] /D << /Name (cfg) /BaseState /OFF \
         /ON [5 0 R 6 0 R] /OFF [6 0 R] /Locked [5 0 R] /RBGroups [[6 0 R 7 0 R]] \
         /Order [5 0 R [6 0 R] [(Others) 7 0 R]] \
         /AS [ << /Event /View /Category [/View] /OCGs [7 0 R] >> \
               << /Event /Print /Category [/Print] /OCGs [5 0 R 7 0 R] >> ] >> >>",
        "",
        "",
        &[
            "<< /Type /OCG /Name (one) /Usage << /Print << /PrintState /OFF >> >> >>",
            "<< /Type /OCG /Name (two) >>",
            "<< /Type /OCG /Name (three) /Usage << /View << /ViewState /ON >> \
             /Print << /PrintState /ON >> >> >>",
        ],
    )
}

#[test]
fn a_usage_that_says_off_hides_without_as() {
    let data = doc(
        "/OCProperties << /OCGs [5 0 R 6 0 R 7 0 R] /D << /OFF [7 0 R] >> >>",
        "",
        "",
        &[
            "<< /Type /OCG /Name (screen) /Usage << /View << /ViewState /OFF >> >> >>",
            "<< /Type /OCG /Name (paper) /Usage << /Print << /PrintState /OFF >> >> >>",
            "<< /Type /OCG /Name (off) /Usage << /View << /ViewState /ON >> >> >>",
        ],
    );
    let layers = with(&data, |m| m.layers(&all())).value;
    let states: Vec<_> = layers.groups.iter().map(|g| (g.view, g.print)).collect();
    assert_eq!(states, [(false, true), (true, false), (false, false)]);
}

#[test]
fn a_usage_is_read_for_the_event_at_hand() {
    let data = doc(
        "/OCProperties << /OCGs [5 0 R] /D << /AS [ \
         << /Event /View /Category [/View /Print] /OCGs [5 0 R] >> \
         << /Event /Print /Category [/View /Print] /OCGs [5 0 R] >> ] >> >>",
        "",
        "",
        &[
            "<< /Type /OCG /Name (mark) /Usage << /View << /ViewState /ON >> \
           /Print << /PrintState /OFF >> >> >>",
        ],
    );
    let layers = with(&data, |m| m.layers(&all())).value;
    assert_eq!(
        (layers.groups[0].view, layers.groups[0].print),
        (true, false)
    );
}

#[test]
fn layers_have_order_states_and_sets() {
    let layers = with(&layered(), |m| m.layers(&all()));
    assert!(!layers.cut.any());
    let layers = layers.value;
    assert_eq!(layers.name.as_deref(), Some("cfg"));
    let states: Vec<_> = layers
        .groups
        .iter()
        .map(|g| (g.name.as_str(), g.locked, g.view, g.print))
        .collect();
    assert_eq!(
        states,
        [
            ("one", true, true, false),
            ("two", false, false, false),
            ("three", false, true, true)
        ]
    );
    let entry = |level, item| OrderEntry { level, item };
    assert_eq!(
        layers.order,
        [
            entry(0, OrderItem::Group(0)),
            entry(1, OrderItem::Group(1)),
            entry(0, OrderItem::Label("Others".into())),
            entry(1, OrderItem::Group(2)),
        ]
    );
    assert_eq!(layers.radio_groups, [vec![1, 2]]);
    assert_eq!(
        layers.hidden(false),
        HashSet::from([ObjectIdentifier::new(6, 0)])
    );
}

#[test]
fn an_order_array_that_holds_itself_ends() {
    let data = doc(
        "/OCProperties << /OCGs [5 0 R] /D << /Order [6 0 R] >> >>",
        "",
        "",
        &["<< /Type /OCG /Name (one) >>", "[5 0 R 6 0 R]"],
    );
    let layers = with(&data, |m| m.layers(&Bounds::NONE));
    assert_eq!(layers.value.order.len(), 1);
    assert!(layers.cut.loops);
}

#[test]
fn memberships_follow_policy_and_expression() {
    let data = doc(
        "",
        "/Annots [ \
         << /Subtype /Link /Rect [0 0 1 1] /OC << /Type /OCMD /OCGs [5 0 R 6 0 R] /P /AllOn >> >> \
         << /Subtype /Link /Rect [0 0 1 1] /OC << /Type /OCMD /P /AllOn /OCGs [5 0 R] \
            /VE [/And 5 0 R [/Not 6 0 R]] >> >> \
         << /Subtype /Link /Rect [0 0 1 1] /OC << /Type /OCMD /OCGs 5 0 R /P /AllOff \
            /VE 7 0 R >> >> ]",
        "",
        &[
            "<< /Type /OCG >>",
            "<< /Type /OCG >>",
            // It holds itself: `/P` is read in its place.
            "[/Or 7 0 R]",
        ],
    );
    let links = with(&data, |m| m.links(0, &all())).value;
    let shown = |hidden: &[u32]| -> Vec<bool> {
        let hidden = hidden
            .iter()
            .map(|&n| ObjectIdentifier::new(n, 0))
            .collect();
        links
            .iter()
            .map(|l| l.layer.as_ref().unwrap().visible(&hidden))
            .collect()
    };
    assert_eq!(shown(&[]), [true, false, false]);
    assert_eq!(shown(&[6]), [false, true, false]);
    assert_eq!(shown(&[5]), [false, false, true]);
}

#[test]
fn notes_have_authors_replies_and_attachments() {
    let data = doc(
        "",
        "/Annots [5 0 R 6 0 R \
         << /Subtype /FileAttachment /Rect [0 0 1 1] /FS 7 0 R >> \
         << /Subtype /Link /Rect [0 0 1 1] /Contents (no) >> \
         << /Subtype /Square /Rect [0 0 1 1] >> ]",
        "",
        &[
            "<< /Subtype /Text /Rect [1 2 3 4] /T (ann) /Contents (hello) /Subj (s) \
             /M (D:20240102030405Z) /Popup << /Rect [5 6 7 8] /Open true >> /C [1 1 0] >>",
            "<< /Subtype /Text /Rect [1 2 3 4] /IRT 5 0 R /State (Accepted) \
             /StateModel (Review) >>",
            "<< /Type /Filespec /UF (a.txt) /Desc (d) /EF << /F 8 0 R >> >>",
            "<< /Params << /Size 3 >> /Length 3 >>\nstream\nabc\nendstream",
        ],
    );
    let notes = with(&data, |m| m.notes(0, &all())).value;
    assert_eq!(notes.len(), 3);
    let first = &notes[0];
    assert_eq!(first.author.as_deref(), Some("ann"));
    assert_eq!(first.contents.as_deref(), Some("hello"));
    assert_eq!(first.subject.as_deref(), Some("s"));
    assert_eq!(first.date.map(|d| (d.year, d.second)), Some((2024, 5)));
    assert_eq!(first.popup, Some([5.0, 6.0, 7.0, 8.0]));
    assert!(first.open);
    assert_eq!(first.rect, Some([1.0, 2.0, 3.0, 4.0]));
    assert_eq!(notes[1].in_reply_to, Some(ObjectIdentifier::new(5, 0)));
    assert_eq!(notes[1].state.as_deref(), Some("Accepted"));
    assert_eq!(notes[1].state_model.as_deref(), Some("Review"));
    assert_eq!(
        notes[2].attachment,
        Some(Attachment {
            name: "a.txt".into(),
            description: Some("d".into()),
            size: Some(3),
            stream: Some(ObjectIdentifier::new(8, 0)),
        })
    );
}

/// The tree of the list names its own root and a node twice; the second file
/// has no name.
#[test]
fn the_list_of_files_ends_on_a_loop_and_at_the_item_bound() {
    let data = doc(
        "/Names << /EmbeddedFiles 5 0 R >>",
        "",
        "",
        &[
            "<< /Kids [6 0 R 5 0 R 6 0 R] >>",
            "<< /Names [(a) 7 0 R (b) << /EF << /F 8 0 R >> >> (c) (kept elsewhere)] >>",
            "<< /Type /Filespec /UF (a.txt) /EF << /F 8 0 R >> >>",
            "<< /Params << /Size 3 >> /Length 3 >>\nstream\nabc\nendstream",
        ],
    );
    let read = with(&data, |m| m.attachments(&all()));
    let shown: Vec<_> = read
        .value
        .iter()
        .map(|f| (f.name.as_str(), f.size, f.stream.is_some()))
        .collect();
    assert_eq!(
        shown,
        [
            ("a.txt", Some(3), true),
            ("", Some(3), true),
            ("kept elsewhere", None, false)
        ]
    );
    assert!(read.cut.loops && !read.cut.items);
    // A kid and two files.
    let bounds = Bounds {
        max_items: Some(3),
        ..Bounds::NONE
    };
    let read = with(&data, |m| m.attachments(&bounds));
    assert!(read.cut.items);
    assert!(read.value.len() < 3, "{:?}", read.value);
}

#[test]
fn options_with_one_export_value_are_told_apart_by_their_index() {
    let chosen = |entries: &str| {
        let field = format!(
            "<< /T (list) /FT /Ch /Opt [[(a) (one)] [(a) (two)] [(b) (three)]] {entries} >>"
        );
        let data = doc("/AcroForm << /Fields [5 0 R] >>", "", "", &[field.as_str()]);
        with(&data, |m| m.fields(&all())).value.fields[0]
            .chosen
            .clone()
    };
    assert_eq!(chosen("/V (a) /I [1]"), [1]);
    assert_eq!(chosen("/V [(a) (b)] /I [2 1]"), [1, 2]);
    // Without indices, or with ones that say another value than `/V`.
    for other in ["", "/I [2]", "/I [-1]", "/I [9]"] {
        assert_eq!(chosen(&format!("/V (a) {other}")), [0, 1], "{other}");
    }
    assert_eq!(chosen("/I [1]"), [0usize; 0]);
}

#[test]
fn fields_resolve_what_they_inherit() {
    let data = doc(
        "/AcroForm << /NeedAppearances true /SigFlags 1 /DA (/F 0 Tf) /Q 1 \
         /Fields [5 0 R 8 0 R 9 0 R 12 0 R] >>",
        "/Annots [7 0 R]",
        "/Annots [10 0 R 11 0 R]",
        &[
            "<< /T (form) /FT /Tx /Ff 16777216 /MaxLen 8 /Kids [6 0 R] >>",
            "<< /T (zip) /Parent 5 0 R /V <FEFF0041> /DV (B) /TU (Zip code) /TM (z) \
             /Kids [7 0 R] >>",
            "<< /Subtype /Widget /Parent 6 0 R /Rect [1 1 2 2] >>",
            "<< /T (list) /FT /Ch /Ff 131072 /Opt [[(e) (Shown)] (plain)] /V [(e)] \
             /Subtype /Widget /Rect [0 0 1 1] /P 4 0 R /Q 2 >>",
            "<< /T (radio) /FT /Btn /Ff 32768 /V /b /Kids [10 0 R 11 0 R] >>",
            "<< /Subtype /Widget /AS /Off /AP << /N << /a 13 0 R /Off 13 0 R >> >> >>",
            "<< /Subtype /Widget /AS /b /AP << /N << /b 13 0 R >> >> >>",
            "<< /T (sig) /FT /Sig /V << /Type /Sig >> >>",
            "<< >>",
        ],
    );
    let fields = with(&data, |m| m.fields(&all()));
    assert!(!fields.cut.any());
    let fields = fields.value;
    assert!(fields.need_appearances && fields.signed);
    assert_eq!(fields.sig_flags, 1);
    let names: Vec<_> = fields.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["form.zip", "list", "radio", "sig"]);
    let zip = &fields.fields[0];
    assert_eq!(zip.kind, FieldKind::Text);
    assert_eq!(zip.value, Value::Text("A".into()));
    assert_eq!(zip.default_value, Value::Text("B".into()));
    assert_eq!(zip.label.as_deref(), Some("Zip code"));
    assert_eq!(zip.mapping.as_deref(), Some("z"));
    assert!(zip.comb);
    assert_eq!(zip.max_len, Some(8));
    assert_eq!(zip.da.as_deref(), Some("/F 0 Tf"));
    assert_eq!(zip.quadding, 1);
    assert_eq!(zip.widgets[0].page, Some(0));
    let list = &fields.fields[1];
    assert_eq!(list.kind, FieldKind::ComboBox);
    assert_eq!(list.value, Value::List(vec!["e".into()]));
    assert_eq!(list.options[0].display, "Shown");
    assert_eq!(list.options[0].export, "e");
    assert_eq!(list.options[1].export, "plain");
    assert_eq!(
        (list.widgets[0].page, list.widgets[0].quadding),
        (Some(1), 2)
    );
    let radio = &fields.fields[2];
    assert_eq!(radio.kind, FieldKind::Radio);
    assert_eq!(radio.value, Value::Name("b".into()));
    let widgets: Vec<_> = radio
        .widgets
        .iter()
        .map(|w| (w.export.as_deref(), w.state.as_deref(), w.page))
        .collect();
    assert_eq!(
        widgets,
        [
            (Some("a"), Some("Off"), Some(1)),
            (Some("b"), Some("b"), Some(1))
        ]
    );
}

#[test]
fn field_loops_and_deep_fields_end() {
    let data = doc(
        "/AcroForm << /Fields [5 0 R] >>",
        "",
        "",
        &["<< /T (a) /Kids [6 0 R] >>", "<< /T (b) /Kids [5 0 R] >>"],
    );
    let fields = with(&data, |m| m.fields(&Bounds::NONE));
    assert!(fields.cut.loops);

    let rest: Vec<String> = (5..1005)
        .map(|n| format!("<< /T (f) /Kids [{} 0 R] >>", n + 1))
        .chain(["<< /T (f) /FT /Tx >>".into()])
        .collect();
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let data = doc("/AcroForm << /Fields [5 0 R] >>", "", "", &rest);
    let (bounded, whole) = with(&data, |m| (m.fields(&all()), m.fields(&Bounds::NONE)));
    assert!(bounded.cut.depth && bounded.value.fields.is_empty());
    assert_eq!(whole.value.fields.len(), 1);
}

#[test]
fn what_widgets_inherit_is_charged_each_time() {
    let da = "x".repeat(1000);
    let widgets = "<< /Subtype /Widget >> ".repeat(100);
    let form = format!("/AcroForm << /Fields [<< /T (a) /DA ({da}) /Kids [{widgets}] >>] >>");
    let data = doc(&form, "", "", &[]);
    let bounds = Bounds {
        max_bytes: Some(20_000),
        ..Bounds::NONE
    };
    let fields = with(&data, |m| m.fields(&bounds));
    assert!(fields.cut.bytes);
    let held: usize = fields.value.fields[0]
        .widgets
        .iter()
        .filter_map(|w| w.da.as_ref())
        .map(String::len)
        .sum();
    assert!(held <= 20_000, "{held}");
    let whole = with(&data, |m| m.fields(&Bounds::NONE)).value;
    assert!(
        whole.fields[0]
            .widgets
            .iter()
            .all(|w| w.da == Some(da.clone()))
    );
}

#[test]
fn layer_objects_named_again_and_again_are_bounded() {
    let padding = "x".repeat(1000);
    let entries = "6 0 R ".repeat(500);
    let form = format!("/OCProperties << /OCGs [5 0 R] /D << /AS [{entries}] >> >>");
    let groups = "5 0 R ".repeat(500);
    let ocmd = format!("<< /Type /OCMD /VE [/And {groups}] >>");
    let data = doc(
        &form,
        &format!("/Annots [<< /Subtype /Link /Rect [0 0 1 1] /OC {ocmd} >>]"),
        "",
        &[
            &format!("<< /Type /OCG /Pad ({padding}) >>"),
            &format!("<< /Event /View /Pad ({padding}) >>"),
        ],
    );
    let bounds = Bounds {
        max_bytes: Some(100_000),
        ..Bounds::NONE
    };
    with(&data, |m| {
        assert!(m.layers(&bounds).cut.bytes);
        assert!(m.links(0, &bounds).cut.bytes);
        assert!(!m.layers(&Bounds::NONE).cut.any());
        assert!(!m.links(0, &Bounds::NONE).cut.any());

        // Stopped at the bound, not only said.
        let properties = m
            .catalog()
            .get::<Dict<'_>>(&b"OCProperties"[..])
            .expect("properties");
        let reading = oc::Reading::new(100_000);
        oc::hidden_by_default(&properties, oc::Event::View, &reading);
        assert!(reading.bytes() < 110_000, "{}", reading.bytes());
        let ocmd = m.page_dict(0).unwrap().get::<Array<'_>>(&b"Annots"[..]);
        let ocmd = ocmd.unwrap().iter::<Dict<'_>>().next().unwrap();
        let ocmd = ocmd.get::<Dict<'_>>(&b"OC"[..]).unwrap();
        let reading = oc::Reading::new(100_000);
        Membership::of_dictionary(&ocmd, &reading);
        assert!(reading.bytes() < 110_000, "{}", reading.bytes());
    });
}

#[test]
fn structure_has_roles_content_and_table_headers() {
    let data = doc(
        "/StructTreeRoot << /RoleMap << /Chapter /Sect /Sect /Sect /Mine /Chapter >> /K 5 0 R >>",
        "",
        "",
        &[
            "<< /S /Mine /Lang (fr) /Pg 3 0 R /K [0 6 0 R 2 << /Type /MCR /Pg 4 0 R /MCID 7 >> \
             << /Type /OBJR /Obj 8 0 R >>] >>",
            "<< /S /Table /Alt (a) /ActualText (t) /E (e) /T (title) /K [7 0 R] >>",
            "<< /S /TH /ID (h) /K 1 /A [<< /O /Table /Scope /Column /ColSpan 2 >> 0 \
             << /O /Table /Headers [(x)] /RowSpan 3 >>] >>",
            "<< >>",
        ],
    );
    let tree = with(&data, |m| m.structure(&all()));
    assert!(!tree.cut.any());
    let tree = tree.value.unwrap();
    assert_eq!(tree.roots, [0]);
    let top = &tree.elements[0];
    assert_eq!((top.written.as_str(), top.role.as_str()), ("Mine", "Sect"));
    assert_eq!(top.lang.as_deref(), Some("fr"));
    assert_eq!(top.kids.len(), 5);
    let table = &tree.elements[1];
    assert_eq!(table.parent, Some(0));
    assert_eq!(table.alt.as_deref(), Some("a"));
    assert_eq!(table.actual_text.as_deref(), Some("t"));
    assert_eq!(table.expansion.as_deref(), Some("e"));
    assert_eq!(table.title.as_deref(), Some("title"));
    let header = &tree.elements[2];
    assert_eq!(header.id.as_deref(), Some("h"));
    assert_eq!(
        header.table,
        TableAttributes {
            scope: Some(CellScope::Column),
            headers: vec!["x".into()],
            row_span: Some(3),
            col_span: Some(2),
        }
    );
    // The header's content is read where the header is, between 0 and 2.
    assert_eq!(tree.page_content(0), [(0, 0), (1, 2), (2, 0)]);
    assert_eq!(tree.page_content(1), [(7, 0)]);
    assert!(matches!(
        top.kids[4],
        Kid::Object { page: Some(0), object } if object == ObjectIdentifier::new(8, 0)
    ));
}

#[test]
fn structure_loops_and_deep_trees_end() {
    let data = doc(
        "/StructTreeRoot << /K 5 0 R >>",
        "",
        "",
        &["<< /S /P /K [6 0 R] >>", "<< /S /P /K [5 0 R 6 0 R] >>"],
    );
    let tree = with(&data, |m| m.structure(&Bounds::NONE));
    assert_eq!(tree.value.unwrap().elements.len(), 2);
    assert!(tree.cut.loops);

    let rest: Vec<String> = (5..5005)
        .map(|n| format!("<< /S /Div /K {} 0 R >>", n + 1))
        .chain(["<< /S /P >>".into()])
        .collect();
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let data = doc("/StructTreeRoot << /K 5 0 R >>", "", "", &rest);
    let (bounded, whole) = with(&data, |m| (m.structure(&all()), m.structure(&Bounds::NONE)));
    assert!(bounded.cut.depth);
    assert_eq!(bounded.value.unwrap().elements.len(), 65);
    assert_eq!(whole.value.unwrap().elements.len(), 5001);
}

#[test]
fn info_says_what_the_document_is_and_holds() {
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R /Lang (en) /PageMode /UseOutlines /PageLayout /OneColumn \
         /ViewerPreferences << /DisplayDocTitle true /Direction /R2L >> \
         /OpenAction [3 0 R /Fit] /Names << /EmbeddedFiles << /Names [(f) 4 0 R] >> \
         /JavaScript << /Names [(s) 4 0 R] >> >> /AcroForm << /XFA 4 0 R /SigFlags 1 >> >>"
            .to_owned(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
        "<< /Type /Page /Parent 2 0 R >>".to_owned(),
        "<< >>".to_owned(),
        "<< /Title <EFBBBF54> /Author (\\200) /CreationDate (D:2023) >>".to_owned(),
    ];
    let info = with(&file(&objects, "/Info 5 0 R"), |m| m.info(&all())).value;
    assert_eq!(info.title.as_deref(), Some("T"));
    assert_eq!(info.author.as_deref(), Some("\u{2022}"));
    assert_eq!(info.created.map(|d| d.year), Some(2023));
    assert_eq!(info.language.as_deref(), Some("en"));
    assert_eq!(info.page_mode.as_deref(), Some("UseOutlines"));
    assert_eq!(info.page_layout.as_deref(), Some("OneColumn"));
    assert!(info.preferences.display_doc_title);
    assert_eq!(info.preferences.direction.as_deref(), Some("R2L"));
    assert!(matches!(info.open_action, Some(Action::GoTo(_))));
    assert!(info.signed && info.has_scripts && info.has_xfa && info.has_attachments);

    objects[0] = "<< /Type /Catalog /Pages 2 0 R >>".into();
    objects[2] = "<< /Type /Page /Parent 2 0 R /Annots [<< /Subtype /Link /Rect [0 0 1 1] \
                  /A << /S /JavaScript /JS (x) >> >>] >>"
        .into();
    let plain = with(&file(&objects, ""), |m| m.info(&all())).value;
    assert!(plain.has_scripts);
    assert!(!plain.signed && !plain.has_xfa && !plain.has_attachments);
}

#[test]
fn the_title_of_the_xmp_metadata_stands_in_for_a_missing_one() {
    let xmp = "<?xpacket begin='' id='x'?><x:xmpmeta xmlns:x='adobe:ns:meta/'>\
        <r:RDF xmlns:r='http://www.w3.org/1999/02/22-rdf-syntax-ns#'>\
        <r:Description xmlns:d='http://purl.org/dc/elements/1.1/'><d:title><r:Alt>\
        <r:li xml:lang='x-default'> A &amp; B </r:li><r:li xml:lang='fr'>C</r:li>\
        </r:Alt></d:title></r:Description></r:RDF></x:xmpmeta><?xpacket end='w'?>";
    let title = |info: &str, xmp: &str| {
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R >>".to_owned(),
            "<< /Type /Pages /Kids [] /Count 0 >>".to_owned(),
            info.to_owned(),
            format!(
                "<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n{xmp}\nendstream",
                xmp.len()
            ),
        ];
        with(&file(&objects, "/Info 3 0 R"), |m| m.info(&all()))
            .value
            .title
    };
    assert_eq!(title("<< >>", xmp).as_deref(), Some("A & B"));
    assert_eq!(title("<< /Title ( ) >>", xmp).as_deref(), Some("A & B"));
    assert_eq!(title("<< /Title (T) >>", xmp).as_deref(), Some("T"));
    assert_eq!(title("<< >>", "<x><"), None);
}

#[test]
fn text_strings_decode() {
    assert_eq!(
        decode_text_string(b"a\x80\xa0\x18"),
        "a\u{2022}\u{20ac}\u{2d8}"
    );
    assert_eq!(
        decode_text_string(b"\xfe\xff\x00\x1b\x00e\x00n\x00\x1b\xd8\x3d\xde\x00"),
        "\u{1f600}"
    );
    assert_eq!(decode_text_string(b"\xff\xfeA\x00"), "A");
    assert_eq!(decode_text_string(b"\xef\xbb\xbfA\xc3\xa9"), "A\u{e9}");
}

#[test]
fn a_relative_uri_takes_the_base() {
    let base = "http://h/a/b/c?q#f";
    for (uri, to) in [
        ("d", "http://h/a/b/d"),
        ("./d", "http://h/a/b/d"),
        ("../d", "http://h/a/d"),
        ("../../../d", "http://h/d"),
        ("/d", "http://h/d"),
        ("//x/d", "http://x/d"),
        ("?z", "http://h/a/b/c?z"),
        ("#z", "http://h/a/b/c?q#z"),
        ("mailto:a@b", "mailto:a@b"),
    ] {
        assert_eq!(links::resolve_uri(base, uri), to, "{uri}");
    }
    assert_eq!(links::resolve_uri("http://h", "d"), "http://h/d");
}
