//! What the document says of itself as a whole.

use super::{Action, Bounds, DateTime, Model, Read, Walk, text};
use crate::hayro::syntax::object::{Dict, Object};

/// The `/ViewerPreferences` (ISO 32000-2 table 147).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewerPreferences {
    pub hide_toolbar: bool,
    pub hide_menubar: bool,
    pub hide_window_ui: bool,
    pub fit_window: bool,
    pub center_window: bool,
    /// Show the title, not the file name.
    pub display_doc_title: bool,
    pub non_full_screen_page_mode: Option<String>,
    /// `L2R` or `R2L`.
    pub direction: Option<String>,
    pub print_scaling: Option<String>,
    pub duplex: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Info {
    /// From the information dictionary, or else from the XMP metadata.
    pub title: Option<String>,
    pub author: Option<String>,
    pub subject: Option<String>,
    pub keywords: Option<String>,
    pub creator: Option<String>,
    pub producer: Option<String>,
    pub created: Option<DateTime>,
    pub modified: Option<DateTime>,
    pub language: Option<String>,
    /// `UseNone`, `UseOutlines`, `UseThumbs`, `FullScreen`, `UseOC`,
    /// `UseAttachments`.
    pub page_mode: Option<String>,
    /// `SinglePage`, `OneColumn`, `TwoColumnLeft` and the others.
    pub page_layout: Option<String>,
    pub preferences: ViewerPreferences,
    /// What opening the document asks for.
    pub open_action: Option<Action>,
    pub signed: bool,
    /// Scripts of the document, of a page, an annotation or a field.
    pub has_scripts: bool,
    pub has_xfa: bool,
    pub has_attachments: bool,
}

impl<'p> Model<'p> {
    pub fn info(&self, bounds: &Bounds) -> Read<Info> {
        let mut walk = self.walk(bounds);
        let meta = self.pdf.metadata();
        let decoded = |v: &Option<Box<[u8]>>| v.as_deref().map(text::decode);
        let catalog = self.catalog();
        let base = self.uri_base(&mut walk);
        let mut out = Info {
            title: decoded(&meta.title),
            author: decoded(&meta.author),
            subject: decoded(&meta.subject),
            keywords: decoded(&meta.keywords),
            creator: decoded(&meta.creator),
            producer: decoded(&meta.producer),
            created: meta.creation_date,
            modified: meta.modification_date,
            language: walk.text(&catalog, b"Lang"),
            page_mode: walk.name_string(&catalog, b"PageMode"),
            page_layout: walk.name_string(&catalog, b"PageLayout"),
            ..Default::default()
        };
        if out.title.as_ref().is_none_or(|t| t.trim().is_empty()) {
            out.title = xmp_title(&mut walk, &catalog).or(out.title);
        }
        if let Some(p) = walk.dict(&catalog, b"ViewerPreferences") {
            out.preferences = ViewerPreferences {
                hide_toolbar: walk.bool(&p, b"HideToolbar").unwrap_or(false),
                hide_menubar: walk.bool(&p, b"HideMenubar").unwrap_or(false),
                hide_window_ui: walk.bool(&p, b"HideWindowUI").unwrap_or(false),
                fit_window: walk.bool(&p, b"FitWindow").unwrap_or(false),
                center_window: walk.bool(&p, b"CenterWindow").unwrap_or(false),
                display_doc_title: walk.bool(&p, b"DisplayDocTitle").unwrap_or(false),
                non_full_screen_page_mode: walk.name_string(&p, b"NonFullScreenPageMode"),
                direction: walk.name_string(&p, b"Direction"),
                print_scaling: walk.name_string(&p, b"PrintScaling"),
                duplex: walk.name_string(&p, b"Duplex"),
            };
        }
        match walk.get(&catalog, b"OpenAction") {
            Some(Object::Dict(a)) => {
                out.has_scripts |= is_script(&mut walk, &a);
                out.open_action = self.action(&mut walk, &a, &base);
            }
            Some(dest) => {
                out.open_action = Some(Action::GoTo(self.destination_of(&mut walk, dest, false)));
            }
            None => {}
        }
        out.has_scripts |= catalog.contains_key(b"AA");
        if let Some(names) = walk.dict(&catalog, b"Names") {
            if let Some(tree) = walk.dict(&names, b"JavaScript") {
                out.has_scripts |= walk.name_tree_has_entry(tree);
            }
            if let Some(tree) = walk.dict(&names, b"EmbeddedFiles") {
                out.has_attachments |= walk.name_tree_has_entry(tree);
            }
        }
        out.has_attachments |= catalog.contains_key(b"AF");
        if let Some(form) = walk.dict(&catalog, b"AcroForm") {
            out.has_xfa = form.contains_key(b"XFA");
            out.signed = walk.integer(&form, b"SigFlags").unwrap_or(0) & 1 != 0;
        }
        out.signed |= catalog.contains_key(b"Perms");

        for page in 0..self.page_count() {
            if !walk.item() {
                break;
            }
            out.has_scripts |= self.page_dict(page).is_some_and(|p| p.contains_key(b"AA"));
            for (_, annot) in self.page_annotations(&mut walk, page) {
                out.has_scripts |= annot.contains_key(b"AA");
                if let Some(a) = walk.dict(&annot, b"A") {
                    out.has_scripts |= is_script(&mut walk, &a);
                }
                out.has_attachments |=
                    walk.name(&annot, b"Subtype").as_deref() == Some(b"FileAttachment");
            }
        }
        let fields = self.fields(bounds);
        out.has_scripts |= fields.value.has_actions;
        out.signed |= fields.value.signed;
        walk.cut.items |= fields.cut.items;
        walk.cut.depth |= fields.cut.depth;
        walk.cut.bytes |= fields.cut.bytes;
        walk.cut.loops |= fields.cut.loops;
        walk.done(out)
    }
}

/// The title in the document's XMP metadata, where PDF 2.0 has it: the first
/// language of `dc:title`.
fn xmp_title<'p>(walk: &mut Walk<'p>, catalog: &Dict<'p>) -> Option<String> {
    let data = walk.stream(catalog, b"Metadata")?;
    let data = data.decoded_data().ok()?;
    if !walk.charge(data.len()) {
        return None;
    }
    let tree = exav_unpack::xml::parse(&data, &mut |n| {
        walk.charge(usize::try_from(n).unwrap_or(usize::MAX))
    });
    let tree = tree.ok()?;
    let mut node = tree.find("dc:title")?;
    while let Some(first) = node.nodes().next() {
        node = first;
    }
    let text: String = node
        .children
        .iter()
        .filter_map(|c| match c {
            exav_unpack::xml::Child::Text(t) => Some(t.as_str()),
            exav_unpack::xml::Child::Node(_) => None,
        })
        .collect();
    Some(text.trim().to_owned()).filter(|t| !t.is_empty())
}

fn is_script<'p>(walk: &mut Walk<'p>, action: &Dict<'p>) -> bool {
    walk.name(action, b"S").as_deref() == Some(b"JavaScript")
}
