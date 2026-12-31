//! The text a reader sees in a document, for a scanner or a search: one entry
//! for every kind of document that has some.
//!
//! - Markdown (`.md`, `.markdown`): [`markdown::visible_text`].
//! - HTML and the XML parts of Office and OpenDocument files:
//!   `exav_unpack::text`, over html5gum's tokenizer and quick-xml.
//! - PDF (feature `text-pdf`): from the glyphs hayro hands over for each page.
//! - The hyperlinks of an Office Open XML package, each label with its
//!   target from the `.rels` parts, and an email's headers:
//!   `exav_unpack::text` too.
//! - AutoCAD drawings (DXF and DWG): what the drawing model holds as text:
//!   TEXT and MTEXT, attributes with their tags and prompts, dimension
//!   overrides, multileaders' text, block and layer names. A DWG's
//!   hyperlinks too: each target and description a line, and each
//!   description that is not its target as a link.
//! - IFC models and other STEP files: the strings of each instance (names,
//!   descriptions, property values), one instance to a line.
//! - Office documents the XML parts do not reach (feature `text-office`):
//!   DOC, XLS, PPT, RTF, Word 2003 XML, SpreadsheetML 2003, SYLK, the flat
//!   OpenDocument files, Numbers, Pages and Keynote, from what the
//!   converters of `exav_render::sheets`, `slides` and `docs` read, without
//!   writing an Open XML package. The text has sections (a sheet, a slide).
//!   One of those formats whose text could not be read (encrypted, past a
//!   limit, damaged) says so in [`Visible::unreadable`]: it is never an
//!   empty text.
//!
//! A document is known by its bytes where they say what it is (PDF, HTML,
//! drawings, the office formats) and by its name where they do not (Markdown,
//! the parts of a package, a compound file). The text is one block to a line
//! and cut at `cap`, which [`Visible::truncated`] says.

use super::cad::{self, Drawing, Entity, EntityKind};
use super::dwg::mtext_lines;
use super::ifc::step::is_step;
use super::markdown;
pub use super::markdown::Visible;
use exav_unpack::text::Access;

#[cfg(feature = "text-pdf")]
use exav_render_pdf::formats::text::pdf;

#[cfg(feature = "text-pdf")]
pub use pdf::{PageLacks, PdfDraw, PdfPages, PdfUnread};

/// A Markdown file is known by its name, and by being text.
fn is_markdown(name: &str, head: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower.ends_with(".md") || lower.ends_with(".markdown")) && exav_unpack::text::looks_text(head)
}

/// Whether the file or member `src` called `name` is a kind of document
/// [`visible_text`] reads. Cheap: nothing is parsed, but a ZIP's directory is
/// read when its name does not say what it is.
pub fn wants(name: &str, src: &dyn exav_unpack::ByteSource) -> bool {
    let window = src.window(0, 1024);
    let head = &window[..];
    is_markdown(name, head)
        || has_pdf_header(head)
        || exav_unpack::text::kind(name, src).is_some()
        || cad::looks_like_dwg(head)
        || is_r2007_dwg(head)
        || cad::looks_like_dxf(head)
        || is_step(head)
        || office_wants(name, head)
}

/// Whether `head`, the first kilobyte of an object, has a PDF's signature.
/// Never without the `text-pdf` feature, whose build reads no PDF.
fn has_pdf_header(head: &[u8]) -> bool {
    cfg!(feature = "text-pdf") && head.windows(5).any(|w| w == b"%PDF-")
}

/// An R2007 DWG (`AC1021` and five zero bytes), whose file header ends at
/// 0x480: more than the kilobyte `wants` is given, so [`cad::looks_like_dwg`]
/// cannot tell. The whole file is checked when it is read.
fn is_r2007_dwg(head: &[u8]) -> bool {
    head.starts_with(b"AC1021") && head.get(6..11) == Some(&[0u8; 5][..])
}

#[cfg(feature = "text-office")]
fn office_wants(name: &str, head: &[u8]) -> bool {
    super::office::visible::wants(name, head)
}

#[cfg(not(feature = "text-office"))]
fn office_wants(_: &str, _: &[u8]) -> bool {
    false
}

/// The text of `data`, a file or archive member called `name`, when it is a
/// kind of document that has some. `access` is the limits on what a PDF's
/// streams decompress to, and the passwords to open one with.
pub fn visible_text<'a>(
    name: &str,
    data: &[u8],
    cap: usize,
    access: impl Into<Access<'a>>,
) -> Option<Visible> {
    text_of(name, data, cap, access.into())
}

fn text_of(name: &str, data: &[u8], cap: usize, access: Access<'_>) -> Option<Visible> {
    let limits = access.limits;
    let head = &data[..data.len().min(1024)];
    if is_markdown(name, head) {
        // Read as exav-unpack reads text, binary bytes included, as its XML
        // parts are.
        return Some(markdown::visible_text(
            &exav_unpack::text::decode(data),
            cap,
            limits.max_page_links,
        ));
    }
    #[cfg(feature = "text-office")]
    if super::office::visible::flat_xml(head) {
        return office(name, data, cap, limits);
    }
    // Before the others: a PDF can have any name.
    #[cfg(feature = "text-pdf")]
    if has_pdf_header(head) {
        return Some(visible_of(read_pdf(data, cap, access, None)));
    }
    if let Some(kind) = exav_unpack::text::kind(name, &data) {
        return Some(visible_of(exav_unpack::text::extract(
            kind, data, cap, access,
        )));
    }
    if let Some(v) = drawing(data, head, cap, limits) {
        return Some(v);
    }
    if is_step(head) {
        return step(data, cap);
    }
    #[cfg(feature = "text-office")]
    return office(name, data, cap, limits);
    #[cfg(not(feature = "text-office"))]
    None
}

fn visible_of(e: exav_unpack::text::Extracted) -> Visible {
    Visible {
        text: e.text,
        truncated: e.truncated,
        links_cut: e.links_cut,
        cut: e.cut,
        links: e.links,
        sections: Vec::new(),
        unreadable: None,
    }
}

/// The text of a PDF, which also hands what each page paints to `pages`, from
/// the same interpretation. A `cap` of 0 reads no text.
#[cfg(feature = "text-pdf")]
pub fn extract_pdf<'a>(
    data: &[u8],
    cap: usize,
    access: impl Into<Access<'a>>,
    pages: &mut dyn PdfPages,
) -> exav_unpack::text::Extracted {
    read_pdf(data, cap, access.into(), Some(pages))
}

#[cfg(feature = "text-pdf")]
fn read_pdf(
    data: &[u8],
    cap: usize,
    access: Access<'_>,
    pages: Option<&mut dyn PdfPages>,
) -> exav_unpack::text::Extracted {
    let mut out = exav_unpack::page_text::Out::new(cap, access.limits.max_page_links);
    pdf::read(data, access, &mut out, pages);
    out.finish()
}

/// Whether [`visible_text`] reads the object `src` called `name` as a PDF.
#[cfg(all(feature = "text-pdf", feature = "qr"))]
pub(crate) fn is_pdf(name: &str, src: &dyn exav_unpack::ByteSource) -> bool {
    let window = src.window(0, 1024);
    !is_markdown(name, &window) && has_pdf_header(&window)
}

/// Whether [`visible_text`] reads the object `src` called `name` as a DWG or
/// DXF.
#[cfg(all(feature = "text-pdf", feature = "qr"))]
pub(crate) fn is_drawing(name: &str, src: &dyn exav_unpack::ByteSource) -> bool {
    let window = src.window(0, 1024);
    !is_markdown(name, &window)
        && (cad::looks_like_dwg(&window) || is_r2007_dwg(&window) || cad::looks_like_dxf(&window))
}

/// The drawing `data` read, when it is one ([`is_drawing`]).
#[cfg(all(feature = "text-pdf", feature = "qr"))]
pub(crate) fn drawing_model(
    name: &str,
    data: &[u8],
    limits: &exav_unpack::Limits,
) -> Option<Result<cad::Drawing, cad::Error>> {
    if !is_drawing(name, &data) {
        return None;
    }
    read_model(data, &data[..data.len().min(1024)], limits)
}

/// A document's text and the codes in what it draws.
#[cfg(feature = "qr")]
pub struct Document {
    /// What [`visible_text`] gives for it.
    pub visible: Visible,
    pub codes: super::qr::Found,
}

/// The text of `data`, a file or archive member called `name`, and the codes
/// in what it draws, when it is a PDF, a DWG or a DXF and this build reads
/// what those draw ([`super::qr::READS_DRAWN_PAGES`]): one reading of the file
/// gives both. `None` for any other object, which [`visible_text`] and
/// [`super::qr::search`] read each on their own.
#[cfg(feature = "qr")]
pub fn document<'a>(
    name: &str,
    data: &[u8],
    cap: usize,
    access: impl Into<Access<'a>>,
    settings: &super::qr::Settings,
) -> Option<Document> {
    #[cfg(feature = "text-pdf")]
    {
        let access: Access<'_> = access.into();
        if !is_pdf(name, &data) {
            if exav_unpack::text::kind(name, &data).is_some() {
                return None;
            }
            let model = drawing_model(name, data, access.limits)?;
            return Some(Document {
                visible: drawing_text(&model, cap)?,
                codes: super::qr::read_drawing(model, settings),
            });
        }
        let (text, codes) = super::qr::read_pdf(data, cap, settings, access);
        Some(Document {
            visible: visible_of(text),
            codes,
        })
    }
    #[cfg(not(feature = "text-pdf"))]
    {
        let _ = (name, data, cap, access, settings);
        None
    }
}

/// An office document the XML parts above do not reach: the legacy and flat
/// formats and iWork's, read by exav-render's `sheets`, `slides` and `docs`.
#[cfg(feature = "text-office")]
fn office(name: &str, data: &[u8], cap: usize, limits: &exav_unpack::Limits) -> Option<Visible> {
    use super::office::visible::{Read, read};
    Some(match read(name, data, cap, limits)? {
        Read::Text(t) => Visible {
            text: t.text,
            truncated: t.truncated,
            links_cut: t.links_cut,
            cut: t.cut,
            links: t.links,
            sections: t.sections.into_iter().map(|s| (s.label, s.range)).collect(),
            unreadable: None,
        },
        Read::Unreadable(why) => Visible {
            text: String::new(),
            truncated: false,
            links_cut: false,
            cut: None,
            links: Vec::new(),
            sections: Vec::new(),
            unreadable: Some(why),
        },
    })
}

/// A drawing's text; the drawing may take what the caller's `limits` allow
/// of memory, and the text is `truncated` when it did not fit.
fn drawing(data: &[u8], head: &[u8], cap: usize, limits: &exav_unpack::Limits) -> Option<Visible> {
    drawing_text(&read_model(data, head, limits)?, cap)
}

/// The DWG or DXF `data` read within `limits`; `None` when it is neither.
fn read_model(
    data: &[u8],
    head: &[u8],
    limits: &exav_unpack::Limits,
) -> Option<Result<cad::Drawing, cad::Error>> {
    let within = cad::limits_within(limits.max_buffer_bytes);
    if cad::looks_like_dwg(data) {
        Some(cad::read_dwg_with(data, &within))
    } else if cad::looks_like_dxf(head) {
        Some(cad::read_dxf_with(data, &within))
    } else {
        None
    }
}

/// The text of a drawing as [`read_model`] gave it.
fn drawing_text(read: &Result<cad::Drawing, cad::Error>, cap: usize) -> Option<Visible> {
    let drawing = match read {
        Ok(d) => d,
        Err(cad::Error::LimitExceeded(why)) => {
            return Some(Visible {
                text: String::new(),
                truncated: false,
                links_cut: false,
                cut: None,
                links: Vec::new(),
                sections: Vec::new(),
                unreadable: Some(format!(
                    "too-large: {why} (the size follows --max-object-bytes)"
                )),
            });
        }
        Err(_) => return None,
    };
    // The first limit of the reader that was reached, which its warning says,
    // kept by the reader whether or not its list of warnings had room.
    let cut = drawing.limit_reached.as_ref().map(|message| {
        format!(
            "the drawing reader reached a limit and left data out ({message}); its limits follow \
             --max-object-bytes"
        )
    });
    let mut lines = Lines {
        text: String::new(),
        cap,
        truncated: false,
    };
    // The hyperlinks first, so that a text cut at the cap keeps them.
    let links = hyperlink_lines(drawing, &mut lines);
    drawing_lines(drawing, &mut lines);
    Some(Visible {
        text: lines.text,
        truncated: lines.truncated || cut.is_some(),
        links_cut: false,
        cut,
        links,
        sections: Vec::new(),
        unreadable: None,
    })
}

/// A drawing's hyperlinks: each target and each text a line, and as a link
/// (description, target) each whose description is not its target. Stops at
/// the cap, which `out.truncated` then says.
fn hyperlink_lines(d: &Drawing, out: &mut Lines) -> Vec<(String, String)> {
    let mut links = Vec::new();
    for h in &d.hyperlinks {
        out.line(&h.url);
        for t in &h.texts {
            out.line(t);
        }
        if out.truncated {
            break;
        }
        let url = h.url.trim();
        let label = h.texts.first().map_or("", |t| t.trim());
        if !url.is_empty() && label != url {
            links.push((label.to_string(), url.to_string()));
        }
    }
    links
}

/// The text of an IFC model or another STEP file: the strings of each
/// instance (names, descriptions, property values, labels), one instance to a
/// line. An IfcRoot's GlobalId, its first attribute, is left out, and so is
/// an instance with no end.
fn step(data: &[u8], cap: usize) -> Option<Visible> {
    use super::ifc::step::{decode_string, each_instance, strings};
    let mut lines = Lines {
        text: String::new(),
        cap,
        truncated: false,
    };
    let mut line = String::new();
    let read = each_instance(data, &mut |params| {
        line.clear();
        for (s, first) in strings(params) {
            if !(first && is_global_id(s)) {
                line.push_str(&decode_string(s));
                line.push(' ');
            }
        }
        lines.line(&line);
        !lines.truncated
    });
    if !read {
        return None;
    }
    Some(Visible {
        text: lines.text,
        truncated: lines.truncated,
        links_cut: false,
        cut: None,
        links: Vec::new(),
        sections: Vec::new(),
        unreadable: None,
    })
}

/// An IFC GlobalId: 22 characters of its base 64 alphabet.
fn is_global_id(s: &[u8]) -> bool {
    s.len() == 22
        && s.iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$')
}

struct Lines {
    text: String,
    cap: usize,
    truncated: bool,
}

impl Lines {
    /// One line: its white space collapsed, empty ones left out.
    fn line(&mut self, s: &str) {
        if self.truncated {
            return;
        }
        let start = self.text.len();
        for word in s.split_whitespace() {
            let space = usize::from(self.text.len() > start);
            if self.text.len() + space + word.len() + 1 > self.cap {
                self.text.truncate(start);
                self.truncated = true;
                return;
            }
            if space == 1 {
                self.text.push(' ');
            }
            self.text.push_str(word);
        }
        if self.text.len() > start {
            self.text.push('\n');
        }
    }

    fn mtext(&mut self, raw: &str) {
        for l in mtext_lines(raw) {
            self.line(&l);
        }
    }
}

fn drawing_lines(d: &Drawing, out: &mut Lines) {
    for layer in &d.layers {
        out.line(&layer.name);
    }
    for block in &d.blocks {
        if !block.name.starts_with('*') {
            out.line(&block.name);
        }
        out.line(&block.description);
        for e in &block.entities {
            entity_lines(e, out);
        }
    }
}

fn entity_lines(e: &Entity, out: &mut Lines) {
    match &e.kind {
        EntityKind::Text(t) => out.line(&t.value),
        EntityKind::MText(m) => out.mtext(&m.text),
        EntityKind::Attribute(a) | EntityKind::AttributeDefinition(a) => {
            out.line(&a.tag);
            out.line(&a.prompt);
            match &a.mtext {
                Some(m) => out.mtext(&m.text),
                None => out.line(&a.text.value),
            }
        }
        EntityKind::Dimension(d) if d.text != "<>" => out.mtext(&d.text),
        EntityKind::MultiLeader(m) => out.mtext(&m.context.text),
        EntityKind::Insert(i) => {
            out.line(&i.block_name);
            for a in &i.attributes {
                entity_lines(a, out);
            }
        }
        _ => {}
    }
}
