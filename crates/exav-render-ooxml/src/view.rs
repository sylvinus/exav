//! What a viewer of one open file takes and gets back, the same for the three
//! formats. Lengths of pages are in points.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};
use std::io::{Cursor, Read};

use crate::shim::guard;
use crate::shim::wuff;
use crate::shim::zip::ZipArchive;
use crate::{Error, failed};

/// The bounds of an open file. 0 is none.
#[derive(Clone, Copy, Debug, Default)]
pub struct Limits {
    pub max_expanded_bytes: u64,
    pub max_archive_entries: u64,
    pub max_part_bytes: u64,
    pub max_pages: u64,
    pub max_sheet_cells: u64,
    pub max_picture_pixels: u64,
    /// Comments of a Word file, replies among them.
    pub max_comments: u64,
    /// Bytes of their text and authors.
    pub max_comment_bytes: u64,
}

impl Limits {
    fn guard(&self) -> guard::Limits {
        let mut to = guard::Limits::default();
        if self.max_picture_pixels != 0 {
            to.svg_image_pixels = Some(self.max_picture_pixels);
        }
        to
    }
}

/// What a file asks of fonts: the families it names, and the code points above
/// ASCII in its text, as ranges.
#[derive(Clone, Debug, Default)]
pub struct Needs {
    pub families: Vec<String>,
    pub chars: Vec<(u32, u32)>,
}

/// A region of a page: straight alpha, four bytes a pixel.
#[derive(Debug)]
pub struct Drawn {
    pub rgba: Vec<u8>,
    pub gaps: Vec<String>,
}

/// The text of a page: `starts` are the UTF-16 offsets of the runs in `text`,
/// `runs` ten numbers each (an affine from the run to the page, size, width,
/// flags, -1), `edges` the start and end of each character along its run, and
/// `order` the runs in reading order.
#[derive(Debug, Default)]
pub struct TextData {
    pub text: String,
    pub starts: Vec<u32>,
    pub runs: Vec<f64>,
    pub edges: Vec<f32>,
    pub order: Vec<u32>,
}

pub const RTL: u32 = 2;
pub const END_OF_LINE: u32 = 4;

impl TextData {
    pub fn new() -> Self {
        Self {
            starts: vec![0],
            ..Self::default()
        }
    }

    /// Adds a run. `edges` has a pair for each character of `text`.
    pub fn push(
        &mut self,
        text: &str,
        at: [f64; 6],
        size: f64,
        width: f64,
        flags: u32,
        edges: &[[f32; 2]],
    ) {
        let units = self.starts.last().copied().unwrap_or(0);
        let number = u32::try_from(self.starts.len() - 1).unwrap_or(u32::MAX);
        self.text.push_str(text);
        self.starts.push(units + text.encode_utf16().count() as u32);
        self.runs.extend(at);
        self.runs.extend([size, width, f64::from(flags), -1.0]);
        self.edges.extend(edges.iter().flatten());
        self.order.push(number);
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Target {
    Url(String),
    Place { page: usize, y: f64 },
}

#[derive(Clone, Debug)]
pub struct Link {
    /// `[x, y, width, height]` each.
    pub areas: Vec<[f64; 4]>,
    pub to: Target,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub level: u32,
    pub title: String,
    pub page: usize,
    pub y: f64,
}

/// The gap of characters that no face covers, in the words of the PDF view.
pub const NO_FONT: &str = "a font is missing: its text is not drawn as written";

/// Runs `f` under the budget of `limits` and says what was left out. Each call
/// of an open file has a budget of its own.
///
/// Unlike an entry point this stays on the caller's stack, as an open file
/// cannot be moved to a thread: the caller gives it
/// [`crate::shim::stacker::STACK_BYTES`].
pub fn call<T>(
    limits: &Limits,
    f: impl FnOnce() -> Result<T, Error>,
) -> Result<(T, Vec<String>), Error> {
    if !crate::fallback::is_set() {
        return Err(Error::NoFallback);
    }
    guard::take_missing_glyphs();
    let (result, report) = guard::file(limits.guard(), f);
    let result = crate::draw::explained(result, report);
    let mut gaps: Vec<String> = report.reasons().map(|r| said(r).to_owned()).collect();
    if !guard::take_missing_glyphs().is_empty() {
        gaps.push(NO_FONT.to_owned());
    }
    gaps.sort_unstable();
    gaps.dedup();
    Ok((result?, gaps))
}

/// Adds to `gaps` those of `more` it does not have.
pub fn add(gaps: &mut Vec<String>, more: &[String]) {
    for gap in more {
        if !gaps.contains(gap) {
            gaps.push(gap.clone());
        }
    }
}

fn said(reason: guard::Reason) -> &'static str {
    use guard::Reason;
    match reason {
        Reason::Work => "the limit on the work was reached: the rest is left out",
        Reason::Memory => "the memory limit was reached: the rest is left out",
        Reason::PartElements | Reason::FileElements => {
            "the file has more elements than are read: the rest is left out"
        }
        Reason::LeftOut => "part of the content is not drawn",
        _ => "markup or a shape over a limit is left out",
    }
}

/// A font file as an OpenType one: WOFF and WOFF2 are unpacked, and a variable
/// font given for the bold is made one.
pub fn face(data: &[u8], bold: bool) -> Result<Cow<'_, [u8]>, Error> {
    let data = match data.get(..4) {
        Some(b"wOF2") => Cow::Owned(wuff::decompress_woff2(data).map_err(failed)?),
        Some(b"wOFF") => Cow::Owned(wuff::decompress_woff1(data).map_err(failed)?),
        _ => Cow::Borrowed(data),
    };
    let made = if bold { crate::bold(&data) } else { None };
    Ok(made.map_or(data, Cow::Owned))
}

/// Tells the bytes of one font from another's.
pub fn digest(data: &[u8]) -> u64 {
    let mut hasher = std::hash::DefaultHasher::new();
    data.hash(&mut hasher);
    hasher.finish()
}

/// A region's premultiplied pixels as straight ones.
pub fn straight(mut rgba: Vec<u8>) -> Vec<u8> {
    for pixel in rgba.as_chunks_mut::<4>().0 {
        let alpha = u32::from(pixel[3]);
        if alpha != 0 && alpha != 255 {
            for c in &mut pixel[..3] {
                *c = (u32::from(*c) * 255 / alpha).min(255) as u8;
            }
        }
    }
    rgba
}

/// `#RRGGBBAA` of `0xRRGGBBAA`.
pub fn hex_color(color: u32) -> String {
    format!("#{color:08x}")
}

/// Reads the package once to hold it to `limits` and to say what fonts it asks
/// for. Errors: `limit` and `damaged`.
pub fn needs(bytes: &[u8], limits: &Limits) -> Result<Needs, Error> {
    let over = |value: u64, max: u64| max != 0 && value > max;
    let damaged = |_| failed("damaged");
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(damaged)?;
    if over(zip.len() as u64, limits.max_archive_entries) {
        return Err(failed("limit"));
    }
    let mut families = BTreeSet::new();
    let mut chars = BTreeSet::new();
    let mut expanded = 0_u64;
    let (mut word, mut default_font) = (false, false);
    for index in 0..zip.len() {
        let mut part = zip.by_index(index).map_err(damaged)?;
        let size = part.size();
        // The sizes are the file's word.
        expanded = expanded.saturating_add(size);
        if over(size, limits.max_part_bytes) || over(expanded, limits.max_expanded_bytes) {
            return Err(failed("limit"));
        }
        let name = part.name().map_err(damaged)?.into_owned();
        if !name.ends_with(".xml") || !guard::work(size / 16) {
            continue;
        }
        let mut xml = Vec::new();
        // A part is read no further than it declares; one that lies is for the
        // parser to refuse.
        if part.by_ref().take(size).read_to_end(&mut xml).is_err() {
            continue;
        }
        let xml = String::from_utf8_lossy(&xml);
        word |= xml.contains("<w:body");
        default_font |= names_a_default_font(&xml);
        scan(&xml, &mut families, &mut chars);
    }
    if word && !default_font {
        families.insert("Times New Roman".to_owned());
    }
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for c in chars {
        match ranges.last_mut() {
            Some((_, last)) if *last + 1 == c => *last = c,
            _ => ranges.push((c, c)),
        }
    }
    Ok(Needs {
        families: families.into_iter().collect(),
        chars: ranges,
    })
}

/// Whether these are the styles of a Word file, with a font for text that names none.
fn names_a_default_font(xml: &str) -> bool {
    xml.split_once("<w:docDefaults")
        .and_then(|(_, rest)| rest.split_once("</w:docDefaults>"))
        .is_some_and(|(defaults, _)| defaults.contains("<w:rFonts"))
}

/// The values of the attributes that name a font, and the text between tags.
fn scan(xml: &str, families: &mut BTreeSet<String>, chars: &mut BTreeSet<u32>) {
    const NAMES: [&str; 6] = [
        " typeface=\"",
        " w:ascii=\"",
        " w:hAnsi=\"",
        " w:eastAsia=\"",
        " w:cs=\"",
        "<name val=\"",
    ];
    for name in NAMES {
        for (at, _) in xml.match_indices(name) {
            let rest = &xml[at + name.len()..];
            if let Some(value) = rest.find('"').map(|end| &rest[..end])
                && !value.is_empty()
                && !value.starts_with('+')
                && value.len() < 128
                && families.len() < 1024
            {
                families.insert(value.to_owned());
            }
        }
    }
    for text in xml.split('>') {
        let text = text.split('<').next().unwrap_or_default();
        chars.extend(characters(text));
    }
    // Text that is printed and written in an attribute: the marks of lists, and
    // number formats. The private characters are those of the symbol fonts.
    for name in ["<w:lvlText w:val=\"", "<a:buChar char=\"", " formatCode=\""] {
        for (at, _) in xml.match_indices(name) {
            let value = xml[at + name.len()..].split('"').next();
            let private = |c: &u32| (0xe000..=0xf8ff).contains(c);
            chars.extend(characters(value.unwrap_or_default()).filter(|c| !private(c)));
        }
    }
}

/// The code points above ASCII of `text`, as they are and as references.
fn characters(text: &str) -> impl Iterator<Item = u32> + '_ {
    let references = text.split("&#").skip(1).filter_map(|rest| {
        let (number, _) = rest.split_once(';')?;
        let c = match number.strip_prefix('x') {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => number.parse(),
        };
        char::from_u32(c.ok()?)
    });
    let all = text.chars().chain(references);
    all.filter(|c| !c.is_ascii()).map(u32::from)
}
