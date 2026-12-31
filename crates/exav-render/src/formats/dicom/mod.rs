//! DICOM files (PS3.10) for a viewer: the data elements, the frames of the
//! picture as stored values or RGB, their mapping to the screen, and an
//! encapsulated document.
//!
//! A file is taken with its preamble, with a file meta group alone, or as a
//! bare data set that names a DICOM SOP class. Nothing is allocated from a
//! number the file holds without the bytes, or a limit, behind it.
//!
//! What is not read says so ([`Why`]); no encoding is guessed. This is not
//! made or checked for diagnosis.

mod dict;
mod parse;
mod pixels;

use std::fmt;

use encoding_rs::Encoding as Charset;
use exav_unpack::dicom as part10;

use crate::formats::json_string::string;
use parse::{Element, Encoding, Parser, Set};
pub use pixels::{Frame, Rendered};

/// What a read may take. `0` is no limit.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most bytes a deflated data set may inflate to.
    pub max_inflated: u64,
    /// Most memory one frame may take while it is decoded.
    pub max_frame_bytes: u64,
    /// Most data elements, items and fragments read.
    pub max_elements: usize,
    /// Most elements listed; the rest are counted.
    pub max_tags: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_inflated: 512 * 1024 * 1024,
            max_frame_bytes: 512 * 1024 * 1024,
            max_elements: 2_000_000,
            max_tags: 5000,
        }
    }
}

/// Why a picture, a frame or a file is not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// Not a DICOM file.
    NotDicom,
    /// A compression with no decoder here, by name.
    Compression(String),
    /// Pixels laid out in a way that is not read, said in words.
    Layout(String),
    /// What the file says of itself does not hold.
    Damaged(&'static str),
    /// Past one of [`Limits`].
    TooLarge,
    /// The file holds no picture.
    NoPicture,
}

impl Why {
    /// The word a page takes its message by.
    pub fn code(&self) -> &'static str {
        match self {
            Why::NotDicom => "not_dicom",
            Why::Compression(_) => "compression",
            Why::Layout(_) => "layout",
            Why::Damaged(_) => "damaged",
            Why::TooLarge => "too_large",
            Why::NoPicture => "no_picture",
        }
    }

    /// What the message is about.
    pub fn detail(&self) -> &str {
        match self {
            Why::Compression(s) | Why::Layout(s) => s,
            Why::Damaged(s) => s,
            _ => "",
        }
    }
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::NotDicom => f.write_str("not a DICOM file"),
            Why::Compression(s) => write!(f, "compression not read: {s}"),
            Why::Layout(s) => write!(f, "pixel layout not read: {s}"),
            Why::Damaged(s) => write!(f, "damaged: {s}"),
            Why::TooLarge => f.write_str("over a size limit"),
            Why::NoPicture => f.write_str("no picture"),
        }
    }
}

/// The names of the transfer syntaxes a page may have to name.
fn syntax_name(uid: &str) -> String {
    let known = match uid {
        "1.2.840.10008.1.2" => "Implicit VR Little Endian",
        "1.2.840.10008.1.2.1" => "Explicit VR Little Endian",
        "1.2.840.10008.1.2.1.98" => "Encapsulated Uncompressed",
        "1.2.840.10008.1.2.1.99" => "Deflated Explicit VR Little Endian",
        "1.2.840.10008.1.2.2" => "Explicit VR Big Endian",
        "1.2.840.10008.1.2.4.50" => "JPEG Baseline",
        "1.2.840.10008.1.2.4.51" => "JPEG Extended",
        "1.2.840.10008.1.2.4.52" => "JPEG Extended, arithmetic coding",
        "1.2.840.10008.1.2.4.54" => "JPEG Spectral Selection, arithmetic coding",
        "1.2.840.10008.1.2.4.56" => "JPEG Full Progression, arithmetic coding",
        "1.2.840.10008.1.2.4.57" => "JPEG Lossless",
        "1.2.840.10008.1.2.4.70" => "JPEG Lossless, first-order prediction",
        "1.2.840.10008.1.2.4.80" => "JPEG-LS Lossless",
        "1.2.840.10008.1.2.4.81" => "JPEG-LS Near-Lossless",
        "1.2.840.10008.1.2.8.1" => "Deflated Image Frame Compression",
        "1.2.840.10008.1.2.4.90" => "JPEG 2000 Lossless",
        "1.2.840.10008.1.2.4.91" => "JPEG 2000",
        "1.2.840.10008.1.2.4.92" => "JPEG 2000 Part 2 Lossless",
        "1.2.840.10008.1.2.4.93" => "JPEG 2000 Part 2",
        "1.2.840.10008.1.2.4.201" => "HTJ2K Lossless",
        "1.2.840.10008.1.2.4.202" => "HTJ2K Lossless RPCL",
        "1.2.840.10008.1.2.4.203" => "HTJ2K",
        "1.2.840.10008.1.2.5" => "RLE Lossless",
        u if u.starts_with("1.2.840.10008.1.2.4.10") => "MPEG video",
        _ => return uid.to_string(),
    };
    known.to_string()
}

/// The elements that say how the picture was made and how its pixels are
/// written, which a page shows unfolded: none names a person, a place, a date
/// or an identifier of the file.
const OPEN_TAGS: &[u32] = &[
    0x0002_0010,
    0x0008_0008,
    0x0008_0016,
    0x0008_0060,
    0x0008_0068,
    0x0008_0070,
    0x0008_1090,
    0x0012_0062,
    0x0018_0015,
    0x0018_0050,
    0x0018_0060,
    0x0018_0080,
    0x0018_0081,
    0x0018_0087,
    0x0018_0088,
    0x0018_1164,
    0x0018_5101,
    0x0020_0020,
    0x0020_0037,
    0x0020_0060,
    0x0028_0002,
    0x0028_0004,
    0x0028_0006,
    0x0028_0008,
    0x0028_0010,
    0x0028_0011,
    0x0028_0030,
    0x0028_0034,
    0x0028_0100,
    0x0028_0101,
    0x0028_0102,
    0x0028_0103,
    0x0028_0301,
    0x0028_1050,
    0x0028_1051,
    0x0028_1052,
    0x0028_1053,
    0x0028_1054,
    0x0028_1056,
    0x0028_2110,
];

/// A read file. The bytes are its file meta group and its data set, inflated
/// when the transfer syntax is deflated.
pub struct Dicom {
    data: Vec<u8>,
    meta: Set,
    set: Set,
    enc: Encoding,
    syntax: String,
    charset: Option<&'static Charset>,
    limits: Limits,
    /// The file ends early or an element is not one.
    cut: bool,
    /// [`Limits::max_elements`] ran out.
    over: bool,
}

/// How the bare data set at the start of `head` is written, if it is one: its
/// first element is of group 8 and it names a DICOM SOP class.
fn bare(head: &[u8]) -> Option<Encoding> {
    let big = head.starts_with(&[0x00, 0x08]);
    if !big && !head.starts_with(&[0x08, 0x00]) {
        return None;
    }
    let explicit = head.get(4..6)?.iter().all(u8::is_ascii_uppercase);
    if big && !explicit {
        return None;
    }
    let enc = Encoding { explicit, big };
    let mut pos = 0;
    let mut last = 0;
    for _ in 0..16 {
        let h = part10::header(head.get(pos..)?, explicit, big)?;
        let tag = u32::from(h.group) << 16 | u32::from(h.element);
        if h.group != 8 || tag <= last || h.len == part10::UNDEFINED {
            return None;
        }
        let at = pos + h.size;
        let end = at.checked_add(usize::try_from(h.len).ok()?)?;
        if tag == 0x0008_0016 {
            let v = head.get(at..end)?;
            return v.starts_with(b"1.2.840.10008.").then_some(enc);
        }
        last = tag;
        pos = end;
    }
    None
}

/// Whether the file starting with `head` is DICOM: the preamble and `DICM`, a
/// file meta group at the start, or a bare data set that names its SOP class.
pub fn detect(head: &[u8]) -> bool {
    part10::meta(&head).is_some() || bare(head).is_some()
}

impl Dicom {
    /// Read the elements of `bytes`.
    pub fn open(bytes: Vec<u8>, limits: Limits) -> Result<Dicom, Why> {
        let whole: &[u8] = &bytes;
        let meta = part10::meta(&whole);
        let (data, at, enc, syntax) = match meta {
            Some(m) => {
                let at = m.dataset.min(bytes.len());
                let enc = Encoding {
                    explicit: m.syntax != "1.2.840.10008.1.2",
                    big: m.syntax == "1.2.840.10008.1.2.2",
                };
                if m.syntax == part10::DEFLATED {
                    let inflated = part10::inflate(&bytes[at..], limits.max_inflated)
                        .map_err(|_| Why::Damaged("the deflated data set"))?;
                    let mut data = bytes[..at].to_vec();
                    data.extend(inflated);
                    (data, at, enc, m.syntax)
                } else {
                    (bytes, at, enc, m.syntax)
                }
            }
            None => {
                let enc = bare(whole).ok_or(Why::NotDicom)?;
                (bytes, 0, enc, String::new())
            }
        };
        let mut parser = Parser {
            data: &data,
            left: if limits.max_elements == 0 {
                usize::MAX
            } else {
                limits.max_elements
            },
            cut: false,
            over: false,
        };
        // The file meta group: from after the preamble, where there is one.
        let from = if data.get(128..132) == Some(b"DICM") {
            132
        } else {
            0
        };
        let explicit_le = Encoding {
            explicit: true,
            big: false,
        };
        let meta = if at > from {
            parser.set(from, at, explicit_le, 0).0
        } else {
            Set::default()
        };
        let set = parser.set(at, data.len(), enc, 0).0;
        let (cut, over) = (parser.cut, parser.over);
        if set.elements.is_empty() && meta.elements.is_empty() {
            return Err(Why::NotDicom);
        }
        let mut this = Dicom {
            data,
            meta,
            set,
            enc,
            syntax,
            charset: None,
            limits,
            cut,
            over,
        };
        this.charset = this.find_charset();
        Ok(this)
    }

    fn bytes(&self, e: &Element) -> &[u8] {
        self.data.get(e.start..e.start + e.len).unwrap_or_default()
    }

    /// The character set of the text values. `None`: the file names none, and
    /// UTF-8 is tried before Latin-1.
    fn find_charset(&self) -> Option<&'static Charset> {
        let e = self.set.get(0x0008_0005)?;
        let value = String::from_utf8_lossy(self.bytes(e));
        value.split('\\').rev().find_map(|name| {
            let number = name.trim_matches([' ', '\0']).rsplit(' ').next()?;
            let label: &str = match number {
                "100" => "windows-1252",
                "101" => "iso-8859-2",
                "109" => "iso-8859-3",
                "110" => "iso-8859-4",
                "144" => "iso-8859-5",
                "127" => "iso-8859-6",
                "126" => "iso-8859-7",
                "138" => "iso-8859-8",
                "148" => "windows-1254",
                "13" => "shift_jis",
                "166" => "windows-874",
                "192" => "utf-8",
                "87" => "iso-2022-jp",
                "149" => "euc-kr",
                "GB18030" => "gb18030",
                "GBK" => "gbk",
                _ => return None,
            };
            Charset::for_label(label.as_bytes())
        })
    }

    fn decode_text(&self, raw: &[u8]) -> String {
        let text = match self.charset {
            Some(c) => c.decode_without_bom_handling(raw).0,
            None => match std::str::from_utf8(raw) {
                Ok(s) => s.into(),
                Err(_) => encoding_rs::WINDOWS_1252.decode_without_bom_handling(raw).0,
            },
        };
        text.trim_end_matches([' ', '\0'])
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    }

    /// The value of `e` in words, at most 256 characters.
    fn show(&self, e: &Element) -> String {
        const MOST: usize = 256;
        let raw = self.bytes(e);
        let big = self.enc.big && e.tag >> 16 != 2;
        let few = |n: usize, each: &mut dyn Iterator<Item = String>| {
            let mut out: Vec<String> = each.take(16).collect();
            if n > 16 {
                out.push(format!("... ({n} values)"));
            }
            out.join("\\")
        };
        macro_rules! numbers {
            ($t:ty) => {{
                let (items, _) = raw.as_chunks::<{ size_of::<$t>() }>();
                few(
                    items.len(),
                    &mut items.iter().map(|&b| {
                        if big {
                            <$t>::from_be_bytes(b)
                        } else {
                            <$t>::from_le_bytes(b)
                        }
                        .to_string()
                    }),
                )
            }};
        }
        let printable = || {
            raw.len() <= MOST
                && raw
                    .iter()
                    .all(|&b| b == 0 || b == b'\r' || b == b'\n' || (0x20..0x7F).contains(&b))
        };
        let text = match &e.vr {
            b"SQ" => format!("{} items", e.items.len()),
            b"AE" | b"AS" | b"CS" | b"DA" | b"DS" | b"DT" | b"IS" | b"LO" | b"LT" | b"PN"
            | b"SH" | b"ST" | b"TM" | b"UC" | b"UI" | b"UR" | b"UT" => {
                self.decode_text(&raw[..raw.len().min(4 * MOST)])
            }
            b"US" => numbers!(u16),
            b"SS" => numbers!(i16),
            b"UL" => numbers!(u32),
            b"SL" => numbers!(i32),
            b"FL" => numbers!(f32),
            b"FD" => numbers!(f64),
            b"UV" => numbers!(u64),
            b"SV" => numbers!(i64),
            b"AT" => {
                let (items, _) = raw.as_chunks::<4>();
                few(
                    items.len(),
                    &mut items.iter().map(|b| {
                        let word = |a, b| {
                            if big {
                                u16::from_be_bytes([a, b])
                            } else {
                                u16::from_le_bytes([a, b])
                            }
                        };
                        format!("({:04X},{:04X})", word(b[0], b[1]), word(b[2], b[3]))
                    }),
                )
            }
            _ if !raw.is_empty() && e.vr == [0, 0] && printable() => self.decode_text(raw),
            _ if e.tag == parse::PIXEL_DATA && !e.fragments.is_empty() => {
                format!("{} fragments", e.fragments.len().saturating_sub(1))
            }
            _ => format!("{} bytes", e.len),
        };
        match text.char_indices().nth(MOST) {
            Some((at, _)) => format!("{}...", &text[..at]),
            None => text,
        }
    }

    /// List the elements of `set`, those inside a sequence one level down.
    fn list(
        &self,
        set: &Set,
        depth: u32,
        open: bool,
        out: &mut String,
        left: &mut usize,
        unlisted: &mut usize,
    ) {
        for e in &set.elements {
            // Group lengths say nothing to a person.
            if e.tag & 0xFFFF == 0 {
                continue;
            }
            let open = open && OPEN_TAGS.contains(&e.tag);
            if *left == 0 {
                *unlisted += 1;
                continue;
            }
            *left -= 1;
            if !out.is_empty() {
                out.push(',');
            }
            out.push('[');
            out.push_str(&depth.to_string());
            out.push(',');
            string(out, &format!("{:04X},{:04X}", e.tag >> 16, e.tag & 0xFFFF));
            out.push(',');
            let name = dict::lookup(e.tag).map_or_else(
                || {
                    if (e.tag >> 16) % 2 == 1 {
                        "Private element"
                    } else {
                        ""
                    }
                },
                |(_, name)| name,
            );
            string(out, name);
            out.push(',');
            string(out, &self.show(e));
            out.push_str(if open { ",1]" } else { ",0]" });
            for item in &e.items {
                self.list(item, depth + 1, false, out, left, unlisted);
            }
        }
    }

    /// The document encapsulated in the file, with its MIME type.
    pub fn document(&self) -> Option<(String, &[u8])> {
        let e = self.set.get(0x0042_0011)?;
        let mime = self
            .set
            .get(0x0042_0012)
            .map(|m| self.decode_text(self.bytes(m)))
            .unwrap_or_default();
        let mut bytes = self.bytes(e);
        // The value is padded to an even length.
        if mime == "application/pdf"
            && bytes.last() == Some(&0)
            && let Some(cut) = bytes.len().checked_sub(1)
        {
            bytes = &bytes[..cut];
        }
        Some((mime, bytes))
    }

    /// What a page shows of the file, as JSON: the transfer syntax, the
    /// picture, the document, the elements (`[depth, tag, name, value, open]`)
    /// and what is missing.
    pub fn info_json(&self) -> String {
        let mut out = String::from("{\"syntax\":{\"uid\":");
        string(&mut out, &self.syntax);
        out.push_str(",\"name\":");
        string(&mut out, &syntax_name(&self.syntax));
        out.push_str("},");
        let mut notes: Vec<&str> = Vec::new();
        match pixels::describe(self) {
            Ok(p) => {
                out.push_str("\"image\":");
                p.json(self, &mut out);
                out.push_str(",\"reason\":null,");
                if p.overlays {
                    notes.push("overlay");
                }
            }
            Err(why) => {
                out.push_str("\"image\":null,\"reason\":{\"code\":");
                string(&mut out, why.code());
                out.push_str(",\"detail\":");
                string(&mut out, why.detail());
                out.push_str("},");
            }
        }
        out.push_str("\"document\":");
        match self.document() {
            Some((mime, bytes)) => {
                out.push_str("{\"mime\":");
                string(&mut out, &mime);
                out.push_str(&format!(",\"size\":{}}}", bytes.len()));
            }
            None => out.push_str("null"),
        }
        let mut tags = String::new();
        let mut left = if self.limits.max_tags == 0 {
            usize::MAX
        } else {
            self.limits.max_tags
        };
        let mut unlisted = 0;
        self.list(&self.meta, 0, true, &mut tags, &mut left, &mut unlisted);
        self.list(&self.set, 0, true, &mut tags, &mut left, &mut unlisted);
        if self.cut {
            notes.push("damaged");
        }
        if self.over {
            notes.push("elements");
        }
        out.push_str(&format!(
            ",\"tags\":[{tags}],\"unlisted\":{unlisted},\"notes\":["
        ));
        for (i, note) in notes.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            string(&mut out, note);
        }
        out.push_str("]}");
        out
    }

    /// Frame `index` of the picture, from 0.
    pub fn frame(&self, index: usize) -> Result<Frame, Why> {
        pixels::describe(self)?.decode(self, index)
    }

    /// `frame` (frame `index`) as RGBA. `window` is `(center, width)` in the
    /// values after the rescale; `None` takes the file's, or else the frame's
    /// own range. Colour frames take no window.
    pub fn render(&self, frame: &Frame, index: usize, window: Option<(f64, f64)>) -> Rendered {
        pixels::render(self, frame, index, window)
    }
}
