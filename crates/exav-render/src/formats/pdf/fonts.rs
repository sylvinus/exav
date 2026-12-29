//! The caller's fonts for the text of a PDF whose fonts are not in the file:
//! [`FontSet`], made from a directory or from the `fonts.json` of a font
//! package.
//!
//! For each character the faces are tried in this order: the PostScript name
//! the file gives, the families [`ALIASES`] gives for that name, those of the
//! font's character collection or of the character's script, then Arimo, Tinos
//! or Cousine for one that is not Chinese, Japanese or Korean, then the files of
//! a `fonts.json` whose `ranges` hold the character. A font named like one of
//! the 14 built-in ones is only helped for the characters that font lacks. A
//! character no face has is drawn from the picture given for it
//! ([`FontSet::add_mask`]), else as a box.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use exav_unpack::hayro::font::hayro_cmap::CidFamily;
use exav_unpack::hayro::font::{
    Character, Face, FaceHeader, FaceId, FallbackFontQuery, FontData, FontSource, Found,
    GlyphQuery, Mask,
};

use super::Document;
use crate::formats::json;

#[cfg(test)]
mod tests;

/// The families that stand for the names PDFs give to fonts they do not hold.
/// A name is compared by [`normal`], with and without its style words. The
/// third column is whether the family is a serif one.
const ALIASES: &[(&[&str], &str, bool)] = &[
    (
        &[
            "msmincho",
            "mspmincho",
            "ryumin",
            "heiseimin",
            "kozmin",
            "hiraminpro",
        ],
        "notoserifjp",
        true,
    ),
    (
        &[
            "msgothic",
            "mspgothic",
            "msuigothic",
            "gothicbbb",
            "heiseikakugo",
            "kozgo",
            "meiryo",
            "yugothic",
            "hirakakupro",
        ],
        "notosansjp",
        false,
    ),
    (
        &[
            "simsun",
            "nsimsun",
            "stsong",
            "fangsong",
            "simfang",
            "stfangsong",
            "kaiti",
            "stkaiti",
            "simkai",
        ],
        "notoserifsc",
        true,
    ),
    (
        &["simhei", "microsoftyahei", "stheiti", "stxihei", "dengxian"],
        "notosanssc",
        false,
    ),
    (
        &["mingliu", "pmingliu", "msung", "dfkaisb"],
        "notoseriftc",
        true,
    ),
    (&["microsoftjhenghei", "mhei"], "notosanstc", false),
    (
        &[
            "batang",
            "batangche",
            "gungsuh",
            "gungsuhche",
            "hysmyeongjo",
        ],
        "notoserifkr",
        true,
    ),
    (
        &[
            "gulim",
            "gulimche",
            "dotum",
            "dotumche",
            "malgungothic",
            "hygothic",
        ],
        "notosanskr",
        false,
    ),
    (&["arial", "helvetica"], "arimo", false),
    (&["timesnewroman", "times"], "tinos", true),
    (&["couriernew", "courier"], "cousine", false),
    // The same widths as Calibri and Cambria; near ones for Calibri Light.
    // Exav Sans C is Carlito renamed.
    (&["calibri", "calibrilight", "carlito"], "exavsansc", false),
    (&["cambria"], "caladea", true),
    (&["cambriamath"], "stixtwomath", true),
];

/// Words of a name that say its style or its maker, not its family.
const STYLES: [&str; 8] = [
    "regular",
    "bolditalic",
    "boldoblique",
    "bold",
    "italic",
    "oblique",
    "mt",
    "ps",
];

/// The characters of a font name that are compared. PostScript names have at
/// most 127, and one is compared again for each character it lacks.
const MAX_NAME: usize = 256;

/// Lower case letters and digits only.
fn normal(name: &str) -> String {
    name.chars()
        .take(MAX_NAME)
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// A family's name as compared: distributions add "CJK" to Noto's.
fn family_of(name: &str) -> String {
    normal(name).replace("cjk", "")
}

fn alias(name: &str) -> Option<(&'static str, bool)> {
    let mut name = normal(name);
    loop {
        if let Some((_, family, serif)) = ALIASES.iter().find(|(n, ..)| n.contains(&name.as_str()))
        {
            return Some((family, *serif));
        }
        name = STYLES
            .iter()
            .find_map(|s| name.strip_suffix(s))?
            .to_string();
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Script {
    Jp,
    Sc,
    Tc,
    Kr,
}

impl Script {
    fn of_collection(query: &FallbackFontQuery) -> Option<Self> {
        match query.character_collection.as_ref()?.family {
            CidFamily::AdobeJapan1 => Some(Self::Jp),
            CidFamily::AdobeGB1 => Some(Self::Sc),
            CidFamily::AdobeCNS1 => Some(Self::Tc),
            CidFamily::AdobeKorea1 => Some(Self::Kr),
            _ => None,
        }
    }

    /// The scripts to try for a character of a font that names no collection.
    fn of_char(ch: char) -> &'static [Self] {
        match u32::from(ch) {
            0x3040..=0x30FF | 0x31F0..=0x31FF => &[Self::Jp],
            0x1100..=0x11FF | 0x3130..=0x318F | 0xAC00..=0xD7AF => &[Self::Kr],
            0x2E80..=0x303F
            | 0x3400..=0x9FFF
            | 0xF900..=0xFAFF
            | 0xFF00..=0xFFEF
            | 0x20000..=0x3FFFF => &[Self::Sc, Self::Jp, Self::Tc],
            _ => &[],
        }
    }

    fn families(self, serif: bool) -> [&'static str; 2] {
        let [sans, serifed] = match self {
            Self::Jp => ["notosansjp", "notoserifjp"],
            Self::Sc => ["notosanssc", "notoserifsc"],
            Self::Tc => ["notosanstc", "notoseriftc"],
            Self::Kr => ["notosanskr", "notoserifkr"],
        };
        if serif {
            [serifed, sans]
        } else {
            [sans, serifed]
        }
    }
}

struct Entry {
    /// The file, as `fonts.json` or the directory names it.
    file: Arc<str>,
    /// The face of a collection.
    index: u32,
    family: String,
    /// The PostScript names it answers to, normalized.
    names: Vec<String>,
    weight: (u16, u16),
    italic: bool,
    /// The characters, first and last, the file is tried for when no family
    /// gave one.
    ranges: Vec<(u32, u32)>,
    /// Read from a directory: which characters it has, before its file is read.
    header: Option<FaceHeader>,
}

/// A file read whole, as an sfnt or a collection.
struct Loaded {
    data: FontData,
    faces: HashMap<u32, FaceHeader>,
}

/// Reads a font file by the name the set knows it by.
pub type ReadFont = Box<dyn Fn(&str) -> Option<Vec<u8>> + Send + Sync>;

/// Font files to draw with.
pub struct FontSet {
    entries: Vec<Entry>,
    read: Option<ReadFont>,
    files: Mutex<HashMap<Arc<str>, Option<Loaded>>>,
    masks: Mutex<Masks>,
    /// The most bytes a font file or what a WOFF2 decodes to may have, and the
    /// glyph pictures together.
    max_bytes: u64,
}

/// The pictures of glyphs given.
#[derive(Default)]
struct Masks {
    held: HashMap<Character, Arc<Mask>>,
    bytes: u64,
}

impl FontSet {
    /// An empty set. `max_bytes` bounds each file, decoded.
    pub fn new(max_bytes: u64) -> Self {
        Self {
            entries: Vec::new(),
            read: None,
            files: Mutex::default(),
            masks: Mutex::default(),
            max_bytes,
        }
    }

    /// Gives a picture of the glyph of a character a page lacked. `false`: it
    /// is not one (its size does not match its bytes, or is over 8 em a side),
    /// or there is no room for it. Pages are read again after
    /// [`Document::set_font_source`].
    ///
    /// [`Document::set_font_source`]: super::Document::set_font_source
    pub fn add_mask(&self, character: Character, mask: Mask) -> bool {
        let side = |n: u16| n > 0 && u32::from(n) <= 8 * u32::from(mask.em);
        let pixels = usize::from(mask.width) * usize::from(mask.height);
        if !side(mask.width) || !side(mask.height) || mask.alpha.len() != pixels {
            return false;
        }
        if !mask.advance.is_finite() {
            return false;
        }
        let entry = size_of::<(Character, Mask)>() * 2;
        let size = |pixels: usize| (pixels + entry) as u64;
        let mut masks = self.masks.lock().unwrap_or_else(|e| e.into_inner());
        let replaced = masks
            .held
            .get(&character)
            .map_or(0, |m| size(m.alpha.len()));
        let bytes = masks.bytes - replaced + size(pixels);
        if bytes > self.max_bytes {
            return false;
        }
        masks.bytes = bytes;
        masks.held.insert(character, Arc::new(mask));
        true
    }

    /// Where the bytes of a listed file come from, for a set that does not get
    /// them through [`Self::add`].
    pub fn read_with(&mut self, read: ReadFont) {
        self.read = Some(read);
    }

    /// Lists the files of a `fonts.json`: an array of objects with `file`,
    /// `family`, `style`, `weight` (a number, or `[least, most]` for a variable
    /// font), `aliases`, `ranges` (pairs of first and last code points) and,
    /// for a collection, `index`. Earlier entries of a family, and of those
    /// whose `ranges` hold a character, are tried first.
    pub fn add_index(&mut self, json: &[u8]) -> Result<(), &'static str> {
        let root = json::parse(json)?;
        let list = root.get("fonts").unwrap_or(&root).array();
        if list.is_empty() {
            return Err("no fonts listed");
        }
        for font in list {
            let file = font.get("file").and_then(|v| v.str()).ok_or("no file")?;
            let family = font
                .get("family")
                .and_then(|v| v.str())
                .ok_or("no family")?;
            let names = font
                .get("aliases")
                .map_or(&[][..], |v| v.array())
                .iter()
                .filter_map(|v| v.str())
                .map(normal)
                .collect();
            let weight = font.get("weight");
            let number = |v: &json::Value| v.usize().and_then(|n| u16::try_from(n).ok());
            let weight = match weight.map(|w| (number(w), w.array())) {
                Some((Some(one), _)) => (one, one),
                Some((None, [least, most])) => (
                    number(least).ok_or("weight")?,
                    number(most).ok_or("weight")?,
                ),
                _ => return Err("weight"),
            };
            if weight.0 > weight.1 {
                return Err("weight");
            }
            let code = |v: &json::Value| v.usize().and_then(|n| u32::try_from(n).ok());
            let ranges = font
                .get("ranges")
                .map_or(&[][..], |v| v.array())
                .iter()
                .map(|range| match range.array() {
                    [first, last] => code(first).zip(code(last)),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .ok_or("ranges")?;
            self.entries.push(Entry {
                file: file.into(),
                index: font
                    .get("index")
                    .and_then(|v| v.usize())
                    .and_then(|i| u32::try_from(i).ok())
                    .unwrap_or(0),
                family: family_of(family),
                names,
                weight,
                italic: font.get("style").and_then(|v| v.str()) == Some("italic"),
                ranges,
                header: None,
            });
        }
        Ok(())
    }

    /// Gives the bytes of a file of the index: what a page wanted. `false`:
    /// the index does not list it, or it is not a font that reads. It is not
    /// wanted again then, and the next font is tried: a file that cannot be
    /// had is given as no bytes. Pages are read again after
    /// [`Document::set_font_source`].
    ///
    /// [`Document::set_font_source`]: super::Document::set_font_source
    pub fn add(&self, file: &str, bytes: Vec<u8>) -> bool {
        let Some(entry) = self.entries.iter().find(|e| *e.file == *file) else {
            return false;
        };
        let loaded = load(bytes, self.max_bytes)
            .filter(|l| FaceHeader::read(l.data.clone(), entry.index).is_some());
        let reads = loaded.is_some();
        self.files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(entry.file.clone(), loaded);
        reads
    }

    /// Adds the fonts of a directory: those its `fonts.json` lists, or without
    /// one its TTF, OTF, TTC and WOFF2 files, of which only the names and the
    /// characters are read until one is used. Returns how many faces there are.
    pub fn add_directory(&mut self, dir: &Path, read: &mut DirectoryFiles) -> io::Result<usize> {
        let before = self.entries.len();
        let index = dir.join("fonts.json");
        match File::open(&index) {
            Ok(file) => {
                let mut json = Vec::new();
                file.take(self.max_bytes).read_to_end(&mut json)?;
                self.add_index(&json)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                for entry in &self.entries[before..] {
                    let name = Path::new(&*entry.file);
                    // A listed name stays inside its directory.
                    let inside = name
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_)));
                    if inside {
                        read.0.entry(entry.file.clone()).or_insert(dir.join(name));
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut paths = std::fs::read_dir(dir)?
                    .map(|entry| entry.map(|e| e.path()))
                    .collect::<io::Result<Vec<_>>>()?;
                paths.sort();
                for path in paths {
                    let font = path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                        ["ttf", "otf", "ttc", "woff2"]
                            .iter()
                            .any(|x| e.eq_ignore_ascii_case(x))
                    });
                    if !font || !path.is_file() {
                        continue;
                    }
                    // A file that does not read is no font of the set.
                    let Ok(headers) = headers(&path, self.max_bytes) else {
                        continue;
                    };
                    let file: Arc<str> = path.display().to_string().into();
                    for (index, header) in headers {
                        let mut found = entry(file.clone(), index, &header);
                        found.header = Some(header);
                        self.entries.push(found);
                    }
                    read.0.insert(file, path);
                }
            }
            Err(e) => return Err(e),
        }
        Ok(self.entries.len() - before)
    }

    /// The entries of `family`, the nearest style first.
    fn family<'a>(&'a self, family: &str, bold: bool, italic: bool) -> Vec<&'a Entry> {
        let mut found: Vec<&Entry> = self.entries.iter().filter(|e| e.family == family).collect();
        found.sort_by_key(|e| {
            let asked = if bold { 700 } else { 400 };
            let weight = asked.clamp(e.weight.0, e.weight.1);
            (e.italic != italic, weight.abs_diff(asked))
        });
        found
    }

    /// The face of `entry` if it has `ch`, or its file if that is not here.
    fn face(&self, entry: &Entry, bold: bool, ch: char) -> Option<Found> {
        if entry.header.as_ref().is_some_and(|h| !h.has(ch)) {
            return None;
        }
        let mut files = self.files.lock().unwrap_or_else(|e| e.into_inner());
        if !files.contains_key(&entry.file) {
            let Some(bytes) = self.read.as_ref().and_then(|read| read(&entry.file)) else {
                return Some(Found::Wanted(FaceId(entry.file.clone())));
            };
            files.insert(entry.file.clone(), load(bytes, self.max_bytes));
        }
        // `None`: the file did not read, and the next face is tried.
        let loaded = files.get_mut(&entry.file)?.as_mut()?;
        let data = loaded.data.clone();
        let header = match loaded.faces.entry(entry.index) {
            std::collections::hash_map::Entry::Occupied(found) => found.into_mut(),
            std::collections::hash_map::Entry::Vacant(free) => {
                free.insert(FaceHeader::read(data.clone(), entry.index)?)
            }
        };
        let has = header.has(ch);
        let weight = if bold { 700 } else { 400 };
        has.then(|| {
            Found::Face(Face {
                data,
                index: entry.index,
                weight: u16::clamp(weight, entry.weight.0, entry.weight.1),
                italic: entry.italic,
                id: FaceId(if entry.index == 0 {
                    entry.file.clone()
                } else {
                    format!("{}#{}", entry.file, entry.index).into()
                }),
            })
        })
    }
}

impl FontSource for FontSet {
    fn find(&self, query: &GlyphQuery<'_>) -> Found {
        let font = query.font;
        let (bold, italic) = (font.is_bold, font.is_italic);
        let name = font.post_script_name.as_deref().unwrap_or_default();
        let alias = alias(name);
        let collection = Script::of_collection(font);
        let serif = alias.map_or(font.is_serif, |(_, serif)| serif);
        let name = normal(name);

        let mut tried: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| !name.is_empty() && e.names.contains(&name))
            .collect();
        if let Some((family, _)) = alias {
            // Arial and its like draw well as they are.
            let latin = ["arimo", "tinos", "cousine"].contains(&family);
            if !(latin && query.substituted) {
                tried.extend(self.family(family, bold, italic));
            }
        }
        let scripts = match &collection {
            Some(script) => std::slice::from_ref(script),
            None if !query.substituted => Script::of_char(query.ch),
            None => &[],
        };
        for script in scripts {
            for family in script.families(serif) {
                tried.extend(self.family(family, bold, italic));
            }
        }
        if !query.substituted && Script::of_char(query.ch).is_empty() {
            let first = match (font.is_fixed_pitch, serif) {
                (true, _) => "cousine",
                (false, true) => "tinos",
                (false, false) => "arimo",
            };
            for family in [first, "arimo", "tinos", "cousine"] {
                tried.extend(self.family(family, bold, italic));
            }
        }
        if !query.substituted {
            let ch = u32::from(query.ch);
            let mut listed: Vec<&Entry> = self
                .entries
                .iter()
                .filter(|e| e.ranges.iter().any(|&(a, b)| a <= ch && ch <= b))
                .collect();
            listed.sort_by_key(|e| e.weight.0.abs_diff(if bold { 700 } else { 400 }));
            tried.extend(listed);
            // Any other font of a directory that has the character.
            tried.extend(self.entries.iter().filter(|e| e.header.is_some()));
        }
        tried
            .iter()
            .find_map(|entry| self.face(entry, bold, query.ch))
            .or_else(|| {
                if query.substituted {
                    return None;
                }
                let masks = self.masks.lock().unwrap_or_else(|e| e.into_inner());
                let character = Character::new(font, query.ch);
                masks.held.get(&character).cloned().map(Found::Mask)
            })
            .unwrap_or(Found::None)
    }
}

/// Where the files of the directories of a [`FontSet`] are.
#[derive(Default)]
pub struct DirectoryFiles(HashMap<Arc<str>, PathBuf>);

impl DirectoryFiles {
    /// The reader of those files, for [`FontSet::read_with`].
    pub fn reader(self, max_bytes: u64) -> ReadFont {
        Box::new(move |file| {
            let mut bytes = Vec::new();
            File::open(self.0.get(file)?)
                .ok()?
                .take(max_bytes.saturating_add(1))
                .read_to_end(&mut bytes)
                .ok()?;
            (bytes.len() as u64 <= max_bytes).then_some(bytes)
        })
    }
}

fn entry(file: Arc<str>, index: u32, header: &FaceHeader) -> Entry {
    Entry {
        file,
        index,
        family: family_of(&header.family),
        names: vec![normal(&header.postscript_name)],
        weight: header.weight,
        italic: header.italic,
        ranges: Vec::new(),
        header: None,
    }
}

impl<'a> Document<'a> {
    /// Sets the fonts drawn with in place of those the file does not hold, and
    /// forgets the pages read so far. Without one, a character the built-in
    /// fonts lack is drawn as an empty box.
    pub fn set_font_source(&self, source: Option<Arc<dyn FontSource>>) {
        self.forget_pages().set_font_source(source);
    }
}

/// The sfnt of a file's bytes, a WOFF2 decoded.
fn load(bytes: Vec<u8>, max_bytes: u64) -> Option<Loaded> {
    let bytes = if bytes.starts_with(b"wOF2") {
        exav_unpack::woff2::decode(&bytes, max_bytes).ok()?
    } else if bytes.len() as u64 <= max_bytes {
        bytes
    } else {
        return None;
    };
    Some(Loaded {
        data: Arc::new(bytes),
        faces: HashMap::new(),
    })
}

/// The faces of a font file, from the tables that name it and say which
/// characters it has; a WOFF2 is decoded whole for them.
fn headers(path: &Path, max_bytes: u64) -> io::Result<Vec<(u32, FaceHeader)>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut start = [0; 4];
    file.read_exact(&mut start)?;
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "not a font");
    if &start == b"wOF2" {
        let mut bytes = start.to_vec();
        file.take(max_bytes).read_to_end(&mut bytes)?;
        let sfnt = exav_unpack::woff2::decode(&bytes, max_bytes).map_err(|_| bad())?;
        let len = sfnt.len() as u64;
        let header = header_at(&mut io::Cursor::new(sfnt), 0, len)?;
        return Ok(vec![(0, header)]);
    }
    if &start != b"ttcf" {
        return Ok(vec![(0, header_at(&mut file, 0, len)?)]);
    }
    let mut head = [0; 8];
    file.read_exact(&mut head)?;
    let count = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    let offsets = slice(&mut file, 12, u64::from(count) * 4, len)?;
    offsets
        .as_chunks::<4>()
        .0
        .iter()
        .zip(0..)
        .map(|(at, index)| {
            let header = header_at(&mut file, u64::from(u32::from_be_bytes(*at)), len)?;
            Ok((index, header))
        })
        .collect()
}

fn slice(file: &mut (impl Read + Seek), at: u64, size: u64, len: u64) -> io::Result<Vec<u8>> {
    if at.checked_add(size).is_none_or(|end| end > len) {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    file.seek(SeekFrom::Start(at))?;
    let mut bytes = vec![0; size as usize];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// The face whose table directory is at `at`, as a small sfnt of the tables
/// that are read.
fn header_at(file: &mut (impl Read + Seek), at: u64, len: u64) -> io::Result<FaceHeader> {
    const KEPT: [&[u8; 4]; 8] = [
        b"OS/2", b"cmap", b"fvar", b"head", b"hhea", b"maxp", b"name", b"post",
    ];
    let start = slice(file, at, 12, len)?;
    let count = u16::from_be_bytes([start[4], start[5]]);
    let records = slice(file, at + 12, u64::from(count) * 16, len)?;
    let records: Vec<&[u8]> = records
        .as_chunks::<16>()
        .0
        .iter()
        .map(|r| r.as_slice())
        .filter(|r| KEPT.iter().any(|tag| r[..4] == tag[..]))
        .take(KEPT.len())
        .collect();
    let mut sfnt = start[..4].to_vec();
    sfnt.extend((records.len() as u16).to_be_bytes());
    sfnt.extend([0; 6]);
    let mut tables = Vec::new();
    let data_at = 12 + 16 * records.len() as u64;
    for record in records {
        let word = |i: usize| {
            u64::from(u32::from_be_bytes([
                record[i],
                record[i + 1],
                record[i + 2],
                record[i + 3],
            ]))
        };
        let table = slice(file, word(8), word(12), len)?;
        sfnt.extend(&record[..8]);
        sfnt.extend(((data_at + tables.len() as u64) as u32).to_be_bytes());
        sfnt.extend((table.len() as u32).to_be_bytes());
        tables.extend(table);
        tables.resize(tables.len().next_multiple_of(4), 0);
    }
    sfnt.extend(tables);
    FaceHeader::read(Arc::new(sfnt), 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not a font"))
}
