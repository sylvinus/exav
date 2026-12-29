//! The fonts pages and drawings are drawn with where a file does not hold its
//! own: the ones built in (feature `builtin-fonts`) and those of folders of
//! the caller's.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[cfg(feature = "thumbnail")]
use crate::cad::draw::Fonts as DrawingFonts;
use crate::dwg::Family;
#[cfg(feature = "thumbnail")]
use crate::pdf::{DirectoryFiles, FontSet};

/// A built-in font file.
#[cfg_attr(not(feature = "thumbnail"), allow(dead_code))]
struct BuiltIn {
    name: &'static str,
    family: &'static str,
    style: &'static str,
    /// As `fonts.json` writes it: a number, or `[least,most]`.
    weight: &'static str,
    /// The family of a drawing's text it stands for. `None`: PDF pages only.
    drawing: Option<Family>,
    data: &'static [u8],
}

/// A font file of `fonts/pdf`, by its name. A checkout without symbolic links
/// holds the link's text there, which the build refuses.
#[cfg(feature = "builtin-fonts")]
macro_rules! face {
    ($name:literal, $family:literal, $style:literal, $weight:literal, $drawing:expr) => {{
        const BYTES: &[u8] = include_bytes!(concat!("../fonts/pdf/", $name, ".woff2"));
        const {
            assert!(
                matches!(BYTES, [b'w', b'O', b'F', b'2', ..]),
                "not a WOFF2 file"
            )
        };
        BuiltIn {
            name: $name,
            family: $family,
            style: $style,
            weight: $weight,
            drawing: $drawing,
            data: BYTES,
        }
    }};
}

/// Latin, Greek and Cyrillic fonts of @exav/viewer, then Exav Sans C and Caladea
/// of @exav/fonts, which have the widths of Calibri and Cambria.
#[cfg(feature = "builtin-fonts")]
const BUILT_IN: &[BuiltIn] = {
    const SANS: Option<Family> = Some(Family::Sans);
    const SERIF: Option<Family> = Some(Family::Serif);
    const MONO: Option<Family> = Some(Family::Mono);
    &[
        face!("Arimo-wght", "Arimo", "normal", "[400,700]", SANS),
        face!("Arimo-Italic-wght", "Arimo", "italic", "[400,700]", SANS),
        face!("Tinos-Regular", "Tinos", "normal", "400", SERIF),
        face!("Tinos-Bold", "Tinos", "normal", "700", SERIF),
        face!("Tinos-Italic", "Tinos", "italic", "400", SERIF),
        face!("Tinos-BoldItalic", "Tinos", "italic", "700", SERIF),
        face!("Cousine-Regular", "Cousine", "normal", "400", MONO),
        face!("Cousine-Bold", "Cousine", "normal", "700", MONO),
        face!("Cousine-Italic", "Cousine", "italic", "400", MONO),
        face!("Cousine-BoldItalic", "Cousine", "italic", "700", MONO),
        face!("ExavSansC-Regular", "Exav Sans C", "normal", "400", None),
        face!("ExavSansC-Bold", "Exav Sans C", "normal", "700", None),
        face!("ExavSansC-Italic", "Exav Sans C", "italic", "400", None),
        face!("ExavSansC-BoldItalic", "Exav Sans C", "italic", "700", None),
        face!("Caladea-Regular", "Caladea", "normal", "400", None),
        face!("Caladea-Bold", "Caladea", "normal", "700", None),
        face!("Caladea-Italic", "Caladea", "italic", "400", None),
        face!("Caladea-BoldItalic", "Caladea", "italic", "700", None),
    ]
};

#[cfg(not(feature = "builtin-fonts"))]
const BUILT_IN: &[BuiltIn] = &[];

/// What the built-in fonts are named in a [`FontSet`], apart from the files of
/// a folder.
#[cfg(feature = "thumbnail")]
const PREFIX: &str = "built-in:";

/// The TTF, OTF, TTC and WOFF2 files of the folders, by folder and by name.
/// An error past `max` of them in all, or for a folder with none and no
/// `fonts.json`.
fn files(dirs: &[PathBuf], max: Option<u64>) -> io::Result<Vec<PathBuf>> {
    let mut all = Vec::new();
    for dir in dirs {
        let at = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", dir.display()));
        let before = all.len();
        for entry in fs::read_dir(dir).map_err(at)? {
            let path = entry.map_err(at)?.path();
            if is_font(&path) && path.is_file() {
                if max.is_some_and(|max| all.len() as u64 >= max) {
                    return Err(io::Error::other(format!(
                        "{}: more font files than the limit",
                        dir.display()
                    )));
                }
                all.push(path);
            }
        }
        if all.len() == before && !dir.join("fonts.json").is_file() {
            return Err(at(io::Error::other("no font found")));
        }
        all[before..].sort();
    }
    Ok(all)
}

fn is_font(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        ["ttf", "otf", "ttc", "woff2"]
            .iter()
            .any(|x| e.eq_ignore_ascii_case(x))
    })
}

/// For PDF pages: the fonts of the folders (those a `fonts.json` lists, or
/// without one the font files), then the built-in ones. A file is held to
/// `max_bytes`, decoded; `max_files` bounds the font files of the folders.
#[cfg(feature = "thumbnail")]
pub fn pdf(dirs: &[PathBuf], max_files: Option<u64>, max_bytes: u64) -> io::Result<FontSet> {
    files(dirs, max_files)?;
    let mut set = FontSet::new(max_bytes);
    let mut found = DirectoryFiles::default();
    for dir in dirs {
        let at = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", dir.display()));
        if set.add_directory(dir, &mut found).map_err(at)? == 0 {
            return Err(at(io::Error::other("no font found")));
        }
    }
    let index: Vec<String> = BUILT_IN
        .iter()
        .map(|f| {
            format!(
                r#"{{"file":"{PREFIX}{name}","family":"{family}","style":"{style}","weight":{weight},"aliases":["{name}"]}}"#,
                name = f.name,
                family = f.family,
                style = f.style,
                weight = f.weight,
            )
        })
        .collect();
    set.add_index(format!("[{}]", index.join(",")).as_bytes())
        .map_err(|e| io::Error::other(format!("built-in fonts: {e}")))?;
    let found = found.reader(max_bytes);
    set.read_with(Box::new(move |file| match file.strip_prefix(PREFIX) {
        Some(name) => BUILT_IN
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.data.to_vec()),
        None => found(file),
    }));
    Ok(set)
}

/// A face for Office files, by the family name a file asks for it with.
#[cfg(feature = "office-draw")]
#[derive(Clone)]
pub struct OfficeFace {
    pub family: String,
    pub bold: bool,
    pub italic: bool,
    pub data: std::sync::Arc<[u8]>,
}

/// The Office families a built-in one has the widths of.
#[cfg(feature = "office-draw")]
fn stands_for(family: &str) -> &'static [&'static str] {
    match family {
        "Exav Sans C" => &["Calibri", "Calibri Light", "Carlito"],
        "Caladea" => &["Cambria"],
        "Arimo" => &["Arial", "Helvetica"],
        "Tinos" => &["Times New Roman", "Times"],
        "Cousine" => &["Courier New", "Courier"],
        _ => &[],
    }
}

/// The built-in fonts for Office files, decoded once for the process.
#[cfg(feature = "office-draw")]
pub fn office_built_in() -> &'static [OfficeFace] {
    static FACES: std::sync::OnceLock<Vec<OfficeFace>> = std::sync::OnceLock::new();
    FACES.get_or_init(|| {
        let mut faces = Vec::new();
        for face in BUILT_IN {
            let bytes = if face.data.starts_with(b"wOF2") {
                match exav_unpack::woff2::decode(face.data, u64::MAX) {
                    Ok(bytes) => bytes,
                    Err(_) => continue,
                }
            } else {
                face.data.to_vec()
            };
            let made = exav_office::bold(&bytes);
            for (data, bold) in [(Some(bytes), face.weight == "700"), (made, true)] {
                let Some(data) = data else { continue };
                let data: std::sync::Arc<[u8]> = data.into();
                for family in std::iter::once(&face.family).chain(stands_for(face.family)) {
                    faces.push(OfficeFace {
                        family: family.to_string(),
                        bold,
                        italic: face.style == "italic",
                        data: data.clone(),
                    });
                }
            }
        }
        faces
    })
}

/// For Office files: the font files of the folders, then the built-in fonts of
/// the families and styles they have none of. All files of one family and style
/// are kept: each may cover other characters. The files are held to `max_bytes`
/// one by one and in all; one that is not a single font (a TTC) is passed over.
/// A family whose only file is variable gets a bold made from it.
#[cfg(feature = "office-draw")]
pub fn office(
    dirs: &[PathBuf],
    max_files: Option<u64>,
    max_bytes: u64,
) -> io::Result<Vec<OfficeFace>> {
    use skrifa::attribute::Style;
    use skrifa::raw::TableProvider;
    use skrifa::string::StringId;
    use skrifa::{FontRef, MetadataProvider};

    let sfnt = |bytes: Vec<u8>, max: u64| {
        if bytes.starts_with(b"wOF2") {
            exav_unpack::woff2::decode(&bytes, max).ok()
        } else {
            Some(bytes)
        }
    };
    let same = |f: &OfficeFace, face: &OfficeFace| {
        f.family.eq_ignore_ascii_case(&face.family)
            && (f.bold, f.italic) == (face.bold, face.italic)
    };
    let mut faces: Vec<OfficeFace> = Vec::new();
    let mut made = Vec::new();
    let mut left = max_bytes;
    for path in files(dirs, max_files)? {
        let at = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
        let mut bytes = Vec::new();
        File::open(&path)
            .and_then(|f| f.take(left.saturating_add(1)).read_to_end(&mut bytes))
            .map_err(at)?;
        if bytes.len() as u64 > left {
            return Err(at(io::Error::other(
                "the font files are over the size limit",
            )));
        }
        let Some(bytes) = sfnt(bytes, left) else {
            continue;
        };
        let Ok(font) = FontRef::new(&bytes) else {
            continue;
        };
        if font.head().is_err() || font.hhea().is_err() || font.os2().is_err() {
            continue;
        }
        let Some(family) = font
            .localized_strings(StringId::FAMILY_NAME)
            .english_or_first()
        else {
            continue;
        };
        let family = family.to_string();
        let look = font.attributes();
        let (bold, italic) = (look.weight.value() >= 600.0, look.style != Style::Normal);
        left = left.saturating_sub(bytes.len() as u64);
        if let Some(data) = exav_office::bold(&bytes) {
            made.push(OfficeFace {
                family: family.clone(),
                bold: true,
                italic,
                data: data.into(),
            });
        }
        faces.push(OfficeFace {
            family,
            bold,
            italic,
            data: bytes.into(),
        });
    }
    // A made bold gives way to a bold file, a built-in face to either.
    for later in [made, office_built_in().to_vec()] {
        let had = faces.len();
        for face in later {
            if !faces[..had].iter().any(|f| same(f, &face)) {
                faces.push(face);
            }
        }
    }
    Ok(faces)
}

/// For a drawing's text: the built-in fonts, then the font files of the
/// folders for what those lack. The bounds are those of [`pdf`].
#[cfg(feature = "thumbnail")]
pub fn drawing(
    dirs: &[PathBuf],
    max_files: Option<u64>,
    max_bytes: u64,
) -> io::Result<DrawingFonts> {
    let mut fonts = DrawingFonts::new(max_bytes);
    for face in BUILT_IN {
        let Some(family) = face.drawing else {
            continue;
        };
        let italic = face.style == "italic";
        // A variable file holds both weights.
        let weights: &[bool] = match face.weight {
            "400" => &[false],
            "700" => &[true],
            _ => &[false, true],
        };
        for &bold in weights {
            fonts.add(family, bold, italic, face.data);
        }
    }
    for path in files(dirs, max_files)? {
        fonts.add_fallback(move || {
            let mut bytes = Vec::new();
            File::open(&path)
                .ok()?
                .take(max_bytes.saturating_add(1))
                .read_to_end(&mut bytes)
                .ok()?;
            (bytes.len() as u64 <= max_bytes).then_some(bytes)
        });
    }
    Ok(fonts)
}
