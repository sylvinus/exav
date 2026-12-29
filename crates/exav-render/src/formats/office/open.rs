//! An Office file as the DOCX, XLSX or PPTX a renderer draws: told by its
//! content, decrypted, and converted when it is of another format.

use std::borrow::Cow;

use exav_unpack::package::Package as Zip;
use exav_unpack::source::Reader;
use exav_unpack::{ByteSource, PackageRefused, cfb};

use super::common::error::Error;
use super::detect::{HEAD, is_compound, is_zip, zip_kinds};
use super::{docs, sheets, slides};

/// An Open XML package, which is drawn as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Package {
    Docx,
    Xlsx,
    Pptx,
}

/// What a file is, by its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Package(Package),
    Docs(docs::Format),
    Sheets(sheets::Format),
    Slides(slides::Format),
    /// An Open XML package encrypted in a compound file.
    Encrypted,
}

/// What `data` is, or `None` for a file that is no Office document.
pub fn kind(data: &[u8]) -> Option<Kind> {
    kind_in(&data)
}

/// [`kind`] of a file that need not be in memory. A compound file or a ZIP is
/// told by its members, anything else by its start.
pub fn kind_in(src: &dyn ByteSource) -> Option<Kind> {
    let head = src.window(0, HEAD);
    let head: &[u8] = &head;
    if is_compound(head) {
        return compound(src);
    }
    if is_zip(head) {
        let zip = Zip::from_reader(Box::new(Reader::new(src))).ok()?;
        let kinds = zip_kinds(head, &zip.names(usize::MAX));
        let order = [
            ("docx", Kind::Package(Package::Docx)),
            ("xlsx", Kind::Package(Package::Xlsx)),
            ("pptx", Kind::Package(Package::Pptx)),
            ("vsdx", Kind::Slides(slides::Format::Vsdx)),
            ("key", Kind::Slides(slides::Format::Keynote)),
            ("numbers", Kind::Sheets(sheets::Format::Numbers)),
            ("pages", Kind::Docs(docs::Format::Pages)),
            ("odt", Kind::Docs(docs::Format::Odt)),
            ("ods", Kind::Sheets(sheets::Format::Ods)),
            ("odp", Kind::Slides(slides::Format::Odp)),
            ("odg", Kind::Slides(slides::Format::Odg)),
        ];
        return order
            .into_iter()
            .find_map(|(id, kind)| kinds.contains(&id).then_some(kind));
    }
    let none: Option<&[&str]> = Some(&[]);
    if let Some(docs::Detected::Convert(f)) = docs::detect(head, none) {
        return Some(Kind::Docs(f));
    }
    if let Some(slides::Detected::Convert(f)) = slides::detect(head, none) {
        return Some(Kind::Slides(f));
    }
    match sheets::detect(head, none) {
        // Any web page reads as a table: only those Excel wrote are its files.
        Some(sheets::Detected::Convert(sheets::Format::Html))
            if !head
                .windows(EXCEL.len())
                .any(|w| w.eq_ignore_ascii_case(EXCEL)) =>
        {
            None
        }
        Some(sheets::Detected::Convert(f)) => Some(Kind::Sheets(f)),
        _ => None,
    }
}

const EXCEL: &[u8] = b"urn:schemas-microsoft-com:office:excel";

/// A compound file holding several documents is read as the first of Word,
/// Excel and PowerPoint.
fn compound(src: &dyn ByteSource) -> Option<Kind> {
    let file = cfb::Compound::open_source(src, crate::formats::DECODE_MAX)?;
    let has = |name: &str| file.names().any(|n| n.eq_ignore_ascii_case(name));
    if has("WordDocument") {
        Some(Kind::Docs(docs::Format::Doc))
    } else if has("Workbook") || has("Book") {
        Some(Kind::Sheets(sheets::Format::Xls))
    } else if has("PowerPoint Document") || has("PP40") {
        Some(Kind::Slides(slides::Format::Ppt))
    } else {
        has("EncryptedPackage").then_some(Kind::Encrypted)
    }
}

/// Why a file is not opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// It only starts like an Office file.
    NotOffice,
    /// It is encrypted, and no password opens it.
    Password,
    /// It is over a limit of the conversion.
    TooLarge,
    Unsupported(String),
    Damaged(String),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotOffice => f.write_str("not an Office file"),
            Self::Password => f.write_str("the file needs a password that was not given"),
            Self::TooLarge => f.write_str("the file is over a limit of its conversion"),
            Self::Unsupported(why) => write!(f, "not supported: {why}"),
            Self::Damaged(why) => write!(f, "the file is damaged: {why}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<Error> for OpenError {
    fn from(error: Error) -> Self {
        match error {
            Error::Encrypted => Self::Password,
            Error::TooLarge(_) => Self::TooLarge,
            Error::NotFormat(_) => Self::NotOffice,
            Error::Unsupported(why) => Self::Unsupported(why),
            Error::Malformed(why) => Self::Damaged(why),
        }
    }
}

/// A package to draw.
#[derive(Debug)]
pub struct Opened<'a> {
    pub package: Package,
    pub bytes: Cow<'a, [u8]>,
    /// What the conversion left out.
    pub warnings: Vec<String>,
    /// The slides of a converted presentation, those not converted included.
    pub slides: Option<usize>,
}

/// The package of `data`, a file of `kind`: the file itself when it is one. An
/// encrypted DOCX, XLSX, PPTX or XLS is opened with one of `passwords`. The
/// decryption and the conversion each hold at most `max_bytes`; of a
/// presentation only the first `slides` slides are converted.
pub fn open<'a>(
    data: &'a [u8],
    kind: Kind,
    passwords: &[String],
    max_bytes: u64,
    slides: usize,
) -> Result<Opened<'a>, OpenError> {
    let limits = docs::Limits {
        max_input: u64::MAX,
        max_memory: max_bytes,
        max_part: max_bytes,
        ..docs::Limits::default()
    };
    let made = |package, bytes, warnings| Opened {
        package,
        bytes: Cow::Owned(bytes),
        warnings,
        slides: None,
    };
    Ok(match kind {
        Kind::Package(package) => Opened {
            package,
            bytes: Cow::Borrowed(data),
            warnings: Vec::new(),
            slides: None,
        },
        Kind::Docs(format) => {
            let done = docs::convert(data, format, &limits)?;
            made(Package::Docx, done.docx, done.warnings)
        }
        Kind::Sheets(format) => {
            let done = sheets::convert_with_passwords(data, format, &limits, passwords)?;
            made(Package::Xlsx, done.xlsx, done.warnings)
        }
        Kind::Slides(format) => {
            let done = slides::convert_first(data, format, &limits, slides)?;
            Opened {
                slides: Some(done.total_slides),
                ..made(Package::Pptx, done.pptx, done.warnings)
            }
        }
        Kind::Encrypted => {
            let bytes =
                exav_unpack::decrypt_package(data, passwords, max_bytes).map_err(|e| match e {
                    PackageRefused::NotEncrypted => OpenError::NotOffice,
                    PackageRefused::Password => OpenError::Password,
                    PackageRefused::TooLarge => OpenError::TooLarge,
                })?;
            let Some(Kind::Package(package)) = self::kind(&bytes) else {
                return Err(OpenError::Unsupported("what is encrypted in it".into()));
            };
            made(package, bytes, Vec::new())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTF: &[u8] = br"{\rtf1\ansi Hello\par}";
    const KIND: Kind = Kind::Docs(docs::Format::Rtf);

    #[test]
    fn a_document_is_told_by_its_content_and_converted() {
        assert_eq!(kind(RTF), Some(KIND));
        let opened = open(RTF, KIND, &[], 1 << 28, 1).unwrap();
        assert_eq!(opened.package, Package::Docx);
        assert_eq!(kind(&opened.bytes), Some(Kind::Package(Package::Docx)));
        assert_eq!(kind(b"<html><table></table></html>"), None);
        assert_eq!(kind(b"PK\x03\x04"), None);
    }

    #[test]
    fn an_encrypted_package_needs_a_password() {
        let file = cfb::build(&[("EncryptionInfo", b"x"), ("EncryptedPackage", b"y")]);
        assert_eq!(kind(&file), Some(Kind::Encrypted));
        let refused = open(&file, Kind::Encrypted, &[], 1 << 28, 1);
        assert_eq!(refused.map(|_| ()), Err(OpenError::Password));
    }

    #[test]
    fn a_conversion_over_the_memory_limit_is_too_large() {
        let refused = open(RTF, KIND, &[], 1, 1);
        assert_eq!(refused.map(|_| ()), Err(OpenError::TooLarge));
    }
}
