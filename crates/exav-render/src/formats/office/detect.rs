//! What a file is to a converter, told by its bytes and by what its container
//! says it may be, for the viewer (which names the converter for a file by its
//! name or type and asks whether the bytes agree) and for the scanner's text
//! view. [`sheets::detect`](super::sheets::detect),
//! [`slides::detect`](super::slides::detect) and
//! [`docs::detect`](super::docs::detect) are the answers; this is what they
//! share.

// Each converter uses some of the rules.
#![allow(dead_code)]

/// How many bytes of a file the rules look into: the furthest any of them
/// reads (a MIME message's search for Word's namespace).
pub const HEAD: usize = 16384;

/// What a converter makes of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detected<F> {
    /// A document the converter reads.
    Convert(F),
    /// An Open XML package (XLSX, PPTX or DOCX), which is shown as it is.
    Package,
}

/// Whether `bytes` start as a compound file does.
pub(crate) fn is_compound(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xd0, 0xcf, 0x11, 0xe0])
}

/// Whether `bytes` start as a ZIP does.
pub(crate) fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK")
}

/// What a ZIP may be, by the ids the `detect` functions take: its OpenDocument type, or
/// its member names. `head` is the start of the file, 120 bytes or more.
pub fn zip_kinds(head: &[u8], names: &[String]) -> Vec<&'static str> {
    // An OpenDocument package starts with its `mimetype`, stored.
    let stored = matches!(head.get(8..10), Some([0, 0]));
    if stored && head.get(30..38) == Some(&b"mimetype"[..]) {
        let value = head.get(38..head.len().min(120)).unwrap_or_default();
        let has = |word: &str| value.windows(word.len()).any(|w| w == word.as_bytes());
        return [
            ("opendocument.text", "odt"),
            ("spreadsheet", "ods"),
            ("presentation", "odp"),
            ("graphics", "odg"),
            ("opendocument.drawing", "odg"),
        ]
        .into_iter()
        .find_map(|(word, id)| has(word).then_some(id))
        .into_iter()
        .collect();
    }
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let has = |part: &str| names.iter().any(|name| name.contains(part));
    let mut kinds = exav_unpack::package_kinds(&names);
    if exav_unpack::has_parts(
        &names,
        &[exav_unpack::CONTENT_TYPES, &["visio/document.xml"]],
    ) {
        kinds.push("vsdx");
    }
    let iwa = has(".iwa") || has("Index.zip");
    if (has("Index/Document.iwa") || has("Index.zip") || has("index.xml"))
        && !(has("Index/Tables/") || has("Slide"))
    {
        kinds.push("pages");
    }
    if iwa || has("index.xml") {
        kinds.push("numbers");
    }
    if (iwa && (has("Slide") || has("Index.zip"))) || has("index.apxl") || has("presentation.apxl")
    {
        kinds.push("key");
    }
    kinds
}

/// What a file's container says of it, for one converter.
pub(crate) enum Container {
    /// Neither a compound file nor a ZIP: the bytes decide.
    Neither,
    /// A compound file that could not be looked into: the converter's own
    /// format, as its name chose.
    Unread,
    /// A compound file or a ZIP: the first of the formats asked for that its
    /// kinds name, by its place in them.
    Kind(Option<usize>),
}

/// The container rules of a converter: `kinds` are what the container says
/// the file may be (`None`: a compound file the reader could not take), `order`
/// the kinds the converter takes, in the order it prefers them.
pub(crate) fn container(head: &[u8], kinds: Option<&[&str]>, order: &[&str]) -> Container {
    let Some(kinds) = kinds else {
        return if is_compound(head) {
            Container::Unread
        } else {
            Container::Kind(None)
        };
    };
    if is_compound(head) || is_zip(head) {
        return Container::Kind(order.iter().position(|kind| kinds.contains(kind)));
    }
    Container::Neither
}

/// Whether `needle` is in `bytes` from `from` and ends by `to`.
pub(crate) fn contains(bytes: &[u8], from: usize, to: usize, needle: &str) -> bool {
    index_of(bytes, from, to, needle.as_bytes()).is_some()
}

/// Where `needle` first starts in `bytes` from `from`, ending by `to`.
fn index_of(bytes: &[u8], from: usize, to: usize, needle: &[u8]) -> Option<usize> {
    let to = to.min(bytes.len());
    let last = to.checked_sub(needle.len())?;
    (from..=last).find(|&i| bytes[i..].starts_with(needle))
}

/// The start of a text document as ASCII, lower case: UTF-16 by its byte order
/// mark read a byte in two, a UTF-8 mark and leading white space skipped. At
/// most `n` characters.
pub(crate) fn ascii_head(data: &[u8], n: usize) -> String {
    let (step, from) = match data {
        [0xFF, 0xFE, ..] => (2, 2),
        [0xFE, 0xFF, ..] => (2, 3),
        [0xEF, 0xBB, 0xBF, ..] => (1, 3),
        _ => (1, 0),
    };
    data.iter()
        .skip(from)
        .step_by(step)
        .take(n)
        .map(|&b| {
            if b < 0x80 {
                b.to_ascii_lowercase() as char
            } else {
                '?'
            }
        })
        .collect::<String>()
        .trim_start()
        .to_string()
}

/// A BIFF2 to BIFF4 worksheet's first record (BOF).
pub(crate) fn is_biff(head: &[u8]) -> bool {
    matches!(head, [0x09, 0 | 2 | 4, b, 0, ..] if *b < 0x20)
}

/// Whether a flat OpenDocument file (`office:document`, after a byte order
/// mark and an XML declaration) says it is `kind`, one of `opendocument.text`,
/// `opendocument.spreadsheet`, `opendocument.presentation` and the like.
pub(crate) fn flat_odf(head: &[u8], kinds: &[&str]) -> bool {
    contains(head, 0, 2048, "office:document") && kinds.iter().any(|k| contains(head, 0, 4096, k))
}

/// A tag of `text` (lower case ASCII) that is an HTML page's or table's: `<html`,
/// `<table` or `<!doctype html`, then white space or `>`.
pub(crate) fn has_html_tag(text: &str) -> bool {
    let b = text.as_bytes();
    b.iter().enumerate().any(|(i, &c)| {
        c == b'<'
            && ["html", "table", "!doctype html"].iter().any(|tag| {
                b[i + 1..].starts_with(tag.as_bytes())
                    && matches!(
                        b.get(i + 1 + tag.len()),
                        Some(b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b'>')
                    )
            })
    })
}

/// The name of an XML document's root element, from its first 4 KiB: after a
/// byte order mark, white space, the declaration, processing instructions,
/// comments and a document type. `None` when the bytes do not get there.
pub(crate) fn xml_root(bytes: &[u8]) -> Option<&[u8]> {
    let end = bytes.len().min(4096);
    let mut i = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let space = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r');
    while i < end {
        if space(bytes[i]) {
            i += 1;
            continue;
        }
        if bytes[i] != b'<' {
            return None;
        }
        let at = |s: &str| bytes[i..].starts_with(s.as_bytes());
        let close: Option<&[u8]> = if at("<?") {
            Some(b"?>")
        } else if at("<!--") {
            Some(b"-->")
        } else if at("<!") {
            // A document type's internal subset, in brackets, holds `>` of its own.
            let bracket = index_of(bytes, i, end, b"[");
            let gt = index_of(bytes, i, end, b">");
            Some(if bracket.zip(gt).is_some_and(|(b, g)| b < g) {
                b"]>"
            } else {
                b">"
            })
        } else {
            None
        };
        if let Some(close) = close {
            let found = index_of(bytes, i + 2, end, close)?;
            i = found + close.len();
            continue;
        }
        let mut j = i + 1;
        while j < end && !space(bytes[j]) && bytes[j] != b'>' && bytes[j] != b'/' {
            j += 1;
        }
        return (j > i + 1).then(|| &bytes[i + 1..j]);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_tags_are_found_in_the_text_head() {
        for yes in [
            "<html>",
            "\n<html><table>",
            "x <table border=1>",
            "<!doctype html>",
        ] {
            assert!(has_html_tag(&ascii_head(yes.as_bytes(), 4096)), "{yes}");
        }
        for no in ["<htmlx>", "<tablet>", "<svg/>", "html", "<table"] {
            assert!(!has_html_tag(&ascii_head(no.as_bytes(), 4096)), "{no}");
        }
    }

    #[test]
    fn the_root_element_is_found_past_the_prolog() {
        let root = |s: &str| xml_root(s.as_bytes()).map(<[u8]>::to_vec);
        assert_eq!(root("<a/>"), Some(b"a".to_vec()));
        assert_eq!(
            root("\u{FEFF}<?xml version=\"1.0\"?>\n<!-- c --><w:x y=\"1\">"),
            Some(b"w:x".to_vec())
        );
        // A document type's subset holds a `>`.
        assert_eq!(
            root("<!DOCTYPE w:d [<!ENTITY a \"<b>\">]>\n<w:d>"),
            Some(b"w:d".to_vec())
        );
        assert_eq!(root("<!DOCTYPE d>\n<d>"), Some(b"d".to_vec()));
        assert_eq!(root("text"), None);
        assert_eq!(root("<?xml version="), None);
        assert_eq!(root(""), None);
        assert_eq!(xml_root(b"\xEF\xBB\xBF<r>"), Some(&b"r"[..]));
    }

    #[test]
    fn a_container_decides_for_a_compound_file_and_a_zip() {
        let order = ["xls", "xlsx", "ods"];
        let cfb = [0xd0, 0xcf, 0x11, 0xe0, 0];
        let kind = |head: &[u8], kinds: Option<&[&str]>| match container(head, kinds, &order) {
            Container::Neither => "neither",
            Container::Unread => "unread",
            Container::Kind(Some(i)) => order[i],
            Container::Kind(None) => "none",
        };
        assert_eq!(kind(&cfb, Some(&["ods", "xls"])), "xls");
        assert_eq!(kind(b"PK\x03\x04", Some(&["ods"])), "ods");
        assert_eq!(kind(b"PK\x03\x04", Some(&[])), "none");
        assert_eq!(kind(&cfb, None), "unread");
        assert_eq!(kind(b"PK", None), "none");
        assert_eq!(kind(b"text", Some(&["xls"])), "neither");
    }
}
