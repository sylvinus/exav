//! Text in a code page, by its Windows number (an XLS CODEPAGE record's, a
//! font's character set) or by AutoCAD's name for it (`$DWGCODEPAGE`):
//! Windows, ISO 8859 and Mac code pages through encoding_rs, DOS (OEM) and the
//! remaining Mac ones through tables of our own. One table names them all.

use super::charset_tables::TABLES;
use encoding_rs::Encoding;

/// A code page that encoding_rs decodes: the numbers that name it, and the
/// names AutoCAD gives it.
struct Page {
    numbers: &'static [u16],
    #[cfg_attr(not(any(feature = "dxf", feature = "dwg")), allow(dead_code))]
    names: &'static [&'static str],
    encoding: &'static Encoding,
}

const fn page(
    numbers: &'static [u16],
    names: &'static [&'static str],
    encoding: &'static Encoding,
) -> Page {
    Page {
        numbers,
        names,
        encoding,
    }
}

static PAGES: &[Page] = &{
    use encoding_rs::*;
    [
        // US-ASCII (367), 32769 (BIFF2 to BIFF4's Windows 1252), ISO 8859-1.
        page(
            &[1252, 367, 0x8001, 28591],
            &[
                "",
                "UNDEFINED",
                "ANSI_1252",
                "ISO8859-1",
                "ISO8859_1",
                "ASCII",
            ],
            WINDOWS_1252,
        ),
        page(&[65001], &["UTF8", "UTF-8"], UTF_8),
        page(&[866], &["DOS866"], IBM866),
        page(&[874], &["ANSI_874"], WINDOWS_874),
        page(&[932], &["ANSI_932", "DOS932", "SHIFT_JIS"], SHIFT_JIS),
        page(&[936], &["ANSI_936", "GB2312"], GBK),
        page(&[949], &["ANSI_949", "KSC5601"], EUC_KR),
        page(&[950], &["ANSI_950", "BIG5"], BIG5),
        page(&[1250], &["ANSI_1250"], WINDOWS_1250),
        page(&[1251], &["ANSI_1251"], WINDOWS_1251),
        page(&[1253], &["ANSI_1253"], WINDOWS_1253),
        // ISO 8859-9 is Windows 1254 to a web browser, and to AutoCAD.
        page(&[1254, 28599], &["ANSI_1254", "ISO8859-9"], WINDOWS_1254),
        page(&[1255], &["ANSI_1255"], WINDOWS_1255),
        page(&[1256], &["ANSI_1256"], WINDOWS_1256),
        page(&[1257], &["ANSI_1257"], WINDOWS_1257),
        page(&[1258], &["ANSI_1258"], WINDOWS_1258),
        // Mac Roman; 32768 is how BIFF names it, and the ODA converter's
        // names are AutoCAD's.
        page(&[10000, 0x8000], &["MACINTOSH", "MAC-ROMAN"], MACINTOSH),
        page(&[10007], &[], X_MAC_CYRILLIC),
        page(&[28592], &["ISO8859-2"], ISO_8859_2),
        page(&[28593], &["ISO8859-3"], ISO_8859_3),
        page(&[28594], &["ISO8859-4"], ISO_8859_4),
        page(&[28595], &["ISO8859-5"], ISO_8859_5),
        page(&[28596], &["ISO8859-6"], ISO_8859_6),
        page(&[28597], &["ISO8859-7"], ISO_8859_7),
        page(&[28598], &["ISO8859-8"], ISO_8859_8),
        page(&[28600], &["ISO8859-10"], ISO_8859_10),
    ]
};

enum Decoder {
    Utf16,
    Encoding(&'static Encoding),
    Table(&'static [u16; 256]),
}

fn decoder(cp: u16) -> Option<Decoder> {
    if cp == 1200 {
        return Some(Decoder::Utf16);
    }
    if let Some(p) = PAGES.iter().find(|p| p.numbers.contains(&cp)) {
        return Some(Decoder::Encoding(p.encoding));
    }
    TABLES
        .iter()
        .find(|t| t.0 == cp)
        .map(|t| Decoder::Table(&t.1))
}

/// Whether `cp` is a code page this module decodes.
pub fn known(cp: u16) -> bool {
    decoder(cp).is_some()
}

/// The encoding AutoCAD's code page `name` (`ANSI_1252`, `DOS932`, `UTF8`...,
/// as `$DWGCODEPAGE` holds it, in any case) stands for. An empty or
/// `UNDEFINED` name is Windows 1252.
#[cfg_attr(not(any(feature = "dxf", feature = "dwg")), allow(dead_code))]
pub(crate) fn by_autocad_name(name: &str) -> Option<&'static Encoding> {
    let upper = name.trim().to_ascii_uppercase();
    PAGES
        .iter()
        .find(|p| p.names.contains(&upper.as_str()))
        .map(|p| p.encoding)
}

/// `b` in code page `cp`; an unknown code page is read as Windows 1252.
pub fn decode(b: &[u8], cp: u16) -> String {
    match decoder(cp).unwrap_or(Decoder::Encoding(encoding_rs::WINDOWS_1252)) {
        Decoder::Utf16 => {
            let u: Vec<u16> = b
                .as_chunks::<2>()
                .0
                .iter()
                .map(|x| u16::from_le_bytes(*x))
                .collect();
            String::from_utf16_lossy(&u)
        }
        Decoder::Encoding(e) => e.decode_without_bom_handling(b).0.into_owned(),
        Decoder::Table(t) => {
            let u: Vec<u16> = b.iter().map(|&x| t[x as usize]).collect();
            String::from_utf16_lossy(&u)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_and_windows_pages() {
        // 0x82 is é in DOS Latin 1 and Latin US, a low quotation mark in 1252.
        assert_eq!(decode(&[0x82], 850), "é");
        assert_eq!(decode(&[0x82], 437), "é");
        assert_eq!(decode(&[0x82], 1252), "\u{201A}");
        assert_eq!(decode(&[0xD5], 858), "€");
        assert_eq!(decode(&[0x8E], 866), "О");
        assert_eq!(decode(&[0x80], 10029), "Ä");
        assert_eq!(decode(b"A\0", 1200), "A");
        assert!(known(437) && known(869) && !known(1361));
        // An unknown page reads as 1252.
        assert_eq!(decode(&[0xE9], 1361), "é");
    }

    /// A page has one entry, whatever names it: a number and an AutoCAD name
    /// of the same page give the same text.
    #[test]
    fn a_number_and_an_autocad_name_are_the_same_page() {
        for (number, name, byte, text) in [
            (1251, "ANSI_1251", 0xC6, "Ж"),
            (932, "dos932", 0xB1, "\u{FF71}"),
            (28592, "ISO8859-2", 0xA1, "Ą"),
            (28599, "ISO8859-9", 0xD0, "Ğ"),
            (10000, "mac-roman", 0x80, "Ä"),
            (0x8000, "MACINTOSH", 0x80, "Ä"),
            (1252, "", 0x93, "\u{201C}"),
            (367, "ascii", 0x93, "\u{201C}"),
        ] {
            assert_eq!(decode(&[byte], number), text, "{number}");
            let e = by_autocad_name(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(e.decode_without_bom_handling(&[byte]).0, text, "{name}");
        }
        assert_eq!(by_autocad_name("UTF-8"), Some(encoding_rs::UTF_8));
        assert_eq!(
            by_autocad_name(" ansi_1252 "),
            Some(encoding_rs::WINDOWS_1252)
        );
        // A page of a table of ours has no name of AutoCAD's here.
        assert!(by_autocad_name("DOS437").is_none());
        assert!(by_autocad_name("ANSI_1361").is_none());
    }
}
