//! What a file asks of fonts and of memory, on made files.

#![forbid(unsafe_code)]

mod common;

use common::zip;
use exav_render_ooxml::view::{self, Limits};

#[test]
fn the_characters_asked_for_are_those_that_print() {
    let xml = |text: &str| zip(&[("a.xml", text.to_owned())]);
    let asked = |text: &str| view::needs(&xml(text), &Limits::default()).unwrap().chars;
    let one = |c: char| vec![(u32::from(c), u32::from(c))];
    assert_eq!(asked("<w:t>\u{4e2d}</w:t>"), one('\u{4e2d}'));
    assert_eq!(asked("<w:t>a&#x4E2D;b&#65;</w:t>"), one('\u{4e2d}'));
    assert_eq!(asked("<w:t>&#20013;&#xZ;&#9999999999;</w:t>"), one('中'));
    assert_eq!(asked(r#"<w:lvlText w:val="&#9642;%1"/>"#), one('\u{25aa}'));
    assert_eq!(asked("<a:buChar char=\"\u{25aa}\"/>"), one('\u{25aa}'));
    assert_eq!(asked("<numFmt formatCode=\"0\u{20ac}\"/>"), one('\u{20ac}'));
    // A mark of the font Symbol, and a name nobody sees.
    assert_eq!(asked("<w:lvlText w:val=\"\u{f0b7}\"/>"), []);
    assert_eq!(asked("<w:style w:name=\"\u{4e2d}\"/>"), []);
}

/// Two empty parts that say in ZIP64 fields they hold 2^64 - 1 bytes.
#[test]
fn declared_sizes_past_any_sum_are_read_or_refused() {
    let short = |v: u16| v.to_le_bytes();
    let long = |v: u32| v.to_le_bytes();
    let (mut file, mut central) = (Vec::new(), Vec::new());
    for name in [b"a.bin", b"b.bin"] {
        let at = file.len() as u32;
        // The version; no flag, method, date or checksum.
        let first = [&short(45)[..], &[0; 12]].concat();
        file.extend([&b"PK\x03\x04"[..], &first, &[0; 8]].concat());
        file.extend([&short(5)[..], &short(0), name].concat());
        let extra = [&short(1)[..], &short(8), &[0xff; 8]].concat();
        central.extend([&b"PK\x01\x02"[..], &short(45), &first].concat());
        central.extend([long(0), long(u32::MAX)].concat());
        central.extend([short(5), short(extra.len() as u16)].concat());
        central.extend([&[0; 10][..], &long(at), name, &extra].concat());
    }
    let start = file.len() as u32;
    file.extend(&central);
    file.extend([&b"PK\x05\x06\0\0\0\0"[..], &short(2), &short(2)].concat());
    file.extend([long(central.len() as u32), long(start)].concat());
    file.extend(short(0));
    assert!(view::needs(&file, &Limits::default()).is_ok());
    let limits = Limits {
        max_expanded_bytes: 1 << 30,
        ..Limits::default()
    };
    assert!(view::needs(&file, &limits).is_err());
}
