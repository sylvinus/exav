//! Made files and pictures, for the tests of the format crates.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::sync::Once;

use exav_render_ooxml::view::TextData;
use exav_render_ooxml::{Fallback, device, set_fallback};
use exav_unpack::zip_write::{FileOptions, ZipWriter};

pub const WHITE: u32 = 0xffff_ffff;

pub fn fonts() {
    static SET: Once = Once::new();
    SET.call_once(|| {
        macro_rules! font {
            ($name:literal) => {
                include_bytes!(concat!("../../../exav-render/fonts/pdf/", $name, ".woff2")).to_vec()
            };
        }
        set_fallback(Fallback {
            regular: font!("Tinos-Regular"),
            italic: font!("Tinos-Italic"),
            bold: font!("Tinos-Bold"),
            bold_italic: font!("Tinos-BoldItalic"),
            sheet: font!("Tinos-Regular"),
        })
        .expect("the fonts of the repository");
    });
}

pub fn zip(parts: &[(&str, String)]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, part) in parts {
        zip.start_file(name, FileOptions::default()).unwrap();
        zip.write_all(part.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

pub const RELS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

pub fn relationships(list: &[(&str, &str, &str)]) -> String {
    let mut xml = String::from(
        r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    for (id, kind, target) in list {
        let mode = if target.starts_with("https:") {
            r#" TargetMode="External""#
        } else {
            ""
        };
        xml +=
            &format!(r#"<Relationship Id="{id}" Type="{RELS}/{kind}" Target="{target}"{mode}/>"#);
    }
    xml + "</Relationships>"
}

pub fn package(main: &str, kind: &str, more: Vec<(&str, String)>) -> Vec<u8> {
    let types = format!(
        r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/{main}" ContentType="application/vnd.openxmlformats-officedocument.{kind}+xml"/></Types>"#
    );
    let mut parts = vec![
        ("[Content_Types].xml", types),
        (
            "_rels/.rels",
            relationships(&[("rId1", "officeDocument", main)]),
        ),
    ];
    parts.extend(more);
    zip(&parts)
}

/// The part of a `width` wide picture from `(x, y)`.
pub fn part(whole: &[u8], width: u32, x: u32, y: u32, w: u32, h: u32) -> Vec<u8> {
    (y..y + h)
        .flat_map(|row| {
            let start = ((row * width + x) * 4) as usize;
            whole[start..start + w as usize * 4].to_vec()
        })
        .collect()
}

pub fn dark(rgba: &[u8]) -> bool {
    rgba.as_chunks::<4>()
        .0
        .iter()
        .any(|p| p[3] > 0 && p[..3] != [255; 3])
}

/// The farthest a dark pixel reaches to the right, in `rows` of the picture.
pub fn right_of_ink(rgba: &[u8], width: u32, rows: std::ops::Range<u32>) -> u32 {
    rows.flat_map(|y| (0..width).map(move |x| (x, y)))
        .filter(|&(x, y)| rgba[((y * width + x) * 4) as usize] < 128)
        .map(|(x, _)| x)
        .max()
        .expect("ink")
}

/// The run that holds `text`: its origin, size and width in points, and the
/// edges of its characters.
pub fn run_of(data: &TextData, text: &str) -> ([f64; 2], f64, f64, Vec<[f32; 2]>) {
    let units: Vec<u16> = data.text.encode_utf16().collect();
    for (i, run) in data.runs.as_chunks::<10>().0.iter().enumerate() {
        let (from, to) = (data.starts[i] as usize, data.starts[i + 1] as usize);
        if String::from_utf16_lossy(&units[from..to]) == text {
            let edges = data.edges[from * 2..to * 2].as_chunks::<2>().0.to_vec();
            return ([run[4], run[5]], run[6], run[7], edges);
        }
    }
    panic!("no run {text:?} in {:?}", data.text);
}

/// The edges cover the run, one after another, up to where the ink ends.
pub fn edges_match_ink(data: &TextData, text: &str, rgba: &[u8], width: u32) {
    let (at, size, run_width, edges) = run_of(data, text);
    assert_eq!(edges.len(), text.chars().count());
    assert!(edges[0][0].abs() < 1.0, "{edges:?}");
    for pair in edges.windows(2) {
        assert!(pair[0][1] > pair[0][0], "{edges:?}");
        assert!((pair[1][0] - pair[0][1]).abs() < 0.5, "{edges:?}");
    }
    let end = f64::from(edges[edges.len() - 1][1]);
    assert!((end - run_width).abs() < 0.5, "{end} {run_width}");
    let rows = (at[1] - size * 0.6) as u32..at[1] as u32;
    let ink = f64::from(right_of_ink(rgba, width, rows));
    assert!((ink - (at[0] + end)).abs() < 3.0, "{ink} {}", at[0] + end);
}

/// A font whose `一` is a level bar.
pub fn level_bar() -> Vec<u8> {
    let bar = device::Picture {
        width: 90,
        height: 8,
        left: 3,
        top: 40,
        advance: 96.0,
        alpha: vec![255; 720],
    };
    device::font_of(&BTreeMap::from([('一', bar)])).unwrap()
}

/// The rows with ink of the first line, four pixels a point or CSS pixel.
pub fn tall(rgba: Vec<u8>) -> usize {
    let rows = rgba.as_chunks::<800>().0.iter();
    rows.filter(|row| row.as_chunks::<4>().0.iter().any(|p| dark(p)))
        .count()
}
