//! What the 3MF reader holds at its peak while it reads a model, or the
//! relationships of a package, with one very large event in it. A reader that
//! copies each event out of the bytes it is given holds the event twice, which
//! a hostile file makes as large as the whole part. The counting allocator is
//! `memory_common`'s.

mod memory_common;

use std::io::{Cursor, Write};

use exav_render::threemf::{Limits, read, read_model};
use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};
use memory_common::peak_of;

/// The size of the text, and of the comments, that the parts hold.
const BIG: usize = 64 << 20;

/// More than this, beyond the bytes of the model itself, is a copy of an
/// event: what the reading of a model of no triangle takes is a few kilobytes.
const MARGIN: usize = 1 << 20;

const NS: &str = "http://schemas.microsoft.com/3dmanufacturing/core/2015/02";

fn model(before: &str, big: &str) -> String {
    format!("<model xmlns=\"{NS}\">{before}{big}<resources/><build/></model>")
}

#[test]
fn an_event_as_large_as_the_part_is_not_copied() {
    // In the model: a text node, and a comment.
    let text = model("", &"a".repeat(BIG));
    let comment = model("<!--", &format!("{}-->", "a".repeat(BIG)));
    for (what, xml) in [("a text node", text), ("a comment", comment)] {
        let (peak, scene) = peak_of(|| read_model(xml.as_bytes(), &Limits::default()));
        assert!(scene.is_ok(), "{what}");
        assert!(
            peak < MARGIN,
            "{what} of {BIG} bytes in the model: the reading held {peak} bytes at its peak"
        );
    }

    // In the relationships of the package, which name the model part: the
    // part is read into memory (as large as the file says), and no more.
    let rels = format!(
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         <!--{}--></Relationships>",
        "a".repeat(BIG)
    );
    let model = model("", "");
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in [
        ("_rels/.rels", rels.as_bytes()),
        ("3D/3dmodel.model", model.as_bytes()),
    ] {
        zip.start_file(name, FileOptions::default().method(Method::Stored))
            .unwrap();
        zip.write_all(data).unwrap();
    }
    let file = zip.finish().unwrap().into_inner();
    let (peak, scene) = peak_of(|| read(&file, &Limits::default()));
    assert!(scene.is_ok());
    // The part's own bytes, and what the reader of the package takes beside
    // them; a copy of the comment is another BIG.
    assert!(
        peak < BIG + BIG / 2,
        "a comment of {BIG} bytes in the relationships: the reading held {peak} bytes at its peak"
    );
}
