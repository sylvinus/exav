#![no_main]
//! The stand-ins of exav-render-ooxml that have logic of their own, called as the
//! copied code calls them: the ZIP reader, the picture decoders, shaping,
//! path filling and stroking, and the text of the `yrs` document. The first
//! byte picks one. Each runs under a budget smaller than the default, so that
//! the refusals are reached.
use std::io::{Cursor, Read};
use std::sync::{Arc, LazyLock};

use libfuzzer_sys::fuzz_target;

use exav_fuzz_support::alloc::bounded;
use exav_render_ooxml::shim::guard::{self, Limits};
use exav_render_ooxml::shim::image::{DynamicImage, ImageDecoder, ImageReader};
use exav_render_ooxml::shim::rustybuzz::ttf_parser::Tag;
use exav_render_ooxml::shim::rustybuzz::{Face, Feature, UnicodeBuffer, shape};
use exav_render_ooxml::shim::tiny_skia::{
    FillRule, Paint, PathBuilder, Pixmap, Stroke, StrokeDash, Transform,
};
use exav_render_ooxml::shim::yrs::{Any, Doc, Text, Transact};
use exav_render_ooxml::shim::zip::ZipArchive;

static FONT: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let woff2 = include_bytes!("../../packages/fonts/ExavSansC-Regular.woff2");
    exav_unpack::woff2::decode(woff2, u64::MAX).expect("a font of the repository")
});

fn zip(data: &[u8]) {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(data)) else {
        return;
    };
    for i in 0..archive.len().min(64) {
        let Ok(mut part) = archive.by_index(i) else {
            continue;
        };
        let size = part.size();
        let _ = part.name();
        let _ = part.is_dir();
        let mut out = Vec::new();
        if size <= 1 << 20 && part.read_to_end(&mut out).is_ok() {
            assert!(out.len() as u64 <= size, "more than the part declares");
        }
    }
}

fn picture(data: &[u8]) {
    let decode = || {
        let reader = ImageReader::new(Cursor::new(data))
            .with_guessed_format()
            .ok()?;
        let decoder = reader.into_decoder().ok()?;
        let (w, h) = decoder.dimensions();
        if decoder.total_bytes() > 16 << 20 {
            return None;
        }
        let picture = DynamicImage::from_decoder(decoder).ok()?;
        assert_eq!((picture.width(), picture.height()), (w, h));
        Some(picture.into_bytes())
    };
    assert!(decode() == decode(), "a picture decodes to different pixels");
}

fn text(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    // Either the input as text in a good font, or the input as a font.
    let (font, words) = if mode & 1 == 0 {
        (FONT.as_slice(), String::from_utf8_lossy(rest))
    } else {
        (rest, "Office fi 123 \u{5d0}\u{627} \u{915}\u{93f}".into())
    };
    let Some(face) = Face::from_slice(font, u32::from(mode >> 6)) else {
        return;
    };
    let words: String = words.chars().take(2000).collect();
    let features = [
        Feature::new(Tag::from_bytes(b"liga"), u32::from(mode >> 1 & 1), ..),
        Feature::new(Tag::from_bytes(b"kern"), u32::from(mode >> 2 & 1), 1..),
    ];
    let run = || {
        let mut buffer = UnicodeBuffer::new();
        buffer.push_str(&words);
        let glyphs = shape(&face, &features, buffer);
        assert_eq!(glyphs.glyph_infos().len(), glyphs.glyph_positions().len());
        glyphs
            .glyph_infos()
            .iter()
            .zip(glyphs.glyph_positions())
            .map(|(i, p)| (i.glyph_id, i.cluster, p.x_advance, p.x_offset, p.y_offset))
            .collect::<Vec<_>>()
    };
    assert!(run() == run(), "text shapes differently");
}

fn paths(data: &[u8]) {
    let mut numbers = data.chunks_exact(4).map(|c| {
        let bits = [c[0], c[1], c[2], c[3]];
        // Small coordinates for the most part, any bit pattern for the rest.
        if bits[3] < 0xf0 {
            f32::from(i16::from_le_bytes([bits[0], bits[1]])) / 64.0
        } else {
            f32::from_le_bytes(bits)
        }
    });
    let mut next = move || numbers.next();
    let (Some(width), Some(dash), Some(scale)) = (next(), next(), next()) else {
        return;
    };
    let mut builder = PathBuilder::new();
    let mut i = 0;
    while let (Some(x), Some(y), true) = (next(), next(), i < 512) {
        match i % 5 {
            0 => builder.move_to(x, y),
            1 => builder.line_to(x, y),
            2 => builder.quad_to(x, y, y, x),
            3 => builder.cubic_to(x, y, y, x, -x, -y),
            _ => builder.close(),
        }
        i += 1;
    }
    let Some(path) = builder.finish() else {
        return;
    };
    let stroke = Stroke {
        width,
        dash: StrokeDash::new(vec![dash, dash], 0.0),
        ..Default::default()
    };
    let transform = Transform::from_row(scale, 0.0, 0.0, scale, width, dash);
    let draw = || {
        let mut pixmap = Pixmap::new(64, 64)?;
        let mut paint = Paint::default();
        paint.set_color_rgba8(10, 20, 30, 200);
        pixmap.fill_path(&path, &paint, FillRule::Winding, transform, None);
        pixmap.stroke_path(&path, &paint, &stroke, transform, None);
        Some(pixmap.data().to_vec())
    };
    assert!(draw() == draw(), "a path draws differently");
}

/// Edits of a text, against a `String` that gets the same ones. ASCII only, so
/// that every offset kind counts alike.
fn document(data: &[u8]) {
    let doc = Doc::with_client_id(1);
    let body = doc.get_or_insert_text("t");
    let mut model = String::new();
    let mut txn = doc.transact_mut();
    for op in data.chunks_exact(4).take(256) {
        let len = model.len() as u32;
        let at = u32::from(u16::from_le_bytes([op[1], op[2]])) % (len + 1);
        let n = u32::from(op[3]).min(len - at);
        match op[0] % 4 {
            0 | 1 => {
                let chunk = "abcdefgh"[..usize::from(op[3] % 9)].to_string();
                body.insert(&mut txn, at, &chunk);
                model.insert_str(at as usize, &chunk);
            }
            2 => {
                body.remove_range(&mut txn, at, n);
                model.replace_range(at as usize..(at + n) as usize, "");
            }
            _ => {
                let value = if op[3] & 1 == 0 { Any::Null } else { Any::Bool(true) };
                let attrs = [(Arc::from(["b", "i"][usize::from(op[3] >> 1 & 1)]), value)];
                body.format(&mut txn, at, n, attrs.into_iter().collect());
            }
        }
    }
    assert_eq!(body.len(&txn), model.len() as u32);
    assert_eq!(body.get_string(&txn), model);
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    let limits = Limits {
        file_work: Some(20_000_000),
        file_memory: Some(64 << 20),
        ..Limits::default()
    };
    bounded((192 << 20) + 32 * rest.len(), || {
        guard::file(limits, || match which % 5 {
            0 => zip(rest),
            1 => picture(rest),
            2 => text(rest),
            3 => paths(rest),
            _ => document(rest),
        });
    });
});
