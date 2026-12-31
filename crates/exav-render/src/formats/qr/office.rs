//! The codes in what the pages, sheets and slides of an Office file draw. Each
//! is drawn whole, with the built-in fonts, and searched as an image is. The
//! pictures the file stores are searched apart from this, as its members.

use std::ops::ControlFlow;
use std::time::Instant;

use exav_unpack::ByteSource;
use exav_unpack::text::Access;

use super::{Found, Settings, deadline, find_in_levels, merge};
use crate::draw::{DrawLimits, Drawn};
use crate::office_draw::{self, Error, Kind, OpenError};

/// Pixels for each 1/96 inch. A small code on paper has modules of about 0.4
/// mm, three pixels at this scale.
const SCALE: f64 = 2.0;

/// Whether `src` is an Office file whose pages are drawn. An encrypted package
/// is not: the walk decrypts it and gives the package as a member.
pub(super) fn draws(src: &dyn ByteSource) -> bool {
    kind(src).is_some()
}

fn kind(src: &dyn ByteSource) -> Option<Kind> {
    office_draw::kind_in(src).filter(|&kind| kind != Kind::Encrypted && office_draw::draws(kind))
}

/// The codes the pages of `data` draw, or `None` when [`draws`] says no.
pub(super) fn read(data: &[u8], settings: &Settings, unpack: Access<'_>) -> Option<Found> {
    let kind = kind(&data)?;
    let limits = settings.limits();
    let max_alloc = settings.max_alloc();
    let max_pages = limits
        .max_pages
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let mut found = Found::default();
    if max_pages == 0 {
        found.cut = Some(over_pages(0));
        return Some(found);
    }
    let opened = match office_draw::open(data, kind, unpack.passwords, max_alloc, max_pages) {
        Ok(opened) => opened,
        Err(OpenError::TooLarge) => {
            found.cut = Some(format!(
                "QR codes: the conversion of the Office file needs more than {max_alloc} bytes"
            ));
            return Some(found);
        }
        Err(e) => {
            found.unread = Some(format!("QR codes: the Office file is not drawn: {e}"));
            return Some(found);
        }
    };
    let drawing = DrawLimits {
        max_page_time: limits.max_time,
        max_picture_pixels: limits.max_pixels,
        max_scene_bytes: Some(max_alloc),
        max_buffer_bytes: Some(max_alloc),
        ..DrawLimits::default()
    };
    let faces = crate::fonts::office_built_in();
    let mut pass = |scale: f64| {
        // A page's time counts from the end of the one before: drawing it is
        // part of it.
        let mut until: Option<Instant> = deadline(&limits);
        office_draw::pages(
            &opened.bytes,
            opened.package,
            faces,
            scale,
            &drawing,
            &|number| number < max_pages,
            &mut |number, page| {
                let (width, height) = (usize::from(page.width), usize::from(page.height));
                let levels = grey(page);
                let part = find_in_levels(width, height, levels, max_alloc, &limits, until);
                merge(&mut found, part);
                until = deadline(&limits);
                if number.saturating_add(1) >= max_pages {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        )
    };
    // A page over the renderer's size at SCALE may be within it at 1.
    let done = match pass(SCALE) {
        Err(Error::Office(_)) => pass(1.0),
        done => done,
    };
    match done {
        Ok(done) => {
            if opened.slides.unwrap_or(done.count) > max_pages {
                found.cut.get_or_insert_with(|| over_pages(max_pages));
            }
            if let Some(why) = done.missing.first() {
                found
                    .unread
                    .get_or_insert_with(|| format!("QR codes: the Office file: {why}"));
            }
        }
        Err(e) => {
            found
                .unread
                .get_or_insert_with(|| format!("QR codes: the Office file is not drawn: {e}"));
        }
    }
    if let Some(why) = opened.warnings.first() {
        found
            .unread
            .get_or_insert_with(|| format!("QR codes: the Office file: {why}"));
    }
    Some(found)
}

fn over_pages(max: usize) -> String {
    format!("QR codes: an Office file of more than {max} pages: the rest are not read")
}

/// The grey levels of a page, which is opaque; its pixels are freed.
fn grey(page: Drawn) -> Vec<u8> {
    let pixels = page.pixels.as_chunks::<4>().0;
    pixels
        .iter()
        .map(|&[r, g, b, _]| {
            ((u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114) / 1000) as u8
        })
        .collect()
}
