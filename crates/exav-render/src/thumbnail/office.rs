//! Word, Excel and PowerPoint files, and the older and open formats converted
//! to one of them ([`crate::formats::office::open`]). They are drawn with
//! feature `office-draw`.

pub(super) use crate::formats::office::open::kind;

use super::{Canvas, Deadline, Fonts, Limits, Reason, Size};
#[cfg(feature = "office-draw")]
use super::{Channels, Pixels, Samples};
use crate::formats::office::open::{Kind, OpenError, Opened, open};

/// The first page, sheet or slide of an office document. The decryption and the
/// conversion do not stop at the deadline: it is looked at once they are done.
pub(super) fn draw_office(
    data: &[u8],
    kind: Kind,
    size: Size,
    limits: &Limits,
    fonts: &Fonts,
    passwords: &[String],
    deadline: Deadline,
) -> Result<Canvas, Reason> {
    let max_bytes = limits.max_bytes.unwrap_or(u64::MAX);
    let opened = open(data, kind, passwords, max_bytes, 1).map_err(|e| match e {
        OpenError::Password => Reason::Password,
        OpenError::TooLarge => Reason::TooLarge,
        OpenError::NotOffice | OpenError::Unsupported(_) => Reason::Unsupported,
        OpenError::Damaged(_) => Reason::Failed,
    })?;
    deadline.check()?;
    // One budget for both steps: the renderer has what the package leaves.
    let left = Limits {
        max_bytes: limits
            .max_bytes
            .map(|max| max.saturating_sub(opened.bytes.len() as u64)),
        ..limits.clone()
    };
    draw_package(&opened, size, &left, fonts, deadline)
}

/// Without the renderer the format is not drawn.
#[cfg(not(feature = "office-draw"))]
fn draw_package(
    _opened: &Opened<'_>,
    _size: Size,
    _limits: &Limits,
    _fonts: &Fonts,
    _deadline: Deadline,
) -> Result<Canvas, Reason> {
    Err(Reason::Unsupported)
}

/// The first page drawn at 96 pixels an inch and reduced to the box, or drawn
/// again larger when the box is larger.
#[cfg(feature = "office-draw")]
fn draw_package(
    opened: &Opened<'_>,
    size: Size,
    limits: &Limits,
    fonts: &Fonts,
    deadline: Deadline,
) -> Result<Canvas, Reason> {
    use crate::office_draw::{self as engine, Error};

    let drawing = super::draw_limits(limits, deadline);
    let first = |scale: f64| -> Result<(crate::draw::Drawn, bool), Reason> {
        let drawn = engine::first_page(
            &opened.bytes,
            opened.package,
            &fonts.office,
            scale,
            &drawing,
        );
        deadline.check()?;
        let (page, pass) = drawn.map_err(|e| match e {
            Error::NoFont => Reason::Unsupported,
            Error::Office(_) | Error::Picture | Error::Failed => Reason::Failed,
        })?;
        Ok((page, !pass.missing.is_empty()))
    };
    let (mut page, mut gaps) = first(1.0)?;
    let (w, h) = (f64::from(page.width), f64::from(page.height));
    let (mut width, mut height) = super::fit(w, h, size)?;
    super::within_pixels(width, height, limits)?;
    if width > u32::from(page.width) || height > u32::from(page.height) {
        (page, gaps) = first((f64::from(width) / w).max(f64::from(height) / h))?;
    }
    // The first size was rounded up to whole pixels.
    width = width.min(u32::from(page.width));
    height = height.min(u32::from(page.height));
    let pixels = Pixels {
        width: u32::from(page.width),
        height: u32::from(page.height),
        channels: Channels::Rgba,
        samples: Samples::U8(page.pixels),
    };
    let Samples::U8(rgba) = super::scale(&pixels, width, height, deadline)?.samples else {
        return Err(Reason::Failed);
    };
    Ok(Canvas {
        width,
        height,
        rgba,
        gaps: gaps || !opened.warnings.is_empty(),
    })
}
