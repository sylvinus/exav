//! What the entry points of the drawing crates take and return.

use std::fmt;
use std::ops::ControlFlow;

use crate::shim::guard;
use crate::shim::stacker::on_large_stack;

/// A font face the file's text may ask for by family name.
#[derive(Clone, Copy, Debug)]
pub struct Face<'a> {
    pub family: &'a str,
    pub bold: bool,
    pub italic: bool,
    pub data: &'a [u8],
}

#[derive(Debug)]
pub enum Error {
    /// [`crate::set_fallback`] was not called.
    NoFallback,
    /// The file, a font or a page could not be read or drawn.
    Office(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoFallback => f.write_str("no fallback font is set"),
            Self::Office(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

/// `why` as an [`Error`].
pub fn failed(why: impl fmt::Display) -> Error {
    Error::Office(why.to_string())
}

/// `result`, with a plain reason for a failure once the memory limit was
/// reached: what fails then says only what it did not find.
pub(crate) fn explained<T>(result: Result<T, Error>, report: guard::Report) -> Result<T, Error> {
    match result {
        Err(Error::Office(_)) if report.reasons().any(|r| r == guard::Reason::Memory) => {
            Err(failed("over the memory limit"))
        }
        result => result,
    }
}

/// What every entry point runs in. It refuses to draw before a fallback font is
/// set. `draw` gets the stack that deeply nested input needs, and runs under the
/// limits of the caller's [`crate::shim::guard::file`], or the default ones.
/// What it used and left out is added to the caller's, whether or not it fails.
pub fn drawing<T: Send>(draw: impl FnOnce() -> Result<T, Error> + Send) -> Result<T, Error> {
    if !crate::fallback::is_set() {
        return Err(Error::NoFallback);
    }
    // The budget is per thread, and `draw` runs on a new one.
    let limits = guard::limits();
    let (result, report, missing) = on_large_stack(move || {
        let (result, report) = guard::file(limits, draw);
        (result, report, guard::take_missing_glyphs())
    })
    .map_err(failed)?;
    guard::add(report);
    missing.into_iter().for_each(guard::missing_glyph);
    explained(result, report)
}

/// Gives `each` the pictures of the `wanted` of `count` slides or sheets, each drawn with its own
/// share of the budget. One that fails is marked as [`guard::Reason::LeftOut`]
/// and the next is drawn; when all fail, the first failure is the result.
pub fn pictures(
    count: usize,
    wanted: &dyn Fn(usize) -> bool,
    mut each: impl FnMut(usize, Vec<u8>) -> ControlFlow<()>,
    mut draw: impl FnMut(usize) -> Result<Vec<u8>, Error>,
) -> Result<usize, Error> {
    let mut first_failure = None;
    let mut given = false;
    for number in (0..count).filter(|&number| wanted(number)) {
        if guard::stopped() {
            guard::left_out(guard::Reason::LeftOut);
            break;
        }
        match guard::page(|| draw(number)).0 {
            Ok(picture) => {
                given = true;
                if each(number, picture).is_break() {
                    break;
                }
            }
            Err(why) => {
                guard::left_out(guard::Reason::LeftOut);
                first_failure.get_or_insert(why);
            }
        }
    }
    match first_failure {
        Some(why) if !given => Err(why),
        _ => Ok(count),
    }
}
