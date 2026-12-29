//! What the entry points of the drawing crates take and return.

use std::fmt;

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
    result
}
