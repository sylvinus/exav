//! Stands in for upstream's crate of embedded fonts: the faces are the
//! caller's ([`crate::set_fallback`]).

pub const FAMILY: &str = "BetterOffice Base Latin";

pub fn face(bold: bool, italic: bool) -> &'static [u8] {
    crate::fallback::text(bold, italic)
}

pub fn faces() -> [(bool, bool, &'static [u8]); 4] {
    [(false, false), (true, false), (false, true), (true, true)]
        .map(|(bold, italic)| (bold, italic, face(bold, italic)))
}
