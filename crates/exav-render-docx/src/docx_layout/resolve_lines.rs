// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Run slicing with UTF-16 code-unit offsets.

/// Returns a string's UTF-16 code-unit length.
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

