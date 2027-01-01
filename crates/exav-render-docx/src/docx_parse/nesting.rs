// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
mod scan;

use crate::docx_parse::ParseError;
pub use scan::MAX_NESTING_CEILING;
#[doc(hidden)]
pub use scan::{MAX_INLINE_WRAPPERS, with_nesting_stack};
pub(crate) use scan::{MAX_NESTING_DEPTH, MAX_XML_DEPTH};
use scan::{scan_xml_nesting, xml_depth_bound};

pub(crate) const fn json_depth_bound(depth: usize) -> usize {
    xml_depth_bound(depth) + depth
}

pub(crate) fn limit(kind: &'static str, part: &str) -> ParseError {
    ParseError::ResourceLimit {
        kind,
        part: part.to_owned(),
    }
}

pub fn nesting_depth_part(message: &str) -> Option<&str> {
    message.strip_prefix("resource limit nestingDepth exceeded in ")
}

pub(crate) fn scan_package(parts: &[(String, Vec<u8>)], story_root: bool) -> usize {
    xml_parts(parts)
        .map(|xml| scan_xml_nesting(xml, story_root).0)
        .max()
        .unwrap_or(0)
}

fn xml_parts(parts: &[(String, Vec<u8>)]) -> impl Iterator<Item = &[u8]> {
    parts.iter().filter_map(|(_, xml)| {
        let looks_like_xml = xml
            .strip_prefix(b"\xef\xbb\xbf")
            .unwrap_or(xml)
            .iter()
            .find(|byte| !byte.is_ascii_whitespace())
            == Some(&b'<');
        looks_like_xml.then_some(xml.as_slice())
    })
}

