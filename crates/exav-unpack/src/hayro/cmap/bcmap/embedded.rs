use std::cell::Cell;
use std::io::Read;
use std::ops::Range;
use std::sync::OnceLock;

use super::huffman::{self, HuffmanTable};
use super::reader::Reader;
use crate::hayro::cmap::CMapName;

static BUNDLE: OnceLock<Bundle> = OnceLock::new();

thread_local! {
    /// A predefined CMap was looked up on this thread while there was no bundle.
    static ASKED: Cell<bool> = const { Cell::new(false) };
}

pub(super) struct Bundle {
    data: Vec<u8>,
    pub(super) delta_table: HuffmanTable,
    pub(super) count_table: HuffmanTable,
    entries: Vec<Range<usize>>,
}

impl Bundle {
    /// Reads `assets/cmaps.brotli`. `None` for what does not read, or
    /// decompresses to more than `max_decoded` bytes.
    fn read(compressed: &[u8], max_decoded: u64) -> Option<Self> {
        let mut data = Vec::new();
        brotli_decompressor::Decompressor::new(compressed, 4096)
            .take(max_decoded.saturating_add(1))
            .read_to_end(&mut data)
            .ok()?;
        if data.len() as u64 > max_decoded {
            return None;
        }

        let mut reader = Reader::new(&data);
        let huff_size = reader.read_u32()? as usize;
        let huff_data = reader.read_bytes(huff_size)?;
        let (delta_table, count_table) = huffman::decode_tables(huff_data)?;

        let mut entries = Vec::new();

        while !reader.at_end() {
            let start = reader.position();

            reader.read_bytes(6)?;
            let file_len = reader.read_u32()? as usize;

            reader.read_bytes(file_len.checked_sub(10)?)?;
            entries.push(start..start + file_len);
        }

        Some(Self {
            data,
            delta_table,
            count_table,
            entries,
        })
    }
}

pub(super) fn bundle() -> Option<&'static Bundle> {
    #[cfg(all(feature = "pdf-cmaps", not(target_family = "wasm")))]
    {
        Some(BUNDLE.get_or_init(|| {
            Bundle::read(include_bytes!("../assets/cmaps.brotli"), u64::MAX)
                .expect("the CMaps of the build read")
        }))
    }
    #[cfg(not(all(feature = "pdf-cmaps", not(target_family = "wasm"))))]
    {
        BUNDLE.get()
    }
}

/// Hands the predefined CMaps to a build that does not hold them: the bytes of
/// this module's `assets/cmaps.brotli`. `false` when they do not read. Later
/// calls change nothing.
pub fn set_bundle(compressed: &[u8], max_decoded: u64) -> bool {
    if bundle().is_some() {
        return true;
    }
    let Some(read) = Bundle::read(compressed, max_decoded) else {
        return false;
    };
    BUNDLE.get_or_init(|| read);
    true
}

/// Whether a predefined CMap was looked up on this thread and not there, since
/// the last call.
pub fn take_asked() -> bool {
    ASKED.take()
}

/// Look up a predefined binary cmap by name.
pub fn load_embedded(name: CMapName<'_>) -> Option<&'static [u8]> {
    // Indices follow the alphabetical order of the cmaps in the bundle.
    let idx = match name {
        CMapName::N83pvRksjH => 0,
        CMapName::N90msRksjH => 1,
        CMapName::N90msRksjV => 2,
        CMapName::N90mspRksjH => 3,
        CMapName::N90mspRksjV => 4,
        CMapName::N90pvRksjH => 5,
        CMapName::AddRksjH => 6,
        CMapName::AddRksjV => 7,
        CMapName::AdobeCns1Ucs2 => 8,
        CMapName::AdobeGb1Ucs2 => 9,
        CMapName::AdobeJapan1Ucs2 => 10,
        CMapName::AdobeKorea1Ucs2 => 11,
        CMapName::B5pcH => 12,
        CMapName::B5pcV => 13,
        CMapName::CnsEucH => 14,
        CMapName::CnsEucV => 15,
        CMapName::ETenB5H => 16,
        CMapName::ETenB5V => 17,
        CMapName::ETenmsB5H => 18,
        CMapName::ETenmsB5V => 19,
        CMapName::EucH => 20,
        CMapName::EucV => 21,
        CMapName::ExtRksjH => 22,
        CMapName::ExtRksjV => 23,
        CMapName::GbEucH => 24,
        CMapName::GbEucV => 25,
        CMapName::GbkEucH => 26,
        CMapName::GbkEucV => 27,
        CMapName::Gbk2kH => 28,
        CMapName::Gbk2kV => 29,
        CMapName::GbkpEucH => 30,
        CMapName::GbkpEucV => 31,
        CMapName::GbpcEucH => 32,
        CMapName::GbpcEucV => 33,
        CMapName::H => 34,
        CMapName::HKscsB5H => 35,
        CMapName::HKscsB5V => 36,
        CMapName::IdentityH => 37,
        CMapName::IdentityV => 38,
        CMapName::KscEucH => 39,
        CMapName::KscEucV => 40,
        CMapName::KscmsUhcH => 41,
        CMapName::KscmsUhcHwH => 42,
        CMapName::KscmsUhcHwV => 43,
        CMapName::KscmsUhcV => 44,
        CMapName::KscpcEucH => 45,
        CMapName::UniCnsUcs2H => 46,
        CMapName::UniCnsUcs2V => 47,
        CMapName::UniCnsUtf16H => 48,
        CMapName::UniCnsUtf16V => 49,
        CMapName::UniGbUcs2H => 50,
        CMapName::UniGbUcs2V => 51,
        CMapName::UniGbUtf16H => 52,
        CMapName::UniGbUtf16V => 53,
        CMapName::UniJisUcs2H => 54,
        CMapName::UniJisUcs2HwH => 55,
        CMapName::UniJisUcs2HwV => 56,
        CMapName::UniJisUcs2V => 57,
        CMapName::UniJisUtf16H => 58,
        CMapName::UniJisUtf16V => 59,
        CMapName::UniKsUcs2H => 60,
        CMapName::UniKsUcs2V => 61,
        CMapName::UniKsUtf16H => 62,
        CMapName::UniKsUtf16V => 63,
        CMapName::V => 64,
        CMapName::Custom(_) => return None,
    };

    let Some(bundle) = bundle() else {
        ASKED.set(true);
        return None;
    };
    let range = bundle.entries.get(idx)?;

    Some(&bundle.data[range.clone()])
}

#[cfg(test)]
mod tests {
    use super::Bundle;

    /// The path of a WebAssembly build, run on a build without `pdf-cmaps`.
    #[cfg(not(all(feature = "pdf-cmaps", not(target_family = "wasm"))))]
    #[test]
    fn a_build_without_the_cmaps_is_handed_them() {
        use super::{load_embedded, set_bundle, take_asked};
        use crate::hayro::cmap::CMapName;

        assert!(load_embedded(CMapName::H).is_none());
        assert!(take_asked());
        assert!(!take_asked());
        // A name the file does not have is not missing from it.
        assert!(load_embedded(CMapName::Custom(b"x")).is_none());
        assert!(!take_asked());

        assert!(!set_bundle(b"", u64::MAX));
        assert!(set_bundle(
            include_bytes!("../assets/cmaps.brotli"),
            u64::MAX
        ));
        assert!(load_embedded(CMapName::H).is_some());
        assert!(!take_asked());
    }

    #[test]
    fn what_is_not_the_bundle_is_refused() {
        let file = include_bytes!("../assets/cmaps.brotli");
        assert!(Bundle::read(file, u64::MAX).is_some());
        assert!(Bundle::read(file, 1000).is_none());
        assert!(Bundle::read(&file[..file.len() / 2], u64::MAX).is_none());
        assert!(Bundle::read(b"not the file", u64::MAX).is_none());
    }
}
