//! A second layout of an unpacked program's bytes: the file clamscan writes for
//! the same packed program, for the hash signatures made from it. It is not a
//! member: it is only hashed, and only built when a signature has its size.

use std::ops::Range;

/// How to make the second layout from the bytes of the member that carries it.
/// The sizes are known without building it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Relaid {
    /// The size of the file.
    pub len: usize,
    /// The bytes at offset 0.
    pub head: Vec<u8>,
    /// `(at, from, len)`: bytes of the member at `from`, written at `at`.
    pub copies: Vec<(usize, usize, usize)>,
    /// Bytes the member does not hold, written over the copies.
    pub own: Vec<(usize, Vec<u8>)>,
    /// Where the raw data of each section is.
    pub sections: Vec<Range<usize>>,
}

impl Relaid {
    /// The file, from the bytes of the member.
    pub fn build(&self, member: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; self.len];
        put(&mut out, 0, &self.head);
        for &(at, from, len) in &self.copies {
            let rest = member.get(from..).unwrap_or(&[]);
            put(&mut out, at, &rest[..len.min(rest.len())]);
        }
        for (at, bytes) in &self.own {
            put(&mut out, *at, bytes);
        }
        out
    }
}

fn put(out: &mut [u8], at: usize, bytes: &[u8]) {
    let Some(rest) = out.get_mut(at..) else {
        return;
    };
    let n = bytes.len().min(rest.len());
    rest[..n].copy_from_slice(&bytes[..n]);
}

/// The 208-byte DOS header + stub that must sit at the front of a rebuilt PE,
/// base64-encoded.
///
/// Reproduced byte-for-byte because it has to be: a large family of ClamAV
/// signatures for packed malware is an **MD5 over ClamAV's own rebuilt
/// artifact**, so the hash only matches an image identical down to this stub.
/// It is a compatibility constant, like the signature-file formats exav already
/// parses.
///
/// Kept encoded so the stub text isn't over-interpreted as a credit of any kind.
#[cfg(any(feature = "upx", feature = "pe-emu"))]
const CLAMAV_DOS_STUB_B64: &str = concat!(
    "TVqQAAIAAAAEAA8A//8AALAAAAAAAAAAQAAaAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "AAAA0AAAAA4ftAm6DQDNIbRMzSFUaGlzIGZpbGUgd2FzIGNyZWF0ZWQgYnkgQ2xhbUFWIGZvciBp",
    "bnRlcm5hbCB1c2UgYW5kIHNob3VsZCBub3QgYmUgcnVuLg0KQ2xhbUFWIC0gQSBHUEwgdmlydXMg",
    "c2Nhbm5lciAtIGh0dHA6Ly93d3cuY2xhbWF2Lm5ldA0KJAAAAA==",
);

/// Length of the decoded stub; `e_lfanew` points just past it.
#[cfg(any(feature = "upx", feature = "pe-emu"))]
pub(crate) const STUB_LEN: usize = 208;

/// Decode [`CLAMAV_DOS_STUB_B64`]. The input is a constant this crate controls,
/// so a failure here is a build-time mistake, not bad input. A unit test of
/// `upx` pins both the length and an Adler-32 of the result.
#[cfg(any(feature = "upx", feature = "pe-emu"))]
pub(crate) fn clamav_dos_stub() -> Option<[u8; STUB_LEN]> {
    use base64::Engine;
    let v = base64::engine::general_purpose::STANDARD
        .decode(CLAMAV_DOS_STUB_B64)
        .ok()?;
    v.try_into().ok()
}
