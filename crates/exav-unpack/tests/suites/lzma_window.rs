//! The window of the LZMA readers that are not the archives': lzip, and a
//! `.lzma` file. A stream may declare a dictionary of up to 64 MiB, or up to
//! `--max-object-bytes` when that is more. One that declares more than that and
//! makes more than the window it was given is a limit, naming the flag; one
//! that ends within the window is read whatever it declares. (The EROFS reader
//! has the same rule, tested with its own.)

use exav_unpack::{Budget, Format, LimitHit, Limits, Member, MemberMeta, walk};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Mutex, OnceLock};

const MIB: u64 = 1 << 20;

/// What a walk of `blob` gave: the bytes read of its one member, which are
/// checked to be zeros, the error the read ended in, and the walk's own.
struct Outcome {
    bytes: u64,
    read_error: Option<std::io::Error>,
    walk: Result<(), LimitHit>,
}

impl Outcome {
    /// Read to the end with no error, and `bytes` of it.
    fn assert_whole(&self, bytes: u64) {
        assert!(self.read_error.is_none(), "{:?}", self.read_error);
        assert_eq!(self.bytes, bytes);
        assert!(self.walk.is_ok(), "{:?}", self.walk);
    }

    /// Read as far as the window and then stopped by a limit that names its
    /// flag, which the walk reports as a limit and not as damage.
    fn assert_limit_after(&self, bytes: u64, what: &str) {
        assert_eq!(self.bytes, bytes);
        let e = self.read_error.as_ref().expect("the read goes on");
        assert!(exav_unpack::is_budget_overflow(e), "{e}");
        let hit = self.walk.as_ref().expect_err("the walk reports a limit");
        assert!(!hit.is_corrupt(), "{}", hit.reason);
        assert!(hit.reason.contains(what), "{}", hit.reason);
        assert!(hit.reason.contains("--max-object-bytes"), "{}", hit.reason);
    }
}

fn walked(format: Format, blob: &[u8], max_buffer: u64) -> Outcome {
    let mut out = Outcome {
        bytes: 0,
        read_error: None,
        walk: Ok(()),
    };
    let mut limits = Limits::default();
    limits.max_buffer_bytes = max_buffer;
    // Zeros compress by far more than the ratio past which a member is left.
    limits.max_compression_ratio = u64::MAX;
    let mut visit = |_: &MemberMeta, m: Option<Member<'_>>, _: &mut Budget| {
        if let Some(Member::Stream(r)) = m {
            let mut buf = vec![0u8; 1 << 16];
            loop {
                match r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        assert!(buf[..n].iter().all(|&b| b == 0));
                        out.bytes += n as u64;
                    }
                    Err(e) => {
                        out.read_error = Some(e);
                        break;
                    }
                }
            }
        }
        None::<()>
    };
    out.walk = walk(format, &blob, &mut Budget::new(limits), &mut visit).map(|_| ());
    out
}

/// `mib` MiB of zeros through `w`.
fn write_zeros(w: &mut impl Write, mib: u64) {
    let zeros = vec![0u8; MIB as usize];
    for _ in 0..mib {
        w.write_all(&zeros).unwrap();
    }
}

fn options() -> lzma_rust2::LzmaOptions {
    // A small dictionary encodes zeros as well as a large one.
    let mut opts = lzma_rust2::LzmaOptions::with_preset(0);
    opts.dict_size = 1 << 20;
    opts
}

/// What `make` gives, made once for each `key` (encoding 64 MiB takes a
/// second).
fn made(key: &str, make: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
    static MADE: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();
    let mut made = MADE.get_or_init(Default::default).lock().unwrap();
    made.entry(key.to_string()).or_insert_with(make).clone()
}

/// The properties byte and the raw LZMA stream of `mib` MiB of zeros, ended by
/// a marker.
fn raw_stream(mib: u64) -> (u8, Vec<u8>) {
    let packed = made(&format!("raw {mib}"), || {
        let mut w = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options(), true).unwrap();
        let mut packed = vec![w.props()];
        write_zeros(&mut w, mib);
        packed.extend(w.finish().unwrap());
        packed
    });
    (packed[0], packed[1..].to_vec())
}

/// An lzip file of one member of `mib` MiB of zeros whose header declares the
/// dictionary `code` codes (lzip's own presets make 0x17 for `-6`, 0x19 for
/// `-9`).
#[cfg(feature = "lzip")]
fn lzip(mib: u64, code: u8) -> Vec<u8> {
    let (_, stream) = raw_stream(mib);
    let mut crc = crc32fast::Hasher::new();
    let zeros = vec![0u8; MIB as usize];
    for _ in 0..mib {
        crc.update(&zeros);
    }
    let mut file = b"LZIP\x01".to_vec();
    file.push(code);
    file.extend(stream);
    let member = file.len() as u64 + 20;
    file.extend(crc.finalize().to_le_bytes());
    file.extend((mib * MIB).to_le_bytes());
    file.extend(member.to_le_bytes());
    file
}

#[cfg(feature = "lzip")]
mod lzip_tests {
    use super::*;

    /// Dictionary codes: 2^27 is 128 MiB, 2^25 is what `lzip -9` uses, 2^29 the
    /// most there is.
    const D128: u8 = 0x1B;
    const D32: u8 = 0x19;
    const D512: u8 = 0x1D;
    const SMALL: u64 = 1 << 16;

    #[test]
    fn a_member_past_the_window_of_its_dictionary_is_a_limit() {
        // The window is 64 MiB: the floor, with an object limit under it.
        let out = walked(Format::Lzip, &lzip(65, D128), SMALL);
        out.assert_limit_after(64 * MIB, "lzip");
        assert!(out.walk.unwrap_err().reason.contains("dictionary"));
    }

    #[test]
    fn a_member_that_ends_where_the_window_does_is_read_whole() {
        let out = walked(Format::Lzip, &lzip(64, D128), SMALL);
        out.assert_whole(64 * MIB);
    }

    #[test]
    fn a_member_whose_dictionary_fits_is_read_whole_however_long_it_is() {
        // What `lzip -9` declares.
        let out = walked(Format::Lzip, &lzip(65, D32), SMALL);
        out.assert_whole(65 * MIB);
        // What the object limit allows.
        let out = walked(Format::Lzip, &lzip(65, D128), 128 * MIB);
        out.assert_whole(65 * MIB);
    }

    #[test]
    fn a_member_that_makes_less_than_the_window_is_read_whole_whatever_it_declares() {
        let out = walked(Format::Lzip, &lzip(1, D512), SMALL);
        out.assert_whole(MIB);
    }
}

#[cfg(feature = "lzma")]
mod lzma_tests {
    use super::*;

    const SMALL: u64 = 1 << 16;

    /// An `.lzma` file of `mib` MiB of zeros whose header declares `dict`, with
    /// the size of the output in it or, ended by a marker, without.
    fn lzma_alone(mib: u64, dict: u32, known_size: bool) -> Vec<u8> {
        let mut file = made(&format!("alone {mib} {known_size}"), || {
            let size = known_size.then_some(mib * MIB);
            let mut w =
                lzma_rust2::LzmaWriter::new_use_header(Vec::new(), &options(), size).unwrap();
            write_zeros(&mut w, mib);
            w.finish().unwrap()
        });
        // The dictionary size is the four bytes after the properties.
        file[1..5].copy_from_slice(&dict.to_le_bytes());
        file
    }

    #[test]
    fn a_stream_past_the_window_of_its_dictionary_is_a_limit() {
        let out = walked(Format::Lzma, &lzma_alone(65, 128 << 20, false), SMALL);
        out.assert_limit_after(64 * MIB, "LZMA");
        // With the size in the header, too.
        let out = walked(Format::Lzma, &lzma_alone(65, 128 << 20, true), SMALL);
        out.assert_limit_after(64 * MIB, "LZMA");
    }

    #[test]
    fn a_stream_that_ends_where_the_window_does_is_read_whole() {
        let out = walked(Format::Lzma, &lzma_alone(64, 128 << 20, false), SMALL);
        out.assert_whole(64 * MIB);
    }

    #[test]
    fn a_stream_whose_dictionary_fits_is_read_whole_however_long_it_is() {
        // What `lzma -9` declares.
        let out = walked(Format::Lzma, &lzma_alone(65, 64 << 20, false), SMALL);
        out.assert_whole(65 * MIB);
        // What the object limit allows: more than the 128 MiB this reader
        // took before.
        let out = walked(Format::Lzma, &lzma_alone(65, 192 << 20, false), 256 * MIB);
        out.assert_whole(65 * MIB);
    }

    /// A stream that makes less than its window is read whatever it declares:
    /// a dictionary over 128 MiB, which the reader refused, and one over the
    /// window itself.
    #[test]
    fn a_stream_that_makes_less_than_the_window_is_read_whole_whatever_it_declares() {
        for (dict, max_buffer) in [
            (192 << 20, 256 * MIB),
            (300 << 20, 256 * MIB),
            (1 << 30, SMALL),
        ] {
            let out = walked(Format::Lzma, &lzma_alone(2, dict, false), max_buffer);
            out.assert_whole(2 * MIB);
        }
    }

    /// A header with properties that are not any is damage; one that is cut
    /// hides nothing, as a stream that is.
    #[test]
    fn a_header_with_no_properties_is_damage_and_a_cut_one_is_not() {
        for (blob, hides) in [(&[0x5d, 0, 0, 0x10][..], false), (&[0xFF; 20][..], true)] {
            let out = walked(Format::Lzma, blob, SMALL);
            assert_eq!(out.bytes, 0);
            let e = out.read_error.expect("an error");
            assert!(!exav_unpack::is_budget_overflow(&e), "{e}");
            assert_eq!(exav_unpack::decode_error_hides_content(&e), hides, "{e}");
        }
    }
}
