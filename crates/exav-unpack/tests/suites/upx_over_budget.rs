//! A UPX image that unpacks to more than the room a member has is read as far
//! as the room goes: what decoded is handed over, then the limit is reported.
//! It used to be refused whole, before anything was decoded.
//!
//! Both shapes: an ELF whose blocks are in chains (`fixtures/upx_arm64`) and a
//! PE with a bare `PackHeader` (`fixtures/upx_pe`).

use std::io::Cursor;

use exav_unpack::source::BlockCache;
use exav_unpack::{Budget, ByteSource, Format, LimitHit, Limits, Member, walk};

const ELF: [&[u8]; 2] = [
    include_bytes!("../fixtures/upx_arm64/lzma.upx"),
    include_bytes!("../fixtures/upx_arm64/nrv2b.upx"),
];

const PE: [&[u8]; 4] = [
    include_bytes!("../fixtures/upx_pe/lzma_32.exe"),
    include_bytes!("../fixtures/upx_pe/lzma_64.exe"),
    include_bytes!("../fixtures/upx_pe/nrv2b_32.exe"),
    include_bytes!("../fixtures/upx_pe/nrv2b_64.exe"),
];

/// A member of a walk: `(name, bytes, unsupported)`.
type Got = (String, Vec<u8>, bool);

/// What a walk of `packed` hands over, and the limit it ends on.
fn walked(packed: &[u8], limits: Limits) -> (Vec<Got>, Option<LimitHit>) {
    walked_source(&packed, limits)
}

/// [`walked`] for any source.
fn walked_source(src: &dyn ByteSource, limits: Limits) -> (Vec<Got>, Option<LimitHit>) {
    let mut out = Vec::new();
    let end = walk(
        Format::Upx,
        src,
        &mut Budget::new(limits),
        &mut |meta, content, _| {
            let bytes = match content {
                Some(Member::Bytes(b)) => b,
                Some(Member::Stream(r)) => {
                    let mut b = Vec::new();
                    r.read_to_end(&mut b).unwrap();
                    b
                }
                None => Vec::new(),
            };
            out.push((meta.name.clone(), bytes, meta.unsupported.is_some()));
            None::<()>
        },
    );
    (out, end.err())
}

fn with_object_limit(max: u64) -> Limits {
    let mut limits = Limits::default();
    limits.max_buffer_bytes = max;
    limits
}

/// The size an image unpacks to when nothing stops it.
fn unpacked_len(packed: &[u8]) -> usize {
    let (members, end) = walked(packed, Limits::default());
    assert!(end.is_none());
    members
        .iter()
        .map(|(_, bytes, _)| bytes.len())
        .max()
        .unwrap()
}

/// The size the `PackHeader` of a PE gives its run.
fn run_len(packed: &[u8]) -> usize {
    let at = packed.windows(4).position(|w| w == b"UPX!").unwrap() + 16;
    u32::from_le_bytes(packed[at..at + 4].try_into().unwrap()) as usize
}

/// A limit between the size of the packed file and what it unpacks to, `full`.
fn between(packed: &[u8], full: usize) -> u64 {
    let limit = packed.len() + (full - packed.len()) / 2;
    assert!(packed.len() < limit && limit < full);
    limit as u64
}

#[test]
fn an_elf_past_the_room_is_decoded_as_far_as_it_fits_and_reported() {
    for packed in ELF {
        let limit = between(packed, unpacked_len(packed));
        let (members, end) = walked(packed, with_object_limit(limit));
        let image = members
            .iter()
            .find(|(name, _, _)| name == "upx-decompressed")
            .expect("nothing was handed over");
        assert!(image.1.starts_with(b"\x7fELF"));
        assert_eq!(image.1.len() as u64, limit);
        let hit = end.expect("the limit was not reported");
        assert!(!hit.is_corrupt(), "{}", hit.reason);
        assert!(hit.reason.contains("--max-object-bytes"), "{}", hit.reason);
    }
}

#[test]
fn a_packheader_run_past_the_room_is_decoded_as_far_as_it_fits_and_reported() {
    for packed in PE {
        let limit = between(packed, run_len(packed));
        let (members, end) = walked(packed, with_object_limit(limit));
        let image = members
            .iter()
            .find(|(name, _, _)| name == "upx-decompressed")
            .expect("nothing was handed over");
        assert_eq!(image.1.len() as u64, limit);
        let hit = end.expect("the limit was not reported");
        assert!(!hit.is_corrupt(), "{}", hit.reason);
        assert!(hit.reason.contains("--max-object-bytes"), "{}", hit.reason);
    }
}

/// The two decoders give the same bytes up to the room.
#[test]
fn the_run_read_up_to_the_room_is_the_start_of_the_image() {
    let first = |packed: &[u8], limit: u64| {
        walked(packed, with_object_limit(limit))
            .0
            .into_iter()
            .find(|(name, _, _)| name == "upx-decompressed")
            .unwrap()
            .1
    };
    for (lzma, nrv2b) in [(PE[0], PE[2]), (PE[1], PE[3])] {
        let limit = between(lzma, run_len(lzma)).min(between(nrv2b, run_len(nrv2b)));
        assert_eq!(first(lzma, limit), first(nrv2b, limit));
    }
}

/// Room for the whole image is no limit at all.
#[test]
fn room_for_the_image_reports_nothing() {
    for packed in ELF.into_iter().chain(PE) {
        let (members, end) = walked(packed, with_object_limit(2 * unpacked_len(packed) as u64));
        assert!(end.is_none());
        assert!(members.iter().all(|(_, _, unsupported)| !unsupported));
    }
}

/// An executable past `--max-object-bytes` is read where its blocks are: it
/// hands over what it hands over held in memory, in both shapes. The limit is
/// room for the stub the emulator runs when the blocks are not found.
#[test]
fn an_executable_past_the_object_limit_is_read_as_it_is_held() {
    for packed in ELF.into_iter().chain(PE) {
        let mut padded = packed.to_vec();
        padded.resize(packed.len() + (6 << 20), 0x90);
        let (held, end) = walked(&padded, Limits::default());
        assert!(end.is_none());
        assert!(!held.is_empty());
        let cache = BlockCache::with_sizes(Cursor::new(padded.clone()), 4096, 16 * 4096).unwrap();
        let (read, end) = walked_source(&cache, with_object_limit(4 << 20));
        assert!(end.is_none(), "{:?}", end.map(|hit| hit.reason));
        assert!(read == held, "the members differ from those held in memory");
    }
}
