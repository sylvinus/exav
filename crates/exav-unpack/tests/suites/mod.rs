//! Every integration suite, compiled into ONE test binary.
//!
//! Cargo builds each top-level `tests/*.rs` as its own crate, statically linked
//! against the whole dependency graph: here that was 38 binaries at ~170 MB
//! each, so a full run spent most of its time linking near-identical images.
//! Collapsing them into modules under `tests/suites/` keeps every test and every
//! name filter working (`cargo test --test suites alz::` still selects one
//! suite) while linking once.
//!
//! Helpers are per-suite and several go unused under a lean feature set, which
//! is expected rather than a smell.
#![allow(dead_code)]

mod allowed_formats;
#[cfg(feature = "alz")]
mod alz;
#[cfg(feature = "applesingle")]
mod applesingle;
#[cfg(all(feature = "ar", feature = "cpio"))]
mod ar_cpio_irregular;
#[cfg(feature = "arc")]
mod arc;
#[cfg(all(feature = "zip", feature = "sevenz", feature = "cab", feature = "rar"))]
mod archive_len;
#[cfg(feature = "arj")]
mod arj_never_silent;
mod broken_media;
#[cfg(feature = "bzip2")]
mod bzip2_blocks;
#[cfg(feature = "bzip2")]
mod bzip2_streams;
#[cfg(feature = "cab")]
mod cab_quantum;
#[cfg(feature = "cab")]
mod cab_salvage;
#[cfg(feature = "cab")]
mod cab_volumes;
#[cfg(feature = "chm")]
mod chm;
#[cfg(feature = "cpio")]
mod cpio_never_silent;
#[cfg(feature = "cramfs")]
mod cramfs;
#[cfg(all(feature = "bzip2", feature = "xz"))]
mod cut_streams;
#[cfg(all(
    feature = "ar",
    feature = "cpio",
    feature = "email",
    feature = "lha",
    feature = "ole",
    feature = "xar"
))]
mod damage_not_limit;
#[cfg(all(not(feature = "decrypt"), feature = "zip"))]
mod decrypt_disabled;
mod detect_order;
mod disabled_formats;
#[cfg(feature = "diskimage")]
mod diskimage;
#[cfg(feature = "dmg")]
mod dmg;
#[cfg(feature = "dwg")]
mod dwg;
#[cfg(feature = "dxf")]
mod dxf;
mod egg;
#[cfg(feature = "email")]
mod email;
#[cfg(feature = "email")]
mod email_readers_agree;
#[cfg(feature = "email")]
mod email_stream;
#[cfg(feature = "decrypt")]
mod encrypted_zip;
#[cfg(feature = "tar")]
mod entry_accounting;
#[cfg(feature = "erofs")]
mod erofs;
#[cfg(feature = "exfat")]
mod exfat;
#[cfg(feature = "ext")]
mod ext;
#[cfg(feature = "zip")]
mod extraction_total;
mod extreme;
#[cfg(feature = "fat")]
mod fat;
mod fs_tree;
mod hwp3;
#[cfg(feature = "ishieldz")]
mod ishield_z;
#[cfg(feature = "iso")]
mod iso_joliet;
#[cfg(feature = "iso")]
mod iso_never_silent;
#[cfg(feature = "lha")]
mod lha_header_bounds;
#[cfg(feature = "lz4")]
mod lz4;
#[cfg(feature = "dmg")]
mod lzfse;
#[cfg(any(feature = "lzip", feature = "lzma"))]
mod lzma_window;
#[cfg(feature = "lzw")]
mod lzw;
#[cfg(all(feature = "partition", feature = "fat"))]
mod mbr_logical;
mod nesting;
#[cfg(feature = "nsis")]
mod nsis;
#[cfg(feature = "ntfs")]
mod ntfs;
#[cfg(feature = "ole")]
mod ole_lenient;
#[cfg(feature = "ole")]
mod ole_source;
#[cfg(feature = "onenote")]
mod onenote;
#[cfg(feature = "p7m")]
mod p7m;
#[cfg(feature = "all-formats")]
mod panic_containment;
mod partition_intersection;
#[cfg(feature = "partition")]
mod partition_never_silent;
#[cfg(feature = "decrypt")]
mod pdf_empty_password;
#[cfg(feature = "pdf")]
mod pdf_parse;
#[cfg(feature = "pdf")]
mod pdf_readers_agree;
#[cfg(feature = "pepack")]
mod pe_emulation;
#[cfg(feature = "pepack")]
mod pe_emulation_corpus;
#[cfg(feature = "pepack")]
mod pe_emulation_techniques;
#[cfg(feature = "pepack")]
mod pe_fidelity;
#[cfg(feature = "ole")]
mod ppt_embedded_storage;
mod protectors;
#[cfg(feature = "rar")]
mod rar3_ppmd;
#[cfg(feature = "rar")]
mod rar4_compat;
#[cfg(all(feature = "rar", feature = "decrypt"))]
mod rar5_encryption;
#[cfg(feature = "rar")]
mod rar_solid;
#[cfg(feature = "romfs")]
mod romfs;
#[cfg(feature = "rpm")]
mod rpm;
#[cfg(all(feature = "sevenz", feature = "decrypt"))]
mod sevenz_aes;
#[cfg(feature = "sevenz")]
mod sevenz_bcj2;
#[cfg(feature = "sevenz")]
mod sevenz_crc;
#[cfg(feature = "sevenz")]
mod sevenz_entries;
#[cfg(feature = "sevenz")]
mod sevenz_ppmd;
mod silent_skips;
#[cfg(feature = "ext")]
mod sparse;
#[cfg(feature = "squashfs")]
mod squashfs;
#[cfg(feature = "all-formats")]
mod stream_read_errors;
#[cfg(feature = "text")]
mod text;
#[cfg(feature = "iso")]
mod udf;
#[cfg(feature = "upx")]
mod upx_arm64;
#[cfg(feature = "upx")]
mod upx_over_budget;
#[cfg(feature = "upx")]
mod upx_pe_lzma;
#[cfg(feature = "upx")]
mod upx_rebuild;
#[cfg(feature = "ole")]
mod vba_module_source;
#[cfg(feature = "vhd")]
mod vhd;
#[cfg(all(
    feature = "diskimage",
    feature = "vhd",
    feature = "partition",
    feature = "ntfs",
    feature = "fat",
    feature = "ext"
))]
mod virtual_disks;
#[cfg(feature = "wim")]
mod wim;
#[cfg(feature = "xz")]
mod xz_checks;
#[cfg(feature = "xz")]
mod xz_dict;
#[cfg(feature = "zip")]
mod zip_appended;
#[cfg(feature = "zip")]
mod zip_codecs;
#[cfg(feature = "zip")]
mod zip_deflate64;
#[cfg(feature = "zip")]
mod zip_disguised_members;
#[cfg(feature = "zip")]
mod zip_local_vs_directory;
#[cfg(feature = "zip")]
mod zip_overlap;
#[cfg(feature = "zip")]
mod zip_write;
#[cfg(feature = "zoo")]
mod zoo;

use exav_unpack::{Budget, Entry, Format, LimitHit, Member, walk};

/// A real-malware sample under `tests/fixtures/`, kept locally only (see
/// `read_fixture`), or `None` when it is absent or this build cannot open its
/// ZIP. Any other failure to read it fails the test.
pub(crate) fn real_sample(rel: &str) -> Option<Vec<u8>> {
    let path = format!("{}/tests/fixtures/{rel}", env!("CARGO_MANIFEST_DIR"));
    match exav_unpack::read_fixture(&path) {
        Ok(data) => Some(data),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::Unsupported
            ) =>
        {
            eprintln!("skipping {rel}: {e}");
            None
        }
        Err(e) => panic!("{rel}: {e}"),
    }
}

/// Every member of `data` as an [`Entry`], a streamed one read into memory,
/// handed to `visit` until it returns `Some`. Unlike `exav_unpack::extract`,
/// the members visited before an error are seen, for the suites that check
/// what a damaged container still yields.
pub(crate) fn extract_each<R>(
    fmt: Format,
    data: &[u8],
    budget: &mut Budget,
    visit: &mut dyn FnMut(Entry, &mut Budget) -> Option<R>,
) -> Result<Option<R>, LimitHit> {
    walk(fmt, &data, budget, &mut |meta, content, budget| {
        let data = match content {
            None => Vec::new(),
            Some(Member::Bytes(bytes)) => bytes,
            Some(Member::Stream(reader)) => {
                let mut bytes = Vec::new();
                let _ = reader.read_to_end(&mut bytes);
                bytes
            }
        };
        let entry = Entry {
            name: meta.name.clone(),
            data,
            comp_size: meta.comp_size,
            encrypted: meta.encrypted,
            unsupported: meta.unsupported,
            reason_kind: meta.reason_kind,
            mtime: meta.mtime,
            mode: meta.mode,
            raster: meta.raster.clone(),
            object_stream: meta.object_stream,
            unheld_lines: meta.unheld_lines,
            same_member: meta.same_member,
            holes: 0,
            relaid: meta.relaid.clone(),
        };
        visit(entry, budget)
    })
}
