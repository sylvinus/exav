//! Per-format container extractors (one module each). Each module and its
//! extractor entry point are gated behind the matching Cargo feature (see the
//! crate's `[features]`); a disabled format simply isn't compiled in.

#[cfg(feature = "dmg")]
mod apfs;
#[cfg(feature = "applesingle")]
pub(crate) mod applesingle;
#[cfg(feature = "ar")]
pub(crate) mod ar;
#[cfg(feature = "arj")]
mod arj;
#[cfg(feature = "arj")]
mod arj_parse;
#[cfg(feature = "bzip2")]
pub(crate) mod bzip2;
// Every feature that enables `bzip2-decoder`; the feature alone decodes nothing.
#[cfg(any(
    feature = "bzip2",
    feature = "sevenz",
    feature = "nsis",
    feature = "alz",
    feature = "egg",
    feature = "dmg",
    feature = "inno"
))]
mod bzip2_rs;
#[cfg(feature = "cab")]
pub(crate) mod cab;
#[cfg(feature = "cab")]
pub(crate) mod cab_join;
#[cfg(feature = "cab")]
mod cab_parse;
#[cfg(feature = "chm")]
pub(crate) mod chm;
#[cfg(feature = "cpio")]
pub(crate) mod cpio;
#[cfg(feature = "dmg")]
mod decmpfs;
#[cfg(feature = "dmg")]
pub(crate) mod dmg;
#[cfg(feature = "dmg")]
mod hfsplus;
// The strings of AutoCAD drawings, in the code page the drawing names.
#[cfg(any(feature = "dxf", feature = "dwg"))]
mod codepage;
// Text in a code page, by number or by AutoCAD's name.
#[cfg(any(feature = "ole", feature = "dxf", feature = "dwg"))]
pub mod charset;
#[cfg(any(feature = "ole", feature = "dxf", feature = "dwg"))]
mod charset_tables;
#[cfg(feature = "dwg")]
pub mod dwg;
#[cfg(feature = "dxf")]
pub mod dxf;
#[cfg(feature = "egg")]
pub(crate) mod egg;
#[cfg(feature = "email")]
mod email;
#[cfg(feature = "email")]
mod email_lines;
#[cfg(feature = "email")]
pub(crate) mod email_stream;
#[cfg(feature = "gzip")]
pub(crate) mod gzip;
#[cfg(feature = "iso")]
pub(crate) mod iso;
#[cfg(feature = "lha")]
pub(crate) mod lha;
#[cfg(feature = "lha")]
mod lha_header;
#[cfg(all(test, feature = "lha"))]
mod lha_oracle;
#[cfg(any(feature = "lha", feature = "arj", feature = "zoo"))]
mod lzh;
// Read by the LHA, ZOO and ARC readers.
#[cfg(any(feature = "lha", feature = "zoo", feature = "arc"))]
mod crc16;
#[cfg(feature = "lzip")]
pub(crate) mod lzip;
#[cfg(feature = "lzma")]
pub(crate) mod lzmaalone;
#[cfg(feature = "rpm")]
pub(crate) mod rpm;
// Every feature that enables `lzma-rust2`.
#[cfg(any(feature = "ole", feature = "offcrypto"))]
pub mod biff;
#[cfg(feature = "ole")]
pub mod cfb;
#[cfg(feature = "ole")]
pub mod fib;
#[cfg(any(
    feature = "lzip",
    feature = "lzma",
    feature = "sevenz",
    feature = "swf",
    feature = "nsis",
    feature = "egg",
    feature = "upx",
    feature = "inno"
))]
pub(crate) mod lzma;
#[cfg(feature = "offcrypto")]
pub mod offcrypto;
#[cfg(feature = "zip")]
pub(crate) mod office_package;
#[cfg(feature = "ole")]
pub mod officeart;
#[cfg(feature = "ole")]
pub mod old_ppt;
#[cfg(feature = "ole")]
pub(crate) mod ole;
#[cfg(all(feature = "ole", feature = "decrypt"))]
mod ole_crypto;
#[cfg(feature = "ole")]
pub mod ppt;
#[cfg(all(feature = "ole", feature = "decrypt", feature = "_test-util"))]
pub use ole_crypto::encrypt_ooxml;
#[cfg(all(feature = "ole", feature = "decrypt"))]
pub use ole_crypto::{PackageRefused, decrypt_package};
#[cfg(feature = "zip")]
pub mod package;
#[cfg(feature = "pdf")]
pub(crate) mod pdf;
#[cfg(feature = "pdf")]
pub(crate) mod pdf_raster;
#[cfg(feature = "pictures")]
pub mod pictures;
#[cfg(feature = "ole")]
mod xlm;
#[cfg(feature = "zstd")]
pub(crate) mod zstd;
// Shared PPMd7 model: used by both RAR (RAR3 PPMd blocks) and 7-Zip.
#[cfg(feature = "ace")]
pub(crate) mod ace;
#[cfg(feature = "alz")]
pub(crate) mod alz;
#[cfg(feature = "arc")]
pub(crate) mod arc;
#[cfg(feature = "autoit")]
pub(crate) mod autoit;
#[cfg(feature = "autoit")]
mod autoit_data;
#[cfg(feature = "egg")]
pub(crate) mod azo;
#[cfg(feature = "egg")]
pub(crate) mod azo_tables;
#[cfg(feature = "binhex")]
pub mod binhex;
#[cfg(feature = "cramfs")]
pub(crate) mod cramfs;
pub(crate) mod cryptff;
#[cfg(feature = "ishieldz")]
mod dcl_explode;
#[cfg(feature = "erofs")]
pub(crate) mod erofs;
#[cfg(feature = "exfat")]
pub(crate) mod exfat;
#[cfg(feature = "ext")]
pub(crate) mod ext;
// The superblock check of `ext`, which `detect` makes in every build.
pub(crate) mod ext_super;
#[cfg(feature = "fat")]
pub(crate) mod fat;
#[cfg(feature = "hwp3")]
pub(crate) mod hwp3;
#[cfg(feature = "inno")]
pub(crate) mod inno;
#[cfg(feature = "ishieldcab")]
pub(crate) mod ishield_cab;
#[cfg(feature = "ishieldmsi")]
pub(crate) mod ishield_msi;
#[cfg(feature = "ishieldz")]
pub(crate) mod ishield_z;
#[cfg(feature = "lnk")]
mod lnk;
#[cfg(feature = "lz4")]
pub(crate) mod lz4;
#[cfg(feature = "dmg")]
mod lzfse;
#[cfg(feature = "squashfs")]
pub(crate) mod lzo;
#[cfg(feature = "lzw")]
pub(crate) mod lzw;
#[cfg(feature = "machofat")]
pub(crate) mod machofat;
#[doc(hidden)]
pub mod mediacheck;
#[cfg(feature = "nsis")]
pub(crate) mod nsis;
#[cfg(feature = "ntfs")]
pub(crate) mod ntfs;
#[cfg(feature = "onenote")]
pub(crate) mod onenote;
#[cfg(feature = "p7m")]
pub mod p7m;
#[doc(hidden)]
pub mod partition;
#[cfg(any(feature = "rar", feature = "sevenz", feature = "zip"))]
mod ppmd7;
#[cfg(feature = "zip")]
pub(crate) mod ppmd8;
#[cfg(feature = "diskimage")]
pub(crate) mod qcow2;
#[cfg(feature = "rar")]
pub(crate) mod rar;
#[cfg(all(feature = "rar", feature = "decrypt"))]
mod rar3_crypt;
#[cfg(feature = "rar")]
mod rar3_unpack;
#[cfg(all(feature = "rar", feature = "decrypt"))]
mod rar5_crypt;
#[cfg(feature = "rar")]
mod rar5_unpack;
#[cfg(feature = "romfs")]
pub(crate) mod romfs;
#[cfg(feature = "squashfs")]
pub(crate) mod squashfs;

/// Passwords tried on an encrypted archive member after the caller's: the
/// conventions of malware distribution. A password-protected dropper is a
/// classic scanner-evasion trick, so opening these with no configuration
/// matters, as `VelvetSweatshop` does for Office.
#[cfg(all(
    feature = "decrypt",
    any(feature = "zip", feature = "rar", feature = "arj")
))]
pub(crate) const DEFAULT_ARCHIVE_PASSWORDS: &[&str] =
    &["infected", "virus", "malware", "password", "123456"];
// Every container exav recognises but does not open reports through here.
pub(crate) mod reported;
#[cfg(feature = "sevenz")]
pub(crate) mod sevenz;
pub(crate) mod sniff;
// Compiled in every build, for detection; its walk is behind `dicom`.
pub mod dicom;
#[cfg(feature = "stuffit")]
pub(crate) mod stuffit;
#[cfg(feature = "tar")]
pub(crate) mod tar;
#[cfg(feature = "iso")]
pub(crate) mod udf;
#[cfg(feature = "dmg")]
mod udif;
#[cfg(feature = "upx")]
pub(crate) mod upx;
#[cfg(feature = "ole")]
mod vba;
// Virtual disks read in place, and the partitions and filesystems walked on
// them: shared by every format that has a disk in it.
#[cfg(feature = "diskimage")]
pub(crate) mod android_sparse;
#[cfg(feature = "asar")]
pub(crate) mod asar;
#[cfg(feature = "diskimage")]
pub(crate) mod vdi;
#[cfg(any(feature = "vhd", feature = "diskimage", feature = "dmg"))]
pub(crate) mod vdisk;
#[cfg(feature = "vhd")]
pub(crate) mod vhd;
#[cfg(feature = "diskimage")]
pub(crate) mod vhdx;
#[cfg(feature = "diskimage")]
pub(crate) mod vmdk;
#[cfg(any(
    feature = "vhd",
    feature = "diskimage",
    feature = "partition",
    feature = "ntfs",
    feature = "fat",
    feature = "exfat",
    feature = "squashfs",
    feature = "cramfs",
    feature = "romfs",
    feature = "erofs",
    feature = "ext",
    feature = "dmg"
))]
pub(crate) mod volumes;
// The volume the filesystems read in place are read through, and what they
// hand their files over as, which the walk of a disk takes from them.
#[cfg(any(
    feature = "vhd",
    feature = "diskimage",
    feature = "partition",
    feature = "ntfs",
    feature = "dmg",
    feature = "ext",
    feature = "fat",
    feature = "exfat",
    feature = "squashfs",
    feature = "cramfs",
    feature = "romfs",
    feature = "erofs",
    feature = "iso",
    feature = "asar"
))]
mod vol;
#[cfg(feature = "wim")]
pub(crate) mod wim;
#[cfg(feature = "xar")]
pub(crate) mod xar;
// DMG's xz runs use its `XzReader` only.
#[cfg(any(feature = "xz", feature = "dmg"))]
#[cfg_attr(not(feature = "xz"), allow(dead_code))]
#[doc(hidden)]
pub mod xz;
#[cfg(any(feature = "xz", feature = "dmg"))]
mod xz_nocheck;
#[cfg(feature = "zip")]
#[doc(hidden)]
pub mod zip;
#[cfg(all(feature = "zip", feature = "decrypt"))]
mod zip_crypto;
#[cfg(feature = "zip")]
mod zip_legacy;
#[cfg(feature = "zoo")]
pub(crate) mod zoo;
#[cfg(feature = "zoo")]
mod zoo_parse;

#[cfg(feature = "aimodel")]
mod aimodel;
#[cfg(feature = "javaclass")]
mod javaclass;
#[cfg(feature = "pepack")]
pub(crate) mod pepack;
#[cfg(feature = "pyc")]
pub(crate) mod pyc;
#[cfg(feature = "rtf")]
pub mod rtf;
#[cfg(any(feature = "ole", feature = "tnef"))]
mod rtfcp;
#[cfg(feature = "screnc")]
mod screnc;
#[cfg(feature = "sfx")]
pub(crate) mod sfx;
#[cfg(feature = "swf")]
pub(crate) mod swf;
#[cfg(feature = "szdd")]
pub(crate) mod szdd;
#[cfg(feature = "tnef")]
pub(crate) mod tnef;
#[cfg(feature = "uuencode")]
mod uuencode;
#[cfg(feature = "xdp")]
mod xdp;
#[cfg(feature = "email")]
pub(crate) mod yenc;

/// How UPX is spelled in the name of a member (`<name>-packed image`, which
/// `--detect packed` reports as `Heuristics.Packed.<name>`). Both readers that
/// can name it, the UPX one and the PE packer one, take it from here.
#[cfg(any(feature = "upx", feature = "pepack"))]
pub(crate) const UPX_NAME: &str = "UPX";

/// The largest RAR 5 header: the size field is at most 3 bytes long (RAR 5
/// technote). Read by the RAR reader and by the SFX check.
#[cfg(any(feature = "rar", feature = "sfx"))]
pub(crate) const RAR5_MAX_HEADER: u64 = 2 << 20;

// Re-export the extractor entry points used by the dispatch in `lib.rs`.
#[cfg(feature = "aimodel")]
pub(crate) use aimodel::{extract_aimodel, is_aimodel};
#[cfg(feature = "arj")]
pub(crate) use arj::extract_arj;
#[cfg(feature = "autoit")]
pub(crate) use autoit::{is_autoit, starts_with_marker as autoit_marker_first};
#[cfg(feature = "binhex")]
pub(crate) use binhex::{
    extract_binhex, looks_like_binhex, starts_with_marker as binhex_marker_first,
};
#[cfg(feature = "dmg")]
pub(crate) use dmg::is_dmg;
#[cfg(feature = "email")]
pub use email::MULTIPART_NOT_FOUND;
#[cfg(feature = "email")]
pub(crate) use email::extract_email;
#[cfg(all(feature = "email", feature = "text"))]
pub(crate) use email::{ParseCost, parse_room};
#[cfg(feature = "javaclass")]
pub(crate) use javaclass::extract_javaclass;
#[cfg(feature = "lnk")]
pub(crate) use lnk::extract_lnk;
#[cfg(feature = "machofat")]
pub(crate) use machofat::looks_like_machofat;
#[cfg(feature = "nsis")]
pub(crate) use nsis::is_nsis;
#[cfg(feature = "ole")]
pub(crate) use ole::extract_ole;
#[cfg(feature = "onenote")]
pub(crate) use onenote::is_onenote;
#[cfg(feature = "partition")]
pub(crate) use partition::is_partition;
#[cfg(feature = "pdf")]
pub(crate) use pdf::extract_pdf;
#[cfg(feature = "pdf")]
pub use pdf::has_obfuscated_name_object;
#[cfg(feature = "pe-emu")]
pub(crate) use pepack::emulate_pe;
#[cfg(feature = "pepack")]
pub(crate) use pepack::is_pepack;
#[cfg(feature = "rar")]
pub(crate) use rar::join_volumes as join_rar_volumes;
#[cfg(feature = "rtf")]
pub(crate) use rtf::extract_rtf;
#[cfg(feature = "screnc")]
pub(crate) use screnc::{BlobScan, MARKER as SCRENC_MARKER, extract_screnc, looks_like_screnc};
#[cfg(all(feature = "sfx", any(feature = "upx", feature = "pepack")))]
pub(crate) use sfx::emit_payload;
#[cfg(feature = "sfx")]
pub(crate) use sfx::looks_like_sfx;
/// [`sfx::emit_payload`], which finds nothing without the self-extractor reader.
#[cfg(all(not(feature = "sfx"), any(feature = "upx", feature = "pepack")))]
pub(crate) fn emit_payload(
    _: &dyn crate::ByteSource,
    _: bool,
    _: &mut crate::Budget,
    _: crate::stream::Visit<()>,
) -> Result<Option<()>, crate::LimitHit> {
    Ok(None)
}
#[cfg(feature = "szdd")]
pub(crate) use szdd::{extract_szdd, is_szdd};
#[cfg(feature = "upx")]
pub(crate) use upx::{has_dos_packheader, has_upx_header_in};
#[cfg(feature = "uuencode")]
pub(crate) use uuencode::{extract_uuencode, looks_like_uuencode};
#[cfg(feature = "xdp")]
pub(crate) use xdp::{extract_xdp, has_adobe_root, looks_like_xdp, root_is_xdp};
#[cfg(feature = "zip")]
pub(crate) use zip::extract_zip;
// Exposed for the rar5_check example / integration tests.
#[cfg(feature = "rar")]
pub use rar5_unpack::{unpack50, window_size_from_comp_info};
// Exposed for the rar3_check example / integration tests.
#[cfg(feature = "rar")]
pub use rar3_unpack::unpack29;
