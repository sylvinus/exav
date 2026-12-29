//! Every integration suite, compiled into ONE test binary.
//!
//! Cargo builds each top-level `tests/*.rs` as its own crate, statically linked
//! against the whole dependency graph. Collapsing them into modules keeps every
//! test and every name filter working (`cargo test --test all tdb_attributes::`
//! still selects one suite) while linking once instead of once per file.
#![allow(dead_code)]

mod allmatch_parity;
mod authenticode;
#[cfg(feature = "base64scan")]
mod base64_scan;
mod broken_executable;
#[cfg(feature = "unstable-internals")]
mod bytecode_gating;
// NB: gate container suites on `all-formats`, never on exav-core's own per-format
// features (`zip`, `ole`, …). Those are NOT implied by `all-formats` (it
// forwards to `exav-unpack/all-formats`), so `#[cfg(feature = "zip")]` here is
// off in a default build and silently skips the suite.
#[cfg(feature = "all-formats")]
mod carve_after_archive;
#[cfg(feature = "all-formats")]
mod carve_after_installer;
#[cfg(feature = "all-formats")]
mod cdb_stream;
#[cfg(feature = "all-formats")]
mod checksum_mismatch;
#[cfg(feature = "all-formats")]
mod chm_oversize;
#[cfg(feature = "all-formats")]
mod closed_formats;
#[cfg(feature = "all-formats")]
mod compat_formats;
mod crafted_tables;
#[cfg(feature = "all-formats")]
mod cut_short_members;
#[cfg(feature = "all-formats")]
mod depth_carve;
#[cfg(feature = "all-formats")]
mod detect_order;
#[cfg(feature = "all-formats")]
mod email_multipart;
#[cfg(feature = "all-formats")]
mod embedded_carve;
#[cfg(feature = "all-formats")]
mod encrypted_archives;
#[cfg(all(feature = "all-formats", feature = "decrypt"))]
mod encrypted_package_past_limit;
mod exec_offsets;
#[cfg(feature = "all-formats")]
mod format_registry;
#[cfg(feature = "all-formats")]
mod fs_member_breaks;
#[cfg(feature = "image-hash")]
mod fuzzy_img_formats;
#[cfg(feature = "all-formats")]
mod heuristic_alerts;
#[cfg(feature = "all-formats")]
mod heuristic_names;
mod import_hash;
#[cfg(feature = "all-formats")]
mod ishield_msi;
#[cfg(feature = "all-formats")]
mod limits_alerts;
#[cfg(feature = "all-formats")]
mod match_location;
mod matcher_steps;
#[cfg(feature = "all-formats")]
mod matryoshka;
#[cfg(feature = "all-formats")]
mod mhtml;
#[cfg(feature = "all-formats")]
mod multi_volume;
mod nesting;
#[cfg(feature = "all-formats")]
mod one_scan;
#[cfg(feature = "all-formats")]
mod ooxml_container;
#[cfg(feature = "all-formats")]
mod oversize_container;
#[cfg(feature = "all-formats")]
mod packed_chance_magic;
#[cfg(feature = "all-formats")]
mod packed_overlay_once;
#[cfg(feature = "all-formats")]
mod partial_categories;
#[cfg(feature = "all-formats")]
mod pdf_by_end;
mod pe_anchors;
mod pe_past_limit;
#[cfg(feature = "all-formats")]
mod pictures;
#[cfg(feature = "qr")]
mod qr;
#[cfg(feature = "all-formats")]
mod rar_damaged_header;
#[cfg(feature = "all-formats")]
mod rar_past_limit;
#[cfg(feature = "all-formats")]
mod ratio_skip;
mod regex_steps;
mod salvage;
#[cfg(feature = "all-formats")]
mod second_structure;
#[cfg(feature = "all-formats")]
mod sevenz_ppmd;
#[cfg(feature = "all-formats")]
mod signed_envelope;
mod size_caps;
#[cfg(feature = "all-formats")]
mod split_sets;
mod tar_size_terminator;
mod target_flash;
mod target_text;
#[cfg(feature = "all-formats")]
mod tdb_attributes;
#[cfg(feature = "all-formats")]
mod text_keeps_type;
mod untyped_container_dispatch;
#[cfg(feature = "visible-text")]
mod visible_text;
#[cfg(feature = "visible-text-office")]
mod visible_text_office;
#[cfg(feature = "all-formats")]
mod walk_edges;
#[cfg(feature = "yara")]
mod yara_batched_patterns;
#[cfg(feature = "yara")]
mod yara_dotnet;
#[cfg(feature = "yara")]
mod yara_late_atoms;
#[cfg(feature = "yara")]
mod yara_literal_skip;
#[cfg(feature = "all-formats")]
mod zip_dual_index;
#[cfg(feature = "all-formats")]
mod zip_ppmd;
