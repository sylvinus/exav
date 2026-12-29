//! What the fuzz targets share. Tests: `cargo test --manifest-path
//! fuzz/Cargo.toml -p exav-fuzz-support`.

pub mod alloc;
pub mod extreme;
pub mod frame;
pub mod panics;
pub mod pdf;
