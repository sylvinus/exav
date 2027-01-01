//! CAD drawings and 3D models into geometry a GPU draws, in safe Rust.
//!
//! - [`dwg`]: DWG and DXF drawings into GPU-ready buffers, from the drawing
//!   model. Feature `dwg`.
//! - [`cad`]: DXF drawings into a drawing model, read from the pairs
//!   `exav_unpack::dxf` gives, and DWG (AutoCAD 2.1 to the 2018 format,
//!   the latest) from what `exav_unpack::dwg` reads. Feature `dwg`.
//! - [`ifc`], [`step`], [`stl`], [`obj`], [`ply`], [`gltf`] and [`threemf`]:
//!   IFC models (IFC2X3, IFC4, IFC4X3), STEP parts and assemblies (AP203,
//!   AP214, AP242), STL, Wavefront OBJ, Stanford PLY, glTF 2.0 (GLB too) and
//!   3MF meshes into the triangle batches of a [`mesh::Scene`]. Features
//!   `ifc`, `step`, `stl`, `obj`, `ply`, `gltf`, `threemf`.
//!
//! A damaged or hostile file is an error or a partial result that says what was
//! left out.

#![forbid(unsafe_code)]

pub mod formats;

#[cfg(feature = "cad-draw")]
pub use exav_render_shared::draw;

#[cfg(feature = "dwg")]
pub use formats::cad;
#[cfg(feature = "dwg")]
pub use formats::dwg;
#[cfg(feature = "gltf")]
pub use formats::gltf;
#[cfg(feature = "ifc")]
pub use formats::ifc;
#[cfg(any(
    feature = "ifc",
    feature = "step",
    feature = "stl",
    feature = "obj",
    feature = "ply",
    feature = "gltf",
    feature = "threemf"
))]
pub use formats::mesh;
#[cfg(feature = "obj")]
pub use formats::obj;
#[cfg(feature = "ply")]
pub use formats::ply;
#[cfg(feature = "step")]
pub use formats::step;
#[cfg(feature = "stl")]
pub use formats::stl;
#[cfg(feature = "threemf")]
pub use formats::threemf;

/// The example of the README, compiled with the doc tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
