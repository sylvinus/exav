//! One module per family of formats.

#[cfg(any(feature = "ifc", feature = "step"))]
pub(crate) mod brep;
#[cfg(feature = "dwg")]
pub mod cad;
#[cfg(feature = "dwg")]
pub mod dwg;
#[cfg(feature = "gltf")]
pub mod gltf;
#[cfg(feature = "ifc")]
pub mod ifc;
#[cfg(any(
    feature = "ifc",
    feature = "step",
    feature = "stl",
    feature = "obj",
    feature = "ply",
    feature = "gltf",
    feature = "threemf"
))]
pub mod mesh;
#[cfg(feature = "obj")]
pub mod obj;
/// The reader of ISO 10303-21 files, which IFC and STEP models are written as.
#[cfg(any(feature = "ifc", feature = "step"))]
pub mod part21;
#[cfg(feature = "ply")]
pub mod ply;
#[cfg(any(
    feature = "obj",
    feature = "ply",
    feature = "gltf",
    feature = "threemf"
))]
mod soup;
#[cfg(feature = "step")]
pub mod step;
#[cfg(feature = "stl")]
pub mod stl;
#[cfg(feature = "threemf")]
pub mod threemf;

#[cfg(feature = "gltf")]
pub(crate) use exav_render_shared::formats::json;
#[cfg(any(feature = "gltf", feature = "obj", feature = "threemf"))]
pub(crate) use exav_render_shared::formats::pixels;
