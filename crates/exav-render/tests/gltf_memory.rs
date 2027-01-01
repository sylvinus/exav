//! What the glTF reader holds and does for a document whose primitives each
//! name accessors of their own, which cost the file a few bytes and a reader
//! that decodes them megabytes. The counting allocator is `memory_common`'s.
#![cfg(feature = "gltf")]

mod memory_common;

use exav_render::gltf::read;
use memory_common::peak_of;

/// Elements of each accessor, the most one without bytes of its own may have.
const COUNT: usize = 1 << 22;

#[test]
fn accessors_decoded_for_each_primitive_are_bounded() {
    const N: usize = 40;
    let accessors: Vec<String> = (0..N)
        .map(|_| format!("{{\"componentType\":5126,\"count\":{COUNT},\"type\":\"VEC3\"}}"))
        .collect();
    let primitives: Vec<String> = (0..N)
        .map(|i| format!("{{\"attributes\":{{\"POSITION\":{i}}},\"indices\":{N}}}"))
        .collect();
    // No triangle is drawn: the indices are none.
    let doc = format!(
        "{{\"asset\":{{\"version\":\"2.0\"}},\
         \"buffers\":[{{\"byteLength\":4,\"uri\":\"data:;base64,AAAAAA==\"}}],\
         \"bufferViews\":[{{\"buffer\":0,\"byteLength\":4}}],\
         \"accessors\":[{},{{\"bufferView\":0,\"componentType\":5121,\"count\":0,\"type\":\"SCALAR\"}}],\
         \"meshes\":[{{\"primitives\":[{}]}}],\"nodes\":[{{\"mesh\":0}}],\
         \"scenes\":[{{\"nodes\":[0]}}]}}",
        accessors.join(","),
        primitives.join(",")
    );
    let one = COUNT * 3 * size_of::<f32>();
    let (peak, scene) = peak_of(|| read(doc.as_bytes(), 1));
    // The one being decoded and the ones kept.
    assert!(peak < 3 * one, "{peak} bytes held, {one} an accessor");
    assert_eq!(scene.unwrap().warnings.truncated, 1);
}
