//! The glTF reader on documents and GLB files written here from known
//! geometry: transforms against hand-worked bounds and volumes, colours,
//! normals, accessor layouts; and on hostile files.

mod mesh_common;

use std::fmt::Write as _;
use std::time::Duration;

use exav_render::gltf::{
    Error, MAX_DEPTH, external_buffers, external_images, read, read_with, read_with_limits,
};
use exav_render::mesh::{AlphaMode, Map, Scene, TextureLimits, Wrap};
use mesh_common::*;

const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for k in 0..=chunk.len() {
            out.push(TABLE[(n >> (18 - 6 * k) & 63) as usize] as char);
        }
        for _ in chunk.len()..3 {
            out.push('=');
        }
    }
    out
}

fn floats(values: &[f64]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|&v| (v as f32).to_le_bytes())
        .collect()
}

fn pad(mut v: Vec<u8>) -> Vec<u8> {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
    v
}

/// The cube's 36 indices, from its quads.
fn cube_indices() -> Vec<u32> {
    CUBE_QUADS
        .iter()
        .flat_map(|q| [q[0], q[1], q[2], q[0], q[2], q[3]])
        .map(|i| i as u32)
        .collect()
}

fn encode(indices: &[u32], ty: &str) -> Vec<u8> {
    indices
        .iter()
        .flat_map(|&i| match ty {
            "u8" => vec![i as u8],
            "u16" => (i as u16).to_le_bytes().to_vec(),
            _ => i.to_le_bytes().to_vec(),
        })
        .collect()
}

fn component(ty: &str) -> u32 {
    match ty {
        "u8" => 5121,
        "u16" => 5123,
        _ => 5125,
    }
}

/// The cube's data: positions, then indices of type `ty`.
fn cube_data(ty: &str) -> Vec<u8> {
    let mut data = floats(&CUBE.iter().flatten().copied().collect::<Vec<_>>());
    data.extend(pad(encode(&cube_indices(), ty)));
    data
}

/// A document with the cube as mesh 0 (accessor 0 positions, 1 indices) and
/// whatever `rest` adds at the top level (nodes, scenes, materials...).
fn cube_doc(ty: &str, rest: &str) -> String {
    let data = cube_data(ty);
    document(
        &format!(
            "\"uri\":\"data:application/octet-stream;base64,{}\"",
            base64(&data)
        ),
        data.len(),
        &format!(
            "\"bufferViews\":[{{\"buffer\":0,\"byteOffset\":0,\"byteLength\":96}},{{\"buffer\":0,\"byteOffset\":96,\"byteLength\":{}}}],\
             \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":8,\"type\":\"VEC3\"}},{{\"bufferView\":1,\"componentType\":{},\"count\":36,\"type\":\"SCALAR\"}}],\
             \"meshes\":[{{\"name\":\"cube\",\"primitives\":[{{\"attributes\":{{\"POSITION\":0}},\"indices\":1}}]}}]",
            data.len() - 96,
            component(ty)
        ),
        rest,
    )
}

fn document(buffer_uri: &str, length: usize, parts: &str, rest: &str) -> String {
    let comma = if rest.is_empty() { "" } else { "," };
    let uri = if buffer_uri.is_empty() {
        String::new()
    } else {
        format!("{buffer_uri},")
    };
    format!(
        "{{\"asset\":{{\"version\":\"2.0\"}},\"buffers\":[{{{uri}\"byteLength\":{length}}}],{parts}{comma}{rest}}}"
    )
}

fn glb(json: &str, bin: &[u8]) -> Vec<u8> {
    let mut json = json.as_bytes().to_vec();
    while !json.len().is_multiple_of(4) {
        json.push(b' ');
    }
    let bin = pad(bin.to_vec());
    let total = 12 + 8 + json.len() + if bin.is_empty() { 0 } else { 8 + bin.len() };
    let mut out = b"glTF".to_vec();
    out.extend(2u32.to_le_bytes());
    out.extend((total as u32).to_le_bytes());
    out.extend((json.len() as u32).to_le_bytes());
    out.extend(0x4E4F534Au32.to_le_bytes());
    out.extend(json);
    if !bin.is_empty() {
        out.extend((bin.len() as u32).to_le_bytes());
        out.extend(0x004E4942u32.to_le_bytes());
        out.extend(bin);
    }
    out
}

fn node(extra: &str) -> String {
    format!(
        "{{\"mesh\":0{}{extra}}}",
        if extra.is_empty() { "" } else { "," }
    )
}

fn parse(text: &str) -> Scene {
    read(text.as_bytes(), usize::MAX).unwrap()
}

fn with_nodes(nodes: &[String]) -> String {
    let list: Vec<String> = (0..nodes.len()).map(|i| i.to_string()).collect();
    format!(
        "\"nodes\":[{}],\"scenes\":[{{\"nodes\":[{}]}}]",
        nodes.join(","),
        list.join(",")
    )
}

fn bounds_of(s: &Scene) -> [[f64; 3]; 2] {
    extent(s)
}

#[test]
fn a_cube_is_twelve_triangles_enclosing_one_with_indices_of_every_size() {
    for ty in ["u8", "u16", "u32"] {
        let s = parse(&cube_doc(ty, &with_nodes(&[node("")])));
        assert_eq!(s.triangles(), 12, "{ty}");
        assert_near(volume(&s), 1.0, ty);
        assert_near(area(&s), 6.0, ty);
        assert_eq!(bounds_of(&s), [[0.; 3], [1.; 3]]);
        assert_eq!(s.warnings, Default::default());
        assert_sound(&s);
        assert!(s.batches[0].colors.is_none());
    }
}

#[test]
fn a_cube_is_measured() {
    let m = parse(&cube_doc("u16", &with_nodes(&[node("")])))
        .stats()
        .expect("figures");
    assert_eq!((m.triangles, m.vertices, m.shells), (12, 8, 1));
    assert!(m.closed() && !m.partial);
    assert_near(m.volume.unwrap(), 1.0, "volume");
    assert_near(m.area, 6.0, "area");
}

/// The cracked cube (see `cracked_faces`) as a document.
fn cracked_doc(sliver: bool) -> String {
    let mut data = floats(&CRACKED.iter().flatten().copied().collect::<Vec<_>>());
    let at = data.len();
    let indices: Vec<u32> = cracked_faces(sliver)
        .iter()
        .flatten()
        .map(|&i| i as u32)
        .collect();
    data.extend(pad(encode(&indices, "u8")));
    document(
        &format!(
            "\"uri\":\"data:application/octet-stream;base64,{}\"",
            base64(&data)
        ),
        data.len(),
        &format!(
            "\"bufferViews\":[{{\"buffer\":0,\"byteOffset\":0,\"byteLength\":{at}}},{{\"buffer\":0,\"byteOffset\":{at},\"byteLength\":{}}}],\
             \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":9,\"type\":\"VEC3\"}},{{\"bufferView\":1,\"componentType\":5121,\"count\":{},\"type\":\"SCALAR\"}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0}},\"indices\":1}}]}}]",
            data.len() - at,
            indices.len()
        ),
        &with_nodes(&[node("")]),
    )
}

#[test]
fn a_triangle_of_no_area_is_not_drawn_but_closes_the_crack_it_lies_on() {
    assert_the_sliver_closes_the_crack(&parse(&cracked_doc(false)), &parse(&cracked_doc(true)));
}

#[test]
fn a_glb_holds_the_same_cube() {
    for ty in ["u8", "u16", "u32"] {
        let data = cube_data(ty);
        let json = document(
            "",
            data.len(),
            &format!(
                "\"bufferViews\":[{{\"buffer\":0,\"byteLength\":96}},{{\"buffer\":0,\"byteOffset\":96,\"byteLength\":{}}}],\
                 \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":8,\"type\":\"VEC3\"}},{{\"bufferView\":1,\"componentType\":{},\"count\":36,\"type\":\"SCALAR\"}}],\
                 \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0}},\"indices\":1}}]}}]",
                data.len() - 96,
                component(ty)
            ),
            &with_nodes(&[node("")]),
        );
        let file = glb(&json, &data);
        let s = read(&file, usize::MAX).unwrap();
        assert_eq!(s.triangles(), 12, "{ty}");
        assert_near(volume(&s), 1.0, ty);
        assert_eq!(bounds_of(&s), [[0.; 3], [1.; 3]]);
    }
}

/// A GLB of the cube whose JSON chunk is 2 bytes over a multiple of 4: its
/// length counts the padding (`counted`) or not, and the padding is in the
/// file (`present`) or not. Only the first is valid; the others are what some
/// writers made.
fn glb_of_cube_with_json_padding(counted: bool, present: bool) -> Vec<u8> {
    let data = cube_data("u16");
    let mut json = document(
        "",
        data.len(),
        &format!(
            "\"bufferViews\":[{{\"buffer\":0,\"byteLength\":96}},{{\"buffer\":0,\"byteOffset\":96,\"byteLength\":{}}}],\
             \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":8,\"type\":\"VEC3\"}},{{\"bufferView\":1,\"componentType\":{},\"count\":36,\"type\":\"SCALAR\"}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0}},\"indices\":1}}]}}]",
            data.len() - 96,
            component("u16")
        ),
        &with_nodes(&[node("")]),
    )
    .into_bytes();
    while json.len() % 4 != 2 {
        json.push(b' ');
    }
    let bin = pad(data);
    let padding = if present { 2 } else { 0 };
    let mut out = b"glTF".to_vec();
    out.extend(2u32.to_le_bytes());
    out.extend(((12 + 8 + json.len() + padding + 8 + bin.len()) as u32).to_le_bytes());
    out.extend(((json.len() + if counted { 2 } else { 0 }) as u32).to_le_bytes());
    out.extend(0x4E4F534Au32.to_le_bytes());
    out.extend(json);
    out.extend(vec![b' '; padding]);
    out.extend((bin.len() as u32).to_le_bytes());
    out.extend(0x004E4942u32.to_le_bytes());
    out.extend(bin);
    out
}

#[test]
fn a_glb_whose_json_chunk_is_not_padded_as_it_says_is_read() {
    for (counted, present) in [(true, true), (false, true), (false, false)] {
        let file = glb_of_cube_with_json_padding(counted, present);
        let s = read(&file, usize::MAX).unwrap_or_else(|e| panic!("{counted} {present}: {e:?}"));
        assert_eq!(s.triangles(), 12, "{counted} {present}");
    }
}

#[test]
fn a_mesh_without_indices_is_read_three_vertices_to_a_triangle() {
    let data = floats(&[0., 0., 0., 1., 0., 0., 0., 1., 0., 5., 5., 5.]);
    let json = document(
        &format!("\"uri\":\"data:;base64,{}\"", base64(&data)),
        data.len(),
        "\"bufferViews\":[{\"buffer\":0,\"byteLength\":48}],\
         \"accessors\":[{\"bufferView\":0,\"componentType\":5126,\"count\":4,\"type\":\"VEC3\"}],\
         \"meshes\":[{\"primitives\":[{\"attributes\":{\"POSITION\":0}}]}]",
        "\"nodes\":[{\"mesh\":0}]",
    );
    // No scenes: every node that is nobody's child is drawn.
    let s = parse(&json);
    assert_eq!(s.triangles(), 1);
    assert_eq!(triangles(&s)[0], [[0., 0., 0.], [1., 0., 0.], [0., 1., 0.]]);
}

/// The cube's corners as three shorts each, padded to 8 bytes a vertex,
/// scaled by `scale`; then its indices as u16.
fn quantized_cube(scale: f64) -> Vec<u8> {
    let mut data = Vec::new();
    for p in CUBE {
        for v in p {
            data.extend(((v * scale).round() as i16).to_le_bytes());
        }
        data.extend([0, 0]);
    }
    data.extend(pad(encode(&cube_indices(), "u16")));
    data
}

fn quantized_doc(data: &[u8], accessor_extra: &str, rest: &str) -> String {
    document(
        &format!(
            "\"uri\":\"data:application/octet-stream;base64,{}\"",
            base64(data)
        ),
        data.len(),
        &format!(
            "\"bufferViews\":[{{\"buffer\":0,\"byteOffset\":0,\"byteLength\":64,\"byteStride\":8}},{{\"buffer\":0,\"byteOffset\":64,\"byteLength\":{}}}],\
             \"accessors\":[{{\"bufferView\":0,\"componentType\":5122,\"count\":8,\"type\":\"VEC3\"{accessor_extra}}},{{\"bufferView\":1,\"componentType\":5123,\"count\":36,\"type\":\"SCALAR\"}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0}},\"indices\":1}}]}}],\
             \"extensionsUsed\":[\"KHR_mesh_quantization\"],\"extensionsRequired\":[\"KHR_mesh_quantization\"]",
            data.len() - 64
        ),
        rest,
    )
}

#[test]
fn a_cube_of_shorts_is_the_cube_the_node_scale_restores() {
    // Normalized: -1..1 of the type's range, so 32767 is 1, and the node
    // scales the unit cube up to 4 across.
    let s = parse(&quantized_doc(
        &quantized_cube(32767.0),
        ",\"normalized\":true",
        &with_nodes(&[node("\"scale\":[4,4,4]")]),
    ));
    assert_eq!(s.triangles(), 12);
    let b = bounds_of(&s);
    for k in 0..3 {
        assert!(
            (b[0][k]).abs() < 1e-4 && (b[1][k] - 4.0).abs() < 1e-3,
            "{b:?}"
        );
    }
    // Not normalized: the shorts are the coordinates, scaled by the node.
    let s = parse(&quantized_doc(
        &quantized_cube(1000.0),
        "",
        &with_nodes(&[node("\"scale\":[0.001,0.001,0.001]")]),
    ));
    assert_eq!(s.triangles(), 12);
    assert_near(volume(&s), 1.0, "volume");
    assert_sound(&s);
}

#[test]
fn a_translation_and_a_scale_move_and_grow_the_cube() {
    let s = parse(&cube_doc(
        "u16",
        &with_nodes(&[node("\"translation\":[10,-2,3],\"scale\":[2,3,4]")]),
    ));
    assert_eq!(bounds_of(&s), [[10., -2., 3.], [12., 1., 7.]]);
    assert_near(volume(&s), 24.0, "volume");
    assert_sound(&s);
}

#[test]
fn a_rotation_turns_the_cube_and_a_matrix_says_the_same() {
    let h = std::f64::consts::FRAC_1_SQRT_2;
    // 90 degrees about z, scaled by 2, then moved: x becomes -y.
    let trs = format!("\"translation\":[10,0,0],\"rotation\":[0,0,{h},{h}],\"scale\":[2,2,2]");
    let a = parse(&cube_doc("u8", &with_nodes(&[node(&trs)])));
    let [lo, hi] = bounds_of(&a);
    for (got, want) in lo.iter().chain(&hi).zip([8., 0., 0., 10., 2., 2.]) {
        assert_near(*got, want, "bounds");
    }
    assert_near(volume(&a), 8.0, "volume");
    // Column-major: the x axis goes to (0,2,0), the y axis to (-2,0,0).
    let m = "\"matrix\":[0,2,0,0,-2,0,0,0,0,0,2,0,10,0,0,1]";
    let b = parse(&cube_doc("u8", &with_nodes(&[node(m)])));
    let (ta, tb) = (triangles(&a), triangles(&b));
    assert_eq!(ta.len(), tb.len());
    for (x, y) in ta.iter().zip(&tb) {
        for (p, q) in x.iter().zip(y) {
            for k in 0..3 {
                assert_near(p[k], q[k], "matrix against TRS");
            }
        }
    }
}

#[test]
fn a_rotation_of_all_zeros_is_no_rotation() {
    let s = parse(&cube_doc(
        "u16",
        &with_nodes(&[node("\"rotation\":[0,0,0,0],\"translation\":[10,0,0]")]),
    ));
    assert_eq!(bounds_of(&s), [[10., 0., 0.], [11., 1., 1.]]);
    assert_sound(&s);
}

#[test]
fn child_nodes_compose_with_their_parents() {
    let doc = cube_doc(
        "u16",
        "\"nodes\":[{\"translation\":[0,5,0],\"children\":[1]},{\"scale\":[3,3,3],\"translation\":[1,0,0],\"mesh\":0}],\"scenes\":[{\"nodes\":[0]}]",
    );
    let s = parse(&doc);
    // The child's scale and offset first, the parent's offset after.
    assert_eq!(bounds_of(&s), [[1., 5., 0.], [4., 8., 3.]]);
    assert_near(volume(&s), 27.0, "volume");
}

#[test]
fn a_mirror_keeps_the_cube_outward() {
    let s = parse(&cube_doc("u16", &with_nodes(&[node("\"scale\":[-1,1,1]")])));
    assert_eq!(bounds_of(&s), [[-1., 0., 0.], [0., 1., 1.]]);
    // A mirror turns triangles inside out unless they are turned back.
    assert_near(volume(&s), 1.0, "volume");
    let b = &s.batches[0];
    for (p, n) in b.positions.chunks(3).zip(b.normals.chunks(3)) {
        let out = (f64::from(p[0]) + 0.5) * f64::from(n[0])
            + (f64::from(p[1]) - 0.5) * f64::from(n[1])
            + (f64::from(p[2]) - 0.5) * f64::from(n[2]);
        assert!(out > 0.0);
    }
    // Scaled to nothing: nothing to draw, and nothing wrong.
    let s = parse(&cube_doc("u16", &with_nodes(&[node("\"scale\":[0,1,1]")])));
    assert_eq!(s.triangles(), 0);
}

#[test]
fn each_node_with_a_mesh_is_an_element_and_a_mesh_can_be_used_twice() {
    let nodes = [
        node("\"name\":\"left\""),
        node("\"name\":\"right\",\"translation\":[5,0,0]"),
        node("\"translation\":[0,5,0]"),
    ];
    let s = parse(&cube_doc("u16", &with_nodes(&nodes)));
    assert_eq!(s.triangles(), 36);
    let names: Vec<_> = s.elements.iter().map(|e| e.name.as_str()).collect();
    // The third has no name of its own: the mesh's.
    assert_eq!(names, ["left", "right", "cube"]);
    let b = &s.batches[0];
    for (e, (x, y)) in s.elements.iter().zip([(0.0, 0.0), (5.0, 0.0), (0.0, 5.0)]) {
        assert_eq!(e.ranges.len(), 1);
        assert_eq!(e.ranges[0].count, 36);
        let first = e.ranges[0].first as usize;
        for &i in &b.indices[first..first + 36] {
            let p = &b.positions[i as usize * 3..];
            assert!((x..=x + 1.0).contains(&f64::from(p[0])));
            assert!((y..=y + 1.0).contains(&f64::from(p[1])));
        }
    }
}

#[test]
fn a_material_colours_the_mesh_in_srgb() {
    let with = |material: &str| {
        let d = cube_doc(
            "u16",
            &format!("{},\"materials\":[{material}]", with_nodes(&[node("")])),
        );
        parse(&d.replace("\"indices\":1}", "\"indices\":1,\"material\":0}"))
    };
    let red = with("{\"pbrMetallicRoughness\":{\"baseColorFactor\":[1,0,0,1]}}");
    let c = red.batches[0].colors.as_ref().unwrap();
    assert_eq!(c.len(), 36 * 3);
    assert!(c.chunks(3).all(|v| v == [255, 0, 0]));
    // Linear one half is 188 of 255 in sRGB.
    let grey = with("{\"pbrMetallicRoughness\":{\"baseColorFactor\":[0.5,0.5,0.5,0.1]}}");
    assert!(
        grey.batches[0]
            .colors
            .as_ref()
            .unwrap()
            .chunks(3)
            .all(|v| v == [188, 188, 188])
    );
    // No colour factor, or white: the renderer's colour.
    assert!(with("{}").batches[0].colors.is_none());
    assert!(
        with("{\"pbrMetallicRoughness\":{\"baseColorFactor\":[1,1,1,1]}}").batches[0]
            .colors
            .is_none()
    );
}

#[test]
fn vertex_colours_multiply_the_material() {
    // Triangle, COLOR_0 as float VEC3, VEC4 normalized bytes, material 0.5.
    let positions = floats(&[0., 0., 0., 1., 0., 0., 0., 1., 0.]);
    let float_colors = floats(&[1., 0.5, 0., 1., 0.5, 0., 1., 0.5, 0.]);
    let byte_colors: Vec<u8> = vec![255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255];
    let mut data = positions;
    data.extend(&float_colors);
    data.extend(&byte_colors);
    let doc = |color: usize| {
        format!(
            "{{\"asset\":{{\"version\":\"2.0\"}},\"buffers\":[{{\"uri\":\"data:;base64,{}\",\"byteLength\":{}}}],\
             \"bufferViews\":[{{\"buffer\":0,\"byteLength\":36}},{{\"buffer\":0,\"byteOffset\":36,\"byteLength\":36}},{{\"buffer\":0,\"byteOffset\":72,\"byteLength\":12}}],\
             \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"}},\
             {{\"bufferView\":1,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"}},\
             {{\"bufferView\":2,\"componentType\":5121,\"normalized\":true,\"count\":3,\"type\":\"VEC4\"}}],\
             \"materials\":[{{\"pbrMetallicRoughness\":{{\"baseColorFactor\":[0.5,1,1,1]}}}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0,\"COLOR_0\":{color}}},\"material\":0}}]}}],\
             \"nodes\":[{{\"mesh\":0}}]}}",
            base64(&data),
            data.len()
        )
    };
    // (0.5, 0.5, 0) linear: 188, 188, 0.
    let s = parse(&doc(1));
    let c = s.batches[0].colors.as_ref().unwrap();
    assert!(c.chunks(3).all(|v| v == [188, 188, 0]), "{c:?}");
    // Bytes 255, 0, 0 times (0.5, 1, 1): 188, 0, 0.
    let s = parse(&doc(2));
    let c = s.batches[0].colors.as_ref().unwrap();
    assert!(c.chunks(3).all(|v| v == [188, 0, 0]), "{c:?}");
}

/// The cube with a material, `material` being the material's JSON.
fn cube_with_material(material: &str) -> Scene {
    let d = cube_doc(
        "u16",
        &format!("{},\"materials\":[{material}]", with_nodes(&[node("")])),
    );
    parse(&d.replace("\"indices\":1}", "\"indices\":1,\"material\":0}"))
}

#[test]
fn a_specular_glossiness_material_is_converted_to_metal_and_rough() {
    let colour = |s: &Scene| s.batches[0].colors.as_ref().unwrap()[..3].to_vec();
    let converted = |extension: &str| {
        cube_with_material(&format!(
            "{{\"pbrMetallicRoughness\":{{\"baseColorFactor\":[0,1,0,1],\"metallicFactor\":0.5}},\
             \"extensions\":{{\"KHR_materials_pbrSpecularGlossiness\":{extension}}}}}"
        ))
    };
    let factors = |s: &Scene| {
        let m = &s.materials[0];
        assert!(m.pbr && m.spec_gloss.is_none());
        (m.metallic, m.roughness)
    };
    // No specular: a non-metal, whose base colour is the diffuse one over
    // 0.96. 0.5 linear is 188 of 255, 0.5 / 0.96 is 191.
    let s = converted("{\"diffuseFactor\":[0.5,0.5,0.5,1],\"specularFactor\":[0,0,0]}");
    assert_eq!(colour(&s), [191; 3]);
    assert_eq!(factors(&s), (0.0, 0.0));
    // Black diffuse with a gold specular colour: a metal of that colour.
    let s = converted(
        "{\"diffuseFactor\":[0,0,0,1],\"specularFactor\":[1,0.766,0.336],\"glossinessFactor\":0.75}",
    );
    assert_eq!(colour(&s), [255, 227, 157]);
    let (metallic, roughness) = factors(&s);
    assert!(
        (metallic - 1.0).abs() < 1e-3 && roughness == 0.25,
        "{metallic}"
    );
    // In between: 0.2 diffuse under a 0.5 specular.
    let s = converted("{\"diffuseFactor\":[0.2,0.2,0.2,1],\"specularFactor\":[0.5,0.5,0.5]}");
    assert!((factors(&s).0 - 0.82557).abs() < 1e-4);
    // Base colour 0.5972 linear.
    assert_eq!(colour(&s), [203; 3]);
}

#[test]
fn a_specular_glossiness_material_with_maps_is_the_renderers_to_convert() {
    let doc = |extension: &str| {
        textured_doc(&format!(
            "\"materials\":[{{\"extensions\":{{\"KHR_materials_pbrSpecularGlossiness\":{extension}}}}},{{}}],\
             \"images\":[{{{}}}],\"textures\":[{{\"source\":0}}]",
            image_uri(&png(4, 4))
        ))
    };
    let s = parse(&doc(
        "{\"specularGlossinessTexture\":{\"index\":0,\"texCoord\":1},\"specularFactor\":[0.5,1,1],\
          \"glossinessFactor\":0.5,\"diffuseFactor\":[1,0,0,1]}",
    ));
    let m = &s.materials[s.batches[0].material.unwrap() as usize];
    let spec_gloss = m.spec_gloss.unwrap();
    assert_eq!(spec_gloss.specular, [0.5, 1.0, 1.0]);
    assert_eq!(spec_gloss.glossiness, 0.5);
    assert_eq!(spec_gloss.map.map(|m| m.coord), Some(1));
    // The vertices keep the diffuse colour, which the conversion starts from.
    assert_eq!(s.batches[0].colors.as_ref().unwrap()[..3], [255, 0, 0]);
    assert!(!s.batches[0].uvs[1].is_empty());
    // A diffuse map alone makes the metal differ by texel too.
    let s = parse(&doc("{\"diffuseTexture\":{\"index\":0}}"));
    let m = &s.materials[s.batches[0].material.unwrap() as usize];
    assert!(m.base.is_some() && m.spec_gloss.is_some_and(|s| s.map.is_none()));
}

#[test]
fn metal_and_rough_factors_are_the_materials_with_or_without_a_map() {
    let s = parse(&textured_doc(
        "\"materials\":[{\"pbrMetallicRoughness\":{\"metallicFactor\":0.25,\"roughnessFactor\":0.75}},{}]",
    ));
    let factors: Vec<_> = s
        .materials
        .iter()
        .map(|m| (m.pbr, m.metallic, m.roughness))
        .collect();
    // The specification's defaults are 1 and 1.
    assert_eq!(factors, [(true, 0.25, 0.75), (true, 1.0, 1.0)]);
    // An unlit material has none, and no more has a primitive with no material.
    let s = cube_with_material("{\"extensions\":{\"KHR_materials_unlit\":{}}}");
    assert!(!s.materials[0].pbr);
    let s = parse(&cube_doc("u16", &with_nodes(&[node("")])));
    assert!(!s.materials[0].pbr);
}

#[test]
fn ior_specular_and_clearcoat_are_read() {
    let doc = |extensions: &str| {
        textured_doc(&format!(
            "\"materials\":[{{\"extensions\":{{{extensions}}}}},{{}}],\
             \"images\":[{{{}}}],\"textures\":[{{\"source\":0}}]",
            image_uri(&png(4, 4))
        ))
    };
    let s = parse(&doc("\"KHR_materials_ior\":{\"ior\":2},\
         \"KHR_materials_specular\":{\"specularFactor\":0.5,\"specularColorFactor\":[1,0.5,2],\
           \"specularTexture\":{\"index\":0},\"specularColorTexture\":{\"index\":0,\"texCoord\":1}},\
         \"KHR_materials_clearcoat\":{\"clearcoatFactor\":0.8,\"clearcoatRoughnessFactor\":0.1,\
           \"clearcoatTexture\":{\"index\":0},\"clearcoatRoughnessTexture\":{\"index\":0},\
           \"clearcoatNormalTexture\":{\"index\":0,\"scale\":0.5}}"));
    let m = &s.materials[s.batches[0].material.unwrap() as usize];
    assert_eq!(m.ior, Some(2.0));
    let specular = m.specular.unwrap();
    assert_eq!((specular.factor, specular.color), (0.5, [1.0, 0.5, 2.0]));
    assert!(specular.map.is_some() && specular.color_map.is_some_and(|m| m.coord == 1));
    let coat = m.clearcoat.unwrap();
    assert_eq!(
        (coat.factor, coat.roughness, coat.normal_scale),
        (0.8, 0.1, 0.5)
    );
    assert!(coat.map.is_some() && coat.roughness_map.is_some() && coat.normal.is_some());
    assert_eq!(s.warnings.materials_simplified, 0);
    // The default index of refraction, and a layer of no strength, are nothing.
    let s = parse(&doc("\"KHR_materials_ior\":{\"ior\":1.5},\
         \"KHR_materials_clearcoat\":{\"clearcoatTexture\":{\"index\":0}}"));
    let m = &s.materials[s.batches[0].material.unwrap() as usize];
    assert_eq!((m.ior, m.clearcoat), (None, None));
    // A file may require them.
    let d = cube_doc("u16", &with_nodes(&[node("")]));
    let required = format!(
        "{},\"extensionsRequired\":[\"KHR_materials_clearcoat\",\"KHR_materials_ior\",\"KHR_materials_specular\"]}}",
        &d[..d.len() - 1]
    );
    assert_eq!(parse(&required).triangles(), 12);
}

#[test]
fn effects_that_are_not_drawn_are_counted_once_a_material() {
    for (extension, counted) in [
        (
            "\"KHR_materials_sheen\":{\"sheenColorFactor\":[0,0.5,0]}",
            1,
        ),
        ("\"KHR_materials_sheen\":{\"sheenRoughnessFactor\":1}", 0),
        ("\"KHR_materials_iridescence\":{\"iridescenceFactor\":1}", 1),
        (
            "\"KHR_materials_anisotropy\":{\"anisotropyStrength\":0.5}",
            1,
        ),
        (
            "\"KHR_materials_transmission\":{\"transmissionFactor\":1}",
            1,
        ),
        (
            "\"KHR_materials_transmission\":{\"transmissionFactor\":0}",
            0,
        ),
        (
            "\"KHR_materials_diffuse_transmission\":{\"diffuseTransmissionFactor\":1}",
            1,
        ),
        ("\"KHR_materials_volume\":{\"thicknessFactor\":1}", 0),
    ] {
        // Both primitives use the one material.
        let d = textured_doc(&format!(
            "\"materials\":[{{\"extensions\":{{{extension}}}}}]"
        ))
        .replace("\"material\":1", "\"material\":0");
        assert_eq!(
            parse(&d).warnings.materials_simplified,
            counted,
            "{extension}"
        );
    }
}

#[test]
fn an_emissive_material_is_not_dark() {
    let colour = |s: &Scene| s.batches[0].colors.as_ref().unwrap()[..3].to_vec();
    let black = "\"pbrMetallicRoughness\":{\"baseColorFactor\":[0,0,0,1]}";
    let lit = cube_with_material(&format!("{{{black},\"emissiveFactor\":[1,0,0]}}"));
    assert_eq!(colour(&lit), [255, 0, 0]);
    // Its strength scales it: one half is 188 of 255.
    let half = cube_with_material(&format!(
        "{{{black},\"emissiveFactor\":[1,0,0],\"extensions\":{{\"KHR_materials_emissive_strength\":{{\"emissiveStrength\":0.5}}}}}}"
    ));
    assert_eq!(colour(&half), [188, 0, 0]);
    // With a texture the factor only scales the texture, which is not read.
    let textured = cube_with_material(&format!(
        "{{{black},\"emissiveFactor\":[1,1,1],\"emissiveTexture\":{{\"index\":0}}}}"
    ));
    assert_eq!(colour(&textured), [0, 0, 0]);
    // No emission: no colour for a material that has none.
    assert!(
        cube_with_material("{\"emissiveFactor\":[0,0,0]}").batches[0]
            .colors
            .is_none()
    );
}

#[test]
fn a_node_that_is_not_visible_hides_what_is_below_it() {
    let hidden = "\"extensions\":{\"KHR_node_visibility\":{\"visible\":false}}";
    let shown = "\"extensions\":{\"KHR_node_visibility\":{\"visible\":true}}";
    let doc = |nodes: &[String], roots: &str| {
        cube_doc(
            "u16",
            &format!(
                "\"nodes\":[{}],\"scenes\":[{{\"nodes\":[{roots}]}}]",
                nodes.join(",")
            ),
        )
    };
    // Node 0 is hidden with a child that says it is visible; node 2 is a
    // sibling, and node 3 says it is visible.
    let nodes = [
        node(&format!("{hidden},\"children\":[1]")),
        node(shown),
        node("\"translation\":[5,0,0]"),
        node(&format!("{shown},\"translation\":[9,0,0]")),
    ];
    let s = parse(&doc(&nodes, "0,2,3"));
    assert_eq!(s.triangles(), 24);
    let [lo, hi] = bounds_of(&s);
    assert_eq!([lo[0], hi[0]], [5.0, 10.0]);
    // Without the extension all are drawn.
    let plain = [
        node("\"children\":[1]"),
        node(""),
        node("\"translation\":[5,0,0]"),
        node("\"translation\":[9,0,0]"),
    ];
    assert_eq!(parse(&doc(&plain, "0,2,3")).triangles(), 48);
}

/// A translation as a column-major matrix.
fn translation(x: f64, y: f64, z: f64) -> [f64; 16] {
    let mut m = [0.0; 16];
    for i in 0..4 {
        m[i * 5] = 1.0;
    }
    m[12..15].copy_from_slice(&[x, y, z]);
    m
}

/// The cube skinned to joints, each vertex influenced by `influences`
/// (joint, weight) as the first of four, and the `inverse` matrices of the
/// skin's joints, if any. `nodes` and `roots` are the nodes' JSON and the
/// scene's root nodes; the skin's joints are `joints`.
fn skinned_cube(
    nodes: &[&str],
    roots: &str,
    joints: &str,
    inverse: Option<&[[f64; 16]]>,
    influences: &[(u8, f32)],
) -> Scene {
    parse(&skinned_cube_doc(nodes, roots, joints, inverse, influences))
}

/// The document of [`skinned_cube`].
fn skinned_cube_doc(
    nodes: &[&str],
    roots: &str,
    joints: &str,
    inverse: Option<&[[f64; 16]]>,
    influences: &[(u8, f32)],
) -> String {
    let mut data = cube_data("u16");
    let at = data.len();
    for _ in 0..8 {
        let mut j = [0u8; 4];
        for (k, (joint, _)) in influences.iter().enumerate() {
            j[k] = *joint;
        }
        data.extend(j);
    }
    for _ in 0..8 {
        let mut w = [0f32; 4];
        for (k, (_, weight)) in influences.iter().enumerate() {
            w[k] = *weight;
        }
        data.extend(w.iter().flat_map(|v| v.to_le_bytes()));
    }
    let matrices = inverse.map(|m| m.iter().flatten().copied().collect::<Vec<_>>());
    if let Some(m) = &matrices {
        data.extend(floats(m));
    }
    let skin = match inverse {
        Some(_) => format!("{{\"joints\":[{joints}],\"inverseBindMatrices\":4}}"),
        None => format!("{{\"joints\":[{joints}]}}"),
    };
    document(
        &format!(
            "\"uri\":\"data:application/octet-stream;base64,{}\"",
            base64(&data)
        ),
        data.len(),
        &format!(
            "\"bufferViews\":[{{\"buffer\":0,\"byteLength\":96}},{{\"buffer\":0,\"byteOffset\":96,\"byteLength\":72}},\
             {{\"buffer\":0,\"byteOffset\":{at},\"byteLength\":32}},{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":128}},\
             {{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}}],\
             \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":8,\"type\":\"VEC3\"}},\
             {{\"bufferView\":1,\"componentType\":5123,\"count\":36,\"type\":\"SCALAR\"}},\
             {{\"bufferView\":2,\"componentType\":5121,\"count\":8,\"type\":\"VEC4\"}},\
             {{\"bufferView\":3,\"componentType\":5126,\"count\":8,\"type\":\"VEC4\"}},\
             {{\"bufferView\":4,\"componentType\":5126,\"count\":{},\"type\":\"MAT4\"}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0,\"JOINTS_0\":2,\"WEIGHTS_0\":3}},\"indices\":1}}]}}]",
            at + 32,
            at + 160,
            matrices.as_ref().map_or(0, |m| m.len() * 4),
            inverse.map_or(0, <[_]>::len),
        ),
        &format!(
            "\"nodes\":[{}],\"scenes\":[{{\"nodes\":[{roots}]}}],\"skins\":[{}]",
            nodes.join(","),
            skin
        ),
    )
}

#[test]
fn a_skinned_mesh_is_placed_by_its_joints_and_not_by_its_node() {
    // The mesh node is 10 along x, the joint is where it was bound: the
    // cube stays at its own coordinates.
    let at = |joint: &str| {
        let nodes = ["{\"mesh\":0,\"skin\":0,\"translation\":[10,0,0]}", joint];
        let bind = [translation(0.0, -5.0, 0.0)];
        let s = skinned_cube(&nodes, "0,1", "1", Some(&bind), &[(0, 1.0)]);
        assert_eq!(s.triangles(), 12);
        bounds_of(&s)
    };
    assert_eq!(
        at("{\"translation\":[0,5,0]}"),
        [[0., 0., 0.], [1., 1., 1.]]
    );
    // The joint moved up by one: the cube with it.
    assert_eq!(
        at("{\"translation\":[0,6,0]}"),
        [[0., 1., 0.], [1., 2., 1.]]
    );
}

#[test]
fn a_skinned_vertex_follows_the_weighted_joints() {
    let nodes = ["{\"mesh\":0,\"skin\":0}", "{\"translation\":[2,0,0]}", "{}"];
    let at = |influences: &[(u8, f32)]| {
        bounds_of(&skinned_cube(&nodes, "0,1,2", "1,2", None, influences))
    };
    // Half the way between a joint moved 2 along x and one that did not.
    assert_eq!(at(&[(0, 0.5), (1, 0.5)]), [[1., 0., 0.], [2., 1., 1.]]);
    // Weights are taken as shares of their sum.
    assert_eq!(at(&[(0, 0.25), (1, 0.25)]), [[1., 0., 0.], [2., 1., 1.]]);
    // A joint with no weight does not count.
    assert_eq!(at(&[(0, 1.0), (1, 0.0)]), [[2., 0., 0.], [3., 1., 1.]]);
}

#[test]
fn a_joint_is_where_its_parents_put_it_even_outside_the_scene() {
    // The joint is a child of node 2, which the scene does not list.
    let nodes = [
        "{\"mesh\":0,\"skin\":0}",
        "{\"translation\":[1,0,0]}",
        "{\"translation\":[0,0,3],\"children\":[1]}",
    ];
    let s = skinned_cube(&nodes, "0", "1", None, &[(0, 1.0)]);
    assert_eq!(bounds_of(&s), [[1., 0., 3.], [2., 1., 4.]]);
}

#[test]
fn a_skin_whose_joints_are_not_nodes_drops_its_primitive_and_nothing_else() {
    // A joint past the three nodes, the first one past, a huge one, and a good
    // one with a bad one the vertices weigh; a plain node beside the skinned
    // one is still drawn.
    for (joints, weighs) in [("9", 0), ("3", 0), ("4294967295", 0), ("1,9", 1)] {
        let nodes = [
            "{\"mesh\":0,\"skin\":0}",
            "{\"translation\":[2,0,0]}",
            "{\"mesh\":0}",
        ];
        let doc = skinned_cube_doc(&nodes, "0,1,2", joints, None, &[(weighs, 1.0)]);
        let s = read(doc.as_bytes(), usize::MAX).unwrap();
        assert_eq!(s.triangles(), 12, "{joints}");
        assert_eq!(s.warnings.invalid, 1, "{joints}");
    }
}

#[test]
fn normals_follow_the_inverse_transpose_of_the_transform() {
    // A triangle in the plane whose normal is (0,1,1), stretched in y: the
    // normal must stay the new triangle's normal.
    let h = std::f64::consts::FRAC_1_SQRT_2;
    let rows = [
        [0., 0., 0.],
        [1., 0., 0.],
        [0., 1., -1.],
        [0., h, h],
        [0., h, h],
        [0., h, h],
    ];
    let data = floats(&rows.concat());
    let doc = |transform: &str| {
        format!(
            "{{\"asset\":{{\"version\":\"2.0\"}},\"buffers\":[{{\"uri\":\"data:;base64,{}\",\"byteLength\":{}}}],\
             \"bufferViews\":[{{\"buffer\":0,\"byteLength\":36}},{{\"buffer\":0,\"byteOffset\":36,\"byteLength\":36}}],\
             \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"}},{{\"bufferView\":1,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0,\"NORMAL\":1}}}}]}}],\
             \"nodes\":[{{\"mesh\":0{transform}}}]}}",
            base64(&data),
            data.len()
        )
    };
    for transform in [
        "",
        ",\"scale\":[1,2,1]",
        ",\"scale\":[3,0.5,2]",
        ",\"scale\":[-1,2,1]",
    ] {
        let s = parse(&doc(transform));
        assert_eq!(s.triangles(), 1);
        let t = triangles(&s)[0];
        let n = {
            let (a, b) = (
                [t[1][0] - t[0][0], t[1][1] - t[0][1], t[1][2] - t[0][2]],
                [t[2][0] - t[0][0], t[2][1] - t[0][1], t[2][2] - t[0][2]],
            );
            let c = [
                a[1] * b[2] - a[2] * b[1],
                a[2] * b[0] - a[0] * b[2],
                a[0] * b[1] - a[1] * b[0],
            ];
            let l = (c[0] * c[0] + c[1] * c[1] + c[2] * c[2]).sqrt();
            c.map(|v| v / l)
        };
        for v in s.batches[0].normals.chunks(3) {
            // The file's normal and the triangle's agree on a side: the
            // mirror turned the triangle back, so they agree after it too.
            for k in 0..3 {
                assert!(
                    (f64::from(v[k]) - n[k]).abs() < 1e-5,
                    "{transform}: {v:?} against {n:?}"
                );
            }
        }
    }
}

#[test]
fn sparse_accessors_replace_elements_and_zero_the_rest() {
    // Three vertices that are all zero but for a sparse list of three.
    let mut data = vec![0u8, 1, 2, 0];
    data.extend(floats(&[0., 0., 0., 1., 0., 0., 0., 2., 0.]));
    let doc = |count: usize, bad_index: u8| {
        let mut d = data.clone();
        d[2] = bad_index;
        format!(
            "{{\"asset\":{{\"version\":\"2.0\"}},\"buffers\":[{{\"uri\":\"data:;base64,{}\",\"byteLength\":{}}}],\
             \"bufferViews\":[{{\"buffer\":0,\"byteLength\":3}},{{\"buffer\":0,\"byteOffset\":4,\"byteLength\":36}}],\
             \"accessors\":[{{\"componentType\":5126,\"count\":{count},\"type\":\"VEC3\",\
             \"sparse\":{{\"count\":3,\"indices\":{{\"bufferView\":0,\"componentType\":5121}},\"values\":{{\"bufferView\":1}}}}}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0}}}}]}}],\
             \"nodes\":[{{\"mesh\":0}}]}}",
            base64(&d),
            d.len()
        )
    };
    let s = parse(&doc(3, 2));
    assert_eq!(triangles(&s)[0], [[0., 0., 0.], [1., 0., 0.], [0., 2., 0.]]);
    // The same list over a longer accessor: the extra vertices are the
    // origin, and make a triangle with no area.
    let s = parse(&doc(6, 2));
    assert_eq!(s.triangles(), 1);
    // A sparse index past the end is damage.
    assert!(read(doc(3, 3).as_bytes(), 100).is_err());
    assert!(read(doc(3, 255).as_bytes(), 100).is_err());
}

#[test]
fn a_sparse_accessor_of_indices_replaces_them() {
    // 16-bit indices 0, 0, 0; the sparse list says 1 and 2 (8-bit places,
    // 16-bit values, as the values have the accessor's own type).
    let mut data = vec![1u8, 2, 0, 0];
    data.extend([1u16, 2].iter().flat_map(|v| v.to_le_bytes()));
    data.extend([0u16, 0, 0, 0].iter().flat_map(|v| v.to_le_bytes()));
    data.extend(floats(&[0., 0., 0., 1., 0., 0., 0., 2., 0.]));
    let doc = |view: &str| {
        format!(
            "{{\"asset\":{{\"version\":\"2.0\"}},\"buffers\":[{{\"uri\":\"data:;base64,{}\",\"byteLength\":{}}}],\
             \"bufferViews\":[{{\"buffer\":0,\"byteLength\":2}},{{\"buffer\":0,\"byteOffset\":4,\"byteLength\":4}},\
             {{\"buffer\":0,\"byteOffset\":8,\"byteLength\":6}},{{\"buffer\":0,\"byteOffset\":16,\"byteLength\":36}}],\
             \"accessors\":[{{\"componentType\":5126,\"count\":3,\"type\":\"VEC3\",\"bufferView\":3}},\
             {{{view}\"componentType\":5123,\"count\":3,\"type\":\"SCALAR\",\
             \"sparse\":{{\"count\":2,\"indices\":{{\"bufferView\":0,\"componentType\":5121}},\"values\":{{\"bufferView\":1}}}}}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0}},\"indices\":1}}]}}],\
             \"nodes\":[{{\"mesh\":0}}]}}",
            base64(&data),
            data.len()
        )
    };
    // Over a buffer view, and over the zeros of an accessor with none.
    for view in ["\"bufferView\":2,", ""] {
        let s = parse(&doc(view));
        assert_eq!(triangles(&s), [[[0., 0., 0.], [1., 0., 0.], [0., 2., 0.]]]);
        assert_eq!(s.warnings.invalid, 0, "{view}");
    }
}

#[test]
fn interleaved_attributes_are_read_through_the_stride() {
    // Position and normal of each of three vertices, 24 bytes apart.
    let data = floats(&[
        0., 0., 0., 0., 0., 7., //
        1., 0., 0., 0., 0., 7., //
        0., 1., 0., 0., 0., 7.,
    ]);
    let doc = format!(
        "{{\"asset\":{{\"version\":\"2.0\"}},\"buffers\":[{{\"uri\":\"data:;base64,{}\",\"byteLength\":{}}}],\
         \"bufferViews\":[{{\"buffer\":0,\"byteLength\":72,\"byteStride\":24}}],\
         \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"}},{{\"bufferView\":0,\"byteOffset\":12,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"}}],\
         \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0,\"NORMAL\":1}}}}]}}],\
         \"nodes\":[{{\"mesh\":0}}]}}",
        base64(&data),
        data.len()
    );
    let s = parse(&doc);
    assert_eq!(triangles(&s)[0], [[0., 0., 0.], [1., 0., 0.], [0., 1., 0.]]);
    assert_eq!(&s.batches[0].normals[..3], &[0., 0., 1.]);
}

#[test]
fn what_is_not_drawn_is_counted() {
    let d = cube_doc("u16", &with_nodes(&[node("")]));
    let lines = d.replace("\"indices\":1}", "\"indices\":1,\"mode\":1}");
    let s = parse(&lines);
    assert_eq!(s.triangles(), 0);
    assert_eq!(s.warnings.unsupported["lines"], 1);
    let draco = d.replace(
        "\"indices\":1}",
        "\"indices\":1,\"extensions\":{\"KHR_draco_mesh_compression\":{}}}",
    );
    assert_eq!(
        parse(&draco).warnings.unsupported["KHR_draco_mesh_compression"],
        1
    );
    let meshopt = d.replace(
        "\"byteLength\":96}",
        "\"byteLength\":96,\"extensions\":{\"EXT_meshopt_compression\":{}}}",
    );
    let s = parse(&meshopt);
    assert_eq!(s.warnings.unsupported["EXT_meshopt_compression"], 1);
    assert_eq!(s.warnings.invalid, 0);
}

/// A mesh of one primitive over `VEC3` accessors, one for each list of
/// points, followed by the `u8` indices `indices` as the next accessor.
/// `primitive` and `rest` are JSON.
fn points_doc(lists: &[&[[f64; 3]]], indices: &[u8], primitive: &str, rest: &str) -> String {
    let mut data = Vec::new();
    let (mut views, mut accessors) = (Vec::new(), Vec::new());
    for (i, list) in lists.iter().enumerate() {
        let at = data.len();
        data.extend(floats(&list.concat()));
        views.push(format!(
            "{{\"buffer\":0,\"byteOffset\":{at},\"byteLength\":{}}}",
            data.len() - at
        ));
        accessors.push(format!(
            "{{\"bufferView\":{i},\"componentType\":5126,\"count\":{},\"type\":\"VEC3\"}}",
            list.len()
        ));
    }
    views.push(format!(
        "{{\"buffer\":0,\"byteOffset\":{},\"byteLength\":{}}}",
        data.len(),
        indices.len()
    ));
    accessors.push(format!(
        "{{\"bufferView\":{},\"componentType\":5121,\"count\":{},\"type\":\"SCALAR\"}}",
        lists.len(),
        indices.len()
    ));
    data.extend(indices);
    document(
        &format!("\"uri\":\"data:;base64,{}\"", base64(&data)),
        data.len(),
        &format!(
            "\"bufferViews\":[{}],\"accessors\":[{}],\"meshes\":[{{\"primitives\":[{{{primitive}}}]}}]",
            views.join(","),
            accessors.join(",")
        ),
        rest,
    )
}

const CORNERS: [[f64; 3]; 3] = [[0., 0., 0.], [1., 0., 0.], [0., 1., 0.]];

#[test]
fn morph_targets_are_drawn_at_their_default_weights() {
    let up = [[0., 0., 2.]; 3];
    let turn = [[1., 0., -1.]; 3];
    let face = [[0., 0., 1.]; 3];
    let primitive = "\"attributes\":{\"POSITION\":0,\"NORMAL\":1},\"indices\":4,\
                     \"targets\":[{\"POSITION\":2,\"NORMAL\":3}]";
    let doc = |mesh_weights: &str, node: &str| {
        points_doc(&[&CORNERS, &face, &up, &turn], &[0, 1, 2], primitive, node)
            .replace("\"primitives\"", &format!("{mesh_weights}\"primitives\""))
    };
    // The mesh's weight, and the node's over it.
    let s = parse(&doc("\"weights\":[0.5],", "\"nodes\":[{\"mesh\":0}]"));
    assert_eq!(triangles(&s)[0][1], [1., 0., 1.]);
    let s = parse(&doc(
        "\"weights\":[0.5],",
        "\"nodes\":[{\"mesh\":0,\"weights\":[1]},{\"mesh\":0,\"weights\":[0]}],\
         \"scenes\":[{\"nodes\":[0,1]}]",
    ));
    assert_eq!(triangles(&s)[0][1], [1., 0., 2.]);
    // The second instance is not morphed by the first.
    assert_eq!(triangles(&s)[1][1], [1., 0., 0.]);
    assert_eq!(&s.batches[0].normals[..3], &[1., 0., 0.]);
}

#[test]
fn strips_and_fans_are_drawn_with_their_winding() {
    // A square as a strip, with a vertex named twice to stitch it, and as a
    // fan.
    let strip = [[0., 0., 0.], [1., 0., 0.], [0., 1., 0.], [1., 1., 0.]];
    let fan = [[0., 0., 0.], [1., 0., 0.], [1., 1., 0.], [0., 1., 0.]];
    for (mode, points, indices) in [
        (5, &strip, &[0u8, 1, 2, 3, 3][..]),
        (6, &fan, &[0, 1, 2, 3][..]),
    ] {
        let primitive = format!("\"attributes\":{{\"POSITION\":0}},\"indices\":1,\"mode\":{mode}");
        let s = parse(&points_doc(
            &[points],
            indices,
            &primitive,
            "\"nodes\":[{\"mesh\":0}]",
        ));
        assert_eq!(s.triangles(), 2, "mode {mode}");
        assert!(s.warnings.unsupported.is_empty());
        assert_eq!(s.stats().unwrap().no_area, 0);
        for n in s.batches[0].normals.chunks(3) {
            assert_eq!(n, [0., 0., 1.], "mode {mode}");
        }
    }
}

#[test]
fn gpu_instances_are_placed_under_their_node() {
    let moves = [[0., 0., 0.], [0., 0., 3.], [0., 0., 6.]];
    let scales = [[1., 1., 1.], [2., 2., 2.], [1., 1., 1.]];
    let node = "\"nodes\":[{\"mesh\":0,\"translation\":[10,0,0],\"extensions\":{\"EXT_mesh_gpu_instancing\":\
                {\"attributes\":{\"TRANSLATION\":1,\"SCALE\":2}}}}],\
                \"extensionsRequired\":[\"EXT_mesh_gpu_instancing\"]";
    let d = points_doc(
        &[&CORNERS, &moves, &scales],
        &[0, 1, 2],
        "\"attributes\":{\"POSITION\":0},\"indices\":3",
        node,
    );
    let s = parse(&d);
    assert_eq!(s.triangles(), 3);
    assert_eq!(bounds_of(&s), [[10., 0., 0.], [12., 2., 6.]]);
    assert_eq!(s.elements.len(), 1);
    // The budget counts each instance.
    let s = read(d.as_bytes(), 2).unwrap();
    assert_eq!((s.triangles(), s.warnings.truncated), (2, 1));
}

#[test]
fn a_file_that_cannot_be_drawn_names_the_extensions_it_requires() {
    let required = |name: &str| format!(",\"extensionsRequired\":[\"{name}\"]}}");
    let d = cube_doc("u16", &with_nodes(&[node("")]));
    let draco = d.replace(
        "\"indices\":1}",
        "\"indices\":1,\"extensions\":{\"KHR_draco_mesh_compression\":{}}}",
    );
    let draco = format!(
        "{}{}",
        &draco[..draco.len() - 1],
        required("KHR_draco_mesh_compression")
    );
    assert_eq!(
        read(draco.as_bytes(), 100).unwrap_err(),
        Error::Requires("KHR_draco_mesh_compression".to_string())
    );
    // Meshopt leaves a fallback buffer with no data.
    let start = d.find("\"uri\"").unwrap();
    let end = start + d[start..].find(",\"byteLength\"").unwrap() + 1;
    let meshopt = format!("{}{}", &d[..start], &d[end..]);
    let meshopt = format!(
        "{}{}",
        &meshopt[..meshopt.len() - 1],
        required("KHR_meshopt_compression")
    );
    assert_eq!(
        read(meshopt.as_bytes(), 100).unwrap_err().to_string(),
        "unsupported glTF file: it requires extensions that are not read: KHR_meshopt_compression"
    );
    // What can be drawn is drawn.
    let other = format!("{}{}", &d[..d.len() - 1], required("KHR_texture_basisu"));
    assert_eq!(parse(&other).triangles(), 12);
}

#[test]
fn a_ktx2_texture_is_named_apart_from_other_unreadable_ones() {
    // One texture used by two maps is one.
    let s = cube_with_material(
        "{\"pbrMetallicRoughness\":{\"baseColorTexture\":{\"index\":0}},\"emissiveTexture\":{\"index\":0}}],\
         \"textures\":[{\"extensions\":{\"KHR_texture_basisu\":{\"source\":0}}}],\
         \"images\":[{\"uri\":\"a.ktx2\"}",
    );
    assert_eq!(s.warnings.textures_ktx2, 1);
    assert_eq!(s.warnings.textures_unreadable, 0);
    assert!(s.warnings.unsupported.is_empty());
    // An image that is a KTX2 file, told by its first bytes.
    let ktx2 = b"\xABKTX 20\xBB\r\n\x1A\n\0\0\0\0";
    let s = parse(&textured_doc(&format!(
        "\"materials\":[{{\"pbrMetallicRoughness\":{{\"baseColorTexture\":{{\"index\":0}}}}}},{{}}],\
         \"images\":[{{\"uri\":\"data:image/ktx2;base64,{}\"}}],\"textures\":[{{\"source\":0}}]",
        base64(ktx2)
    )));
    assert_eq!(
        (s.warnings.textures_ktx2, s.warnings.textures_unreadable),
        (1, 0)
    );
}

#[test]
fn textures_animations_and_cameras_are_ignored_and_nothing_is_fetched() {
    let rest = format!(
        "{},\"images\":[{{\"uri\":\"http://example.com/a.png\"}},{{\"uri\":\"textures/b.png\"}}],\"textures\":[{{\"source\":0}}],\
         \"animations\":[{{\"channels\":[],\"samplers\":[]}}],\"cameras\":[{{\"type\":\"perspective\"}}],\"extensionsUsed\":[\"KHR_lights_punctual\"]",
        with_nodes(&[node("")])
    );
    let s = parse(&cube_doc("u16", &rest));
    assert_eq!(s.triangles(), 12);
    assert_eq!(s.warnings, Default::default());
}

/// A buffer in a file next to the document is read from the bytes the caller
/// gives for its URI, named as the document writes it.
#[test]
fn a_buffer_in_another_file_is_read_from_what_it_is_given() {
    let d = cube_doc("u16", &with_nodes(&[node("")]));
    let uri_start = d.find("data:application").unwrap();
    let uri_end = uri_start + d[uri_start..].find('"').unwrap();
    let doc = format!("{}cube%20one.bin{}", &d[..uri_start], &d[uri_end..]);
    assert_eq!(
        external_buffers(doc.as_bytes()).unwrap(),
        ["cube%20one.bin"]
    );
    assert_eq!(read(doc.as_bytes(), 100).unwrap_err(), Error::External);
    let bin = cube_data("u16");
    let s = read_with(doc.as_bytes(), 100, &[("cube%20one.bin", &bin)]).unwrap();
    assert_eq!(s.triangles(), 12);
    assert_eq!(bounds_of(&s), [[0.; 3], [1.; 3]]);
    // Another name is not this buffer; one too short is refused.
    assert_eq!(
        read_with(doc.as_bytes(), 100, &[("other.bin", &bin)]).unwrap_err(),
        Error::External
    );
    assert!(matches!(
        read_with(doc.as_bytes(), 100, &[("cube%20one.bin", &bin[..40])]),
        Err(Error::Invalid(_))
    ));
    // A document whose buffers are all inside it names no file.
    assert!(external_buffers(d.as_bytes()).unwrap().is_empty());
    assert_eq!(external_buffers(b"not gltf").unwrap_err(), Error::NotGltf);
}

#[test]
fn buffers_in_other_files_are_refused_not_fetched() {
    let d = cube_doc("u16", &with_nodes(&[node("")]));
    let uri_start = d.find("data:application").unwrap();
    let uri_end = uri_start + d[uri_start..].find('"').unwrap();
    for uri in [
        "cube.bin",
        "../cube.bin",
        "http://example.com/cube.bin",
        "https://example.com/cube.bin",
        "file:///etc/passwd",
        "//host/cube.bin",
        "ftp://x/y",
        "",
    ] {
        let doc = format!("{}{uri}{}", &d[..uri_start], &d[uri_end..]);
        assert_eq!(
            read(doc.as_bytes(), 100).unwrap_err(),
            Error::External,
            "{uri}"
        );
    }
    assert!(Error::External.to_string().contains("external files"));
    // A GLB whose buffer has neither a URI nor a binary chunk.
    let json = d.replace(&d[uri_start - 7..uri_end + 2], "");
    assert_eq!(read(&glb(&json, &[]), 100).unwrap_err(), Error::External);
    // A buffer nothing draws from is no reason to refuse the file.
    let doc = d.replacen(
        "}],\"bufferViews\"",
        "},{\"uri\":\"unused.bin\",\"byteLength\":4}],\"bufferViews\"",
        1,
    );
    assert_ne!(doc, d);
    assert_eq!(read(doc.as_bytes(), 100).unwrap().triangles(), 12);
}

#[test]
fn documents_that_are_not_gltf_are_refused() {
    for bad in [
        &b""[..],
        b"hello",
        b"{",
        b"{}",
        b"[]",
        b"{\"asset\":{}}",
        b"{\"asset\":{\"version\":2}}",
        b"\x89PNG\r\n",
    ] {
        assert_eq!(read(bad, 10).unwrap_err(), Error::NotGltf, "{bad:?}");
    }
    let v1 = b"{\"asset\":{\"version\":\"1.0\"}}";
    assert!(matches!(read(v1, 10).unwrap_err(), Error::Unsupported(_)));
    // A document with nothing in it draws nothing.
    let s = read(b"{\"asset\":{\"version\":\"2.0\"}}", 10).unwrap();
    assert_eq!(s.triangles(), 0);
    // A byte-order mark and trailing zeros are fine.
    let mut d = b"\xEF\xBB\xBF".to_vec();
    d.extend(b"{\"asset\":{\"version\":\"2.0\"}}\0\0");
    assert!(read(&d, 10).is_ok());
}

#[test]
fn a_glb_with_a_broken_container_is_refused() {
    let good = glb(&cube_doc("u16", &with_nodes(&[node("")])), &[]);
    // A chunk longer than the file, a file shorter than it says, a version.
    let mut b = good.clone();
    b[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(read(&b, 10).unwrap_err(), Error::Invalid(_)));
    let mut b = good.clone();
    b[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(read(&b, 10).unwrap_err(), Error::Invalid(_)));
    let mut b = good.clone();
    b[4] = 1;
    assert!(matches!(read(&b, 10).unwrap_err(), Error::Unsupported(_)));
    let mut b = good.clone();
    b[8..12].copy_from_slice(&4u32.to_le_bytes());
    assert!(read(&b, 10).is_err());
    assert!(read(&good[..11], 10).is_err());
    assert!(read(b"glTF", 10).is_err());
    // The length is what ends the file: bytes after it are not read.
    let mut b = good;
    b.extend_from_slice(&[0xff; 100]);
    assert_eq!(read(&b, 100).unwrap().triangles(), 12);
}

#[test]
fn the_budget_stops_the_reading() {
    let d = cube_doc(
        "u16",
        &with_nodes(&[node(""), node("\"translation\":[2,0,0]")]),
    );
    let s = read(d.as_bytes(), 15).unwrap();
    assert_eq!(s.triangles(), 15);
    assert_eq!(s.warnings.truncated, 1);
    let s = read(d.as_bytes(), 24).unwrap();
    assert_eq!(s.triangles(), 24);
    assert_eq!(s.warnings.truncated, 0);
}

fn must_fail_quickly(doc: &str, what: &str) {
    let r = within(Duration::from_secs(10), what, || {
        read(doc.as_bytes(), 200_000)
    });
    assert!(r.is_err(), "{what}: {:?}", r.map(|s| s.triangles()));
}

#[test]
fn accessors_that_do_not_fit_their_buffers_are_errors() {
    let d = cube_doc("u16", &with_nodes(&[node("")]));
    let acc0 = "\"bufferView\":0,\"componentType\":5126,\"count\":8";
    let acc1 = "\"bufferView\":1,\"componentType\":5123,\"count\":36";
    let cases = [
        // Counts of billions over a few hundred bytes.
        (
            acc0,
            "\"bufferView\":0,\"componentType\":5126,\"count\":4294967295",
        ),
        (
            acc1,
            "\"bufferView\":1,\"componentType\":5123,\"count\":4294967295",
        ),
        (
            acc0,
            "\"bufferView\":0,\"componentType\":5126,\"count\":9007199254740992",
        ),
        (
            acc1,
            "\"bufferView\":1,\"componentType\":5123,\"count\":1e300",
        ),
        // Offsets past, or wrapping around, the end.
        (
            acc0,
            "\"bufferView\":0,\"byteOffset\":9007199254740992,\"componentType\":5126,\"count\":8",
        ),
        (
            acc0,
            "\"bufferView\":0,\"byteOffset\":18446744073709551615,\"componentType\":5126,\"count\":8",
        ),
        (
            acc1,
            "\"bufferView\":1,\"byteOffset\":-4,\"componentType\":5123,\"count\":36",
        ),
        (
            acc0,
            "\"bufferView\":0,\"byteOffset\":1,\"componentType\":5126,\"count\":8",
        ),
        // A view that is not there, or wrong.
        (acc0, "\"bufferView\":99,\"componentType\":5126,\"count\":8"),
        (acc0, "\"bufferView\":-1,\"componentType\":5126,\"count\":8"),
        (
            acc0,
            "\"bufferView\":0.5,\"componentType\":5126,\"count\":8",
        ),
        // Types that are not positions (a 16-bit one is a quantized position).
        (acc0, "\"bufferView\":0,\"componentType\":9999,\"count\":8"),
        (
            acc0,
            "\"bufferView\":0,\"componentType\":5126,\"count\":8,\"type\":\"MAT4\"",
        ),
        // No view and a count of a billion: zeros are not made.
        (acc0, "\"componentType\":5126,\"count\":1000000000"),
    ];
    for (from, to) in cases {
        let doc = d.replacen(from, to, 1);
        assert_ne!(doc, d);
        must_fail_quickly(&doc, to);
    }
    // The same on views and buffers.
    let views = [
        (
            "\"byteOffset\":96,\"byteLength\":72",
            "\"byteOffset\":96,\"byteLength\":4294967296",
        ),
        (
            "\"byteOffset\":96,\"byteLength\":72",
            "\"byteOffset\":9007199254740992,\"byteLength\":9007199254740992",
        ),
        (
            "\"byteLength\":96}",
            "\"byteLength\":96,\"byteStride\":9007199254740992}",
        ),
        ("\"byteLength\":96}", "\"byteLength\":96,\"byteStride\":4}"),
        (
            "\"byteLength\":96}",
            "\"byteLength\":96,\"byteStride\":\"x\"}",
        ),
        (
            "\"buffer\":0,\"byteOffset\":0",
            "\"buffer\":7,\"byteOffset\":0",
        ),
    ];
    for (from, to) in views {
        let doc = d.replacen(from, to, 1);
        assert_ne!(doc, d, "{from}");
        must_fail_quickly(&doc, to);
    }
    // A stride and a count whose product wraps a 64-bit number.
    let doc = d
        .replacen(
            "\"byteLength\":96}",
            "\"byteLength\":96,\"byteStride\":9007199254740992}",
            1,
        )
        .replacen(
            acc0,
            "\"bufferView\":0,\"componentType\":5126,\"count\":9007199254740992",
            1,
        );
    must_fail_quickly(&doc, "wrapping product");
    // 100 MB declared, a few bytes held.
    let held = cube_data("u16").len();
    let doc = d.replacen(
        &format!("\"byteLength\":{held}}}"),
        "\"byteLength\":100000000}",
        1,
    );
    assert_ne!(doc, d);
    must_fail_quickly(&doc, "a declared buffer of 100 MB");
}

#[test]
fn sparse_accessors_with_hostile_numbers_are_errors() {
    let base = |sparse: &str| {
        format!(
            "{{\"asset\":{{\"version\":\"2.0\"}},\"buffers\":[{{\"uri\":\"data:;base64,{}\",\"byteLength\":48}}],\
             \"bufferViews\":[{{\"buffer\":0,\"byteLength\":12}},{{\"buffer\":0,\"byteOffset\":12,\"byteLength\":36}}],\
             \"accessors\":[{{\"componentType\":5126,\"count\":3,\"type\":\"VEC3\",\"sparse\":{sparse}}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0}}}}]}}],\"nodes\":[{{\"mesh\":0}}]}}",
            base64(&[0u8; 48])
        )
    };
    for sparse in [
        "{\"count\":4294967295,\"indices\":{\"bufferView\":0,\"componentType\":5125},\"values\":{\"bufferView\":1}}",
        "{\"count\":4,\"indices\":{\"bufferView\":0,\"componentType\":5125},\"values\":{\"bufferView\":1}}",
        "{\"count\":2,\"indices\":{\"bufferView\":0,\"byteOffset\":9007199254740992,\"componentType\":5125},\"values\":{\"bufferView\":1}}",
        "{\"count\":2,\"indices\":{\"bufferView\":0,\"componentType\":5126},\"values\":{\"bufferView\":1}}",
        "{\"count\":2,\"indices\":{\"bufferView\":9,\"componentType\":5125},\"values\":{\"bufferView\":1}}",
        "{\"count\":2,\"indices\":{\"bufferView\":0,\"componentType\":5125},\"values\":{\"bufferView\":1,\"byteOffset\":30}}",
        "{\"count\":-1,\"indices\":{\"bufferView\":0,\"componentType\":5125},\"values\":{\"bufferView\":1}}",
        "{\"count\":1}",
        "7",
    ] {
        must_fail_quickly(&base(sparse), sparse);
    }
}

#[test]
fn nodes_that_loop_or_share_a_child_are_refused() {
    let cyc = |nodes: &str| format!("{{\"asset\":{{\"version\":\"2.0\"}},{nodes}}}");
    for nodes in [
        "\"nodes\":[{\"children\":[1]},{\"children\":[0]}],\"scenes\":[{\"nodes\":[0]}]",
        "\"nodes\":[{\"children\":[0]}],\"scenes\":[{\"nodes\":[0]}]",
        "\"nodes\":[{\"children\":[1,1]},{}],\"scenes\":[{\"nodes\":[0]}]",
        "\"nodes\":[{\"children\":[2]},{\"children\":[2]},{}],\"scenes\":[{\"nodes\":[0,1]}]",
        "\"nodes\":[{},{}],\"scenes\":[{\"nodes\":[0,0]}]",
        "\"nodes\":[{\"children\":[1]},{\"children\":[2]},{\"children\":[0]}],\"scenes\":[{\"nodes\":[0]}]",
        "\"nodes\":[{\"children\":[7]}],\"scenes\":[{\"nodes\":[0]}]",
        "\"nodes\":[{\"children\":[-1]}],\"scenes\":[{\"nodes\":[0]}]",
        "\"nodes\":[{}],\"scenes\":[{\"nodes\":[3]}]",
        "\"nodes\":[{}],\"scenes\":[{\"nodes\":[0]}],\"scene\":5",
    ] {
        let r = read(cyc(nodes).as_bytes(), 10);
        assert!(
            matches!(r, Err(Error::Invalid(_))),
            "{nodes}: {:?}",
            r.map(|s| s.triangles())
        );
    }
    // A diamond that doubles at every level would be 2^60 visits.
    let mut nodes = String::from("\"nodes\":[");
    for k in 0..60 {
        write!(nodes, "{{\"children\":[{},{}]}},", k + 1, k + 1).unwrap();
    }
    nodes.push_str("{}],\"scenes\":[{\"nodes\":[0]}]");
    let r = within(Duration::from_secs(5), "the diamonds", || {
        read(cyc(&nodes).as_bytes(), 10)
    });
    assert!(r.is_err());
}

fn chain(depth: usize) -> String {
    let mut nodes = String::new();
    for k in 0..depth {
        if k > 0 {
            nodes.push(',');
        }
        if k + 1 < depth {
            write!(nodes, "{{\"children\":[{}]}}", k + 1).unwrap();
        } else {
            nodes.push_str("{\"mesh\":0}");
        }
    }
    cube_doc(
        "u16",
        &format!("\"nodes\":[{nodes}],\"scenes\":[{{\"nodes\":[0]}}]"),
    )
}

#[test]
fn a_tree_nested_too_deep_is_refused_and_one_at_the_limit_is_drawn() {
    let s = read(chain(MAX_DEPTH).as_bytes(), 100).unwrap();
    assert_eq!(s.triangles(), 12);
    let r = read(chain(MAX_DEPTH + 1).as_bytes(), 100);
    assert!(matches!(r, Err(Error::Invalid(_))));
    let r = within(Duration::from_secs(10), "a chain of 200,000 nodes", || {
        read(chain(200_000).as_bytes(), 100)
    });
    assert!(matches!(r, Err(Error::Invalid(_))));
}

#[test]
fn json_nested_or_sized_without_limit_is_refused() {
    let deep = format!(
        "{{\"asset\":{{\"version\":\"2.0\"}},\"extras\":{}",
        "[".repeat(200_000)
    );
    assert_eq!(read(deep.as_bytes(), 10).unwrap_err(), Error::NotGltf);
    let deep = format!(
        "{{\"asset\":{{\"version\":\"2.0\"}},\"extras\":{}{}}}",
        "{\"a\":".repeat(100_000),
        "1}".repeat(100_000)
    );
    assert_eq!(read(deep.as_bytes(), 10).unwrap_err(), Error::NotGltf);
    let wide = format!(
        "{{\"asset\":{{\"version\":\"2.0\"}},\"extras\":[{}1]}}",
        "1,".repeat(3_000_000)
    );
    let r = within(Duration::from_secs(20), "three million values", || {
        read(wide.as_bytes(), 10)
    });
    assert_eq!(r.unwrap_err(), Error::NotGltf);
}

#[test]
fn instancing_a_mesh_of_nothing_many_times_costs_a_bounded_amount() {
    // A million zero-area triangles (three equal indices), used by 20,000
    // nodes: twenty billion triangles looked at, if nothing stopped it.
    let n = 1_000_000usize;
    let data = {
        let mut d = floats(&[0., 0., 0., 1., 0., 0., 0., 1., 0.]);
        d.extend(vec![0u8; n]);
        d
    };
    let nodes: Vec<String> = (0..20_000).map(|_| node("")).collect();
    let doc = document(
        &format!("\"uri\":\"data:;base64,{}\"", base64(&data)),
        data.len(),
        &format!(
            "\"bufferViews\":[{{\"buffer\":0,\"byteLength\":36}},{{\"buffer\":0,\"byteOffset\":36,\"byteLength\":{n}}}],\
             \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"}},{{\"bufferView\":1,\"componentType\":5121,\"count\":{},\"type\":\"SCALAR\"}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0}},\"indices\":1}}]}}]",
            n / 3 * 3
        ),
        &with_nodes(&nodes),
    );
    let s = within(Duration::from_secs(20), "the instances", || {
        read(doc.as_bytes(), 200_000).unwrap()
    });
    assert_eq!(s.triangles(), 0);
    assert_eq!(s.warnings.truncated, 1);
}

#[test]
fn triangles_with_indices_past_the_vertices_are_dropped() {
    let mut idx = cube_indices();
    idx[0] = 8;
    idx[10] = 4_000_000;
    let mut data = floats(&CUBE.iter().flatten().copied().collect::<Vec<_>>());
    data.extend(pad(idx.iter().flat_map(|i| i.to_le_bytes()).collect()));
    let doc = document(
        &format!("\"uri\":\"data:;base64,{}\"", base64(&data)),
        data.len(),
        "\"bufferViews\":[{\"buffer\":0,\"byteLength\":96},{\"buffer\":0,\"byteOffset\":96,\"byteLength\":144}],\
         \"accessors\":[{\"bufferView\":0,\"componentType\":5126,\"count\":8,\"type\":\"VEC3\"},{\"bufferView\":1,\"componentType\":5125,\"count\":36,\"type\":\"SCALAR\"}],\
         \"meshes\":[{\"primitives\":[{\"attributes\":{\"POSITION\":0},\"indices\":1}]}]",
        &with_nodes(&[node("")]),
    );
    let s = parse(&doc);
    assert_eq!(s.triangles(), 10);
    assert_eq!(s.warnings.invalid, 2);
    assert_sound(&s);
}

#[test]
fn coordinates_that_are_not_numbers_or_not_sizes_drop_their_triangles() {
    for bad in [f64::NAN, f64::INFINITY, 1e30, -1e13] {
        let mut points: Vec<f64> = CUBE.iter().flatten().copied().collect();
        points[18] = bad;
        let mut data = floats(&points);
        data.extend(pad(encode(&cube_indices(), "u16")));
        let doc = document(
            &format!("\"uri\":\"data:;base64,{}\"", base64(&data)),
            data.len(),
            "\"bufferViews\":[{\"buffer\":0,\"byteLength\":96},{\"buffer\":0,\"byteOffset\":96,\"byteLength\":72}],\
             \"accessors\":[{\"bufferView\":0,\"componentType\":5126,\"count\":8,\"type\":\"VEC3\"},{\"bufferView\":1,\"componentType\":5123,\"count\":36,\"type\":\"SCALAR\"}],\
             \"meshes\":[{\"primitives\":[{\"attributes\":{\"POSITION\":0},\"indices\":1}]}]",
            &with_nodes(&[node("")]),
        );
        let s = parse(&doc);
        // Corner 6 is in five of the twelve triangles.
        assert_eq!(s.triangles(), 7, "{bad}");
        assert_eq!(s.warnings.invalid, 5, "{bad}");
        assert_sound(&s);
    }
    // A transform that sends the cube beyond what a camera can frame.
    let r = read(
        cube_doc("u16", &with_nodes(&[node("\"scale\":[1e300,1e300,1e300]")])).as_bytes(),
        100,
    );
    assert!(matches!(r, Err(Error::Invalid(_))));
}

#[test]
fn transforms_that_are_not_valid_are_errors() {
    for transform in [
        "\"rotation\":[0,0,0]",
        "\"scale\":[1,1]",
        "\"translation\":\"x\"",
        "\"matrix\":[1,2,3]",
        "\"matrix\":[1,0,0,0,0,1,0,0,0,0,1,0,0,0,0,\"1\"]",
    ] {
        let r = read(
            cube_doc("u16", &with_nodes(&[node(transform)])).as_bytes(),
            100,
        );
        assert!(matches!(r, Err(Error::Invalid(_))), "{transform}");
    }
}

#[test]
fn a_file_cut_anywhere_or_changed_anywhere_is_read_soundly() {
    let doc = cube_doc("u16", &with_nodes(&[node("\"scale\":[2,2,2]")]));
    sweep(doc.as_bytes(), |b| read(b, 1000).ok());
    let data = cube_data("u16");
    let json = document(
        "",
        data.len(),
        "\"bufferViews\":[{\"buffer\":0,\"byteLength\":96},{\"buffer\":0,\"byteOffset\":96,\"byteLength\":72}],\
         \"accessors\":[{\"bufferView\":0,\"componentType\":5126,\"count\":8,\"type\":\"VEC3\"},{\"bufferView\":1,\"componentType\":5123,\"count\":36,\"type\":\"SCALAR\"}],\
         \"meshes\":[{\"primitives\":[{\"attributes\":{\"POSITION\":0},\"indices\":1}]}]",
        &with_nodes(&[node("")]),
    );
    sweep(&glb(&json, &data), |b| read(b, 1000).ok());
}

#[test]
fn is_glb_names_the_version_the_reader_reads_and_no_other_bytes() {
    use exav_render::gltf::is_glb;
    let data = cube_data("u16");
    let json = cube_doc("u16", "");
    let file = glb(&json, &data);
    assert!(is_glb(&file));
    // The header is enough.
    assert!(is_glb(&file[..8]));
    assert!(!is_glb(b""));
    assert!(!is_glb(b"glTF"));
    assert!(!is_glb(&file[..7]));
    let mut v1 = file.clone();
    v1[4] = 1;
    assert!(!is_glb(&v1));
    let mut big_endian = file.clone();
    big_endian[4..8].copy_from_slice(&2u32.to_be_bytes());
    assert!(!is_glb(&big_endian));
    // A document is not a container.
    assert!(!is_glb(json.as_bytes()));
    assert!(!is_glb(b" glTF\x02\0\0\0"));
}

// Materials and textures.

/// The first bytes of a PNG that says `w` by `h`: all a header check reads.
fn png(w: u32, h: u32) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    v.extend(w.to_be_bytes());
    v.extend(h.to_be_bytes());
    v.extend([8, 6, 0, 0, 0, 0, 0, 0, 0]);
    v
}

fn image_uri(bytes: &[u8]) -> String {
    format!("\"uri\":\"data:image/png;base64,{}\"", base64(bytes))
}

/// The cube as two primitives of six triangles each, the first with material
/// 0 and the second with material 1, both with `TEXCOORD_0` (`i / 8`, 0.25)
/// and `TEXCOORD_1` (0.5, `i / 8`) for corner `i`; `rest` adds materials,
/// images, textures and the nodes.
fn textured_doc(rest: &str) -> String {
    let mut data = floats(&CUBE.iter().flatten().copied().collect::<Vec<_>>());
    data.extend(floats(
        &(0..8)
            .flat_map(|i| [f64::from(i) / 8.0, 0.25])
            .collect::<Vec<_>>(),
    ));
    data.extend(floats(
        &(0..8)
            .flat_map(|i| [0.5, f64::from(i) / 8.0])
            .collect::<Vec<_>>(),
    ));
    data.extend(pad(encode(&cube_indices(), "u16")));
    let prim = |indices: usize, material: usize| {
        format!(
            "{{\"attributes\":{{\"POSITION\":0,\"TEXCOORD_0\":1,\"TEXCOORD_1\":2}},\"indices\":{indices},\"material\":{material}}}"
        )
    };
    document(
        &format!(
            "\"uri\":\"data:application/octet-stream;base64,{}\"",
            base64(&data)
        ),
        data.len(),
        &format!(
            "\"bufferViews\":[{{\"buffer\":0,\"byteOffset\":0,\"byteLength\":96}},{{\"buffer\":0,\"byteOffset\":96,\"byteLength\":64}},{{\"buffer\":0,\"byteOffset\":160,\"byteLength\":64}},{{\"buffer\":0,\"byteOffset\":224,\"byteLength\":72}}],\
             \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":8,\"type\":\"VEC3\"}},\
             {{\"bufferView\":1,\"componentType\":5126,\"count\":8,\"type\":\"VEC2\"}},\
             {{\"bufferView\":2,\"componentType\":5126,\"count\":8,\"type\":\"VEC2\"}},\
             {{\"bufferView\":3,\"componentType\":5123,\"count\":18,\"type\":\"SCALAR\"}},\
             {{\"bufferView\":3,\"byteOffset\":36,\"componentType\":5123,\"count\":18,\"type\":\"SCALAR\"}}],\
             \"meshes\":[{{\"primitives\":[{},{}]}}]",
            prim(3, 0),
            prim(4, 1)
        ),
        &format!("{},{rest}", with_nodes(&[node("")])),
    )
}

/// One textured material 0 on a PNG of `w` by `h` (and a plain material 1).
fn one_texture(base: &str, w: u32, h: u32) -> Scene {
    parse(&textured_doc(&format!(
        "\"materials\":[{{\"pbrMetallicRoughness\":{{\"baseColorTexture\":{base}}}}},{{}}],\
         \"images\":[{{{}}}],\"textures\":[{{\"source\":0}}]",
        image_uri(&png(w, h))
    )))
}

#[test]
fn a_material_is_a_batch_with_its_maps_and_coordinates() {
    let s = parse(&textured_doc(&format!(
        "\"materials\":[{{\"pbrMetallicRoughness\":{{\"baseColorTexture\":{{\"index\":0}}}}}},\
           {{\"alphaMode\":\"BLEND\",\"pbrMetallicRoughness\":{{\"baseColorFactor\":[1,0,0,0.5]}}}}],\
         \"images\":[{{{}}}],\"textures\":[{{\"source\":0,\"sampler\":0}}],\
         \"samplers\":[{{\"wrapS\":33071,\"wrapT\":33648,\"magFilter\":9728}}]",
        image_uri(&png(64, 32))
    )));
    assert_eq!(s.batches.len(), 2);
    assert_eq!(s.batches[0].material, Some(0));
    assert_eq!(s.batches[1].material, Some(1));
    // The set the map is on, and only that one.
    let first = &s.batches[0];
    assert_eq!(first.uvs[0].len(), first.positions.len() / 3 * 2);
    assert!(first.uvs[1].is_empty());
    // The first triangle of the cube is corners 0, 3 and 2.
    assert_eq!(first.uvs[0][..6], [0.0, 0.25, 0.375, 0.25, 0.25, 0.25]);
    assert!(s.batches[1].uvs[0].is_empty());
    assert_eq!(
        s.materials[0].base,
        Some(Map {
            image: 0,
            coord: 0,
            wrap_s: Wrap::Clamp,
            wrap_t: Wrap::Mirror,
            nearest: true,
            transform: None,
        })
    );
    assert_eq!(s.materials[1].alpha, AlphaMode::Blend);
    assert_eq!(s.materials[1].opacity, 0.5);
    assert_eq!(s.images.len(), 1);
    let image = &s.images[0];
    assert_eq!(image.mime, "image/png");
    assert_eq!(
        (image.width, image.height, image.target),
        (64, 32, (64, 32))
    );
    // One node, one element, in both batches.
    assert_eq!(s.elements.len(), 1);
    let ranges: Vec<_> = s.elements[0]
        .ranges
        .iter()
        .map(|r| (r.batch, r.first, r.count))
        .collect();
    assert_eq!(ranges, [(0, 0, 18), (1, 0, 18)]);
}

#[test]
fn a_texture_transform_is_a_matrix_and_names_the_set_to_read() {
    let s = one_texture(
        "{\"index\":0,\"texCoord\":0,\"extensions\":{\"KHR_texture_transform\":\
         {\"offset\":[0.5,0.25],\"rotation\":1.5707963267948966,\"scale\":[2,4],\"texCoord\":1}}}",
        8,
        8,
    );
    let map = s.materials[0].base.unwrap();
    assert_eq!(map.coord, 1);
    // Translation times rotation times scale; a quarter turn.
    let want = [0.0, 4.0, 0.5, -2.0, 0.0, 0.25];
    for (got, want) in map.transform.unwrap().iter().zip(want) {
        assert!((got - want).abs() < 1e-6, "{got} {want}");
    }
    // Only the set the transform asks for is read.
    assert!(s.batches[0].uvs[0].is_empty());
    assert_eq!(
        s.batches[0].uvs[1].len(),
        s.batches[0].positions.len() / 3 * 2
    );
    assert_eq!(s.batches[0].uvs[1][..2], [0.5, 0.0]);
    // A material with no map is the vertices' colours and nothing else.
    let plain = s.batches[1].material.unwrap();
    assert!(!s.materials[plain as usize].textured());
}

#[test]
fn an_image_is_checked_by_its_header_before_it_is_kept() {
    // Three maps, three images: 14 GB of pixels, 16384 wide, and small.
    let maps = |sizes: [(u32, u32); 3]| {
        let images: Vec<String> = sizes
            .iter()
            .map(|&(w, h)| format!("{{{}}}", image_uri(&png(w, h))))
            .collect();
        textured_doc(&format!(
            "\"materials\":[{{\"pbrMetallicRoughness\":{{\"baseColorTexture\":{{\"index\":0}}}},\
               \"emissiveTexture\":{{\"index\":1}},\"normalTexture\":{{\"index\":2}}}},{{}}],\
             \"images\":[{}],\"textures\":[{{\"source\":0}},{{\"source\":1}},{{\"source\":2}}]",
            images.join(",")
        ))
    };
    let doc = maps([(60_000, 60_000), (16_384, 100), (64, 64)]);
    let s = parse(&doc);
    let m = &s.materials[0];
    // The first is past the bytes a model may decode: not kept, the map goes.
    assert!(m.base.is_none());
    assert_eq!(s.warnings.textures_over_bytes, 1);
    // The second is scaled to the longest side allowed, and the others renumbered.
    assert_eq!(s.warnings.textures_scaled, 1);
    assert_eq!(s.images.len(), 2);
    assert_eq!(s.images[0].target, (8192, 50));
    assert_eq!((s.images[0].width, s.images[0].height), (16_384, 100));
    assert_eq!(s.images[1].target, (64, 64));
    assert_eq!(m.emissive_map.unwrap().image, 0);
    assert_eq!(m.normal.unwrap().image, 1);
    // A count limit keeps the maps that matter most: the base colour first.
    let few = TextureLimits {
        max_bytes: u64::MAX,
        max_size: u32::MAX,
        max_count: 1,
    };
    let s = read_with_limits(doc.as_bytes(), usize::MAX, &[], &few).unwrap();
    assert_eq!(s.images.len(), 1);
    assert_eq!(s.materials[0].base.unwrap().image, 0);
    assert!(s.materials[0].emissive_map.is_none() && s.materials[0].normal.is_none());
    assert_eq!(s.warnings.textures_over_count, 2);
    // An image that decoded whole would take more than the bytes allowed is
    // left out, though its scaled size would fit...
    let bytes = |max_bytes| TextureLimits {
        max_bytes,
        max_size: 8192,
        max_count: usize::MAX,
    };
    let s = read_with_limits(doc.as_bytes(), usize::MAX, &[], &bytes(16_384 * 100 * 4)).unwrap();
    assert_eq!((s.images.len(), s.warnings.textures_over_bytes), (2, 1));
    let s = read_with_limits(doc.as_bytes(), usize::MAX, &[], &bytes(20_000)).unwrap();
    assert_eq!((s.images.len(), s.warnings.textures_over_bytes), (1, 2));
    // ...and so is the one that takes the total past it.
    let twins = textured_doc(&format!(
        "\"materials\":[{{\"pbrMetallicRoughness\":{{\"baseColorTexture\":{{\"index\":0}}}},\
           \"emissiveTexture\":{{\"index\":1}}}},{{}}],\
         \"images\":[{{{0}}},{{{0}}}],\"textures\":[{{\"source\":0}},{{\"source\":1}}]",
        image_uri(&png(64, 64))
    ));
    let s = read_with_limits(twins.as_bytes(), usize::MAX, &[], &bytes(20_000)).unwrap();
    assert_eq!((s.images.len(), s.warnings.textures_over_bytes), (1, 1));
    assert!(s.materials[0].base.is_some() && s.materials[0].emissive_map.is_none());
}

#[test]
fn what_is_not_a_png_jpeg_or_webp_is_counted_and_the_map_dropped() {
    for uri in [
        "\"uri\":\"data:image/png;base64,aGVsbG8=\"".to_string(),
        image_uri(&png(0, 5)),
        "\"uri\":\"gone.png\"".to_string(),
    ] {
        let s = parse(&textured_doc(&format!(
            "\"materials\":[{{\"pbrMetallicRoughness\":{{\"baseColorTexture\":{{\"index\":0}}}}}},{{}}],\
             \"images\":[{{{uri}}}],\"textures\":[{{\"source\":0}}]"
        )));
        assert!(s.images.is_empty(), "{uri}");
        assert!(s.materials.iter().all(|m| m.base.is_none()), "{uri}");
        assert_eq!(s.warnings.textures_unreadable, 1, "{uri}");
        assert_eq!(s.triangles(), 12);
    }
}

#[test]
fn unlit_alpha_and_emission_are_the_materials() {
    let s = parse(&textured_doc(&format!(
        "\"materials\":[{{\"alphaMode\":\"MASK\",\"alphaCutoff\":0.25,\"emissiveFactor\":[1,0,0],\
           \"extensions\":{{\"KHR_materials_unlit\":{{}}}},\"pbrMetallicRoughness\":{{\"baseColorFactor\":[0,1,0,0.5]}}}},\
           {{\"emissiveFactor\":[0.5,0.5,0.5],\"emissiveTexture\":{{\"index\":0}},\
           \"extensions\":{{\"KHR_materials_emissive_strength\":{{\"emissiveStrength\":2}}}}}}],\
         \"images\":[{{{}}}],\"textures\":[{{\"source\":0}}]",
        image_uri(&png(4, 4))
    )));
    let unlit = &s.materials[s.batches[0].material.unwrap() as usize];
    assert!(unlit.unlit);
    assert_eq!(unlit.alpha, AlphaMode::Mask(0.25));
    assert_eq!(unlit.opacity, 0.5);
    // An unlit material has no light of its own, whatever the file says.
    assert_eq!(unlit.emissive, [0.0; 3]);
    let green = s.batches[0].colors.as_ref().unwrap();
    assert!(green.chunks(3).all(|c| c == [0, 255, 0]));
    // With an emissive map the factor is the material's, not the vertices'.
    let lit = &s.materials[s.batches[1].material.unwrap() as usize];
    assert_eq!(lit.emissive, [1.0; 3]);
    assert!(lit.emissive_map.is_some());
    assert!(s.batches[1].colors.is_none());
}

#[test]
fn materials_that_differ_only_by_colour_share_a_batch() {
    let s = parse(&textured_doc(
        "\"materials\":[{\"doubleSided\":true,\"pbrMetallicRoughness\":{\"baseColorFactor\":[1,0,0,1]}},\
           {\"doubleSided\":true,\"pbrMetallicRoughness\":{\"baseColorFactor\":[0,0,1,1]}}]",
    ));
    assert_eq!(s.batches.len(), 1);
    assert_eq!(s.batches[0].material, Some(0));
    assert_eq!(s.materials.len(), 1);
    assert!(s.materials[0].double_sided);
    let colors = s.batches[0].colors.as_ref().unwrap();
    assert!(colors[..3 * 18] == [255, 0, 0].repeat(18)[..]);
    assert!(colors[3 * 18..] == [0, 0, 255].repeat(18)[..]);
    // Without `doubleSided` they are one material that hides the backs, which is a batch.
    let s = parse(&textured_doc(
        "\"materials\":[{\"pbrMetallicRoughness\":{\"baseColorFactor\":[1,0,0,1]}},\
           {\"pbrMetallicRoughness\":{\"baseColorFactor\":[0,0,1,1]}}]",
    ));
    assert_eq!(s.batches.len(), 1);
    assert_eq!(s.batches[0].material, Some(0));
    assert_eq!(s.materials.len(), 1);
}

#[test]
fn a_material_that_is_not_double_sided_hides_its_back() {
    // A primitive with no material has the default one, which is one sided.
    let s = parse(&cube_doc("u16", &with_nodes(&[node("")])));
    assert_eq!(s.materials.len(), 1);
    assert_eq!(s.batches[0].material, Some(0));
    assert!(!s.materials[0].double_sided);
    // So has a material that says nothing; a double sided one is drawn on
    // both sides.
    let s = parse(&textured_doc("\"materials\":[{},{\"doubleSided\":true}]"));
    assert_eq!(s.batches.len(), 2);
    let sides: Vec<bool> = s
        .batches
        .iter()
        .map(|b| s.materials[b.material.unwrap() as usize].double_sided)
        .collect();
    assert_eq!(sides, [false, true]);
    // Materials that differ in nothing else but the flag are two.
    let s = parse(&textured_doc(
        "\"materials\":[{\"doubleSided\":false,\"pbrMetallicRoughness\":{\"baseColorFactor\":[1,0,0,0.5]},\"alphaMode\":\"BLEND\"},\
           {\"doubleSided\":true,\"alphaMode\":\"BLEND\",\"pbrMetallicRoughness\":{\"baseColorFactor\":[1,0,0,0.5]}}]",
    ));
    let sides: Vec<bool> = s.materials.iter().map(|m| m.double_sided).collect();
    assert_eq!(sides, [false, true]);
}

#[test]
fn an_image_file_is_one_of_the_files_given() {
    let doc = textured_doc(
        "\"materials\":[{\"pbrMetallicRoughness\":{\"baseColorTexture\":{\"index\":0}}},{}],\
         \"images\":[{\"uri\":\"tex%201.png\"},{\"uri\":\"data:image/png;base64,AAAA\"},{\"uri\":\"tex%201.png\"}],\
         \"textures\":[{\"source\":0}]",
    );
    assert_eq!(external_images(doc.as_bytes()).unwrap(), ["tex%201.png"]);
    let file = png(32, 16);
    let s = read_with(doc.as_bytes(), usize::MAX, &[("tex%201.png", &file)]).unwrap();
    assert_eq!(s.images.len(), 1);
    assert_eq!(s.images[0].data, file);
    assert!(s.materials[0].base.is_some());
    let s = read_with(doc.as_bytes(), usize::MAX, &[("other.png", &file)]).unwrap();
    assert!(s.images.is_empty());
    assert_eq!(s.warnings.textures_unreadable, 1);
}

#[test]
fn views_over_one_image_are_not_copied_past_the_byte_limit() {
    // Five buffer views cover the same 5000 bytes holding a PNG header.
    let mut data = floats(&[0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0]);
    data.extend(floats(&[0.0, 0.0, 1.0, 0.0, 0.0, 1.0]));
    let mut image = png(16, 16);
    image.resize(5000, 0);
    data.extend(&image);
    let views: String = (0..5)
        .map(|_| ",{\"buffer\":0,\"byteOffset\":60,\"byteLength\":5000}")
        .collect();
    let images: Vec<String> = (2..7).map(|v| format!("{{\"bufferView\":{v}}}")).collect();
    let tex = |i: usize| format!("{{\"index\":{i}}}");
    let doc = document(
        &format!(
            "\"uri\":\"data:application/octet-stream;base64,{}\"",
            base64(&data)
        ),
        data.len(),
        &format!(
            "\"bufferViews\":[{{\"buffer\":0,\"byteOffset\":0,\"byteLength\":36}},\
             {{\"buffer\":0,\"byteOffset\":36,\"byteLength\":24}}{views}],\
             \"accessors\":[{{\"bufferView\":0,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"}},\
             {{\"bufferView\":1,\"componentType\":5126,\"count\":3,\"type\":\"VEC2\"}}],\
             \"meshes\":[{{\"primitives\":[{{\"attributes\":{{\"POSITION\":0,\"TEXCOORD_0\":1}},\"material\":0}}]}}]"
        ),
        &format!(
            "\"materials\":[{{\"pbrMetallicRoughness\":{{\"baseColorTexture\":{},\
             \"metallicRoughnessTexture\":{}}},\"emissiveTexture\":{},\"normalTexture\":{},\
             \"occlusionTexture\":{}}}],\"images\":[{}],\
             \"textures\":[{{\"source\":0}},{{\"source\":1}},{{\"source\":2}},{{\"source\":3}},{{\"source\":4}}],{}",
            tex(0),
            tex(1),
            tex(2),
            tex(3),
            tex(4),
            images.join(","),
            with_nodes(&[node("")])
        ),
    );
    let limits = TextureLimits {
        max_bytes: 12_000,
        max_size: u32::MAX,
        max_count: usize::MAX,
    };
    let s = read_with_limits(doc.as_bytes(), usize::MAX, &[], &limits).unwrap();
    assert_eq!(s.images.len(), 2);
    assert_eq!(s.warnings.textures_over_bytes, 3);
}
