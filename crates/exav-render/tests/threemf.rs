//! The 3MF reader on models built here: units, build items and their
//! transforms, components, materials, what is left out, and hostile files.

mod mesh_common;

use std::fmt::Write as _;
use std::io::{Cursor, Write as _};
use std::time::Duration;

use exav_render::mesh::{LengthUnit, Scene, TextureLimits, Wrap};
use exav_render::threemf::{Error, Limits, OTHER_OBJECT, read, read_model};
use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};
use mesh_common::*;

const NS: &str = "http://schemas.microsoft.com/3dmanufacturing/core/2015/02";
const START_PART: &str = "http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel";

/// A model with these `<model>` attributes, resources and build items.
fn model(attrs: &str, resources: &str, build: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><model {attrs} xmlns=\"{NS}\">\
         <resources>{resources}</resources><build>{build}</build></model>"
    )
}

/// An object holding the unit cube, its triangles outward; `tri` gives the
/// extra attributes of triangle `n`.
fn cube(id: u32, attrs: &str, tri: &dyn Fn(usize) -> String) -> String {
    let mut s = format!("<object id=\"{id}\" {attrs}><mesh><vertices>");
    for p in CUBE {
        write!(s, "<vertex x=\"{}\" y=\"{}\" z=\"{}\"/>", p[0], p[1], p[2]).unwrap();
    }
    s.push_str("</vertices><triangles>");
    let mut n = 0;
    for q in CUBE_QUADS {
        for t in [[q[0], q[1], q[2]], [q[0], q[2], q[3]]] {
            write!(
                s,
                "<triangle v1=\"{}\" v2=\"{}\" v3=\"{}\" {}/>",
                t[0],
                t[1],
                t[2],
                tri(n)
            )
            .unwrap();
            n += 1;
        }
    }
    s.push_str("</triangles></mesh></object>");
    s
}

fn plain_cube(id: u32) -> String {
    cube(id, "", &|_| String::new())
}

fn parse(xml: &str) -> Scene {
    read_model(xml.as_bytes(), &Limits::default()).unwrap()
}

/// A package of these parts.
fn package(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in parts {
        z.start_file(name, FileOptions::default().method(Method::Deflated))
            .unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn rels(target: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         <Relationship Target=\"{target}\" Id=\"rel0\" Type=\"{START_PART}\"/></Relationships>"
    )
}

#[test]
fn a_cube_is_twelve_triangles_enclosing_its_volume() {
    let xml = model("", &plain_cube(1), "<item objectid=\"1\"/>");
    let s = read(
        &package(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", rels("/3D/3dmodel.model").as_bytes()),
            ("3D/3dmodel.model", xml.as_bytes()),
        ]),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(s.triangles(), 12);
    assert_near(volume(&s), 1.0, "volume");
    assert_near(area(&s), 6.0, "area");
    assert_eq!(extent(&s), [[0.; 3], [1.; 3]]);
    assert_eq!(s.warnings, Default::default());
    assert_sound(&s);
    let m = s.stats().expect("figures");
    assert!(m.closed());
}

#[test]
fn a_bare_ampersand_in_a_text_does_not_stop_the_read() {
    let xml = model("", &plain_cube(1), "<item objectid=\"1\"/>").replace(
        "<resources>",
        "<metadata name=\"Title\">a & b</metadata><resources>",
    );
    assert_eq!(parse(&xml).triangles(), 12);
}

/// The cracked cube (see `cracked_faces`) as an object.
fn cracked_cube(sliver: bool) -> String {
    let mut s = String::from("<object id=\"1\"><mesh><vertices>");
    for p in CRACKED {
        write!(s, "<vertex x=\"{}\" y=\"{}\" z=\"{}\"/>", p[0], p[1], p[2]).unwrap();
    }
    s.push_str("</vertices><triangles>");
    for t in cracked_faces(sliver) {
        write!(
            s,
            "<triangle v1=\"{}\" v2=\"{}\" v3=\"{}\"/>",
            t[0], t[1], t[2]
        )
        .unwrap();
    }
    s.push_str("</triangles></mesh></object>");
    s
}

#[test]
fn a_triangle_of_no_area_is_not_drawn_but_closes_the_crack_it_lies_on() {
    let read_with = |sliver| parse(&model("", &cracked_cube(sliver), "<item objectid=\"1\"/>"));
    assert_the_sliver_closes_the_crack(&read_with(false), &read_with(true));
}

#[test]
fn triangles_of_no_area_count_against_the_budget() {
    // An object of one triangle and two of no area (a corner twice), used
    // twice: what the file stores fits the budget, its instances do not.
    let mut s = String::from("<object id=\"1\"><mesh><vertices>");
    for p in &CRACKED[..3] {
        write!(s, "<vertex x=\"{}\" y=\"{}\" z=\"{}\"/>", p[0], p[1], p[2]).unwrap();
    }
    s.push_str("</vertices><triangles><triangle v1=\"0\" v2=\"1\" v3=\"2\"/>");
    s.push_str(&"<triangle v1=\"0\" v2=\"0\" v3=\"1\"/>".repeat(2));
    s.push_str("</triangles></mesh></object>");
    s.push_str(
        "<object id=\"2\"><components><component objectid=\"1\"/>\
         <component objectid=\"1\"/></components></object>",
    );
    let xml = model("", &s, "<item objectid=\"2\"/>");
    let limits = |max_triangles| Limits {
        max_triangles,
        ..Limits::default()
    };
    let s = read_model(xml.as_bytes(), &limits(5)).unwrap();
    assert_eq!(s.triangles() + s.undrawn.len(), 5);
    assert_eq!(s.warnings.truncated, 1);
    let s = read_model(xml.as_bytes(), &limits(6)).unwrap();
    assert_eq!((s.triangles(), s.undrawn.len()), (2, 4));
    assert_eq!(s.warnings.truncated, 0);
}

#[test]
fn the_unit_is_the_files_and_millimeters_without_one() {
    let body = (plain_cube(1), "<item objectid=\"1\"/>");
    let unit = |attrs: &str| parse(&model(attrs, &body.0, body.1)).unit;
    assert_eq!(unit(""), Some(LengthUnit::Millimeter));
    for (name, expected, metres) in [
        ("micron", LengthUnit::Micron, 1e-6),
        ("millimeter", LengthUnit::Millimeter, 1e-3),
        ("centimeter", LengthUnit::Centimeter, 1e-2),
        ("inch", LengthUnit::Inch, 0.0254),
        ("foot", LengthUnit::Foot, 0.3048),
        ("meter", LengthUnit::Meter, 1.0),
    ] {
        let got = unit(&format!("unit=\"{name}\""));
        assert_eq!(got, Some(expected), "{name}");
        assert_eq!(got.unwrap().name(), name);
        assert_eq!(got.unwrap().metres(), metres);
    }
    // Not one of the six: the default.
    assert_eq!(unit("unit=\"parsec\""), Some(LengthUnit::Millimeter));
}

#[test]
fn a_build_item_is_placed_by_its_transform_with_points_as_row_vectors() {
    // A quarter turn about z, then a move of (10, 20, 30): the last three
    // numbers move the part.
    let xml = model(
        "",
        &plain_cube(1),
        "<item objectid=\"1\" transform=\"0 1 0 -1 0 0 0 0 1 10 20 30\"/>",
    );
    let s = parse(&xml);
    assert_eq!(extent(&s), [[9., 20., 30.], [10., 21., 31.]]);
    assert_near(volume(&s), 1.0, "volume");
}

#[test]
fn components_apply_the_childs_transform_first_and_the_parents_after() {
    // Cube 1, doubled along x by its component in 2, moved 10 along x by
    // its component in 3, and 5 along y by the item. Doubling and then
    // moving gives x in 10 to 12; moving and then doubling would give 20 to
    // 22.
    let resources = format!(
        "{}<object id=\"2\"><components>\
         <component objectid=\"1\" transform=\"2 0 0 0 1 0 0 0 1 0 0 0\"/></components></object>\
         <object id=\"3\"><components>\
         <component objectid=\"2\" transform=\"1 0 0 0 1 0 0 0 1 10 0 0\"/></components></object>",
        plain_cube(1)
    );
    let xml = model(
        "",
        &resources,
        "<item objectid=\"3\" transform=\"1 0 0 0 1 0 0 0 1 0 5 0\"/>",
    );
    let s = parse(&xml);
    assert_eq!(s.triangles(), 12);
    assert_eq!(extent(&s), [[10., 5., 0.], [12., 6., 1.]]);
}

#[test]
fn an_object_no_build_item_refers_to_is_not_drawn() {
    let resources = format!("{}{}", plain_cube(1), plain_cube(2));
    let xml = model("", &resources, "<item objectid=\"2\"/>");
    assert_eq!(parse(&xml).triangles(), 12);
    assert_eq!(parse(&model("", &resources, "")).triangles(), 0);
}

#[test]
fn a_mirroring_transform_keeps_the_faces_outward() {
    let xml = model(
        "",
        &plain_cube(1),
        "<item objectid=\"1\" transform=\"-1 0 0 0 1 0 0 0 1 0 0 0\"/>",
    );
    let s = parse(&xml);
    assert_eq!(extent(&s), [[-1., 0., 0.], [0., 1., 1.]]);
    assert_near(volume(&s), 1.0, "volume");
}

#[test]
fn base_materials_colour_the_triangles_by_their_own_group_or_their_objects() {
    let materials = "<basematerials id=\"7\">\
        <base name=\"red\" displaycolor=\"#FF0000\"/>\
        <base name=\"green\" displaycolor=\"#00ff00ff\"/>\
        <base name=\"blue\" displaycolor=\"#0000FF80\"/></basematerials>";
    // Triangles 0 and 1 name red; 2 and 3 green (the first corner counts);
    // the others take the object's blue.
    let object = cube(1, "pid=\"7\" pindex=\"2\"", &|n| match n {
        0 | 1 => "pid=\"7\" p1=\"0\"".to_string(),
        2 | 3 => "pid=\"7\" p1=\"1\" p2=\"0\" p3=\"0\"".to_string(),
        _ => String::new(),
    });
    let s = parse(&model(
        "",
        &format!("{materials}{object}"),
        "<item objectid=\"1\"/>",
    ));
    let colors = s.batches[0].colors.as_ref().expect("coloured");
    let of = |triangle: usize| -> [u8; 3] {
        let at = triangle * 9;
        let c = [colors[at], colors[at + 1], colors[at + 2]];
        assert!(
            colors[at..at + 9].chunks(3).all(|v| v == c),
            "corners differ"
        );
        c
    };
    assert_eq!([of(0), of(1)], [[255, 0, 0]; 2]);
    assert_eq!([of(2), of(3)], [[0, 255, 0]; 2]);
    assert_eq!(of(4), [0, 0, 255]);
    assert_eq!(of(11), [0, 0, 255]);
}

#[test]
fn support_objects_are_left_out_and_counted_and_other_ones_refused() {
    let resources = format!(
        "{}{}{}",
        cube(1, "type=\"support\"", &|_| String::new()),
        cube(2, "type=\"other\"", &|_| String::new()),
        cube(3, "type=\"solidsupport\"", &|_| String::new()),
    );
    let s = parse(&model(
        "",
        &resources,
        "<item objectid=\"1\"/><item objectid=\"2\"/><item objectid=\"3\"/><item objectid=\"9\"/>",
    ));
    // Only the solid support is drawn. The support is counted as left out;
    // the object of type other, and the one that is not there, are invalid.
    assert_eq!(s.triangles(), 12);
    assert_eq!(s.warnings.unsupported.get("support"), Some(&1));
    assert_eq!(s.warnings.invalid, 2);
}

#[test]
fn the_content_of_extensions_is_counted_and_a_component_in_another_part_is_not_resolved_here() {
    let xml = format!(
        "<model xmlns=\"{NS}\" \
         xmlns:m=\"http://schemas.microsoft.com/3dmanufacturing/material/2015/02\" \
         xmlns:p=\"http://schemas.microsoft.com/3dmanufacturing/production/2015/06\">\
         <resources><m:compositematerials id=\"4\" matid=\"1\" matindices=\"0\"/>{}\
         <object id=\"2\"><components>\
         <component objectid=\"1\" p:path=\"/3D/Objects/other.model\"/></components></object>\
         </resources><build><item objectid=\"2\"/><item objectid=\"1\"/>\
         <item objectid=\"1\" p:path=\"/3D/Objects/other.model\"/></build></model>",
        plain_cube(1)
    );
    let s = parse(&xml);
    // Object 1 is drawn once, by the second item: the component and the item
    // that name object 1 of another part draw nothing here.
    assert_eq!(s.triangles(), 12);
    assert_eq!(s.warnings.unsupported.get("compositematerials"), Some(&1));
    assert_eq!(s.warnings.unsupported.get("path"), Some(&2));
    assert_eq!(s.warnings.invalid, 0);
}

#[test]
fn a_model_of_nothing_but_what_is_not_drawn_names_it() {
    let b = "xmlns:b=\"http://schemas.microsoft.com/3dmanufacturing/beamlattice/2017/02\"";
    let object = "<object id=\"1\"><mesh><vertices><vertex x=\"0\" y=\"0\" z=\"0\"/></vertices>\
                  <b:beamlattice radius=\"1\"/></mesh></object>";
    let xml = model(b, object, "<item objectid=\"1\"/>");
    let e = read_model(xml.as_bytes(), &Limits::default()).unwrap_err();
    assert_eq!(e, Error::Unsupported("beam lattices".to_string()));
    assert_eq!(
        e.to_string(),
        "unsupported 3MF file: it needs beam lattices, not drawn"
    );
    // Beside a mesh, it is counted and the mesh drawn.
    let xml = model(
        b,
        &format!("{}{}", plain_cube(2), object),
        "<item objectid=\"1\"/><item objectid=\"2\"/>",
    );
    let s = parse(&xml);
    assert_eq!(s.triangles(), 12);
    assert_eq!(s.warnings.unsupported.get("beamlattice"), Some(&1));
}

#[test]
fn an_old_cura_model_is_read_in_its_own_namespace() {
    let xml = model("", &plain_cube(1), "<item objectid=\"1\"/>").replace(
        &format!("xmlns=\"{NS}\""),
        &format!(
            "xmlns=\"http://software.ultimaker.com/xml/cura/3mf/2015/10\" xmlns:cura=\"{NS}\""
        ),
    );
    assert_eq!(parse(&xml).triangles(), 12);
    // A group listed before what it groups, and one that names itself.
    let group = "<object id=\"2\"><components><component objectid=\"1\"/>\
                 <component objectid=\"2\"/></components></object>";
    let xml = model(
        "",
        &format!("{group}{}", plain_cube(1)),
        "<item objectid=\"2\"/>",
    )
    .replace(
        &format!("xmlns=\"{NS}\""),
        &format!(
            "xmlns=\"http://software.ultimaker.com/xml/cura/3mf/2015/10\" xmlns:cura=\"{NS}\""
        ),
    );
    let s = parse(&xml);
    assert_eq!((s.triangles(), s.warnings.invalid), (12, 1));
}

#[test]
fn a_part_encrypted_as_secure_content_says_is_said_to_be() {
    let secret: &[u8] = b"%3McF\0\x0c\0\0\0ciphertext";
    let whole = package(&[
        ("_rels/.rels", rels("/3D/3dmodel.model").as_bytes()),
        ("3D/3dmodel.model", secret),
    ]);
    assert_eq!(
        read(&whole, &Limits::default()).unwrap_err(),
        Error::Encrypted
    );
    let root = model(
        P,
        &plain_cube(2),
        "<item objectid=\"2\"/><item objectid=\"1\" p:path=\"/3D/other.model\"/>",
    );
    let part = package(&[
        ("_rels/.rels", rels("/3D/3dmodel.model").as_bytes()),
        ("3D/3dmodel.model", root.as_bytes()),
        ("3D/other.model", secret),
    ]);
    let s = read(&part, &Limits::default()).unwrap();
    assert_eq!(s.triangles(), 12);
    assert_eq!(s.warnings.unsupported.get("encrypted"), Some(&1));
    assert_eq!(s.warnings.invalid, 0);
}

#[test]
fn a_dtd_is_refused() {
    let bomb = format!(
        "<?xml version=\"1.0\"?><!DOCTYPE model [<!ENTITY a \"aaaaaaaaaa\">\
         <!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\">]>{}",
        model("unit=\"&b;\"", &plain_cube(1), "<item objectid=\"1\"/>")
    );
    let bomb = bomb.replace("<?xml version=\"1.0\" encoding=\"UTF-8\"?>", "");
    assert!(matches!(
        read_model(bomb.as_bytes(), &Limits::default()),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn a_component_can_only_name_an_object_defined_before_it() {
    // Object 1 names itself and object 2, which comes later; object 2 names
    // object 1. None of it can loop.
    let resources = "<object id=\"1\"><components>\
        <component objectid=\"1\"/><component objectid=\"2\"/></components></object>\
        <object id=\"2\"><components><component objectid=\"1\"/></components></object>";
    let xml = model(
        "",
        resources,
        "<item objectid=\"1\"/><item objectid=\"2\"/>",
    );
    let limits = Limits {
        max_triangles: 1000,
        ..Limits::default()
    };
    let s = within(Duration::from_secs(5), "references that go round", || {
        read_model(xml.as_bytes(), &limits).unwrap()
    });
    assert_eq!(s.triangles(), 0);
    // The two forward references; the one back is fine.
    assert_eq!(s.warnings.invalid, 2);
}

#[test]
fn components_that_multiply_are_stopped_by_the_work_budget() {
    // Object 1 has no triangle, so nothing is ever drawn and only the
    // components cost; each object after it names the one before ten times:
    // ten to the seventh instances of it, from seven objects, against the
    // million visits a budget of 10 triangles allows.
    let mut resources =
        String::from("<object id=\"1\"><mesh><vertices/><triangles/></mesh></object>");
    for id in 2..=8 {
        write!(resources, "<object id=\"{id}\"><components>").unwrap();
        for _ in 0..10 {
            write!(resources, "<component objectid=\"{}\"/>", id - 1).unwrap();
        }
        resources.push_str("</components></object>");
    }
    let xml = model("", &resources, "<item objectid=\"8\"/>");
    let limits = Limits {
        max_triangles: 10,
        ..Limits::default()
    };
    let s = within(Duration::from_secs(20), "components that multiply", || {
        read_model(xml.as_bytes(), &limits).unwrap()
    });
    assert_eq!(s.triangles(), 0);
    assert_eq!(s.warnings.truncated, 1);
}

#[test]
fn the_triangle_budget_cuts_the_model_and_bounds_what_is_kept_from_the_file() {
    let xml = model("", &plain_cube(1), "<item objectid=\"1\"/>");
    let limits = |max_triangles| Limits {
        max_triangles,
        ..Limits::default()
    };
    let s = read_model(xml.as_bytes(), &limits(5)).unwrap();
    assert_eq!(s.triangles(), 5);
    assert_eq!(s.warnings.truncated, 1);
    assert!(s.stats().unwrap().partial);
    // The cube of 12 triangles is defined before the one that is built: with
    // room for 14, the second keeps only 2 of its triangles, whatever is
    // left of the budget for drawing.
    let resources = format!("{}{}", plain_cube(1), plain_cube(2));
    let two = model("", &resources, "<item objectid=\"2\"/>");
    let s = read_model(two.as_bytes(), &limits(14)).unwrap();
    assert_eq!(s.triangles(), 2);
    assert_eq!(s.warnings.truncated, 1);
    // What the file holds fits, and the instances of it do not: two uses of
    // the cube against a budget of 20.
    let pair = "<object id=\"2\"><components><component objectid=\"1\"/>\
                <component objectid=\"1\"/></components></object>";
    let twice = model(
        "",
        &format!("{}{pair}", plain_cube(1)),
        "<item objectid=\"2\"/>",
    );
    let s = read_model(twice.as_bytes(), &limits(20)).unwrap();
    assert_eq!(s.triangles(), 20);
    assert_eq!(s.warnings.truncated, 1);
}

#[test]
fn a_part_past_the_limit_is_refused_whatever_it_inflates_from() {
    // 40 MB of white space deflates to a few kilobytes.
    let mut xml = model("", &plain_cube(1), "<item objectid=\"1\"/>");
    xml.push_str(&" ".repeat(40 << 20));
    let file = package(&[("3D/3dmodel.model", xml.as_bytes())]);
    assert!(file.len() < 1 << 20);
    let limits = |max_part_bytes| Limits {
        max_part_bytes,
        ..Limits::default()
    };
    assert_eq!(read(&file, &limits(1 << 20)).unwrap_err(), Error::TooLarge);
    assert_eq!(read(&file, &limits(64 << 20)).unwrap().triangles(), 12);
}

#[test]
fn the_model_part_is_the_start_part_relationship_else_the_default_name() {
    let xml = model("", &plain_cube(1), "<item objectid=\"1\"/>");
    let limits = Limits::default();
    // Named by the relationship, under a name nothing else would guess.
    let named = package(&[
        ("_rels/.rels", rels("/3D/Parts/main.model").as_bytes()),
        ("3D/Parts/main.model", xml.as_bytes()),
    ]);
    assert_eq!(read(&named, &limits).unwrap().triangles(), 12);
    // No relationships: the default name.
    let plain = package(&[("3D/3dmodel.model", xml.as_bytes())]);
    assert_eq!(read(&plain, &limits).unwrap().triangles(), 12);
    // A relationship to a part that is not there falls back to the default.
    let missing = package(&[
        ("_rels/.rels", rels("/3D/gone.model").as_bytes()),
        ("3D/3dmodel.model", xml.as_bytes()),
    ]);
    assert_eq!(read(&missing, &limits).unwrap().triangles(), 12);
    // No model at all, and not a package.
    let none = package(&[("readme.txt", b"hello")]);
    assert_eq!(read(&none, &limits).unwrap_err(), Error::NoModel);
    assert_eq!(read(b"not a zip", &limits).unwrap_err(), Error::NotZip);
}

#[test]
fn a_model_part_that_is_listed_and_cannot_be_inflated_is_unreadable_not_missing() {
    let xml = model("", &plain_cube(1), "<item objectid=\"1\"/>");
    let mut z = ZipWriter::new(Cursor::new(Vec::new()));
    z.start_file(
        "3D/3dmodel.model",
        FileOptions::default().method(Method::Stored),
    )
    .unwrap();
    z.write_all(xml.as_bytes()).unwrap();
    let mut file = z.finish().unwrap().into_inner();
    assert_eq!(read(&file, &Limits::default()).unwrap().triangles(), 12);
    // One byte of the stored part changed: its CRC-32 no longer fits.
    let at = file.windows(6).position(|w| w == b"<model").unwrap();
    file[at + 1] = b'M';
    assert_eq!(
        read(&file, &Limits::default()).unwrap_err(),
        Error::Unreadable
    );
}

#[test]
fn numbers_and_indices_that_are_not_usable_drop_their_triangles_and_the_rest_is_drawn() {
    let xml = model(
        "",
        "<object id=\"1\"><mesh><vertices>\
         <vertex x=\"0\" y=\"0\" z=\"0\"/><vertex x=\"1\" y=\"0\" z=\"0\"/>\
         <vertex x=\"0\" y=\"1\" z=\"0\"/><vertex x=\"nan\" y=\"1\" z=\"1\"/>\
         <vertex x=\"1e999\" y=\"1\" z=\"1\"/></vertices><triangles>\
         <triangle v1=\"0\" v2=\"1\" v3=\"2\"/>\
         <triangle v1=\"0\" v2=\"1\" v3=\"3\"/>\
         <triangle v1=\"0\" v2=\"1\" v3=\"4\"/>\
         <triangle v1=\"0\" v2=\"1\" v3=\"99\"/>\
         <triangle v1=\"0\" v2=\"1\"/></triangles></mesh></object>",
        "<item objectid=\"1\" transform=\"1 0 0\"/><item objectid=\"1\"/>",
    );
    let s = parse(&xml);
    assert_eq!(s.triangles(), 1);
    // The two vertices, the index, the missing one, and the transform.
    assert_eq!(s.warnings.invalid, 5);
    assert_sound(&s);
}

const P: &str = "xmlns:p=\"http://schemas.microsoft.com/3dmanufacturing/production/2015/06\"";
const M: &str = "xmlns:m=\"http://schemas.microsoft.com/3dmanufacturing/material/2015/02\"";

/// A package whose root model is `root`, with these other model parts.
fn with_parts(root: &str, others: &[(&str, &str)]) -> Vec<u8> {
    let rels = rels("/3D/3dmodel.model");
    let mut parts: Vec<(&str, &[u8])> = vec![
        ("_rels/.rels", rels.as_bytes()),
        ("3D/3dmodel.model", root.as_bytes()),
    ];
    parts.extend(others.iter().map(|(name, xml)| (*name, xml.as_bytes())));
    package(&parts)
}

/// A part of the production extension: the unit cube as object `id`, and no
/// build item, as the specification has it.
fn part_with_cube(attrs: &str, id: u32) -> String {
    model(attrs, &plain_cube(id), "")
}

const CUBE_PART: &str = "3D/Objects/cube.model";

fn read_all(file: &[u8]) -> Scene {
    read(file, &Limits::default()).unwrap()
}

#[test]
fn a_build_item_takes_its_object_from_the_part_its_path_names() {
    let root = model(
        P,
        "",
        "<item objectid=\"1\" p:path=\"/3D/Objects/cube.model\" transform=\"1 0 0 0 1 0 0 0 1 10 0 0\"/>",
    );
    let file = with_parts(&root, &[(CUBE_PART, &part_with_cube("", 1))]);
    let s = read_all(&file);
    assert_eq!(s.triangles(), 12);
    assert_eq!(extent(&s), [[10., 0., 0.], [11., 1., 1.]]);
    assert_near(volume(&s), 1.0, "volume");
    assert_eq!(s.warnings.unsupported.len(), 0);
    assert_eq!(s.warnings.invalid, 0);
    assert_sound(&s);
    // The same model with no package to read the part from names no part.
    let alone = read_model(root.as_bytes(), &Limits::default()).unwrap();
    assert_eq!(alone.triangles(), 0);
    assert_eq!(alone.warnings.unsupported.get("path"), Some(&1));
}

#[test]
fn a_component_takes_its_object_from_the_part_its_path_names() {
    // Object 1 is a triangle in the root and a cube in the other part. The
    // component that has a path is the cube, doubled along x and moved along
    // y; the other is the root's triangle.
    let triangle = "<object id=\"1\"><mesh><vertices><vertex x=\"0\" y=\"0\" z=\"0\"/>\
                    <vertex x=\"1\" y=\"0\" z=\"0\"/><vertex x=\"0\" y=\"1\" z=\"0\"/></vertices>\
                    <triangles><triangle v1=\"0\" v2=\"1\" v3=\"2\"/></triangles></mesh></object>";
    let root = model(
        P,
        &format!(
            "{triangle}<object id=\"2\"><components><component objectid=\"1\"/>\
             <component objectid=\"1\" p:path=\"/3D/Objects/cube.model\" \
             transform=\"2 0 0 0 1 0 0 0 1 0 5 0\"/></components></object>"
        ),
        "<item objectid=\"2\"/>",
    );
    let file = with_parts(&root, &[(CUBE_PART, &part_with_cube("", 1))]);
    let s = read_all(&file);
    assert_eq!(s.triangles(), 13);
    assert_eq!(extent(&s), [[0., 0., 0.], [2., 6., 1.]]);
    assert_near(volume(&s), 2.0, "volume");
    assert_eq!(s.warnings.invalid, 0);
}

#[test]
fn a_path_to_the_root_itself_finds_an_object_defined_before_as_any_component_does() {
    let at = |component: &str, objects: &str| {
        let root = model(
            P,
            &format!("{}{objects}", plain_cube(1)),
            &format!("<item objectid=\"{component}\"/>"),
        );
        read_all(&with_parts(&root, &[]))
    };
    let own = "<object id=\"2\"><components><component objectid=\"1\" \
               p:path=\"/3D/3dmodel.model\"/></components></object>";
    assert_eq!(at("2", own).triangles(), 12);
    // An object that comes later, or the object itself, would make a loop.
    let later = "<object id=\"2\"><components><component objectid=\"3\" \
                 p:path=\"/3D/3dmodel.model\"/></components></object>\
                 <object id=\"3\"><components><component objectid=\"2\"/></components></object>";
    let s = at("2", later);
    assert_eq!((s.triangles(), s.warnings.invalid), (0, 1));
    let itself = "<object id=\"2\"><components><component objectid=\"2\" \
                  p:path=\"/3D/3dmodel.model\"/></components></object>";
    let s = at("2", itself);
    assert_eq!((s.triangles(), s.warnings.invalid), (0, 1));
    // It is the root that is found, not a second copy of it read as another
    // part: object 1 here names the cube of a part, which only the root may.
    let root = model(
        P,
        "<object id=\"1\"><components><component objectid=\"1\" p:path=\"/3D/Objects/cube.model\"/></components></object>\
         <object id=\"2\"><components><component objectid=\"1\" p:path=\"/3D/3dmodel.model\"/></components></object>",
        "<item objectid=\"2\"/>",
    );
    let s = read_all(&with_parts(&root, &[(CUBE_PART, &part_with_cube("", 1))]));
    assert_eq!((s.triangles(), s.warnings.invalid), (12, 0));
}

#[test]
fn the_unit_of_a_part_is_converted_to_the_roots() {
    let read_units = |root: &str, part: &str| {
        let root = model(
            &format!("{P} {root}"),
            "",
            "<item objectid=\"1\" p:path=\"/3D/Objects/cube.model\"/>",
        );
        read_all(&with_parts(&root, &[(CUBE_PART, &part_with_cube(part, 1))]))
    };
    // A cube of 1 inch in a model of millimetres is 25.4 wide.
    let s = read_units("", "unit=\"inch\"");
    assert_eq!(s.unit, Some(LengthUnit::Millimeter));
    assert_near(extent(&s)[1][0], 25.4, "inch part in a millimeter model");
    // A cube of 1 millimetre in a model of inches.
    let s = read_units("unit=\"inch\"", "");
    assert_eq!(s.unit, Some(LengthUnit::Inch));
    assert_near(
        extent(&s)[1][0],
        1.0 / 25.4,
        "millimeter part in an inch model",
    );
    // The same unit is no conversion.
    assert_eq!(
        extent(&read_units("unit=\"foot\"", "unit=\"foot\""))[1][0],
        1.0
    );
}

#[test]
fn the_object_of_another_part_has_the_materials_of_that_part() {
    // Material 7 is red in the root and green in the other part, whose cube
    // uses it. The root's own group is not seen from there.
    let root = model(
        &format!("{P} {M}"),
        "<basematerials id=\"7\"><base name=\"red\" displaycolor=\"#FF0000\"/></basematerials>",
        "<item objectid=\"1\" p:path=\"/3D/Objects/cube.model\"/>",
    );
    let part = model(
        M,
        &format!(
            "<m:colorgroup id=\"7\"><m:color color=\"#00FF00\"/></m:colorgroup>{}",
            cube(1, "pid=\"7\" pindex=\"0\"", &|_| String::new())
        ),
        "",
    );
    let s = read_all(&with_parts(&root, &[(CUBE_PART, &part)]));
    let colors = s.batches[0].colors.as_ref().expect("coloured");
    assert!(colors.chunks(3).all(|c| c == [0, 255, 0]));
}

#[test]
fn another_part_has_no_build_and_names_no_part() {
    // Its build item would draw object 1 a second time; its component that
    // has a path is invalid and dropped, whatever the part it names.
    let part = model(
        P,
        &format!(
            "{}<object id=\"2\"><components><component objectid=\"1\"/>\
             <component objectid=\"1\" p:path=\"/3D/Objects/cube.model\"/></components></object>",
            plain_cube(1)
        ),
        "<item objectid=\"1\"/>",
    );
    let root = model(
        P,
        "",
        "<item objectid=\"2\" p:path=\"/3D/Objects/cube.model\"/>",
    );
    let s = read_all(&with_parts(&root, &[(CUBE_PART, &part)]));
    assert_eq!(s.triangles(), 12);
    assert_eq!(s.warnings.invalid, 1);
}

#[test]
fn a_part_that_is_missing_cannot_be_read_or_cannot_be_used_is_counted() {
    let body = |path: &str| {
        model(
            P,
            "",
            &format!(
                "<item objectid=\"1\" p:path=\"{path}\"/><item objectid=\"1\" p:path=\"{path}\"/><item objectid=\"1\"/>"
            ),
        )
    };
    // Missing: each reference to it is invalid.
    let s = read_all(&with_parts(&body("/3D/gone.model"), &[]));
    assert_eq!((s.triangles(), s.warnings.invalid), (0, 3));
    // An object the part does not have.
    let file = with_parts(
        &body(&format!("/{CUBE_PART}")),
        &[(CUBE_PART, &part_with_cube("", 9))],
    );
    let s = read_all(&file);
    assert_eq!((s.triangles(), s.warnings.invalid), (0, 3));
    // Not XML, not a model, or with a DTD: invalid once, for the part (and
    // once for the third item, whose object the root does not have).
    for xml in [
        "not xml at all <<<".to_string(),
        "<other xmlns=\"x\"/>".to_string(),
        "<!DOCTYPE model [<!ENTITY a \"b\">]><model/>".to_string(),
    ] {
        let s = read_all(&with_parts(
            &body(&format!("/{CUBE_PART}")),
            &[(CUBE_PART, &xml)],
        ));
        assert_eq!((s.triangles(), s.warnings.invalid), (0, 2), "{xml}");
    }
    // A name that is no path at all.
    let s = read_all(&with_parts(&body("/"), &[]));
    assert_eq!(s.warnings.invalid, 3);
}

#[test]
fn a_part_that_is_encrypted_or_cannot_be_inflated_is_left_out_and_said() {
    let root = model(
        P,
        "",
        "<item objectid=\"1\" p:path=\"/3D/Objects/cube.model\"/>",
    );
    let part = part_with_cube("", 1);
    let make = |options: FileOptions| {
        let mut z = ZipWriter::new(Cursor::new(Vec::new()));
        let deflated = || FileOptions::default().method(Method::Deflated);
        z.start_file("_rels/.rels", deflated()).unwrap();
        z.write_all(rels("/3D/3dmodel.model").as_bytes()).unwrap();
        z.start_file("3D/3dmodel.model", deflated()).unwrap();
        z.write_all(root.as_bytes()).unwrap();
        z.start_file(CUBE_PART, options).unwrap();
        z.write_all(part.as_bytes()).unwrap();
        z.finish().unwrap().into_inner()
    };
    let s = read_all(&make(FileOptions::default().zipcrypto(b"secret")));
    assert_eq!(s.triangles(), 0);
    assert_eq!(s.warnings.unsupported.get("encrypted"), Some(&1));
    assert!(!s.warnings.damaged);
    // One byte of the stored part changed: its CRC-32 no longer fits.
    let mut file = make(FileOptions::default().method(Method::Stored));
    assert_eq!(read_all(&file).triangles(), 12);
    let at = file.windows(6).position(|w| w == b"<model").unwrap();
    file[at + 1] = b'M';
    let s = read_all(&file);
    assert_eq!(s.triangles(), 0);
    assert!(s.warnings.damaged);
}

#[test]
fn the_parts_together_are_held_to_the_bytes_allowed_and_the_model_says_it_is_partial() {
    // Two cubes in two parts of about the same size: each fits alone, not
    // both.
    let root = model(
        P,
        "",
        "<item objectid=\"1\" p:path=\"/3D/Objects/a.model\"/>\
         <item objectid=\"1\" p:path=\"/3D/Objects/b.model\"/>",
    );
    let part = part_with_cube("", 1);
    let file = with_parts(
        &root,
        &[("3D/Objects/a.model", &part), ("3D/Objects/b.model", &part)],
    );
    let at = |bytes: usize| {
        read(
            &file,
            &Limits {
                max_part_bytes: bytes as u64,
                ..Limits::default()
            },
        )
        .unwrap()
    };
    let one = root.len() + part.len();
    let both = root.len() + 2 * part.len();
    let s = at(both);
    assert_eq!((s.triangles(), s.warnings.truncated), (24, 0));
    // The second does not fit in what the first left.
    let s = at(both - 1);
    assert_eq!((s.triangles(), s.warnings.truncated), (12, 1));
    assert!(s.stats().unwrap().partial);
    // Neither fits.
    let s = at(one - 1);
    assert_eq!((s.triangles(), s.warnings.truncated), (0, 1));
    // The root itself past the limit is no model.
    assert_eq!(
        read(
            &file,
            &Limits {
                max_part_bytes: 10,
                ..Limits::default()
            }
        )
        .unwrap_err(),
        Error::TooLarge
    );
}

#[test]
fn the_triangles_kept_from_the_parts_are_bounded_together_by_the_budget() {
    // Object 4 draws the cube of the part a; object 5, which nothing builds,
    // names the cube of the part b. Both parts are read: with room for 20
    // triangles, a keeps its 12 and b the 8 that are left.
    let root = model(
        P,
        "<object id=\"4\"><components><component objectid=\"1\" p:path=\"/3D/Objects/a.model\"/></components></object>\
         <object id=\"5\"><components><component objectid=\"1\" p:path=\"/3D/Objects/b.model\"/></components></object>",
        "<item objectid=\"4\"/>",
    );
    let part = part_with_cube("", 1);
    let file = with_parts(
        &root,
        &[("3D/Objects/a.model", &part), ("3D/Objects/b.model", &part)],
    );
    let at = |max_triangles| {
        let limits = Limits {
            max_triangles,
            ..Limits::default()
        };
        read(&file, &limits).unwrap()
    };
    let s = at(20);
    assert_eq!((s.triangles(), s.warnings.truncated), (12, 1));
    assert_eq!((at(24).triangles(), at(24).warnings.truncated), (12, 0));
}

#[test]
fn colour_groups_give_each_corner_of_a_triangle_its_colour() {
    // 0 red, 1 green, 2 blue. Triangle 0 has three, 1 has p1 alone (all
    // three corners take it), 2 has p1 and p2 (the third takes p1), 3 names
    // a colour that is not there for its second corner (it takes p1), 4 has
    // the object's pid and pindex.
    let colors = "<m:colorgroup id=\"3\"><m:color color=\"#FF0000FF\"/>\
                  <m:color color=\"#00FF00\"/><m:color color=\"#0000FF80\"/>\
                  <m:color color=\"nonsense\"/></m:colorgroup>";
    let object = cube(1, "pid=\"3\" pindex=\"2\"", &|n| match n {
        0 => "pid=\"3\" p1=\"0\" p2=\"1\" p3=\"2\"".to_string(),
        1 => "pid=\"3\" p1=\"1\"".to_string(),
        2 => "pid=\"3\" p1=\"2\" p2=\"0\"".to_string(),
        3 => "pid=\"3\" p1=\"0\" p2=\"99\" p3=\"3\"".to_string(),
        _ => String::new(),
    });
    let s = parse(&model(
        M,
        &format!("{colors}{object}"),
        "<item objectid=\"1\"/>",
    ));
    let at = s.batches[0].colors.as_ref().expect("coloured");
    let of = |t: usize| -> [[u8; 3]; 3] {
        let c = |k: usize| {
            [
                at[t * 9 + k * 3],
                at[t * 9 + k * 3 + 1],
                at[t * 9 + k * 3 + 2],
            ]
        };
        [c(0), c(1), c(2)]
    };
    let (r, g, b) = ([255, 0, 0], [0, 255, 0], [0, 0, 255]);
    assert_eq!(of(0), [r, g, b]);
    assert_eq!(of(1), [g, g, g]);
    assert_eq!(of(2), [b, r, b]);
    assert_eq!(of(3), [r, r, r]);
    assert_eq!(of(4), [b, b, b]);
    assert_eq!(s.warnings.unsupported.len(), 0);
}

#[test]
fn a_property_that_is_not_a_colour_group_or_base_material_colours_nothing() {
    // The group is a multi property, which is counted, so a triangle that
    // names it has no colour.
    let xml = model(
        M,
        &format!(
            "<m:multiproperties id=\"3\" pids=\"1\"><m:multi pindices=\"0\"/></m:multiproperties>{}",
            cube(1, "pid=\"3\" pindex=\"0\"", &|_| String::new())
        ),
        "<item objectid=\"1\"/>",
    );
    let s = parse(&xml);
    assert!(s.batches[0].colors.is_none());
    assert_eq!(s.warnings.unsupported.get("multiproperties"), Some(&1));
}

#[test]
fn a_file_of_a_slicer_with_objects_in_parts_of_their_own_is_read() {
    // The shape Bambu Studio, OrcaSlicer and PrusaSlicer write: a root with
    // metadata and a UUID on everything, objects made of components that name
    // the parts of /3D/Objects, a part of the other type that no build item
    // may reach, and files of the slicer's own beside the models.
    let root = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <model unit=\"millimeter\" xml:lang=\"en-US\" xmlns=\"{NS}\" \
         xmlns:BambuStudio=\"http://schemas.bambulab.com/package/2021\" {P} requiredextensions=\"p\">\
         <metadata name=\"Application\">Slicer-1</metadata>\
         <metadata name=\"Title\"></metadata>\
         <resources>\
         <object id=\"3\" p:UUID=\"00000001-61cb-4c03-9d28-80fed5dfa1dc\" type=\"model\"><components>\
         <component p:path=\"/3D/Objects/object_1.model\" objectid=\"1\" p:UUID=\"00010000-b206-40ff-9872-83e8017abed1\" \
         transform=\"1 0 0 0 1 0 0 0 1 0 0 0\"/>\
         <component p:path=\"/3D/Objects/object_1.model\" objectid=\"2\" p:UUID=\"00010001-b206-40ff-9872-83e8017abed1\" \
         transform=\"1 0 0 0 1 0 0 0 1 5 0 0\"/>\
         </components></object></resources>\
         <build p:UUID=\"2c7c17d8-22b5-4d84-8a50-afdf3ec1c3ab\">\
         <item objectid=\"3\" p:UUID=\"00000003-b1ec-4553-aec9-835e5b724bb4\" \
         transform=\"1 0 0 0 1 0 0 0 1 100 100 0\" printable=\"1\"/></build></model>"
    );
    let part = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <model unit=\"millimeter\" xml:lang=\"en-US\" xmlns=\"{NS}\" {P}><metadata name=\"BambuStudio:3mfVersion\">1</metadata>\
         <resources>{}{}</resources><build/></model>",
        cube(
            1,
            "p:UUID=\"00010000-81cb-4c03-9d28-80fed5dfa1dc\" type=\"model\"",
            &|_| String::new()
        ),
        cube(
            2,
            "p:UUID=\"00010001-81cb-4c03-9d28-80fed5dfa1dc\" type=\"other\"",
            &|_| String::new()
        ),
    );
    let objects_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         <Relationship Target=\"/3D/Objects/object_1.model\" Id=\"rel-1\" Type=\"{START_PART}\"/></Relationships>"
    );
    let file = package(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("_rels/.rels", rels("/3D/3dmodel.model").as_bytes()),
        ("3D/3dmodel.model", root.as_bytes()),
        ("3D/_rels/3dmodel.model.rels", objects_rels.as_bytes()),
        ("3D/Objects/object_1.model", part.as_bytes()),
        ("Metadata/model_settings.config", b"<config/>"),
        ("Metadata/plate_1.png", b"\x89PNG"),
    ]);
    let s = read_all(&file);
    // The cube, moved to the item. The object of type other is not drawn:
    // a build item may not reach it, even through a component. It is said,
    // under a key of its own, and is not an invalid reference.
    assert_eq!(s.triangles(), 12);
    assert_eq!(extent(&s), [[100., 100., 0.], [101., 101., 1.]]);
    assert_eq!(
        s.warnings.unsupported.iter().collect::<Vec<_>>(),
        [(&OTHER_OBJECT.to_string(), &1)]
    );
    assert_eq!(s.warnings.invalid, 0);
    assert_eq!(s.elements.len(), 1);
}

#[test]
fn an_object_of_type_other_through_a_component_is_counted_apart_from_unknown_extensions() {
    // One element of an extension that has no name here, and one object of
    // type other that a component names, twice over (two items).
    let resources = format!(
        "<m:future id=\"4\"/>{}<object id=\"2\"><components><component objectid=\"1\"/>\
         </components></object>",
        cube(1, "type=\"other\"", &|_| String::new())
    );
    let s = parse(&model(
        M,
        &resources,
        "<item objectid=\"2\"/><item objectid=\"2\"/>",
    ));
    assert_eq!(s.triangles(), 0);
    assert_eq!(s.warnings.unsupported.get("other"), Some(&1));
    assert_eq!(s.warnings.unsupported.get(OTHER_OBJECT), Some(&2));
    assert_eq!(s.warnings.invalid, 0);
    // From a build item it stays an invalid reference, as the specification
    // has it.
    let direct = parse(&model(
        "",
        &cube(1, "type=\"other\"", &|_| String::new()),
        "<item objectid=\"1\"/>",
    ));
    assert_eq!(direct.warnings.invalid, 1);
    assert!(direct.warnings.unsupported.is_empty());
}

/// The header of a PNG of this size: all the reader looks at.
fn png(w: u32, h: u32) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    v.extend(w.to_be_bytes());
    v.extend(h.to_be_bytes());
    v.extend([8, 6, 0, 0, 0, 0, 0, 0, 0]);
    v
}

/// A cube whose first six triangles name the three coordinates of texture
/// group 2, whose texture is the part `3D/Textures/t.png`: its model, and a
/// package of it with `image` as that part (none when it is not given).
fn textured_cube(image: Option<&[u8]>) -> (String, Vec<u8>) {
    let resources = format!(
        "<m:texture2d id=\"1\" path=\"/3D/Textures/t.png\" contenttype=\"image/png\" \
          tilestyleu=\"clamp\" tilestylev=\"mirror\" filter=\"nearest\"/>\
         <m:texture2dgroup id=\"2\" texid=\"1\"><m:tex2coord u=\"0\" v=\"0\"/>\
         <m:tex2coord u=\"1\" v=\"0.25\"/><m:tex2coord u=\"0.5\" v=\"1\"/></m:texture2dgroup>{}",
        cube(1, "", &|n| if n < 6 {
            "pid=\"2\" p1=\"0\" p2=\"1\" p3=\"2\"".to_string()
        } else {
            String::new()
        })
    );
    let root = model(M, &resources, "<item objectid=\"1\"/>");
    let rels = rels("/3D/3dmodel.model");
    let mut parts: Vec<(&str, &[u8])> = vec![
        ("_rels/.rels", rels.as_bytes()),
        ("3D/3dmodel.model", root.as_bytes()),
    ];
    if let Some(image) = image {
        parts.push(("3D/Textures/t.png", image));
    }
    let file = package(&parts);
    (root, file)
}

#[test]
fn a_texture_of_the_package_dresses_the_triangles_that_name_its_coordinates() {
    let image = png(4, 4);
    let (_, file) = textured_cube(Some(&image));
    let s = read_all(&file);
    assert_eq!(s.warnings, Default::default());
    assert_eq!(s.triangles(), 12);
    assert_eq!(s.images.len(), 1);
    assert_eq!(s.images[0].data, image);
    // The textured triangles are a batch of their own, the others the plain one.
    assert_eq!(s.batches.len(), 2);
    let map = s.materials[s.batches[0].material.unwrap() as usize]
        .base
        .unwrap();
    assert_eq!(map.image, 0);
    assert_eq!((map.wrap_s, map.wrap_t), (Wrap::Clamp, Wrap::Mirror));
    assert!(map.nearest);
    assert_eq!(s.batches[1].material, None);
    assert!(s.batches[1].uvs[0].is_empty());
    // The coordinates start at the bottom of the image, and are turned to
    // start at the top.
    let uvs = &s.batches[0].uvs[0];
    assert_eq!(uvs.len(), 6 * 3 * 2);
    assert_eq!(uvs[..6], [0.0, 1.0, 1.0, 0.75, 0.5, 0.0]);
    assert!(uvs.chunks(6).all(|t| *t == uvs[..6]));
}

#[test]
fn a_texture_that_is_missing_or_unusable_leaves_its_triangles_plain_and_is_counted() {
    let plain = |s: &Scene| {
        assert_eq!(s.triangles(), 12);
        assert_eq!(s.batches.len(), 1);
        assert_eq!(s.batches[0].material, None);
        assert!(s.materials.is_empty() && s.images.is_empty());
        assert_eq!(s.warnings.textures_unreadable, 1);
    };
    // Not in the package.
    let (root, file) = textured_cube(None);
    plain(&read_all(&file));
    // No package to be in.
    plain(&parse(&root));
    // Not an image.
    plain(&read_all(&textured_cube(Some(b"not an image")).1));
    // Past the bytes the texture parts may hold.
    let image = png(4, 4);
    let limits = Limits {
        max_image_bytes: image.len() as u64 - 1,
        ..Limits::default()
    };
    plain(&read(&textured_cube(Some(&image)).1, &limits).unwrap());
    let limits = Limits {
        max_image_bytes: image.len() as u64,
        ..Limits::default()
    };
    let s = read(&textured_cube(Some(&image)).1, &limits).unwrap();
    assert_eq!(s.images.len(), 1);
}

#[test]
fn the_texture_limits_hold_the_images_of_a_3mf() {
    let image = png(8, 4);
    let file = textured_cube(Some(&image)).1;
    let at = |textures: TextureLimits| {
        let limits = Limits {
            textures,
            ..Limits::default()
        };
        read(&file, &limits).unwrap()
    };
    let s = at(TextureLimits {
        max_size: 2,
        ..TextureLimits::default()
    });
    assert_eq!(s.images[0].target, (2, 1));
    assert_eq!(s.warnings.textures_scaled, 1);
    let s = at(TextureLimits {
        max_bytes: 100,
        ..TextureLimits::default()
    });
    assert!(s.images.is_empty());
    assert_eq!(s.warnings.textures_over_bytes, 1);
    assert!(s.materials.iter().all(|m| m.base.is_none()));
}
