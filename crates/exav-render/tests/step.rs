//! The STEP reader against the closed-form figures of the files
//! `make-step.py` (in @exav/viewer's demo) writes: per part its volume, area,
//! extents and colour, placements and units applied, and hostile structure
//! bounded.

use std::f64::consts::PI;

use exav_render::mesh::Scene;
use exav_render::step::{ANNOTATIONS, Limits, read};

fn file(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/step/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("fixture")
}

fn scene(text: &str) -> Scene {
    read(text.as_bytes(), &Limits::default()).expect("read")
}

#[derive(Debug)]
struct Stats {
    class: String,
    min: [f64; 3],
    max: [f64; 3],
    area: f64,
    volume: f64,
    colors: Vec<Option<[f32; 4]>>,
}

/// Per element, in millimetres.
fn stats(s: &Scene) -> Vec<Stats> {
    s.elements
        .iter()
        .map(|e| {
            let mut st = Stats {
                class: e.class.clone(),
                min: [f64::INFINITY; 3],
                max: [f64::NEG_INFINITY; 3],
                area: 0.0,
                volume: 0.0,
                colors: Vec::new(),
            };
            let mut about: Option<[f64; 3]> = None;
            for r in &e.ranges {
                let b = &s.batches[r.batch as usize];
                st.colors.push(b.color);
                let p = |i: u32| -> [f64; 3] {
                    std::array::from_fn(|k| {
                        (f64::from(b.positions[i as usize * 3 + k]) + s.origin[k]) * 1000.0
                    })
                };
                for t in b.indices[r.first as usize..(r.first + r.count) as usize]
                    .as_chunks::<3>()
                    .0
                {
                    let q = [p(t[0]), p(t[1]), p(t[2])];
                    for q in q {
                        for k in 0..3 {
                            st.min[k] = st.min[k].min(q[k]);
                            st.max[k] = st.max[k].max(q[k]);
                        }
                    }
                    let o = *about.get_or_insert(q[0]);
                    let [a, b, c] = q.map(|v| [v[0] - o[0], v[1] - o[1], v[2] - o[2]]);
                    let u = [b[0] - a[0], b[1] - a[1], b[2] - a[2]];
                    let v = [c[0] - a[0], c[1] - a[1], c[2] - a[2]];
                    let n = [
                        u[1] * v[2] - u[2] * v[1],
                        u[2] * v[0] - u[0] * v[2],
                        u[0] * v[1] - u[1] * v[0],
                    ];
                    st.area += (n[0] * n[0] + n[1] * n[1] + n[2] * n[2]).sqrt() / 2.0;
                    st.volume += (a[0] * (b[1] * c[2] - b[2] * c[1])
                        + a[1] * (b[2] * c[0] - b[0] * c[2])
                        + a[2] * (b[0] * c[1] - b[1] * c[0]))
                        / 6.0;
                }
            }
            st
        })
        .collect()
}

/// Within `share` of `want`: a curved face's chords cut inside it.
#[track_caller]
fn near(got: f64, want: f64, share: f64) {
    assert!(
        (got - want).abs() <= want.abs() * share,
        "{got} is not {want}"
    );
}

#[track_caller]
fn extents(s: &Stats, min: [f64; 3], max: [f64; 3]) {
    for k in 0..3 {
        assert!(
            (s.min[k] - min[k]).abs() < 0.06 && (s.max[k] - max[k]).abs() < 0.06,
            "{}: {:?}..{:?} is not {min:?}..{max:?}",
            s.class,
            s.min,
            s.max
        );
    }
}

#[track_caller]
fn colored(s: &Stats, rgb: [f32; 3]) {
    let want = Some([rgb[0], rgb[1], rgb[2], 1.0]);
    assert!(s.colors.contains(&want), "{}: {:?}", s.class, s.colors);
}

fn frustum(a: f64, b: f64, h: f64) -> f64 {
    PI * h / 3.0 * (a * a + a * b + b * b)
}

#[test]
fn an_assembly_places_its_parts_and_names_them() {
    let s = scene(&file("bracket.step"));
    let w = &s.warnings;
    assert!(
        w.unsupported.is_empty() && w.invalid == 0 && w.truncated == 0,
        "{w:?}"
    );
    let st = stats(&s);
    let classes: Vec<&str> = st.iter().map(|s| s.class.as_str()).collect();
    assert_eq!(
        classes,
        ["Plate", "Pin", "Pin", "Knob / Post", "Knob / Ball"]
    );
    let names: Vec<&str> = s.elements.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["Plate", "Pin", "Pin", "Post", "Ball"]);
    assert_eq!(s.nodes.len(), 2);
    assert_eq!(s.nodes[1].name, "Knob");
    assert_eq!(s.nodes[1].parent, Some(0));
    assert_eq!(s.elements[3].node, Some(1));

    extents(&st[0], [0.0, 0.0, 0.0], [60.0, 40.0, 5.0]);
    near(
        st[0].volume,
        60.0 * 40.0 * 5.0 - 2.0 * PI * 16.0 * 5.0,
        0.002,
    );
    colored(&st[0], [0.35, 0.45, 0.6]);
    // One face of the plate has its own colour.
    colored(&st[0], [0.85, 0.75, 0.2]);

    extents(&st[1], [8.2, 16.2, -3.0], [15.8, 23.8, 13.0]);
    extents(&st[2], [44.2, 16.2, -3.0], [51.8, 23.8, 13.0]);
    near(st[2].volume, PI * 3.8 * 3.8 * 16.0, 0.01);
    colored(&st[2], [0.75, 0.75, 0.78]);

    extents(&st[3], [22.0, 12.0, 5.0], [38.0, 28.0, 15.0]);
    near(st[3].volume, frustum(8.0, 4.0, 10.0), 0.01);
    extents(&st[4], [24.0, 14.0, 13.0], [36.0, 26.0, 25.0]);
    near(st[4].volume, 4.0 / 3.0 * PI * 216.0, 0.02);
}

#[test]
fn each_surface_has_the_volume_of_its_shape() {
    let s = scene(&file("shapes.step"));
    let w = &s.warnings;
    assert!(w.unsupported.is_empty() && w.invalid == 0, "{w:?}");
    let st = stats(&s);
    let of = |name: &str| st.iter().find(|s| s.class == name).expect("part");
    near(of("Torus").volume, 2.0 * PI * PI * 10.0 * 9.0, 0.03);
    near(of("Revolved").volume, frustum(5.0, 10.0, 10.0), 0.01);
    near(of("Extruded").volume, PI * 100.0 / 2.0 * 10.0, 0.01);
    // 20 by 20 by 5, and under the bump a ninth of 20 by 20 by 9.
    near(of("Spline").volume, 2000.0 + 400.0 * 9.0 / 9.0, 0.01);
    // The window is cut out across the seam: 2 pi r h, less its arc by 10.
    near(
        of("Window").area,
        2.0 * PI * 10.0 * 20.0 - 10.0 * PI / 3.0 * 10.0,
        0.005,
    );
    assert_eq!(triangles_in_window(&s), 0);
    // Of triangles that follow the surface, not a fine net of slivers.
    let triangles: u32 = s
        .elements
        .iter()
        .find(|e| e.name == "Window")
        .expect("part")
        .ranges
        .iter()
        .map(|r| r.count / 3)
        .sum();
    assert!(triangles < 500, "{triangles}");
}

/// The types that list no knots have the ones ISO 10303-42 implies: written
/// as one of them, a surface with its ends repeated is the same surface.
#[test]
fn a_spline_surface_without_listed_knots_is_read() {
    let text = file("shapes.step");
    let listed = "#346=B_SPLINE_SURFACE_WITH_KNOTS('',2,2,((#337,#338,#339),(#340,#341,#342),(#343,#344,#345)),.UNSPECIFIED.,.F.,.F.,.F.,(3,3),(3,3),(0.,1.),(0.,1.),.UNSPECIFIED.);";
    assert!(text.contains(listed), "fixture changed");
    let points = "((#337,#338,#339),(#340,#341,#342),(#343,#344,#345)),.UNSPECIFIED.,.F.,.F.,.F.";
    for other in [
        format!("#346=QUASI_UNIFORM_SURFACE('',2,2,{points});"),
        format!("#346=BEZIER_SURFACE('',2,2,{points});"),
        format!(
            "#346=(BOUNDED_SURFACE()B_SPLINE_SURFACE(2,2,{points})QUASI_UNIFORM_SURFACE()SURFACE());"
        ),
    ] {
        let s = scene(&text.replace(listed, &other));
        let w = &s.warnings;
        assert!(w.unsupported.is_empty() && w.invalid == 0, "{other} {w:?}");
        let st = stats(&s);
        let spline = st.iter().find(|s| s.class == "Spline").expect("part");
        near(spline.volume, 2000.0 + 400.0 * 9.0 / 9.0, 0.01);
    }
}

/// Triangles of the "Window" part whose middle is inside the window: within
/// 29 degrees of the seam, between z = 5 and 15.
fn triangles_in_window(s: &Scene) -> usize {
    let e = s
        .elements
        .iter()
        .find(|e| e.name == "Window")
        .expect("part");
    let mut n = 0;
    for r in &e.ranges {
        let b = &s.batches[r.batch as usize];
        for t in b.indices[r.first as usize..(r.first + r.count) as usize]
            .as_chunks::<3>()
            .0
        {
            let mid: [f64; 3] = std::array::from_fn(|k| {
                t.iter()
                    .map(|&i| (f64::from(b.positions[i as usize * 3 + k]) + s.origin[k]) * 1000.0)
                    .sum::<f64>()
                    / 3.0
            });
            // The fifth part of the assembly stands at x = 160.
            let angle = mid[1].atan2(mid[0] - 160.0).to_degrees();
            n += usize::from(angle.abs() < 29.0 && mid[2] > 5.1 && mid[2] < 14.9);
        }
    }
    n
}

#[test]
fn inches_and_degrees_are_applied() {
    let st = stats(&scene(&file("inches.step")));
    extents(&st[0], [0.0, 0.0, 0.0], [25.4, 50.8, 76.2]);
    extents(&st[1], [76.2, -50.8, 0.0], [177.8, 50.8, 25.4]);
    near(st[1].volume, frustum(50.8, 25.4, 25.4), 0.01);
}

#[test]
fn mapped_items_show_a_shape_where_they_put_it() {
    let s = scene(&file("mapped.step"));
    let st = stats(&s);
    assert_eq!(st.len(), 1);
    // Standing at the origin, and lying along X from x = 20.
    extents(&st[0], [-2.0, -2.0, -2.0], [30.0, 2.0, 10.0]);
    near(st[0].volume, 2.0 * PI * 4.0 * 10.0, 0.01);
    colored(&st[0], [1.0, 0.0, 0.0]);
    assert!(st[0].colors.contains(&None), "{:?}", st[0].colors);
}

#[test]
fn what_is_not_drawn_is_counted() {
    let text = file("mapped.step").replace(
        "ENDSEC;\nEND-ISO",
        "#900=DIMENSIONAL_LOCATION_WITH_PATH_REPRESENTATION('',$);\n\
         #901=POSITION_TOLERANCE('',$,$,$);\n\
         #902=GEOMETRIC_CURVE_SET('',());\n\
         #903=SHAPE_REPRESENTATION('',(#902),$);\n\
         #904=SHAPE_DEFINITION_REPRESENTATION(#905,#903);\n\
         #905=PRODUCT_DEFINITION_SHAPE('','',#906);\n\
         #906=PRODUCT_DEFINITION('','',$,$);\nENDSEC;\nEND-ISO",
    );
    let text = text.replace(
        "#906=PRODUCT_DEFINITION",
        "#907=PRODUCT_DEFINITION('','',$,$);\n#906=PRODUCT_DEFINITION",
    );
    let s = scene(&text);
    assert_eq!(s.warnings.unsupported[ANNOTATIONS], 2);
    assert_eq!(s.warnings.unsupported["GEOMETRIC_CURVE_SET"], 1);
}

#[test]
fn occurrences_are_bounded() {
    let text = file("bracket.step");
    let all = scene(&text).elements.len();
    let limits = Limits {
        max_parts: 3,
        ..Limits::default()
    };
    let s = read(text.as_bytes(), &limits).expect("read");
    assert!(
        s.elements.len() < all && s.warnings.truncated > 0,
        "{:?}",
        s.warnings
    );
    let limits = Limits {
        max_parts: usize::MAX,
        ..Limits::default()
    };
    assert_eq!(
        read(text.as_bytes(), &limits).expect("read").elements.len(),
        all
    );

    // Without its assembly, every product is a root of its own.
    let roots: String = text
        .lines()
        .filter(|l| !l.contains("NEXT_ASSEMBLY_USAGE_OCCURRENCE"))
        .map(|l| format!("{l}\n"))
        .collect();
    let limits = Limits {
        max_parts: 2,
        ..Limits::default()
    };
    let s = read(roots.as_bytes(), &limits).expect("read");
    assert_eq!((s.elements.len(), s.warnings.truncated > 0), (2, true));
}

#[test]
fn long_names_are_cut() {
    let long = "n".repeat(100_000);
    let text = file("bracket.step").replace(
        "PRODUCT('Knob','Knob'",
        &format!("PRODUCT('{long}','{long}'"),
    );
    let s = scene(&text);
    assert!(s.nodes[1].name.len() <= 128, "{}", s.nodes[1].name.len());
    assert!(s.elements.iter().all(|e| e.name.len() <= 128));

    // Eight levels of long names, a triangle at the bottom: the path is cut too.
    let text = doubling(8)
        .replace(
            "PRODUCT_DEFINITION('','',$,$)",
            "PRODUCT_DEFINITION('','',#60,$)",
        )
        .replace(
            "DATA;\n",
            &format!(
                "DATA;\n#60=PRODUCT_DEFINITION_FORMATION('','',#61);\n\
                 #61=PRODUCT('{long}','{long}','',$);\n\
                 #50=SHELL_BASED_SURFACE_MODEL('',(#51));\n#51=OPEN_SHELL('',(#52));\n\
                 #52=FACE('',(#53));\n#53=FACE_OUTER_BOUND('',#54,.T.);\n\
                 #54=POLY_LOOP('',(#1,#55,#56));\n\
                 #55=CARTESIAN_POINT('',(1.,0.,0.));\n#56=CARTESIAN_POINT('',(0.,1.,0.));\n"
            ),
        )
        // The representation of the last level.
        .replace(
            "#262=SHAPE_REPRESENTATION('',(#2),$)",
            "#262=SHAPE_REPRESENTATION('',(#2,#50),$)",
        );
    let s = scene(&text);
    assert_eq!(s.elements.len(), 256, "{:?}", s.warnings);
    let longest = s.elements.iter().map(|e| e.class.len()).max().unwrap_or(0);
    assert!(longest > 256 && longest <= 512, "{longest}");
}

#[test]
fn triangles_are_bounded() {
    let limits = Limits {
        max_triangles: 100,
        ..Limits::default()
    };
    let s = read(file("bracket.step").as_bytes(), &limits).expect("read");
    assert!(
        s.triangles() <= 100 && s.warnings.truncated > 0,
        "{:?}",
        s.warnings
    );
}

/// An assembly of `depth` levels, each holding the one below twice: two to
/// the power `depth` occurrences from a few records.
fn doubling(depth: usize) -> String {
    let mut lines = vec![
        "#1=CARTESIAN_POINT('',(0.,0.,0.));".to_string(),
        "#2=AXIS2_PLACEMENT_3D('',#1,$,$);".to_string(),
        "#3=ITEM_DEFINED_TRANSFORMATION('','',#2,#2);".to_string(),
    ];
    for level in 0..=depth {
        // Definition, shape, representation of this level.
        let d = 100 + level * 20;
        lines.push(format!("#{d}=PRODUCT_DEFINITION('','',$,$);"));
        lines.push(format!("#{}=PRODUCT_DEFINITION_SHAPE('','',#{d});", d + 1));
        lines.push(format!("#{}=SHAPE_REPRESENTATION('',(#2),$);", d + 2));
        lines.push(format!(
            "#{}=SHAPE_DEFINITION_REPRESENTATION(#{},#{});",
            d + 3,
            d + 1,
            d + 2
        ));
        if level == depth {
            break;
        }
        let child = d + 20;
        for (i, at) in [d + 4, d + 8].into_iter().enumerate() {
            lines.push(format!(
                "#{at}=NEXT_ASSEMBLY_USAGE_OCCURRENCE('{i}','','',#{d},#{child},$);"
            ));
            lines.push(format!(
                "#{}=PRODUCT_DEFINITION_SHAPE('','',#{at});",
                at + 1
            ));
            lines.push(format!(
                "#{}=(REPRESENTATION_RELATIONSHIP('','',#{},#{})REPRESENTATION_RELATIONSHIP_WITH_TRANSFORMATION(#3)SHAPE_REPRESENTATION_RELATIONSHIP());",
                at + 2,
                child + 2,
                d + 2
            ));
            lines.push(format!(
                "#{}=CONTEXT_DEPENDENT_SHAPE_REPRESENTATION(#{},#{});",
                at + 3,
                at + 2,
                at + 1
            ));
        }
    }
    format!(
        "ISO-10303-21;\nHEADER;\nFILE_SCHEMA(('AUTOMOTIVE_DESIGN'));\nENDSEC;\nDATA;\n{}\nENDSEC;\nEND-ISO-10303-21;\n",
        lines.join("\n")
    )
}

#[test]
fn a_doubling_assembly_stops_at_the_part_limit() {
    let limits = Limits {
        max_parts: 1000,
        ..Limits::default()
    };
    let s = read(doubling(30).as_bytes(), &limits).expect("read");
    assert!(s.nodes.len() <= 1000, "{}", s.nodes.len());
    assert!(s.warnings.truncated > 0);
}

#[test]
fn loops_of_references_end() {
    // An assembly inside itself, a shell of itself, a curve of itself.
    let text = doubling(2).replace("#120,#140,$", "#120,#120,$");
    let s = scene(&text);
    assert!(s.warnings.invalid > 0, "{:?}", s.warnings);
    let loops = "ISO-10303-21;\nHEADER;\nFILE_SCHEMA(('AP214'));\nENDSEC;\nDATA;\n\
        #1=SHELL_BASED_SURFACE_MODEL('',(#2));\n\
        #2=ORIENTED_OPEN_SHELL('',*,#2,.T.);\n\
        #3=SHAPE_REPRESENTATION('',(#1,#4),$);\n\
        #4=MAPPED_ITEM('',#5,#6);\n\
        #5=REPRESENTATION_MAP(#6,#3);\n\
        #6=AXIS2_PLACEMENT_3D('',#7,$,$);\n\
        #7=CARTESIAN_POINT('',(0.,0.,0.));\n\
        ENDSEC;\nEND-ISO-10303-21;\n";
    let s = scene(loops);
    assert!(
        s.elements.is_empty() && s.warnings.invalid > 0,
        "{:?}",
        s.warnings
    );
}

/// Work that would grow with the square of the file, many minutes for these.
#[test]
fn many_parts_of_one_shape_end() {
    const N: usize = 20_000;
    let file = |lines: String| {
        format!(
            "ISO-10303-21;\nHEADER;\nFILE_SCHEMA(('AP214'));\nENDSEC;\nDATA;\n{lines}ENDSEC;\nEND-ISO-10303-21;\n"
        )
    };
    // Representations linked in a chain, and no product.
    let chain: String = (1..=N)
        .map(|i| {
            format!(
                "#{i}=SHAPE_REPRESENTATION('',(),$);\n#{}=SHAPE_REPRESENTATION_RELATIONSHIP('','',#{i},#{});\n",
                N + i,
                i % N + 1
            )
        })
        .collect();
    let s = scene(&file(chain.clone()));
    assert_eq!((s.elements.len(), s.warnings.invalid), (0, 0));

    // The same, as the shape of every part of an assembly, none placed.
    let (root, shape, used) = (3 * N, 4 * N, 5 * N);
    let parts: String = (1..=N)
        .map(|i| {
            format!(
                "#{0}=PRODUCT_DEFINITION('','',$,$);\n#{1}=PRODUCT_DEFINITION_SHAPE('','',#{0});\n\
                 #{2}=SHAPE_DEFINITION_REPRESENTATION(#{1},#{i});\n\
                 #{3}=NEXT_ASSEMBLY_USAGE_OCCURRENCE('','','',#{root},#{0},$);\n",
                root + i,
                shape + i,
                6 * N + i,
                used + i
            )
        })
        .collect();
    let s = scene(&file(format!(
        "{chain}{parts}#{root}=PRODUCT_DEFINITION('','',$,$);\n"
    )));
    // Each part is told as not placed. Past the bound the representations are
    // refused as well.
    let refused = s.warnings.invalid as usize;
    assert!(refused > N, "{refused}");
}

#[test]
fn damaged_and_cut_files_do_not_panic() {
    let text = file("shapes.step");
    for cut in (0..text.len()).step_by(197) {
        let _ = read(&text.as_bytes()[..cut], &Limits::default());
    }
    assert!(read(b"not a step file", &Limits::default()).is_err());
}

/// A face with more holes than the triangulation joins is counted apart
/// from the elements left out.
#[test]
fn a_face_past_the_work_bound_is_counted() {
    let mut lines = String::new();
    let mut id = 100;
    let mut bounds = Vec::new();
    let mut ring = |lines: &mut String, x: f64, y: f64, side: f64| {
        let corners = [(0., 0.), (side, 0.), (side, side), (0., side)];
        for (k, (dx, dy)) in corners.iter().enumerate() {
            let (px, py) = (x + dx, y + dy);
            lines.push_str(&format!(
                "#{}=CARTESIAN_POINT('',({px:?},{py:?},0.));\n",
                id + k
            ));
        }
        let points: Vec<String> = (0..4).map(|k| format!("#{}", id + k)).collect();
        lines.push_str(&format!(
            "#{}=POLY_LOOP('',({}));\n",
            id + 4,
            points.join(",")
        ));
        lines.push_str(&format!("#{}=FACE_BOUND('',#{},.T.);\n", id + 5, id + 4));
        bounds.push(format!("#{}", id + 5));
        id += 6;
    };
    ring(&mut lines, 0., 0., 1100.);
    for i in 0..3200u32 {
        let (x, y) = (f64::from(i % 60) * 16. + 1., f64::from(i / 60) * 18. + 1.);
        ring(&mut lines, x, y, 8.);
    }
    let text = bare(&format!(
        "{lines}#1=FACE('',({}));\n#2=OPEN_SHELL('',(#1));\n\
         #3=SHELL_BASED_SURFACE_MODEL('',(#2));\n#4=SHAPE_REPRESENTATION('',(#3),$);\n",
        bounds.join(",")
    ));
    let s = scene(&text);
    assert_eq!(
        (s.warnings.inexact_faces, s.warnings.truncated),
        (1, 0),
        "{:?}",
        s.warnings
    );
}

fn bare(lines: &str) -> String {
    format!(
        "ISO-10303-21;\nHEADER;\nFILE_SCHEMA(('AP242'));\nENDSEC;\nDATA;\n{lines}ENDSEC;\nEND-ISO-10303-21;\n"
    )
}

/// A cube of side 10 as two tessellated faces: strips and fans in one, plain
/// triangles through a `pnindex` in the other.
const CUBE: &str = "\
#1=COORDINATES_LIST('',8,((0.,0.,0.),(10.,0.,0.),(10.,10.,0.),(0.,10.,0.),(0.,0.,10.),(10.,0.,10.),(10.,10.,10.),(0.,10.,10.)));\n\
#2=COMPLEX_TRIANGULATED_FACE('',#1,8,(),$,(),((1,2,5,6),(2,3,6,7)),((1,4,3,2),(5,6,7,8)));\n\
#3=TRIANGULATED_FACE('',#1,6,(),$,(3,4,8,7,1,5),((1,2,3),(1,3,4),(2,5,6),(2,6,3)));\n\
#4=TESSELLATED_SOLID('',(#2,#3),$);\n\
#5=COLOUR_RGB('',1.,0.,0.);\n\
#6=FILL_AREA_STYLE_COLOUR('',#5);\n\
#7=FILL_AREA_STYLE('',(#6));\n\
#8=SURFACE_STYLE_FILL_AREA(#7);\n\
#9=SURFACE_SIDE_STYLE('',(#8));\n\
#10=SURFACE_STYLE_USAGE(.BOTH.,#9);\n\
#11=PRESENTATION_STYLE_ASSIGNMENT((#10));\n\
#12=STYLED_ITEM('',(#11),#3);\n";

#[test]
fn a_tessellated_solid_is_drawn() {
    let s = scene(&bare(&format!(
        "{CUBE}#20=TESSELLATED_SHAPE_REPRESENTATION('',(#4),$);\n"
    )));
    let w = &s.warnings;
    assert!(w.unsupported.is_empty() && w.invalid == 0, "{w:?}");
    let st = &stats(&s)[0];
    near(st.area, 600.0, 1e-6);
    near(st.volume, 1000.0, 1e-6);
    extents(st, [0.0; 3], [10.0; 3]);
    assert_eq!(s.triangles(), 12);
    assert!(st.colors.contains(&Some([1.0, 0.0, 0.0, 1.0])));
    assert_eq!(st.colors.len(), 2, "{:?}", st.colors);
}

/// An exact torus, its box -13..13 by -13..13 by -3..3; `#36` is a solid
/// none of whose faces can be read.
const TORUS: &str = "\
#30=CARTESIAN_POINT('',(0.,0.,0.));\n\
#31=AXIS2_PLACEMENT_3D('',#30,$,$);\n\
#32=TOROIDAL_SURFACE('',#31,10.,3.);\n\
#33=ADVANCED_FACE('',(),#32,.T.);\n\
#34=CLOSED_SHELL('',(#33));\n\
#35=MANIFOLD_SOLID_BREP('',#34);\n\
#36=MANIFOLD_SOLID_BREP('',#37);\n\
#37=CLOSED_SHELL('',(#38));\n\
#38=ADVANCED_FACE('',(),#999,.T.);\n";

const TORUS_VOLUME: f64 = 2.0 * PI * PI * 10.0 * 9.0;
const BOX_VOLUME: f64 = 26.0 * 26.0 * 6.0;

/// [`CUBE`] stretched to the torus's box, `dx` along x, linked to `link`.
fn torus_box(dx: f64, link: &str) -> String {
    let (a, b) = (dx - 13.0, dx + 13.0);
    let points = format!(
        "#1=COORDINATES_LIST('',8,(({a:?},-13.,-3.),({b:?},-13.,-3.),({b:?},13.,-3.),({a:?},13.,-3.),({a:?},-13.,3.),({b:?},-13.,3.),({b:?},13.,3.),({a:?},13.,3.)));\n"
    );
    let rest = CUBE.split_once('\n').map_or("", |l| l.1);
    points + &rest.replace("(#2,#3),$", &format!("(#2,#3),{link}"))
}

/// The ways one product can hold the exact item `#35` (or those of `exact`)
/// and the tessellated item `#4`.
fn both_ways(tessellated: &str, exact: &str) -> [String; 4] {
    let linked = |a: &str, b: &str| {
        format!(
            "{tessellated}{TORUS}#40={a};\n#41={b};\n#42=SHAPE_REPRESENTATION_RELATIONSHIP('','',#40,#41);\n"
        )
    };
    let solids = format!("ADVANCED_BREP_SHAPE_REPRESENTATION('',({exact}),$)");
    let faceted = "TESSELLATED_SHAPE_REPRESENTATION('',(#4),$)";
    [
        linked(&solids, faceted),
        linked(faceted, &solids),
        format!("{tessellated}{TORUS}#40=SHAPE_REPRESENTATION('',(#4,{exact}),$);\n"),
        // Mapped into the exact representation.
        format!(
            "{tessellated}{TORUS}#40=SHAPE_REPRESENTATION('',(#44,{exact}),$);\n\
             #41={faceted};\n#43=REPRESENTATION_MAP(#31,#41);\n#44=MAPPED_ITEM('',#43,#31);\n"
        ),
    ]
}

/// The one product of the lines, its shape `#40`.
const PRODUCT: &str = "\
#60=PRODUCT_DEFINITION('','',$,$);\n\
#61=PRODUCT_DEFINITION_SHAPE('','',#60);\n\
#62=SHAPE_DEFINITION_REPRESENTATION(#61,#40);\n";

fn shows(lines: &str, volume: f64) {
    let s = scene(&bare(&format!("{lines}{PRODUCT}")));
    assert_eq!(s.elements.len(), 1, "{lines}");
    near(stats(&s)[0].volume, volume, 0.02);
}

#[test]
fn a_linked_twin_is_shown_once() {
    // The box is another one: the link alone says the two are the same.
    for link in ["#35", "#34"] {
        let cube = CUBE.replace("(#2,#3),$", &format!("(#2,#3),{link}"));
        let cube = if link == "#34" {
            cube.replace("TESSELLATED_SOLID", "TESSELLATED_SHELL")
        } else {
            cube
        };
        for lines in both_ways(&cube, "#35") {
            shows(&lines, TORUS_VOLUME);
        }
    }
}

#[test]
fn an_unlinked_twin_with_the_same_box_is_shown_once() {
    for lines in both_ways(&torus_box(0.0, "$"), "#35") {
        shows(&lines, TORUS_VOLUME);
    }
    // Where it is mapped to counts, not where its points are.
    shows(
        &format!(
            "{}{TORUS}#40=SHAPE_REPRESENTATION('',(#44,#35),$);\n\
             #41=TESSELLATED_SHAPE_REPRESENTATION('',(#4),$);\n\
             #45=CARTESIAN_POINT('',(100.,0.,0.));\n#46=AXIS2_PLACEMENT_3D('',#45,$,$);\n\
             #43=REPRESENTATION_MAP(#46,#41);\n#44=MAPPED_ITEM('',#43,#31);\n",
            torus_box(100.0, "$")
        ),
        TORUS_VOLUME,
    );
}

#[test]
fn another_tessellated_body_is_shown_beside_the_exact_one() {
    for lines in both_ways(CUBE, "#35") {
        shows(&lines, TORUS_VOLUME + 1000.0);
    }
    // The same box, moved.
    for lines in both_ways(&torus_box(2.0, "$"), "#35") {
        shows(&lines, TORUS_VOLUME + BOX_VOLUME);
    }
}

#[test]
fn a_tessellated_twin_replaces_an_exact_shape_that_cannot_be_read() {
    // Its box is the torus's: only the link says it stands for another.
    for link in ["#36", "#37", "#999"] {
        for lines in both_ways(&torus_box(0.0, link), "#35,#36") {
            shows(&lines, TORUS_VOLUME + BOX_VOLUME);
        }
    }
}

#[test]
fn a_tessellated_face_that_leads_nowhere_is_refused() {
    let bad = [
        // Index 0, past the list, through a short `pnindex`, a huge one.
        "TRIANGULATED_FACE('',#1,3,(),$,(),((0,1,2)))",
        "TRIANGULATED_FACE('',#1,3,(),$,(),((1,2,9)))",
        "TRIANGULATED_FACE('',#1,3,(),$,(1,2),((1,2,3)))",
        "TRIANGULATED_SURFACE_SET('',#1,3,(),(),((1,2,9223372036854775807)))",
        "COMPLEX_TRIANGULATED_FACE('',#1,3,(),$,(),((1,2,-3)),())",
        // Not a triangle, and no list of points.
        "TRIANGULATED_FACE('',#1,3,(),$,(),((1,2)))",
        "TRIANGULATED_FACE('',#999,3,(),$,(),((1,2,3)))",
        "TRIANGULATED_FACE('',#30,3,(),$,(),((1,2,3)))",
    ];
    for face in bad {
        let s = scene(&bare(&format!(
            "{CUBE}#30=COORDINATES_LIST('',3,((0.,0.,0.),(1.E999,0.,0.),(0.,1.,0.)));\n\
             #31={face};\n#32=TESSELLATED_SHELL('',(#2,#31),$);\n\
             #40=TESSELLATED_SHAPE_REPRESENTATION('',(#32),$);\n"
        )));
        assert_eq!(s.warnings.invalid, 1, "{face}");
        assert_eq!(s.triangles(), 8, "{face}");
    }
}

#[test]
fn tessellated_faces_are_bounded() {
    let cube = bare(&format!(
        "{CUBE}#20=TESSELLATED_SHAPE_REPRESENTATION('',(#4),$);\n"
    ));
    let limits = Limits {
        max_triangles: 10,
        ..Limits::default()
    };
    let s = read(cube.as_bytes(), &limits).expect("read");
    assert!(
        s.triangles() == 0 && s.warnings.truncated > 0,
        "{:?}",
        s.warnings
    );
    // One face with a long list, read again by each of many solids.
    let long = vec!["1"; 4000].join(",");
    let solids: String = (0..50)
        .map(|i| format!("#{}=TESSELLATED_SOLID('',(#2),$);\n", 100 + i))
        .collect();
    let items: Vec<String> = (0..50).map(|i| format!("#{}", 100 + i)).collect();
    let text = bare(&format!(
        "#1=COORDINATES_LIST('',3,((0.,0.,0.),(1.,0.,0.),(0.,1.,0.)));\n\
         #2=TRIANGULATED_FACE('',#1,4000,(),$,({long}),((1,2,3)));\n\
         {solids}#200=TESSELLATED_SHAPE_REPRESENTATION('',({}),$);\n",
        items.join(",")
    ));
    let s = scene(&text);
    assert!(s.warnings.truncated > 0, "{:?}", s.warnings);
    assert!(s.triangles() < 50, "{}", s.triangles());
}
