//! What an IFC file says of one element, asked of the kept file: type,
//! materials, property sets and quantity sets with their units, bounded and
//! hostile texts.

use std::time::{Duration, Instant};

use exav_render::ifc::{Details, Item, Limits, PropertyLimits, Props, Set, SetKind, open, read};

/// A STEP file with these instances, after a project whose units are
/// millimetres, square metres, cubic metres, kilograms and a derived
/// W/(m2.K) (instances 1 to 12).
fn file(instances: &str) -> Vec<u8> {
    format!(
        "ISO-10303-21;\nHEADER;\nFILE_SCHEMA(('IFC4'));\nENDSEC;\nDATA;\n\
         #1=IFCSIUNIT(*,.LENGTHUNIT.,.MILLI.,.METRE.);\n\
         #2=IFCSIUNIT(*,.AREAUNIT.,$,.SQUARE_METRE.);\n\
         #3=IFCSIUNIT(*,.VOLUMEUNIT.,$,.CUBIC_METRE.);\n\
         #4=IFCSIUNIT(*,.MASSUNIT.,.KILO.,.GRAM.);\n\
         #5=IFCSIUNIT(*,.POWERUNIT.,$,.WATT.);\n\
         #6=IFCSIUNIT(*,.LENGTHUNIT.,$,.METRE.);\n\
         #7=IFCSIUNIT(*,.THERMODYNAMICTEMPERATUREUNIT.,$,.KELVIN.);\n\
         #8=IFCDERIVEDUNITELEMENT(#5,1);\n\
         #9=IFCDERIVEDUNITELEMENT(#6,-2);\n\
         #10=IFCDERIVEDUNITELEMENT(#7,-1);\n\
         #11=IFCDERIVEDUNIT((#8,#9,#10),.THERMALTRANSMITTANCEUNIT.,$);\n\
         #12=IFCUNITASSIGNMENT((#1,#2,#3,#4,#11));\n\
         #13=IFCPROJECT('0project',$,'Project',$,$,$,$,$,#12);\n\
         {instances}\nENDSEC;\nEND-ISO-10303-21;\n"
    )
    .into_bytes()
}

fn item(name: &str, value: &str, unit: &str) -> Item {
    Item {
        name: name.into(),
        value: value.into(),
        unit: unit.into(),
    }
}

fn ask(bytes: Vec<u8>, id: u32) -> Details {
    ask_within(bytes, id, usize::MAX)
}

fn ask_within(bytes: Vec<u8>, id: u32, max_bytes: usize) -> Details {
    let mut props = open(bytes).expect("an IFC file");
    props
        .element(id, &PropertyLimits { max_bytes })
        .expect("the element")
}

/// A wall with its type, a material through the type, and every kind of
/// property and quantity.
const WALL: &str = "\
#20=IFCWALL('2wall',$,'Wall A',$,$,$,$,$,.STANDARD.);\n\
#21=IFCWALLTYPE('3type',$,'Basic Wall 200',$,$,(#40),$,$,$,.STANDARD.);\n\
#22=IFCRELDEFINESBYTYPE('r1',$,$,$,(#20),#21);\n\
#30=IFCPROPERTYSET('p1',$,'Pset_WallCommon',$,(#31,#32,#33,#34,#35,#36,#37,#38,#39));\n\
#31=IFCPROPERTYSINGLEVALUE('FireRating',$,IFCLABEL('2HR'),$);\n\
#32=IFCPROPERTYSINGLEVALUE('IsExternal',$,IFCBOOLEAN(.T.),$);\n\
#33=IFCPROPERTYSINGLEVALUE('Thickness',$,IFCPOSITIVELENGTHMEASURE(200.),$);\n\
#34=IFCPROPERTYSINGLEVALUE('U',$,IFCTHERMALTRANSMITTANCEMEASURE(0.35),$);\n\
#35=IFCPROPERTYSINGLEVALUE('Offset',$,IFCLENGTHMEASURE(1.5),#6);\n\
#36=IFCPROPERTYSINGLEVALUE('Layers',$,IFCINTEGER(3),$);\n\
#37=IFCPROPERTYENUMERATEDVALUE('Finish',$,(IFCLABEL('Matt'),IFCLABEL('Gloss')),$);\n\
#38=IFCPROPERTYBOUNDEDVALUE('Range',$,IFCLENGTHMEASURE(10.),IFCLENGTHMEASURE(2.),$,$);\n\
#39=IFCPROPERTYLISTVALUE('Sizes',$,(IFCLENGTHMEASURE(100.),IFCLENGTHMEASURE(200.)),$);\n\
#50=IFCRELDEFINESBYPROPERTIES('r2',$,$,$,(#20),#30);\n\
#60=IFCELEMENTQUANTITY('q1',$,'Qto_WallBaseQuantities',$,$,(#61,#62,#63,#64,#65));\n\
#61=IFCQUANTITYLENGTH('Length',$,$,4500.,$);\n\
#62=IFCQUANTITYAREA('NetSideArea',$,$,13.5,$);\n\
#63=IFCQUANTITYVOLUME('NetVolume',$,$,2.7,$);\n\
#64=IFCQUANTITYCOUNT('Openings',$,$,2.,$);\n\
#65=IFCQUANTITYWEIGHT('Weight',$,$,500.,$);\n\
#66=IFCRELDEFINESBYPROPERTIES('r3',$,$,$,(#20),#60);\n\
#40=IFCPROPERTYSET('p2',$,'Pset_WallTypeCommon',$,(#41));\n\
#41=IFCPROPERTYSINGLEVALUE('Reference',$,IFCIDENTIFIER('W-200'),$);\n\
#70=IFCMATERIAL('Concrete',$,$);\n\
#71=IFCMATERIAL('Plaster',$,$);\n\
#72=IFCMATERIALLAYER(#70,150.,$,$,$,$,$);\n\
#73=IFCMATERIALLAYER(#71,50.,$,$,$,$,$);\n\
#74=IFCMATERIALLAYERSET((#72,#73),'Wall 200',$);\n\
#75=IFCMATERIALLAYERSETUSAGE(#74,.AXIS2.,.POSITIVE.,0.,$);\n\
#76=IFCRELASSOCIATESMATERIAL('r4',$,$,$,(#21),#75);\n";

#[test]
fn an_element_says_its_class_name_global_id_type_and_materials() {
    let d = ask(file(WALL), 20);
    assert_eq!(d.global_id, "2wall");
    assert_eq!(d.class, "IFCWALL");
    assert_eq!(d.name, "Wall A");
    let t = d.type_info.expect("its type");
    assert_eq!(
        (t.class.as_str(), t.name.as_str()),
        ("IFCWALLTYPE", "Basic Wall 200")
    );
    // Its own material comes from the type's layer set usage.
    assert_eq!(d.materials, ["Concrete", "Plaster"]);
    assert!(!d.truncated);
}

#[test]
fn an_elements_own_sets_come_first_and_its_types_after_them_marked() {
    let d = ask(file(WALL), 20);
    let sets: Vec<(&str, SetKind, bool)> = d
        .sets
        .iter()
        .map(|s: &Set| (s.name.as_str(), s.kind, s.from_type))
        .collect();
    assert_eq!(
        sets,
        [
            ("Pset_WallCommon", SetKind::Properties, false),
            ("Qto_WallBaseQuantities", SetKind::Quantities, false),
            ("Pset_WallTypeCommon", SetKind::Properties, true),
        ]
    );
    assert_eq!(d.sets[2].items, [item("Reference", "W-200", "")]);
}

#[test]
fn property_values_are_text_with_the_unit_the_project_or_the_property_gives() {
    let d = ask(file(WALL), 20);
    assert_eq!(
        d.sets[0].items,
        [
            item("FireRating", "2HR", ""),
            item("IsExternal", "true", ""),
            // The project's length unit: millimetres.
            item("Thickness", "200", "mm"),
            item("U", "0.35", "W\u{b7}m\u{207b}\u{b2}\u{b7}K\u{207b}\u{b9}"),
            // The property's own unit wins: metres.
            item("Offset", "1.5", "m"),
            item("Layers", "3", ""),
            item("Finish", "Matt, Gloss", ""),
            item("Range", "2 \u{2192} 10", "mm"),
            item("Sizes", "100, 200", "mm"),
        ]
    );
}

#[test]
fn quantities_have_the_projects_unit_for_what_they_measure_and_none_for_a_count() {
    let d = ask(file(WALL), 20);
    assert_eq!(
        d.sets[1].items,
        [
            item("Length", "4500", "mm"),
            item("NetSideArea", "13.5", "m\u{b2}"),
            item("NetVolume", "2.7", "m\u{b3}"),
            item("Openings", "2", ""),
            item("Weight", "500", "kg"),
        ]
    );
}

#[test]
fn a_complex_property_is_flattened_and_one_that_contains_itself_ends() {
    let d = ask_within(
        file(
            "#20=IFCWALL('2wall',$,'Wall',$,$,$,$,$,.STANDARD.);\n\
             #30=IFCPROPERTYSET('p1',$,'Pset_Complex',$,(#31,#32));\n\
             #31=IFCCOMPLEXPROPERTY('Fire',$,'Usage',(#33,#31));\n\
             #32=IFCCOMPLEXPROPERTY('Again',$,'Usage',(#31));\n\
             #33=IFCPROPERTYSINGLEVALUE('Rating',$,IFCLABEL('A'),$);\n\
             #50=IFCRELDEFINESBYPROPERTIES('r2',$,$,$,(#20),#30);\n",
        ),
        20,
        100_000,
    );
    assert_eq!(d.sets[0].items, [item("Fire.Rating", "A", "")]);
    assert!(!d.truncated);
}

#[test]
fn what_is_not_a_property_or_quantity_set_or_not_there_says_nothing() {
    let bytes = file(
        "#20=IFCWALL('2wall',$,'Wall',$,$,$,$,$,.STANDARD.);\n\
         #30=IFCDOORLININGPROPERTIES('p1',$,'Lining',$,$,$,$,$,$,$,$,$,$,$,$,$,$);\n\
         #50=IFCRELDEFINESBYPROPERTIES('r2',$,$,$,(#20),#30);\n\
         #51=IFCRELDEFINESBYPROPERTIES('r3',$,$,$,(#20),#999);\n",
    );
    let mut props = open(bytes).unwrap();
    let d = props.element(20, &PropertyLimits::default()).unwrap();
    assert!(d.sets.is_empty() && d.materials.is_empty() && d.type_info.is_none());
    assert!(props.element(999, &PropertyLimits::default()).is_none());
    // The file is still there for the next question.
    assert_eq!(
        props.element(20, &PropertyLimits::default()).unwrap().name,
        "Wall"
    );
}

#[test]
fn an_answer_is_cut_where_its_bytes_run_out_and_says_so() {
    let whole = ask(file(WALL), 20);
    let sets = |d: &Details| d.sets.iter().map(|s| s.items.len()).sum::<usize>();
    assert!(!whole.truncated);
    // Room for the set names and a few items only.
    let cut = ask_within(file(WALL), 20, 400);
    assert!(cut.truncated);
    assert!(sets(&cut) > 0 && sets(&cut) < sets(&whole));
    // The start is the start of the whole.
    assert_eq!(cut.sets[0].items[0], whole.sets[0].items[0]);
    // The class and name still come first.
    assert_eq!(cut.name, "Wall A");
    // What an answer weighs is its texts and 32 bytes an entry, a set or an
    // item: never more than it was given, and cut exactly when the whole
    // weighs more.
    let weight = |d: &Details| {
        let text = d.global_id.len()
            + d.name.len()
            + d.type_info.as_ref().map_or(0, |t| t.name.len())
            + d.materials.iter().map(String::len).sum::<usize>();
        let sets: usize = d
            .sets
            .iter()
            .map(|s| {
                32 + s.name.len()
                    + s.items
                        .iter()
                        .map(|i| 32 + i.name.len() + i.value.len() + i.unit.len())
                        .sum::<usize>()
            })
            .sum();
        text + sets
    };
    let all = weight(&whole);
    for budget in [50, 150, 400, all - 1, all, all + 1] {
        let d = ask_within(file(WALL), 20, budget);
        assert!(weight(&d) <= budget, "{budget}: {}", weight(&d));
        assert_eq!(d.truncated, budget < all, "{budget} against {all}");
    }
}

#[test]
fn a_text_longer_than_what_is_left_is_not_decoded() {
    // A name of 120 bytes of escapes that decode to 20 bytes, with 55 bytes
    // left after the GlobalId: it does not fit as written, and is not read.
    let escapes = "\\X2\\00E9\\X0\\".repeat(10);
    let named = file(&format!(
        "#20=IFCWALL('2wall',$,'{escapes}',$,$,$,$,$,.STANDARD.);\n"
    ));
    let d = ask_within(named, 20, 60);
    assert_eq!((d.name.as_str(), d.truncated), ("", true));
    // A value of 20 MB of escapes, asked for within 1 KiB.
    let long = "\\X2\\00E9\\X0\\".repeat(2 << 20);
    let bytes = file(&format!(
        "#20=IFCWALL('2wall',$,'Wall',$,$,$,$,$,.STANDARD.);\n\
         #30=IFCPROPERTYSET('p1',$,'Pset',$,(#31));\n\
         #31=IFCPROPERTYSINGLEVALUE('Note',$,IFCTEXT('{long}'),$);\n\
         #50=IFCRELDEFINESBYPROPERTIES('r2',$,$,$,(#20),#30);\n"
    ));
    let mut props = open(bytes).unwrap();
    let started = Instant::now();
    let d = props
        .element(20, &PropertyLimits { max_bytes: 1024 })
        .unwrap();
    assert!(d.truncated);
    assert!(d.sets.iter().all(|s| s.items.is_empty()));
    assert!(started.elapsed() < Duration::from_secs(30));
    // With room, it is decoded: two bytes a character.
    let d = props
        .element(
            20,
            &PropertyLimits {
                max_bytes: usize::MAX,
            },
        )
        .unwrap();
    assert_eq!(d.sets[0].items[0].value.len(), 4 << 20);
}

/// Properties that name one unit of very many elements read it again for each,
/// as far as the size of the file allows. The answer then says it is cut.
#[test]
fn a_long_unit_named_by_many_properties_is_read_within_a_bound() {
    let elements = vec!["#8"; 200_000].join(",");
    let ids: Vec<String> = (100..4100).map(|i| format!("#{i}")).collect();
    let singles: String = ids
        .iter()
        .map(|i| format!("{i}=IFCPROPERTYSINGLEVALUE('a',$,IFCREAL(1.),#60);\n"))
        .collect();
    let bytes = file(&format!(
        "#20=IFCWALL('2wall',$,'Wall',$,$,$,$,$,.STANDARD.);\n\
         #30=IFCPROPERTYSET('p1',$,'Pset',$,({}));\n\
         #60=IFCDERIVEDUNIT(({elements}),.X.,$);\n{singles}\
         #50=IFCRELDEFINESBYPROPERTIES('r2',$,$,$,(#20),#30);\n",
        ids.join(",")
    ));
    let started = Instant::now();
    let d = ask(bytes, 20);
    assert!(d.truncated);
    assert_eq!(d.name, "Wall");
    assert!(started.elapsed() < Duration::from_secs(30));
}

/// A relation of many objects and many sets is kept as the file has it, not
/// once for each object.
#[test]
fn a_relation_of_many_objects_and_sets_is_kept_once() {
    let objects = (100_000..160_000).map(|i| format!("#{i}"));
    let sets = (200_000..260_000).map(|i| format!("#{i}"));
    let bytes = file(&format!(
        "#20=IFCWALL('2wall',$,'Wall',$,$,$,$,$,.STANDARD.);\n\
         #30=IFCPROPERTYSET('p1',$,'Pset',$,());\n\
         #50=IFCRELDEFINESBYPROPERTIES('r2',$,$,$,({},#20,#20),({},#30));\n",
        objects.collect::<Vec<_>>().join(","),
        sets.collect::<Vec<_>>().join(",")
    ));
    let d = ask(bytes, 20);
    assert_eq!(d.sets.len(), 1);
    assert!(!d.truncated);
}

#[test]
fn texts_are_decoded_and_not_interpreted() {
    let d = ask(
        file(
            "#20=IFCWALL('2wall',$,'<img src=x onerror=alert(1)> \\X2\\202E\\X0\\ O''Hara \\S\\i',$,$,$,$,$,.STANDARD.);\n",
        ),
        20,
    );
    assert_eq!(
        d.name,
        "<img src=x onerror=alert(1)> \u{202e} O'Hara \u{e9}"
    );
}

#[test]
fn an_opened_file_answers_for_the_elements_of_the_scene_read_from_it() {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/viewer/house.ifc"
    ))
    .unwrap();
    let scene = read(&bytes, &Limits::default()).unwrap();
    let mut props: Props = open(bytes.clone()).unwrap();
    assert_eq!(props.kept_bytes(), bytes.len());
    // Every element of the scene is asked for by its instance number, and is
    // the one the scene says.
    assert!(!scene.elements.is_empty());
    for e in &scene.elements {
        let d = props.element(e.id, &PropertyLimits::default()).unwrap();
        assert_eq!(
            (d.global_id, d.class, d.name),
            (e.global_id.clone(), e.class.clone(), e.name.clone())
        );
    }
}

#[test]
fn what_is_not_a_step_file_is_not_opened() {
    assert!(open(b"not a STEP file".to_vec()).is_err());
    assert!(open(Vec::new()).is_err());
}
