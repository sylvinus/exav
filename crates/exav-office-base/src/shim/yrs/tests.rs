//! What texts, positions and events read back is what yrs 0.27.4 gives for the
//! same operations.

use std::sync::{Arc, Mutex};

use super::store::STEPS;
use super::types::text::YChange;
use super::types::{Attrs, Delta, Event, PathSegment, ToJson};
use super::updates::decoder::Decode;
use super::updates::encoder::Encode;
use super::{
    Any, Assoc, ClientID, DeepObservable, Doc, GetString, In, IndexedSequence, Map, MapPrelim,
    MapRef, OffsetKind, Options, Out, ReadTxn, StickyIndex, TextPrelim, TextRef, Transact, Update,
};

fn doc() -> (Doc, TextRef) {
    let mut options = Options::with_client_id(ClientID::new(5));
    options.offset_kind = OffsetKind::Utf16;
    let doc = Doc::with_options(options);
    let text = doc.get_or_insert_text("t");
    (doc, text)
}

fn attrs(entries: &[(&str, Any)]) -> Attrs {
    entries
        .iter()
        .map(|(k, v)| ((*k).into(), v.clone()))
        .collect()
}

/// The diff as `text{key=value}|...`, an embed as `#`.
fn shown<T: ReadTxn>(txn: &T, text: &TextRef) -> String {
    let runs = text.diff(txn, YChange::identity).into_iter().map(|run| {
        let mut marks: Vec<String> = run
            .attributes
            .iter()
            .flat_map(|a| a.iter())
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        marks.sort();
        let value = match run.insert {
            Out::Any(value) => value.to_string(),
            _ => "#".to_owned(),
        };
        format!("{value}{{{}}}", marks.join(","))
    });
    runs.collect::<Vec<_>>().join("|")
}

#[test]
fn utf16_offsets_and_marks() {
    let (doc, text) = doc();
    let mut txn = doc.transact_mut();
    // 😀 is two units, e with a combining accent two, 𝔘 two.
    text.insert(&mut txn, 0, "a😀e\u{301}𝔘z");
    assert_eq!(text.len(&txn), 8);
    let bold = attrs(&[("b", true.into())]);
    text.format(&mut txn, 1, 4, bold);
    assert_eq!(shown(&txn, &text), "a{}|😀e\u{301}{b=true}|𝔘z{}");
    // Plain insertion takes the marks before it; marks given replace them.
    text.insert(&mut txn, 5, "x");
    text.insert_with_attributes(&mut txn, 3, "y", attrs(&[("i", true.into())]));
    assert_eq!(
        shown(&txn, &text),
        "a{}|😀{b=true}|y{i=true}|e\u{301}x{b=true}|𝔘z{}"
    );
    // With no mark before the removal, its marks stay and still cut the runs.
    text.remove_range(&mut txn, 1, 6);
    assert_eq!(shown(&txn, &text), "a{}|𝔘z{}");
    text.format(&mut txn, 0, 1, attrs(&[("b", 1.into())]));
    text.format(&mut txn, 0, 1, attrs(&[("b", Any::Null)]));
    assert_eq!(shown(&txn, &text), "a{}|𝔘z{}");
    assert_eq!(text.get_string(&txn), "a𝔘z");
}

#[test]
fn a_text_cut_many_times_counts_its_bytes() {
    let mut options = Options::with_client_id(ClientID::new(5));
    options.offset_kind = OffsetKind::Bytes;
    let doc = Doc::with_options(options);
    let text = doc.get_or_insert_text("t");
    let mut txn = doc.transact_mut();
    text.insert(&mut txn, 0, "aé𝔘zbé");
    // Bytes: a 0, é 1, 𝔘 3, z 7, b 8, é 9.
    text.format(&mut txn, 3, 4, attrs(&[("b", true.into())]));
    text.format(&mut txn, 8, 1, attrs(&[("i", true.into())]));
    text.insert(&mut txn, 9, "-");
    text.remove_range(&mut txn, 1, 2);
    assert_eq!(shown(&txn, &text), "a{}|𝔘{b=true}|z{}|b-{i=true}|é{}");
    assert_eq!(text.len(&txn), 10);
}

/// A delta, unlike `remove_range` from the start of a text, drops the marks a
/// removal made useless, and counts those after it before inserting.
#[test]
fn a_delta_cleans_the_marks_of_a_removal() {
    let (doc, text) = doc();
    let mut txn = doc.transact_mut();
    text.insert(&mut txn, 0, "ab ");
    text.insert_with_attributes(&mut txn, 3, "x", attrs(&[("b", true.into())]));
    let delta: Vec<Delta<In>> = vec![
        Delta::Retain(1, None),
        Delta::Deleted(3),
        Delta::Inserted(In::from("cd"), None),
        Delta::Inserted(In::Map(MapPrelim::from([("kind", "p")])), None),
    ];
    text.apply_delta(&mut txn, delta);
    assert_eq!(shown(&txn, &text), "acd{}|#{}");
    assert_eq!(text.len(&txn), 4);
}

/// Enough items that the sequence is cut into many chunks.
#[test]
fn positions_in_a_long_text() {
    let (doc, text) = doc();
    let mut txn = doc.transact_mut();
    let mut model: Vec<(char, bool)> = Vec::new();
    for n in 0..400u32 {
        let c = char::from(b'a' + (n % 26) as u8);
        let bold = n % 3 == 0;
        let at = (n * 7) % (model.len() as u32 + 1);
        let mark = if bold { true.into() } else { Any::Null };
        text.insert_with_attributes(&mut txn, at, &c.to_string(), attrs(&[("b", mark)]));
        model.insert(at as usize, (c, bold));
    }
    for n in 0..100u32 {
        let at = (n * 13) % model.len() as u32;
        text.remove_range(&mut txn, at, 1);
        model.remove(at as usize);
    }
    let mut seen = Vec::new();
    for run in text.diff(&txn, YChange::identity) {
        let bold = run.attributes.is_some_and(|a| a.contains_key("b"));
        let Out::Any(Any::String(s)) = run.insert else {
            panic!("not a string");
        };
        seen.extend(s.chars().map(|c| (c, bold)));
    }
    assert_eq!(seen, model);
    for index in [0, 1, 63, 64, 65, 200, 299] {
        let mark = text.sticky_index(&txn, index, Assoc::After).unwrap();
        assert_eq!(mark.get_offset(&txn).unwrap().index, index);
    }
}

/// The steps to build a text of `runs` formatted runs the way a story is seeded,
/// then to look up each run in order.
fn steps_for(runs: u32) -> u64 {
    let (doc, text) = doc();
    let mut txn = doc.transact_mut();
    STEPS.set(0);
    for n in 0..runs {
        let at = text.len(&txn);
        text.insert(&mut txn, at, "word ");
        // A mark that stays, then marks replaced at each run: their deleted
        // forms pile up behind the first.
        let values = [("a", 1), ("b", n % 2), ("i", n % 3), ("u", n % 5)];
        for (key, value) in values {
            text.format(&mut txn, at, 5, attrs(&[(key, i64::from(value).into())]));
        }
    }
    for n in 0..runs {
        let mark = text.sticky_index(&txn, n * 5, Assoc::After).unwrap();
        assert_eq!(mark.get_offset(&txn).unwrap().index, n * 5);
    }
    STEPS.get()
}

#[test]
fn work_in_order_does_not_start_over() {
    let (short, long) = (steps_for(1000), steps_for(2000));
    assert!(long < short * 5 / 2, "{short} steps, then {long}");
}

#[test]
fn a_position_follows_its_content() {
    let (doc, text) = doc();
    let (after, coded) = {
        let mut txn = doc.transact_mut();
        text.insert(&mut txn, 0, "hello😀");
        let after = text.sticky_index(&txn, 5, Assoc::After).unwrap();
        let before = text.sticky_index(&txn, 5, Assoc::Before).unwrap();
        assert_eq!(after.id().map(|id| id.clock), Some(5));
        assert_eq!(before.id().map(|id| id.clock), Some(4));
        assert_eq!(before.encode_v1(), [0, 5, 4, 0x41]);
        (after, before.encode_v1())
    };
    let mut txn = doc.transact_mut();
    text.insert(&mut txn, 0, "..");
    assert_eq!(after.get_offset(&txn).unwrap().index, 7);
    let before = StickyIndex::decode_v1(&coded).unwrap();
    assert_eq!(before.get_offset(&txn).unwrap().index, 7);
    text.remove_range(&mut txn, 0, 9);
    assert_eq!(after.get_offset(&txn).unwrap().index, 0);
    assert_eq!(StickyIndex::decode_v1(&[0, 5]), Err(super::ReadError));
}

#[test]
fn observers_see_paths_and_keys() {
    let (doc, _) = doc();
    let stories = doc.get_or_insert_map("stories");
    let body: TextRef = {
        let mut txn = doc.transact_mut();
        let body = stories.insert(&mut txn, "body", TextPrelim::new("ab"));
        body.insert_embed(&mut txn, 1, MapPrelim::default());
        body
    };
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    let observer = stories.observe_deep(move |txn, events| {
        for event in events.iter() {
            let path: Vec<String> = event
                .path()
                .iter()
                .map(|p| match p {
                    PathSegment::Key(k) => k.to_string(),
                    PathSegment::Index(i) => i.to_string(),
                })
                .collect();
            let what = match event {
                Event::Map(map) => {
                    let mut keys: Vec<_> = map.keys(txn).keys().cloned().collect();
                    keys.sort();
                    format!("{keys:?}")
                }
                Event::Text(text) => format!("{} changes", text.delta(txn).len()),
                Event::Array(_) => "array".to_owned(),
            };
            seen.lock().unwrap().push(format!("{path:?} {what}"));
        }
    });
    {
        let mut txn = doc.transact_mut();
        let embed: MapRef = body
            .diff(&txn, YChange::identity)
            .into_iter()
            .find_map(|run| run.insert.cast::<MapRef>().ok())
            .unwrap();
        embed.insert(&mut txn, "kind", "pilcrow");
        body.remove_range(&mut txn, 0, 1);
    }
    assert_eq!(
        *log.lock().unwrap(),
        ["[\"body\"] 1 changes", "[\"body\", \"0\"] [\"kind\"]"]
    );
    drop(observer);
    stories.remove(&mut doc.transact_mut(), "body");
    assert_eq!(log.lock().unwrap().len(), 2);
    assert_eq!(
        stories.to_json(&doc.transact()),
        Any::from_json("{}").unwrap()
    );
}

#[test]
fn an_entry_written_under_another_client() {
    let (doc, _) = doc();
    let session = doc.get_or_insert_map("session");
    let other = Doc::with_client_id(0x1_0000_05e9);
    let update = {
        let root = other.get_or_insert_map("session");
        let mut txn = other.transact_mut();
        root.insert(&mut txn, "names", Any::from(vec!["a", "b"]));
        txn.encode_update_v1()
    };
    for _ in 0..2 {
        let update = Update::decode_v1(&update).unwrap();
        doc.transact_mut().apply_update(update).unwrap();
    }
    let txn = doc.transact();
    assert_eq!(
        session.get(&txn, "names"),
        Some(Out::Any(Any::from(vec!["a", "b"])))
    );
    assert_eq!(txn.state_vector().get(&ClientID::new(0x1_0000_05e9)), 1);
    assert!(Update::decode_v1(&[0, 0]).is_err());

    // Values JSON cannot write come through as they are.
    let (doc, _) = self::doc();
    let values = Any::from(vec![
        Any::Number(f64::INFINITY),
        Any::BigInt(i64::MIN),
        Any::Undefined,
        Any::Buffer(vec![0, 255].into()),
        Any::from_json(r#"{"n":[1.5,null,true,false]}"#).unwrap(),
    ]);
    let update = {
        let source = Doc::with_client_id(9);
        let root = source.get_or_insert_map("session");
        let mut txn = source.transact_mut();
        root.insert(&mut txn, "v", values.clone());
        txn.encode_update_v1()
    };
    let session = doc.get_or_insert_map("session");
    let update = Update::decode_v1(&update).unwrap();
    doc.transact_mut().apply_update(update).unwrap();
    assert_eq!(session.get(&doc.transact(), "v"), Some(Out::Any(values)));

    // Anything but root map entries is refused.
    let text = other.get_or_insert_text("t");
    let mut txn = other.transact_mut();
    text.insert(&mut txn, 0, "x");
    assert!(Update::decode_v1(&txn.encode_update_v1()).is_err());
}

#[test]
fn deep_nesting_needs_no_stack() {
    let (doc, _) = doc();
    let root = doc.get_or_insert_map("deep");
    {
        let mut txn = doc.transact_mut();
        let mut map = root.clone();
        for _ in 0..20_000 {
            map = map.insert(&mut txn, "in", MapPrelim::default());
        }
    }
    let mut json = root.to_json(&doc.transact());
    let mut depth = 0;
    // Taken apart level by level: `Any` itself is dropped recursively.
    while let Any::Map(map) = json {
        let Some(inner) = Arc::into_inner(map).and_then(|mut m| m.remove("in")) else {
            break;
        };
        json = inner;
        depth += 1;
    }
    assert_eq!(depth, 20_000);
    root.remove(&mut doc.transact_mut(), "in");
    assert_eq!(root.len(&doc.transact()), 0);
}
