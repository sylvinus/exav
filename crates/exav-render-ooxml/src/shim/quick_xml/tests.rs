use super::events::{BytesEnd, BytesStart, BytesText};
use super::*;
use crate::shim::guard::{Report, file};

/// The events of a part, as text: `<a>`, `</a>`, `<a/>`, contents.
fn events(part: &[u8]) -> Result<Vec<String>> {
    events_of(Reader::from_reader(part))
}

fn events_of(mut reader: Reader<&[u8]>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    loop {
        out.push(match reader.read_event()? {
            Event::Start(e) => format!("<{}>", String::from_utf8_lossy(&e)),
            Event::Empty(e) => format!("<{}/>", String::from_utf8_lossy(&e)),
            Event::End(e) => format!("</{}>", String::from_utf8_lossy(&e)),
            Event::Text(e) => e.xml10_content()?.into_owned(),
            Event::CData(e) => format!("[{}]", e.decode()?),
            Event::GeneralRef(e) => format!("&{};", e.decode()?),
            Event::Decl(_) => "decl".into(),
            Event::Eof => return Ok(out),
            other => format!("{other:?}"),
        });
    }
}

fn read(limits: Limits, part: &str) -> (String, Report) {
    let (events, report) = file(limits, || events(part.as_bytes()).unwrap());
    (events.concat(), report)
}

/// `part` read with `limits`, which one `reason` stops, and without.
fn limited(limits: Limits, part: &str, reason: Reason, expected: &str) {
    let (events, report) = read(limits, part);
    assert_eq!(events, expected);
    assert_eq!(report.reasons().collect::<Vec<_>>(), [reason]);
    let (events, report) = read(Limits::OFF, part);
    assert_eq!(events, part);
    assert!(!report.is_partial());
}

#[test]
fn a_priced_part_ends_with_its_elements_closed_where_the_memory_does() {
    let part = "<a><x:b c='' d=''/>\u{e9}\u{e9}&lt;</a>";
    let prices = Prices {
        element: |name, attributes| if name == "b" { 100 + attributes } else { 10 },
        byte: 1,
        character: 20,
    };
    let cost = |memory: u64| {
        let limits = Limits {
            file_memory: Some(memory),
            ..Limits::OFF
        };
        let (events, report) = file(limits, || {
            let mut reader = Reader::from_reader(part.as_bytes());
            reader.set_prices(prices);
            events_of(reader).unwrap().concat()
        });
        (events, report.peak_memory, report.is_partial())
    };
    let b = "<x:b c='' d=''/>";
    // Bytes of the events: 1, 13, 4, 2 and 1.
    assert_eq!(cost(1000), (part.into(), 11 + 115 + 44 + 22 + 1, false));
    assert_eq!(cost(11 + 115 + 43), (format!("<a>{b}</a>"), 126, true));
    assert_eq!(cost(11 + 114), ("<a></a>".into(), 11, true));
    assert_eq!(cost(10), (String::new(), 0, true));
}

#[test]
fn nesting_ends_the_part_with_its_elements_closed() {
    let limits = Limits {
        xml_depth: 2,
        ..Limits::OFF
    };
    limited(
        limits,
        "<a>1<b>2<c/></b>3</a>",
        Reason::XmlDepth,
        "<a>1<b>2</b></a>",
    );
    let (events, report) = read(limits, "<a><b/><b></b><b/></a>");
    assert_eq!(events, "<a><b/><b></b><b/></a>");
    assert!(!report.is_partial());
}

#[test]
fn a_long_element_name_ends_the_part() {
    let limits = Limits {
        xml_name: Some(3),
        ..Limits::OFF
    };
    limited(
        limits,
        "<abc>1<abcd/>2</abc>",
        Reason::XmlName,
        "<abc>1</abc>",
    );
}

#[test]
fn a_long_attribute_name_is_left_out() {
    let limits = Limits {
        xml_name: Some(3),
        ..Limits::OFF
    };
    limited(
        limits,
        r#"<a one="1" four="2" two="3"/>"#,
        Reason::XmlName,
        r#"<a one="1" two="3"/>"#,
    );
}

#[test]
fn a_long_value_is_left_out() {
    let limits = Limits {
        xml_value: Some(4),
        ..Limits::OFF
    };
    limited(
        limits,
        r#"<a x='"1"' y="12345" z="1234">t</a>"#,
        Reason::XmlValue,
        r#"<a x='"1"' z="1234">t</a>"#,
    );
}

#[test]
fn attributes_past_the_limit_are_left_out() {
    let limits = Limits {
        xml_attributes: Some(2),
        ..Limits::OFF
    };
    limited(
        limits,
        r#"<a b="1" c="2" d="3" e="4"/>"#,
        Reason::XmlAttributes,
        r#"<a b="1" c="2"/>"#,
    );
}

#[test]
fn namespaces_are_counted_in_scope() {
    let limits = Limits {
        xml_namespaces: Some(2),
        ..Limits::OFF
    };
    limited(
        limits,
        r#"<a xmlns="1"><b xmlns:c="2" xmlns:d="3"/></a>"#,
        Reason::XmlNamespaces,
        r#"<a xmlns="1"><b xmlns:c="2"/></a>"#,
    );
    let siblings = r#"<a xmlns="1"><b xmlns:c="2"></b><b xmlns:c="2"></b><b xmlns:c="2"/></a>"#;
    let (events, report) = read(limits, siblings);
    assert_eq!(events, siblings);
    assert!(!report.is_partial());
}

#[test]
fn a_long_namespace_is_left_out() {
    let limits = Limits {
        xml_name: Some(8),
        ..Limits::OFF
    };
    limited(
        limits,
        r#"<a xmlns="12345678" xmlns:b="123456789" c="123456789"/>"#,
        Reason::XmlName,
        r#"<a xmlns="12345678" c="123456789"/>"#,
    );
}

#[test]
fn a_long_text_is_cut_between_characters() {
    let limits = Limits {
        xml_text: Some(4),
        ..Limits::OFF
    };
    limited(
        limits,
        "<a>123\u{e9}5<b>1234</b></a>",
        Reason::XmlText,
        "<a>123<b>1234</b></a>",
    );
}

#[test]
fn references_and_sections_are_part_of_the_text() {
    let limits = Limits {
        xml_text: Some(4),
        ..Limits::OFF
    };
    let (events, report) = read(limits, "<a>12&amp;<!---->3&amp;4<![CDATA[5]]></a>");
    assert!(events.starts_with("<a>12&amp;"), "{events}");
    assert!(events.ends_with("3[]</a>"), "{events}");
    assert!(report.is_partial());
}

#[test]
fn elements_of_a_part_are_counted() {
    let limits = Limits {
        part_elements: Some(3),
        ..Limits::OFF
    };
    limited(
        limits,
        "<a><b></b><b>1<b>2</b></b></a>",
        Reason::PartElements,
        "<a><b></b><b>1</b></a>",
    );
}

#[test]
fn elements_of_a_file_are_counted_over_its_readings() {
    let limits = Limits {
        file_elements: Some(5),
        ..Limits::OFF
    };
    let (read, report) = file(limits, || {
        [(); 3].map(|()| events(b"<a><b/></a>").unwrap().concat())
    });
    assert_eq!(read, ["<a><b/></a>", "<a><b/></a>", "<a></a>"]);
    assert_eq!(report.elements, 5);
    assert_eq!(report.reasons().collect::<Vec<_>>(), [Reason::FileElements]);
}

#[test]
fn events_and_their_length_are_work() {
    let limits = Limits {
        file_work: Some(6),
        ..Limits::OFF
    };
    let (events, report) = read(limits, "<a>1<!----><!----><!----><!----></a>");
    assert!(events.ends_with("</a>"), "{events}");
    assert_eq!(report.work, 6);
    assert_eq!(report.reasons().collect::<Vec<_>>(), [Reason::Work]);
    let long = format!("<a><!--{}--></a>", " ".repeat(640));
    assert_eq!(read(Limits::OFF, &long).1.work, 13);
}

#[test]
fn without_a_file_the_default_limits_hold() {
    let deep = "<a>".repeat(Limits::default().xml_depth as usize + 5);
    let events = events(deep.as_bytes()).unwrap();
    assert_eq!(events.len(), 2 * Limits::default().xml_depth as usize);
}

#[test]
fn a_part_that_was_ended_stays_at_its_end() {
    let limits = Limits {
        xml_depth: 1,
        ..Limits::OFF
    };
    file(limits, || {
        let mut reader = Reader::from_str("<a>1<b>2</b></a>");
        while reader.read_event().unwrap() != Event::Eof {}
        assert_eq!(reader.buffer_position(), 4);
        assert_eq!(reader.read_event().unwrap(), Event::Eof);
    });
}

#[test]
fn an_expanded_empty_element_closes() {
    let limits = Limits {
        xml_depth: 2,
        ..Limits::OFF
    };
    let ((), report) = file(limits, || {
        let mut reader = Reader::from_str("<a><b/><b/><b/></a>");
        reader.config_mut().expand_empty_elements = true;
        let mut ends = 0;
        loop {
            match reader.read_event().unwrap() {
                Event::End(_) => ends += 1,
                Event::Eof => break,
                _ => {}
            }
        }
        assert_eq!(ends, 4);
    });
    assert!(!report.is_partial());
}

#[test]
fn reading_to_the_end_of_an_element_skips_what_is_inside() {
    let mut reader = Reader::from_str("<a><b><b/><b>1</b></b><c/></a>");
    reader.read_event().unwrap();
    let Event::Start(b) = reader.read_event().unwrap() else {
        panic!("no start")
    };
    reader.read_to_end(b.name()).unwrap();
    assert_eq!(
        reader.read_event().unwrap(),
        Event::Empty(BytesStart::new("c"))
    );
    let mut reader = Reader::from_str("<a>1");
    reader.read_event().unwrap();
    assert!(reader.read_to_end(QName(b"a")).is_err());
}

#[test]
fn namespaces_resolve_and_go_with_their_element() {
    let mut reader =
        NsReader::from_str(r#"<a xmlns="u" xmlns:p="v"><p:b xmlns:p="w" p:x="1" y=""/><p:c/></a>"#);
    let bound = |uri| ResolveResult::Bound(name::Namespace(uri));
    assert_eq!(reader.read_resolved_event().unwrap().0, bound(b"u"));
    let (namespace, event) = reader.read_resolved_event().unwrap();
    assert_eq!(namespace, bound(b"w"));
    let Event::Empty(b) = event else {
        panic!("no element")
    };
    assert_eq!(b.local_name().as_ref(), b"b");
    let attributes: Vec<_> = b
        .attributes()
        .skip(1)
        .map(|a| reader.resolver().resolve_attribute(a.unwrap().key).0)
        .collect();
    assert_eq!(attributes, [bound(b"w"), ResolveResult::Unbound]);
    assert_eq!(reader.read_resolved_event().unwrap().0, bound(b"v"));

    let mut reader = NsReader::from_str("<q:a/>");
    let unknown = ResolveResult::Unknown(b"q".to_vec());
    assert_eq!(reader.read_resolved_event().unwrap().0, unknown);
}

#[test]
fn the_scopes_of_a_part_that_was_ended_are_left_in_order() {
    let limits = Limits {
        xml_depth: 2,
        ..Limits::OFF
    };
    file(limits, || {
        let mut reader = NsReader::from_str(r#"<p:a xmlns:p="u"><p:b xmlns:p="v"><p:c/>"#);
        let mut seen = Vec::new();
        loop {
            let (namespace, event) = reader.read_resolved_event().unwrap();
            if event == Event::Eof {
                break;
            }
            let ResolveResult::Bound(uri) = namespace else {
                panic!("not bound")
            };
            seen.push(uri.0[0]);
        }
        assert_eq!(seen, b"uvvu");
    });
}

const DECLARED: &str =
    "<?xml version=\"1.0\" encoding=\"UTF-16\"?><p a=\"\u{e9}\">\u{4e2d}\u{1f600}</p>";

#[test]
fn utf_16_parts_are_read_with_their_own_positions() {
    let little = DECLARED.encode_utf16().flat_map(u16::to_le_bytes);
    let big = DECLARED.encode_utf16().flat_map(u16::to_be_bytes);
    let parts: [Vec<u8>; 4] = [
        [0xFF, 0xFE].into_iter().chain(little.clone()).collect(),
        [0xFE, 0xFF].into_iter().chain(big.clone()).collect(),
        little.collect(),
        big.collect(),
    ];
    for part in parts {
        let expected = ["decl", "<p a=\"\u{e9}\">", "\u{4e2d}\u{1f600}", "</p>"];
        assert_eq!(events(&part).unwrap(), expected);
        let mut reader = Reader::from_reader(&part);
        reader.read_event().unwrap();
        // As in quick-xml, a byte order mark is not counted.
        assert_eq!(reader.buffer_position(), 2 * 39);
        while reader.read_event().unwrap() != Event::Eof {}
        let units = DECLARED.encode_utf16().count();
        assert_eq!(reader.buffer_position(), 2 * units as u64);
    }
}

#[test]
fn a_declared_encoding_of_one_byte_a_character_is_read() {
    let part = b"<?xml version=\"1.0\" encoding=\"windows-1252\"?><p a=\"\xe9\">\x80</p>";
    assert_eq!(
        events(part).unwrap(),
        ["decl", "<p a=\"\u{e9}\">", "\u{20ac}", "</p>"]
    );
    let mut reader = Reader::from_reader(part);
    while reader.read_event().unwrap() != Event::Eof {}
    assert_eq!(reader.buffer_position(), part.len() as u64);
}

#[test]
fn other_encodings_are_an_error_never_other_text() {
    let part = b"<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><p>\x83\x5c\x83\x3c</p>";
    assert!(events(part).is_err());
    assert!(events(b"<?xml version=\"1.0\"?><p>\xe9</p>").is_err());
    assert!(events(b"<p a=\"\xe9\"/>").is_err());
    let mut half = vec![0xFF, 0xFE];
    half.extend(DECLARED.encode_utf16().flat_map(u16::to_le_bytes));
    half.push(b' ');
    assert!(events(&half).is_err());
}

#[test]
fn an_ascii_part_that_says_utf_16_is_utf_8() {
    let part = "<?xml version=\"1.0\" encoding=\"utf-16\"?><p>\u{e9}</p>";
    assert_eq!(
        events(part.as_bytes()).unwrap(),
        ["decl", "<p>", "\u{e9}", "</p>"]
    );
    let text = part.replace("utf-16", "windows-1252");
    let mut reader = Reader::from_str(&text);
    reader.read_event().unwrap();
    reader.read_event().unwrap();
    let Event::Text(e) = reader.read_event().unwrap() else {
        panic!("no text")
    };
    assert_eq!(e.decode().unwrap(), "\u{e9}");
}

#[test]
fn the_memory_of_a_decoded_part_is_charged_while_it_is_read() {
    let part: Vec<u8> = DECLARED.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let limits = Limits {
        file_memory: Some(3 * part.len() as u64),
        ..Limits::OFF
    };
    let ((), report) = file(limits, || {
        assert_eq!(events(&part).unwrap().len(), 4);
        assert_eq!(events(&part).unwrap().len(), 4);
    });
    assert_eq!(report.peak_memory, 3 * part.len() as u64);
    let less = Limits {
        file_memory: Some(3 * part.len() as u64 - 1),
        ..Limits::OFF
    };
    let (events, report) = file(less, || events(&part));
    assert!(events.is_err());
    assert!(report.is_partial());
}

#[test]
fn what_is_written_reads_back() {
    let mut writer = Writer::new(Vec::new());
    let mut start = BytesStart::new("a").with_attributes([("x", "<\"1\">")]);
    start.push_attribute((&b"y"[..], &b"&amp;"[..]));
    assert_eq!(
        start.try_get_attribute("y").unwrap().unwrap().value,
        &b"&amp;"[..]
    );
    writer.write_event(Event::Start(start.clone())).unwrap();
    writer
        .write_event(Event::Text(BytesText::new("1 < 2")))
        .unwrap();
    writer
        .create_element("b")
        .with_attribute(("z", "1"))
        .write_inner_content(|inner| inner.create_element("c").write_empty().map(|_| ()))
        .unwrap();
    writer.write_event(Event::End(BytesEnd::new("a"))).unwrap();
    let written = String::from_utf8(writer.into_inner()).unwrap();
    assert_eq!(
        written,
        "<a x=\"&lt;&quot;1&quot;&gt;\" y=\"&amp;\">1 &lt; 2<b z=\"1\"><c/></b></a>"
    );
    let values: Vec<_> = start
        .attributes()
        .map(|a| {
            a.unwrap()
                .normalized_value(XmlVersion::Implicit1_0)
                .unwrap()
                .into_owned()
        })
        .collect();
    assert_eq!(values, ["<\"1\">", "&"]);
}
