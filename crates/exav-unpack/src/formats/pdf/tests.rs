use super::*;
use std::io::Write;

#[cfg(feature = "decrypt")]
use crate::hayro::syntax::crypto::DecryptionTarget;
#[cfg(feature = "decrypt")]
use crate::hayro::syntax::object::ObjectIdentifier;

#[test]
fn obfuscated_name_object_detection() {
    // Gratuitous escapes that spell a *sensitive* keyword → flagged.
    assert!(has_obfuscated_name_object(b"<</#4f#70enAction 2 0 R>>")); // /OpenAction
    assert!(has_obfuscated_name_object(b"/J#61vaScript")); // → JavaScript
    assert!(has_obfuscated_name_object(b"/La#75nch")); // → Launch
    // An incidental escape in an *ordinary* name is benign and must NOT fire
    // (this is the false positive that made it unsafe to run by default).
    assert!(!has_obfuscated_name_object(b"/Ty#70e")); // → Type (not sensitive)
    assert!(!has_obfuscated_name_object(b"/C#31")); // → C1 (a real benign-PDF FP)
    // No escapes, or only legitimate ones → not flagged.
    assert!(!has_obfuscated_name_object(b"/Type/Catalog/OpenAction"));
    assert!(!has_obfuscated_name_object(b"/JavaScript")); // unobfuscated → not flagged
    assert!(!has_obfuscated_name_object(b"/Weird#20Name")); // #20 = space, needs escaping
    assert!(!has_obfuscated_name_object(b"/Paren#28Name")); // #28 = '(', a delimiter
    assert!(!has_obfuscated_name_object(
        b"plain text with # but no name"
    ));
    // A trailing bare `#` must not panic or match.
    assert!(!has_obfuscated_name_object(b"/Name#"));
}

/// Minimal ASCII85 encoder (no `z` shorthand) for building chain fixtures.
fn ascii85_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(4) {
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        let val = u32::from_be_bytes(buf);
        let mut digits = [0u8; 5];
        let mut v = val;
        for d in digits.iter_mut().rev() {
            *d = (v % 85) as u8;
            v /= 85;
        }
        for &d in digits.iter().take(chunk.len() + 1) {
            out.push(b'!' + d);
        }
    }
    out.extend_from_slice(b"~>");
    out
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// A PDF of one stream object, number 1, with `dict` besides its `/Length`.
fn stream_pdf(dict: &str, raw: &[u8]) -> Vec<u8> {
    let mut pdf = format!(
        "%PDF-1.5\n1 0 obj\n<< /Length {} {dict} >>\nstream\n",
        raw.len()
    )
    .into_bytes();
    pdf.extend_from_slice(raw);
    pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
    pdf
}

fn members(pdf: &[u8]) -> Vec<Entry> {
    extract(Format::Pdf, &pdf, &mut Budget::new(Limits::default())).unwrap()
}

/// A stream may be written directly where an object is expected.
#[test]
fn a_stream_written_inside_an_object_is_a_member() {
    let text = b"q 1 0 0 1 0 0 cm Q ".repeat(20);
    let packed = zlib_compress(&text);
    let head = format!(
        "<< /Length {} /Filter /FlateDecode >>\nstream\n",
        packed.len()
    );
    let inner = [head.as_bytes(), &packed, b"\nendstream"].concat();
    let pdf = |before: &[u8], after: &[u8]| {
        [
            b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\n",
            before,
            &inner,
            after,
            b"\n%%EOF",
        ]
        .concat()
    };
    let end = b">>\nendobj\ntrailer\n<< /Root 1 0 R >>";
    let object = b"2 0 obj\n<< /A 1 /Contents ";
    let cases = [
        pdf(object, end),
        pdf(b"2 0 obj\n<< /R << /X << /F ", b">> >> >>\nendobj"),
        pdf(b"2 0 obj\n[ ", b" ]\nendobj"),
        pdf(b"trailer\n<< /Root ", b" >>"),
        // In the dictionary of a stream, after another, and in an object that
        // does not parse.
        pdf(object, b"/Length 2 >>\nstream\nhi\nendstream\nendobj"),
        pdf(&[&object[..], &inner, b" /B "].concat(), end),
        pdf(b"2 0 obj\n<< /A (open /B ", b" >>"),
    ];
    for (n, file) in cases.iter().enumerate() {
        let found = members(file);
        let count = found.iter().filter(|e| e.data == text).count();
        assert_eq!(count, if n == 5 { 2 } else { 1 }, "case {n}");
        assert!(found.iter().all(|e| e.unsupported.is_none()), "case {n}");
    }

    // In an object of an object stream.
    let decoded = [b"7 0 << /A ", &inner[..], b" >>"].concat();
    let file = stream_pdf(
        "/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode",
        &zlib_compress(&decoded),
    );
    let found = members(&file);
    assert_eq!(found.iter().filter(|e| e.data == text).count(), 1);

    // A stream object is one member, once.
    assert_eq!(members(&stream_pdf("/A << /B 1 >>", b"hi")).len(), 1);
}

/// Each `>>` before a `stream` has its dictionary looked for backwards.
#[test]
fn dictionaries_left_open_before_many_streams_end_the_scan() {
    let mut pdf = b"%PDF-1.5\n1 0 obj\n".to_vec();
    pdf.extend(b"<< /A ".repeat(20_000));
    pdf.extend(b") >> stream\n".repeat(20_000));
    let limits = Limits {
        max_extracted_bytes: 16 << 20,
        ..Limits::default()
    };
    let read = extract(Format::Pdf, &&pdf[..], &mut Budget::new(limits));
    assert!(read.is_err());
}

/// Found by the `pdf_readers` fuzz target.
#[test]
fn an_object_that_starts_within_a_line_of_another_stream_is_read() {
    for length in ["4", "30", "9999", "null"] {
        let pdf = format!(
            "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n\
             4 0 obj\n<< /Length {length} >>\nstream\n\
             q 256 0 0 19 0 obj\n<< /Length 6 >>\nstream\nPAYLOA\nendstream\nendobj\n\
             trailer\n<< /Root 1 0 R >>\n%%EOF\n"
        );
        assert!(
            members(pdf.as_bytes()).iter().any(|m| m.data == b"PAYLOA"),
            "/Length {length}"
        );
    }
}

/// `/Filter [/ASCII85Decode /FlateDecode]` applied left to right recovers the
/// original: raw = ascii85(flate(original)); ASCII85Decode then FlateDecode.
#[test]
fn chained_ascii85_then_flate() {
    let original = b"MALWARETEST chained filter payload \x00\x01\x02 the quick brown fox";
    let raw = ascii85_encode(&zlib_compress(original));
    let entries = members(&stream_pdf("/Filter [/ASCII85Decode /FlateDecode]", &raw));
    let member = entries.iter().find(|e| e.name == "pdf-obj-1-0").unwrap();
    assert_eq!(member.unsupported, None);
    assert_eq!(member.data, original);
}

/// A valid-but-empty Flate stream (8 bytes of zlib wrapping zero content
/// bytes, common as empty page-content) decodes successfully to nothing.
/// It must surface as a scanned empty member, never as undecodable: the
/// old emptiness check reported whole benign PDFs `UNSCANNABLE` for this.
#[test]
fn empty_flate_stream_is_clean_not_undecodable() {
    let raw = zlib_compress(b"");
    assert!(!raw.is_empty(), "the fixture itself must carry bytes");
    let entries = members(&stream_pdf("/Filter /FlateDecode", &raw));
    assert!(
        entries.iter().all(|e| e.unsupported.is_none()),
        "a valid empty stream must not poison the verdict: {:?}",
        entries.iter().map(|e| &e.name).collect::<Vec<_>>()
    );
    let member = entries.iter().find(|e| e.name == "pdf-obj-1-0").unwrap();
    assert!(member.data.is_empty());
}

/// A `/Length 0` stream holds only the end of line before `endstream`,
/// which is not data: an empty stream, not an undecodable one.
#[test]
fn the_line_end_before_endstream_is_not_data() {
    let pdf = b"%PDF-1.5\n12 0 obj\r\n<</Filter/FlateDecode/Length 0>>stream\r\n\r\nendstream\r\nendobj\ntrailer\n<< /Root 12 0 R >>\n%%EOF";
    let entries = members(pdf);
    assert!(
        entries.iter().all(|e| e.unsupported.is_none()),
        "{:?}",
        entries
            .iter()
            .map(|e| (&e.name, e.unsupported))
            .collect::<Vec<_>>()
    );
}

/// Garbage behind `/FlateDecode` (no zlib header anywhere for the
/// leading-junk retry to find) recovers nothing: still `unsupported`, so a
/// file whose bytes are present but unread never scans as clean.
#[test]
fn corrupt_flate_stream_stays_undecodable() {
    // No zlib header anywhere (deliberately no 0x78 byte, so even the
    // leading-junk retry finds nothing to decode).
    let raw = b"\x00\x01\x02\x03not zlib, nothing usable here....";
    let entries = members(&stream_pdf("/Filter /FlateDecode", raw));
    assert!(
        entries.iter().any(|e| e.unsupported
            == Some("PDF stream could not be decoded; its raw bytes were scanned")
            && e.data == raw),
        "a corrupt stream must stay surfaced, its raw bytes scanned: {:?}",
        entries
            .iter()
            .map(|e| (&e.name, e.unsupported))
            .collect::<Vec<_>>()
    );
}

/// A `stream` keyword followed by spaces before its line end, as some
/// writers emit: the data starts after the line end, and decodes.
#[test]
fn spaces_after_the_stream_keyword_are_not_data() {
    let body = b"BT /F1 12 Tf (hidden payload) Tj ET";
    // A zlib stream with an 8 KiB window, header 58 09 as the writer
    // that does this emits: with no 0x78 to restart from, the stream
    // decodes only if its first byte is found.
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(body).unwrap();
    let mut z = vec![0x58, 0x09];
    z.extend(enc.finish().unwrap());
    let (mut a, mut b) = (1u32, 0u32);
    for &x in body.iter() {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());
    assert!(
        !z.contains(&0x78),
        "the test needs a stream with no 0x78 byte"
    );
    let mut pdf = format!(
        "%PDF-1.3\n5 0 obj\r\n<< /Length {} /Filter /FlateDecode >> stream \r\n",
        z.len()
    )
    .into_bytes();
    pdf.extend_from_slice(&z);
    pdf.extend_from_slice(b"\r\nendstream\r\nendobj\r\ntrailer\n<< /Root 5 0 R >>\n%%EOF");
    let entries = members(&pdf);
    let obj = entries
        .iter()
        .find(|e| e.name == "pdf-obj-5-0")
        .expect("the stream object");
    assert_eq!(obj.unsupported, None);
    assert_eq!(obj.data, body);
}

/// A solid-white page image (1 MB of one byte, ratio ~1000:1) is ordinary
/// scanner content, not a bomb: it must extract as a clean member, not
/// trip the compression-ratio bomb guard into `LIMITS-EXCEEDED`.
#[test]
fn blank_page_image_is_not_a_ratio_bomb() {
    let white = vec![0xffu8; 1_030_656]; // 768x1342 grayscale, all white
    let raw = zlib_compress(&white);
    assert!(
        raw.len() as u64 * 1000 < white.len() as u64,
        "fixture must actually exceed the 1000:1 ratio"
    );
    let pdf = stream_pdf(
        "/Type /XObject /Subtype /Image /Width 768 /Height 1342 /BitsPerComponent 8 \
         /ColorSpace /DeviceGray /Filter /FlateDecode",
        &raw,
    );
    let entries = members(&pdf);
    let img = entries
        .iter()
        .find(|e| e.unsupported.is_none() && e.data == white)
        .expect("the white image must come back as scanned content");
    assert_eq!(img.data.len(), white.len());
}

/// An OpenAction JavaScript literal and a URI are harvested into their
/// synthetic members so signatures match the active content directly.
#[test]
fn harvests_javascript_and_uri() {
    let pdf = b"%PDF-1.5\n\
1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert\\('EICAR-JS'\\)) >> >>\nendobj\n\
2 0 obj\n<< /Type /Annot /Subtype /Link /A << /S /URI /URI (http://evil.example/x) >> >>\nendobj\n\
trailer\n<< /Root 1 0 R >>\n%%EOF";
    let entries = members(pdf);
    let js = entries
        .iter()
        .find(|e| e.name == "pdf-javascript")
        .expect("js member");
    assert!(
        js.data.windows(9).any(|w| w == b"app.alert"),
        "JS literal harvested: {:?}",
        String::from_utf8_lossy(&js.data)
    );
    let uris = entries
        .iter()
        .find(|e| e.name == "pdf-uris")
        .expect("uri member");
    assert!(
        uris.data.windows(4).any(|w| w == b"http"),
        "URI harvested: {:?}",
        String::from_utf8_lossy(&uris.data)
    );
}

/// Deeply nested `/JS` arrays must not blow the parser's recursion (bounded at
/// `MAX_OBJECT_NESTING_DEPTH`) and no panic: what is past the bound is reported.
#[test]
fn deeply_nested_values_no_panic() {
    let mut body = String::from("%PDF-1.5\n1 0 obj\n<< /JS ");
    for _ in 0..600 {
        body.push('[');
    }
    body.push_str("(app.alert)");
    for _ in 0..600 {
        body.push(']');
    }
    body.push_str(" >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
    let mut budget = Budget::new(Limits::default());
    let hit = extract(Format::Pdf, &body.as_bytes(), &mut budget).unwrap_err();
    assert!(
        hit.is_corrupt() && hit.reason.contains("PDF object 1"),
        "{hit}"
    );
}

/// The depth note names the object that is deep, not the one read before it.
#[test]
fn the_depth_note_names_the_deep_object_only() {
    let deep = format!("{}1{}", "<< /A ".repeat(600), " >>".repeat(600));
    let pdf = pdf_of(
        &[
            (1, "<< /Type /Catalog /Pages 2 0 R >>"),
            (2, "<< /Type /Pages /Kids [] /Count 0 >>"),
            (3, &deep),
        ],
        "",
    );
    let mut budget = Budget::new(Limits::default());
    let hit = extract(Format::Pdf, &pdf, &mut budget).unwrap_err();
    assert!(
        hit.reason
            .contains("PDF object 3: a value nested past 512 levels is not read"),
        "{hit}"
    );
    assert!(!hit.reason.contains("PDF object 1"), "{hit}");
}

/// A trailer is no object of the walk: a value in it that is too deep to read
/// is said for the file.
#[test]
fn a_value_too_deep_in_a_trailer_is_said() {
    let deep = format!("/X {}1{}", "<< /A ".repeat(600), " >>".repeat(600));
    let pdf = pdf_of(&[(1, "<< /Type /Catalog >>")], &deep);
    let mut budget = Budget::new(Limits::default());
    let hit = extract(Format::Pdf, &pdf, &mut budget).unwrap_err();
    assert_eq!(
        hit.reason,
        "PDF trailer: a value nested past 512 levels is not read"
    );
}

/// The nesting the parser reads is searched for scripts too: a script at the
/// bottom of a value nested far deeper than the old bound of 64 is harvested.
#[test]
fn a_script_deep_in_a_nested_value_is_harvested() {
    let mut body = String::from("%PDF-1.5\n1 0 obj\n<< /A ");
    for _ in 0..200 {
        body.push_str("<< /B ");
    }
    body.push_str("<< /JS (app.alert\\(1\\)) >>");
    for _ in 0..200 {
        body.push_str(" >>");
    }
    body.push_str(" >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
    let entries = members(body.as_bytes());
    let js = entries.iter().find(|e| e.name == "pdf-javascript").unwrap();
    assert_eq!(js.data, b"app.alert(1)\n");
}

/// A line end inside a literal string reads as one LF (the specification) and
/// as written (pdf.js): the script is a member in each reading, and the
/// members are not repeated when the readings agree.
#[test]
fn a_script_with_a_line_end_in_a_string_is_read_both_ways() {
    let pdf = |js: &str| {
        format!("%PDF-1.5\n1 0 obj\n<< /S /JavaScript /JS ({js}) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF")
            .into_bytes()
    };
    let scripts = |pdf: &[u8]| -> Vec<Vec<u8>> {
        members(pdf)
            .into_iter()
            .filter(|e| e.name == "pdf-javascript")
            .map(|e| e.data)
            .collect()
    };
    assert_eq!(
        scripts(&pdf("a\r\nb")),
        [b"a\nb\n".to_vec(), b"a\r\nb\n".to_vec()]
    );
    assert_eq!(
        scripts(&pdf("a\rb")),
        [b"a\nb\n".to_vec(), b"a\rb\n".to_vec()]
    );
    assert_eq!(scripts(&pdf("a\nb")), [b"a\nb\n".to_vec()]);
    // A line end after a backslash is a continuation in both.
    assert_eq!(scripts(&pdf("a\\\r\nb")), [b"ab\n".to_vec()]);
}

/// The same inside an object stream.
#[test]
fn a_script_with_a_line_end_in_an_object_stream_is_read_both_ways() {
    let object = b"<< /S /JavaScript /JS (a\r\nb) >>";
    let data = format!("7 0 {}", String::from_utf8_lossy(object)).into_bytes();
    let first = b"7 0 ".len();
    let mut pdf = format!(
        "%PDF-1.5\n1 0 obj\n<< /Type /ObjStm /N 1 /First {first} /Length {} >>\nstream\n",
        data.len()
    )
    .into_bytes();
    pdf.extend_from_slice(&data);
    pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
    let entries = members(&pdf);
    let scripts: Vec<&[u8]> = entries
        .iter()
        .filter(|e| e.name == "pdf-javascript")
        .map(|e| e.data.as_slice())
        .collect();
    assert_eq!(scripts, [&b"a\nb\n"[..], b"a\r\nb\n"]);
    // The stream is one member, whatever the readings.
    assert_eq!(
        entries.iter().filter(|e| e.name == "pdf-obj-1-0").count(),
        1
    );
}

/// A reader that goes by the cross-reference data reaches an object stream
/// through its entries, and does not check its type.
#[test]
fn a_script_in_an_object_stream_with_another_type_is_harvested() {
    let scripts = |kind: &str, header: &str| {
        let data = format!("{header}<< /S /JavaScript /JS <6869> >>");
        let pdf = format!(
            "%PDF-1.5\n1 0 obj\n<< /Type /{kind} /N 1 /First {} /Length {} >>\nstream\n{data}\n\
             endstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF",
            header.len(),
            data.len()
        );
        let entries = members(pdf.as_bytes());
        let script = entries.into_iter().find(|e| e.name == "pdf-javascript");
        script.map(|e| e.data)
    };
    assert_eq!(scripts("ObjStm", "7 0 "), Some(b"hi\n".to_vec()));
    assert_eq!(scripts("Other", "7 0 "), Some(b"hi\n".to_vec()));
    // No header of an object stream.
    assert_eq!(scripts("Other", "7 x "), None);
}

/// What a filter would make of the pixels of an image codec is not looked at.
#[test]
fn a_filter_after_an_image_codec_is_said() {
    let said = |filters: &str| {
        let dict = format!("/Subtype /Image /Filter [{filters}]");
        let entries = members(&stream_pdf(&dict, b"data"));
        entries[0].unsupported.is_some()
    };
    assert!(said("/DCTDecode /FlateDecode"));
    assert!(said("/CCITTFaxDecode /ASCIIHexDecode"));
    assert!(!said("/DCTDecode"));
}

/// What an image codec packs is not decoded here, so a stream that does not
/// say it is an image is not read whole. A page's thumbnail need not say so.
#[test]
fn a_stream_packed_as_a_picture_that_does_not_say_so_is_said() {
    let walked = |dict: &str, page: &str| {
        let pdf = format!(
            "%PDF-1.5\n1 0 obj\n<<{dict} /Filter /DCTDecode /Length 4>>\nstream\ndata\n\
             endstream\nendobj\n2 0 obj\n<<{page}>>\nendobj\ntrailer\n<<>>\n%%EOF"
        );
        let mut budget = Budget::new(Limits::default());
        extract_pdf(pdf.as_bytes(), &mut budget, &mut |_, _| None).map_err(|e| e.reason)
    };
    let why = walked("", "/Type /Page").unwrap_err();
    assert!(why.contains("does not say it is one"), "{why}");
    assert!(walked("/Subtype /Image", "/Type /Page").is_ok());
    assert!(walked("", "/Type /Page /Thumb 1 0 R").is_ok());
}

/// Readers take a predictor of 0 for none.
#[test]
fn a_predictor_of_0_is_none() {
    let read = |predictor: u8| {
        let dict =
            format!("/Filter /FlateDecode /DecodeParms << /Predictor {predictor} /Columns 3 >>");
        let entries = members(&stream_pdf(&dict, &zlib_compress(b"some data")));
        (entries[0].data.clone(), entries[0].unsupported.is_some())
    };
    assert_eq!(read(0), (b"some data".to_vec(), false));
    assert_eq!(read(1), (b"some data".to_vec(), false));
    assert!(read(3).1);
}

/// An object whose dictionary is never closed still gives the scripts and
/// targets written before the damage.
#[test]
fn a_dictionary_left_open_still_gives_its_scripts() {
    let pdf = b"%PDF-1.5\n1 0 obj\n<< /A << /S /JavaScript /JS (app.alert\\(1\\)) >> \
                /B << /S /URI /URI (http://a.example/) >> /C [ 1 2";
    let entries = members(pdf);
    let get = |name: &str| {
        entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.data.clone())
    };
    assert_eq!(get("pdf-javascript"), Some(b"app.alert(1)\n".to_vec()));
    assert_eq!(get("pdf-uris"), Some(b"http://a.example/\n".to_vec()));
}

/// A string that is never closed runs to the end of the file, as in pdf.js,
/// and is harvested as such; a closed one after it is not part of it.
#[test]
fn a_string_left_open_is_read_to_the_end() {
    let pdf = b"%PDF-1.5\n1 0 obj\n<< /S /URI /URI (http://a.example/x\\";
    let entries = members(pdf);
    let uris = entries.iter().find(|e| e.name == "pdf-uris").unwrap();
    assert_eq!(uris.data, b"http://a.example/x\n");
    // The next object is still read.
    let pdf = b"%PDF-1.5\n1 0 obj\n<< /S /URI /URI (open\nendobj\n\
                2 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n";
    let entries = members(pdf);
    let js = entries.iter().find(|e| e.name == "pdf-javascript").unwrap();
    assert_eq!(js.data, b"app.alert(1)\n");
}

/// An object that a string of another one takes in is still read, whether the
/// string is closed after it or by it, and in the dictionary of a stream too.
#[test]
fn an_object_inside_the_string_of_another_is_read() {
    for (before, after) in [
        ("<< /A (\n", ") >>\nendobj\n"),
        ("(", ")\nendobj\n"),
        ("<", ""),
        ("<< /A <00\n", ""),
        (
            "<< /Length 3 /A (\n",
            ") >>\nstream\nabc\nendstream\nendobj\n",
        ),
    ] {
        let pdf = format!(
            "%PDF-1.5\n1 0 obj\n{before}4 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\n\
             endobj\n{after}5 0 obj\n<< /S /URI /URI (http://a.example/) >>\nendobj\n"
        );
        let entries = members(pdf.as_bytes());
        let get = |name: &str| entries.iter().find(|e| e.name == name);
        let js = get("pdf-javascript").unwrap_or_else(|| panic!("{pdf}"));
        assert_eq!(js.data, b"app.alert(1)\n", "{pdf}");
        assert!(get("pdf-uris").is_some(), "{pdf}");
    }
}

/// Thousands of objects inside one another, or left open, each going on to the
/// end of the file, are read again up to a bound that is said. The work is
/// what the budget is charged for. Where the values end, the object after them
/// is found.
#[test]
fn objects_inside_one_another_are_read_again_within_a_bound() {
    let n = 4000;
    for (open, close) in [
        (" (", ")"),
        (" <", ""),
        (" <</A (", ")>>"),
        (" %", ""),
        (" (\nendobj\n", ")"),
        (" <</A <\nendobj\n", ""),
        (" [", ""),
        (" <</Length 9>>stream\n", " endstream"),
        (" <</Length 9>>stream\nendobj\n", " endstream"),
        (" 5 endobj <<(>>stream\n", ""),
    ] {
        let mut pdf: String = (1..=n).map(|i| format!("{i} 0 obj{open}")).collect();
        pdf.push_str(&close.repeat(n));
        pdf.push_str("\n9999 0 obj\n<< /S /URI /URI (http://a.example/) >>\nendobj\n");
        let mut budget = Budget::new(Limits::default());
        let mut names = Vec::new();
        let end = extract_pdf(pdf.as_bytes(), &mut budget, &mut |e, _| {
            names.push(e.name);
            None
        });
        // Arrays are also too deep, which is said first.
        let end = end.map(|_| ()).map_err(|h| h.reason);
        assert_eq!(end.is_err(), open == " [", "{open}: {end:?}");
        let why = budget.skipped.as_ref().map(|h| h.reason.clone());
        assert!(
            why.as_ref()
                .is_some_and(|w| w.contains("--max-extracted-bytes")),
            "{open}: {why:?}"
        );
        assert!(
            budget.total_out < 32 << 20,
            "{open}: {} bytes for a file of {}",
            budget.total_out,
            pdf.len()
        );
        if !close.is_empty() {
            assert!(names.iter().any(|n| n == "pdf-uris"), "{open}");
        }
    }
}

/// The levels of a value are each parsed for themselves: hundreds of them round
/// a long one are searched up to a bound that is said. A short one is found.
#[test]
fn a_long_value_deep_in_others_is_searched_within_a_bound() {
    for (filler, found) in [(10, true), (400_000, false)] {
        for (open, close) in [("[", "]"), ("<< /A ", " >>")] {
            let pdf = format!(
                "%PDF-1.5\n1 0 obj\n{}<< /B ({}) /S /URI /URI (http://a.example/) >>{}\nendobj\n",
                open.repeat(300),
                "a".repeat(filler),
                close.repeat(300)
            );
            let mut budget = Budget::new(Limits::default());
            let mut uris = false;
            let end = extract_pdf(pdf.as_bytes(), &mut budget, &mut |e, _| {
                uris |= e.name == "pdf-uris";
                None
            });
            assert!(end.is_ok());
            assert_eq!((uris, budget.skipped.is_none()), (found, found), "{open}");
        }
    }
}

/// A reference to a dictionary or a stream is not a string: the `<<` that
/// opens it is not a hex string whose stray bytes are skipped.
#[test]
fn a_reference_to_a_stream_is_not_read_as_a_string() {
    let pdf = b"%PDF-1.5\n1 0 obj\n<< /S /URI /URI 2 0 R /F 3 0 R >>\nendobj\n\
                2 0 obj\n<< /Length 3 >>\nstream\nabc\nendstream\nendobj\n\
                3 0 obj\n<< /Type /Filespec >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF";
    assert!(members(pdf).iter().all(|e| e.name != "pdf-uris"));
}

/// The `/Encrypt` dictionary of an AES-128 file that opens with the empty
/// password, but for its `/StrF`, as a text with the strings left out: the
/// bytes of `/O` and `/U` follow.
#[cfg(feature = "decrypt")]
fn strf_identity_head() -> Vec<u8> {
    let mut pdf = b"%PDF-1.6\n5 0 obj\n<</Filter/Standard/O (".to_vec();
    pdf.extend_from_slice(
        b"\xe4\xa5`\xed\xd7\\b\x9c\xd0\x85\x0fB\x8c\xba\\)\x18\\(\xdc\\\\\xd8[\x1d\\)\xefFm\xb4\x96\xe2O\xf3<\xb0",
    );
    pdf.extend_from_slice(b")/U (");
    pdf.extend_from_slice(b"\xb7c\x87\xea/\xb6\\n\xa9\x0b\xe5O\x81\xc7\xcf\x80I");
    pdf.extend_from_slice(&[0; 16]);
    pdf.extend_from_slice(
        b")/P -300/R 4/EncryptMetadata false/V 4/Length 128/StrF/Identity/StmF/StdCF\
          /CF<</StdCF<</Length 16/AuthEvent/DocOpen/CFM/AESV2>>>>>>\nendobj\n",
    );
    pdf
}

/// `pdf` with the one `from` in it replaced by `to`.
#[cfg(feature = "decrypt")]
fn with(pdf: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = pdf.windows(from.len()).position(|w| w == from).unwrap();
    [&pdf[..at], to, &pdf[at + from.len()..]].concat()
}

/// A file whose attached files alone are encrypted (`/EFF`, RC4), and which
/// opens with the empty password. It has a script, an attached file that says
/// it is one, and one that only a file specification after it says so.
#[cfg(feature = "decrypt")]
fn attachments_encrypted() -> Vec<u8> {
    let trailer: &[u8] = b"trailer\n<< /Root 1 0 R /Encrypt 5 0 R \
        /ID [<4db41f9bda1583e5463f724dd715f4ee> <4db41f9bda1583e5463f724dd715f4ee>] >>\n%%EOF\n";
    let head = with(&strf_identity_head(), b"/CFM/AESV2", b"/CFM/V2");
    let streams = with(&head, b"/StrF/Identity", b"/StrF/StdCF");
    let key = [&streams[..], trailer].concat();
    let cipher = Doc::new(&key, 1 << 20).open(&[], &Limits::default()).cipher;
    let key = cipher.decryptor().expect("the empty password opens it");

    let mut pdf = with(&head, b"/StmF/StdCF", b"/StmF/Identity/EFF/StdCF");
    pdf.extend_from_slice(b"6 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n");
    for (number, kind, text) in [
        (7, "/Type /EmbeddedFile", &b"the first attached file"[..]),
        (8, "", b"the second attached file"),
    ] {
        // RC4 is its own inverse.
        let id = ObjectIdentifier::new(number, 0);
        let sealed = key.decrypt(id, text, DecryptionTarget::Stream).unwrap();
        assert_ne!(sealed, text);
        let len = sealed.len();
        pdf.extend_from_slice(
            format!("{number} 0 obj\n<< {kind} /Length {len} >>\nstream\n").as_bytes(),
        );
        pdf.extend_from_slice(&sealed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
    }
    pdf.extend_from_slice(b"9 0 obj\n<< /Type /Filespec /EF << /F 8 0 R >> >>\nendobj\n");
    pdf.extend_from_slice(trailer);
    pdf
}

#[cfg(feature = "decrypt")]
#[test]
fn attached_files_are_decrypted_with_the_method_of_eff() {
    let entries = members(&attachments_encrypted());
    let texts = |name: &str| -> Vec<&[u8]> {
        let named = entries.iter().filter(|e| e.name == name);
        named.map(|e| &e.data[..]).collect()
    };
    assert_eq!(texts("pdf-obj-7-0"), [b"the first attached file"]);
    assert!(texts("pdf-obj-8-0").contains(&&b"the second attached file"[..]));
    assert!(entries.iter().all(|e| e.unsupported.is_none()));
}

/// The strings and streams of such a file are read without the password, and
/// what is encrypted is said.
#[cfg(feature = "decrypt")]
#[test]
fn a_file_with_only_its_attachments_locked_is_read() {
    let pdf = with(&attachments_encrypted(), b"\xb7c\x87\xea", b"\xb7c\x87\xeb");
    let entries = members(&pdf);
    let script = entries.iter().find(|e| e.name == "pdf-javascript");
    assert_eq!(script.expect("a script").data, b"app.alert(1)\n");
    let locked = entries.iter().find(|e| e.name == "pdf-encrypted");
    assert!(locked.expect("said to be encrypted").unsupported.is_some());
    // With its streams encrypted too, nothing is read.
    let pdf = with(&pdf, b"/StmF/Identity", b"/StmF/StdCF");
    let entries = members(&pdf);
    assert_eq!(entries.len(), 1, "{entries:?}");
}

/// A method for attached files that is not known leaves them as they are.
#[cfg(feature = "decrypt")]
#[test]
fn attached_files_with_an_unknown_method_are_said() {
    let pdf = with(&attachments_encrypted(), b"/CFM/V2", b"/CFM/V9");
    let entries = members(&pdf);
    assert!(entries.iter().any(|e| e.name == "pdf-encrypted"));
    assert!(entries.iter().any(|e| e.name == "pdf-javascript"));
}

/// A stream that names a crypt filter whose method is not known is left as it
/// is, and said.
#[cfg(feature = "decrypt")]
#[test]
fn a_stream_with_a_crypt_filter_of_an_unknown_method_is_said() {
    let naming = |name: &str| {
        let pdf = attachments_encrypted();
        let pdf = with(&pdf, b"/CF<<", b"/CF<</Own<</CFM/V9>>");
        let dict = format!("/Filter /Crypt /DecodeParms << /Name /{name} >>");
        let entries = members(&with(&pdf, b"/Type /EmbeddedFile", dict.as_bytes()));
        let file = entries.iter().find(|e| e.name == "pdf-obj-7-0").unwrap();
        (
            file.data == b"the first attached file",
            file.unsupported.is_some(),
        )
    };
    assert_eq!(naming("StdCF"), (true, false));
    assert_eq!(naming("Own"), (false, true));
}

/// Writers give a version 4 file more bits than its keys have.
#[cfg(feature = "decrypt")]
#[test]
fn a_version_4_key_of_256_bits_is_one_of_128() {
    let pdf = with(&attachments_encrypted(), b"/Length 128", b"/Length 256");
    let entries = members(&pdf);
    assert!(entries.iter().all(|e| e.name != "pdf-encrypted"));
    let file = entries.iter().find(|e| e.name == "pdf-obj-7-0").unwrap();
    assert_eq!(file.data, b"the first attached file");
}

/// Some writers pad `/O` and `/U`, which have 32 bytes before revision 5.
#[cfg(feature = "decrypt")]
#[test]
fn password_strings_with_bytes_to_spare_open_the_file() {
    let mut pdf = fixture("qpdf_actions_aes128.pdf");
    assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
    for (start, end) in [("/O <", "> /P"), ("/U <", "> /V")] {
        let at = pdf.windows(4).rposition(|w| w == start.as_bytes()).unwrap();
        let len = pdf[at..].windows(4).position(|w| w == end.as_bytes());
        let end = at + len.unwrap();
        pdf.splice(end..end, *b"0000");
    }
    assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
}

/// The opening of `pdf` with the empty password: its cipher, and whether it is
/// read as a plain file too.
#[cfg(feature = "decrypt")]
fn readings_of(pdf: &[u8]) -> (Cipher, bool) {
    let opening = Doc::new(pdf, 1 << 20).open(&[], &Limits::default());
    (opening.cipher, opening.plain_too)
}

/// An object stream is decrypted as a whole, so the strings of the objects
/// inside it are plain: the harvest and the color space reader must not
/// decrypt them again.
#[cfg(feature = "decrypt")]
#[test]
fn objects_in_an_object_stream_are_not_decrypted_twice() {
    // RC4, 40 bits, the user password is "test".
    let path = format!(
        "{}/test_data/pdf/rc4_40bit_encrypted.pdf",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut pdf = crate::read_fixture(&path).unwrap();
    let cipher = Doc::new(&pdf, 1 << 20)
        .open(&["test".to_string()], &Limits::default())
        .cipher;
    let dec = cipher
        .decryptor()
        .expect("the file opens with the password");

    let action = "<< /S /JavaScript /JS (app.alert\\(1\\)) >>\n";
    let space = "[/Indexed /DeviceRGB 0 <ff0000>]\n";
    let header = format!("7 0 8 {} ", action.len());
    let stream = zlib_compress(format!("{header}{action}{space}").as_bytes());
    // RC4 is its own inverse.
    let stream = dec
        .decrypt(
            ObjectIdentifier::new(90, 0),
            &stream,
            DecryptionTarget::Stream,
        )
        .unwrap();
    pdf.extend_from_slice(
        format!(
            "\n90 0 obj\n<< /Type /ObjStm /N 2 /First {} /Filter /FlateDecode \
             /Length {} >>\nstream\n",
            header.len(),
            stream.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&stream);
    pdf.extend_from_slice(
        b"\nendstream\nendobj\n91 0 obj\n<< /Subtype /Image /Width 1 /Height 1 \
          /BitsPerComponent 8 /ColorSpace 8 0 R /Length 1 >>\nstream\n\0\nendstream\nendobj\n",
    );

    let mut budget = Budget::with_passwords(Limits::default(), vec!["test".to_string()]);
    budget.set_rasters(true);
    let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
    let js = entries.iter().find(|e| e.name == "pdf-javascript").unwrap();
    assert_eq!(js.data, b"app.alert(1)\n");
    let image = entries.iter().find(|e| e.name == "pdf-obj-91-0").unwrap();
    assert_eq!(
        image.raster.as_ref().map(|r| &r.space),
        Some(&RasterSpace::Indexed {
            base: Box::new(RasterSpace::Rgb),
            hival: 0,
            palette: vec![255, 0, 0],
        })
    );
}

/// A string object that a link names is decrypted with its own key, not with
/// the key of the dictionary that names it.
#[cfg(feature = "decrypt")]
#[test]
fn a_string_object_named_by_an_action_is_decrypted_with_its_own_key() {
    // RC4, 40 bits, the user password is "test".
    let path = format!(
        "{}/test_data/pdf/rc4_40bit_encrypted.pdf",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut pdf = crate::read_fixture(&path).unwrap();
    let cipher = Doc::new(&pdf, 1 << 20)
        .open(&["test".to_string()], &Limits::default())
        .cipher;
    let dec = cipher
        .decryptor()
        .expect("the file opens with the password");

    // RC4 is its own inverse.
    let link = dec
        .decrypt(
            ObjectIdentifier::new(92, 0),
            b"http://evil.example/x",
            DecryptionTarget::String,
        )
        .unwrap();
    let hex: String = link.iter().map(|b| format!("{b:02x}")).collect();
    pdf.extend_from_slice(
        format!("\n92 0 obj\n<{hex}>\nendobj\n93 0 obj\n<< /S /URI /URI 92 0 R >>\nendobj\n")
            .as_bytes(),
    );

    let mut budget = Budget::with_passwords(Limits::default(), vec!["test".to_string()]);
    let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
    let uris = entries.iter().find(|e| e.name == "pdf-uris").unwrap();
    assert_eq!(uris.data, b"http://evil.example/x\n");
}

/// A document whose streams are AES and whose strings are plain
/// (`/StrF /Identity`) has its strings read as they are, not decrypted with
/// the method of `/StmF`.
#[cfg(feature = "decrypt")]
#[test]
fn strings_are_decrypted_with_the_method_of_strf() {
    let mut pdf = strf_identity_head();
    let hex: String = b"http://evil.example/x"
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    pdf.extend_from_slice(
        format!(
            "92 0 obj\n<{hex}>\nendobj\n93 0 obj\n<< /S /URI /URI 92 0 R >>\nendobj\n\
             trailer\n<< /Root 1 0 R /Encrypt 5 0 R \
             /ID [<4db41f9bda1583e5463f724dd715f4ee> <4db41f9bda1583e5463f724dd715f4ee>] >>\n\
             %%EOF\n"
        )
        .as_bytes(),
    );
    let entries = members(&pdf);
    let uris = entries.iter().find(|e| e.name == "pdf-uris").unwrap();
    assert_eq!(uris.data, b"http://evil.example/x\n");
}

/// An object that has the keys of an encryption dictionary.
#[cfg(feature = "decrypt")]
const DECOY: &str = "40 0 obj\n<</Filter/Standard/V 1/R 2/O (oooooooooooooooooooooooooooooooo)\
                     /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu)/P -4>>\nendobj\n";

/// The `/ID` of `rc4_40bit_encrypted.pdf`.
#[cfg(feature = "decrypt")]
const RC4_ID: &str = "/ID [ <3561313262376437383561366435353735363962623730643234323261373039> \
                      <3561313262376437383561366435353735363962623730643234323261373039> ]";

/// `rc4_40bit_encrypted.pdf` (the user password is "test", its encryption
/// dictionary is object 5) with a link to a URI added, whose string is
/// encrypted: the URI the members give, which is cipher text when the file
/// is not decrypted. `before` goes in after the header line, `end` closes
/// the file, and without `trailer` the fixture's own trailer is no
/// trailer.
#[cfg(feature = "decrypt")]
fn uri_of_rc4_pdf(before: &str, trailer: bool, end: &str) -> Option<Vec<u8>> {
    let path = format!(
        "{}/test_data/pdf/rc4_40bit_encrypted.pdf",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut pdf = crate::read_fixture(&path).unwrap();
    // `http://evil.example/x` as object 92 of that file encrypts it.
    let hex = "a00bf4562aafe6a2dcfc94241740707f7f310605c0";
    let at = pdf.iter().position(|&b| b == b'\n').unwrap() + 1;
    pdf.splice(at..at, before.bytes());
    if !trailer {
        let at = pdf.windows(7).position(|w| w == b"trailer").unwrap();
        pdf[at..at + 7].copy_from_slice(b"trailXX");
    }
    pdf.extend_from_slice(
        format!("\n92 0 obj\n<{hex}>\nendobj\n93 0 obj\n<< /S /URI /URI 92 0 R >>\nendobj\n{end}")
            .as_bytes(),
    );
    let mut budget = Budget::with_passwords(Limits::default(), vec!["test".to_string()]);
    let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
    entries
        .into_iter()
        .find(|e| e.name == "pdf-uris")
        .map(|e| e.data)
}

/// A trailer that names no `/Encrypt` makes the file a plain one, whatever
/// objects it holds: viewers open it, so its members are read.
#[cfg(feature = "decrypt")]
#[test]
fn an_object_that_only_looks_like_an_encryption_dictionary_does_not_encrypt_the_file() {
    let pdf = format!(
        "%PDF-1.5\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n\
         2 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n{DECOY}\
         trailer\n<< /Root 1 0 R >>\n%%EOF\n"
    );
    let entries = members(pdf.as_bytes());
    assert!(
        entries.iter().all(|e| e.name != "pdf-encrypted"),
        "{entries:?}"
    );
    let js = entries.iter().find(|e| e.name == "pdf-javascript").unwrap();
    assert_eq!(js.data, b"app.alert(1)\n");
}

/// The dictionary the trailer names by a reference is the one used, though
/// an object that looks like one comes first in the file.
#[cfg(feature = "decrypt")]
#[test]
fn the_encryption_dictionary_a_trailer_names_is_the_one_used() {
    let uri = uri_of_rc4_pdf(DECOY, true, "");
    assert_eq!(uri.as_deref(), Some(&b"http://evil.example/x\n"[..]));
}

/// The same when the cross-reference stream's dictionary names it.
#[cfg(feature = "decrypt")]
#[test]
fn the_encryption_dictionary_a_cross_reference_stream_names_is_the_one_used() {
    let xref = format!(
        "94 0 obj\n<< /Type /XRef /Size 95 /W [1 1 1] /Root 1 0 R /Encrypt 5 0 R \
         {RC4_ID} /Length 3 >>\nstream\n\0\0\0\nendstream\nendobj\n"
    );
    let uri = uri_of_rc4_pdf(DECOY, false, &xref);
    assert_eq!(uri.as_deref(), Some(&b"http://evil.example/x\n"[..]));
}

/// A file with no trailer and no cross-reference stream is searched for
/// its encryption dictionary, as it was before a trailer was looked for.
#[cfg(feature = "decrypt")]
#[test]
fn a_file_with_no_readable_trailer_is_searched_for_its_encryption_dictionary() {
    let id = format!("94 0 obj\n<< {RC4_ID} >>\nendobj\n");
    let uri = uri_of_rc4_pdf("", false, &id);
    assert_eq!(uri.as_deref(), Some(&b"http://evil.example/x\n"[..]));
}

/// The text of a stream is no trailer: a PDF stored in one does not
/// encrypt the file that holds it.
#[cfg(feature = "decrypt")]
#[test]
fn a_trailer_in_the_text_of_a_stream_does_not_encrypt_the_file() {
    let inner = "trailer\n<< /Encrypt << /Filter /Standard /V 1 /R 2 \
                 /O (oooooooooooooooooooooooooooooooo) \
                 /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu) /P -4 >> >>\n";
    let pdf = format!(
        "%PDF-1.5\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n\
         2 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n\
         3 0 obj\n<< /Length {} >>\nstream\n{inner}\nendstream\nendobj\n\
         trailer\n<< /Root 1 0 R >>\n%%EOF\n",
        inner.len()
    );
    let entries = members(pdf.as_bytes());
    assert!(
        entries.iter().all(|e| e.name != "pdf-encrypted"),
        "{entries:?}"
    );
    assert!(entries.iter().any(|e| e.name == "pdf-javascript"));
}

/// A trailer that names an encryption dictionary that is not the file's.
#[cfg(feature = "decrypt")]
const DECOY_TRAILER: &str = "trailer\n<< /Root 1 0 R /Encrypt << /Filter /Standard /V 1 \
                             /R 2 /O (oooooooooooooooooooooooooooooooo) \
                             /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu) /P -4 >> >>\n";

/// A file of `tests/fixtures/pdf`.
#[cfg(feature = "decrypt")]
fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/pdf/{name}", env!("CARGO_MANIFEST_DIR"));
    crate::read_fixture(&path).unwrap()
}

/// The first `pdf-javascript` member of `pdf`, read with the empty password:
/// the decrypted reading's when the file is read both ways.
#[cfg(feature = "decrypt")]
fn script_of(pdf: &[u8]) -> Option<String> {
    members(pdf)
        .iter()
        .find(|e| e.name == "pdf-javascript")
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())
}

/// The script of the encrypted fixtures, in the clear.
#[cfg(feature = "decrypt")]
const FIXTURE_SCRIPT: &str = "app.alert('exav-js-marker');\n";

/// A PDF of the objects `objects` (number and text), with a cross-reference
/// table and a trailer that has `trailer` besides its `/Root`.
fn pdf_of(objects: &[(u32, &str)], trailer: &str) -> Vec<u8> {
    let mut pdf = b"%PDF-1.5\n".to_vec();
    let mut at = Vec::new();
    for (number, text) in objects {
        at.push((*number, pdf.len()));
        pdf.extend_from_slice(format!("{number} 0 obj\n{text}\nendobj\n").as_bytes());
    }
    let size = objects.iter().map(|(n, _)| n + 1).max().unwrap_or(1);
    let mut table = format!("xref\n0 {size}\n0000000000 65535 f \n");
    for number in 1..size {
        match at.iter().find(|(n, _)| *n == number) {
            Some((_, offset)) => table += &format!("{offset:010} 00000 n \n"),
            None => table += "0000000000 65535 f \n",
        }
    }
    let start = pdf.len();
    pdf.extend_from_slice(
        format!(
            "{table}trailer\n<< /Size {size} /Root 1 0 R {trailer} >>\nstartxref\n{start}\n%%EOF\n"
        )
        .as_bytes(),
    );
    pdf
}

/// The objects of [`plain_pdf`]: a script an open action runs.
#[cfg(feature = "decrypt")]
const SCRIPT_OBJECTS: [(u32, &str); 2] = [
    (1, "<< /Type /Catalog /OpenAction 2 0 R >>"),
    (2, "<< /S /JavaScript /JS (app.alert\\(1\\)) >>"),
];

/// A plain PDF with a script and a cross-reference table.
#[cfg(feature = "decrypt")]
fn plain_pdf() -> Vec<u8> {
    pdf_of(&SCRIPT_OBJECTS, "")
}

/// `base` with an update appended: an object, a table for it and a trailer
/// that copies the one of `base`, without its `/Encrypt` entry unless
/// `keep_encrypt`, and names its table as `/Prev`.
#[cfg(feature = "decrypt")]
fn updated(base: &[u8], keep_encrypt: bool) -> Vec<u8> {
    let last = |needle: &[u8]| base.windows(needle.len()).rposition(|w| w == needle);
    let trailer = last(b"trailer").unwrap() + b"trailer".len();
    let startxref = last(b"startxref").unwrap();
    let dict = String::from_utf8_lossy(&base[trailer..startxref]).into_owned();
    let dict = dict.trim().trim_end_matches(">>");
    let dict = if keep_encrypt {
        dict.to_string()
    } else {
        dict.replace("/Encrypt 5 0 R", "")
    };
    let prev = String::from_utf8_lossy(&base[startxref + b"startxref".len()..])
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    let mut pdf = base.to_vec();
    pdf.extend_from_slice(b"\n90 0 obj\n<< /Type /Marker >>\nendobj\n");
    let table = pdf.len();
    pdf.extend_from_slice(
        format!(
            "xref\n0 1\n0000000000 65535 f \n90 1\n{:010} 00000 n \n\
             trailer\n{dict} /Prev {prev} >>\nstartxref\n{table}\n%%EOF\n",
            base.len() + 1
        )
        .as_bytes(),
    );
    pdf
}

/// The trailer that opens a file is the one its last `startxref` names: a
/// trailer text after the last `%%EOF` is not one, and a plain file with
/// one is not encrypted. pdf.js opens it as a plain file.
#[cfg(feature = "decrypt")]
#[test]
fn a_trailer_after_the_last_eof_does_not_encrypt_the_file() {
    let mut pdf = plain_pdf();
    pdf.extend_from_slice(DECOY_TRAILER.as_bytes());
    assert_eq!(script_of(&pdf).as_deref(), Some("app.alert(1)\n"));
}

/// The same before the header of an updated encrypted file, where the
/// offsets count from the header: the newest trailer is the update's.
#[cfg(feature = "decrypt")]
#[test]
fn an_updated_file_is_decrypted_by_the_trailer_of_its_update() {
    let pdf = [
        DECOY_TRAILER.as_bytes(),
        &updated(&fixture("qpdf_actions_aes128.pdf"), true),
    ]
    .concat();
    assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
}

/// An update whose trailer has no `/Encrypt` makes the file a plain one, as
/// pdf.js reads it: what an older trailer names does not count.
#[cfg(feature = "decrypt")]
#[test]
fn the_newest_trailer_decides_when_it_does_not_name_the_encryption() {
    let pdf = updated(&fixture("qpdf_actions_aes128.pdf"), false);
    let script = script_of(&pdf).unwrap();
    assert!(!script.contains("exav-js-marker"), "{script:?}");
    assert!(members(&pdf).iter().all(|e| e.name != "pdf-encrypted"));
}

/// `pdf` with a stray `)` after its last `trailer` keyword, which the offsets
/// before it do not see.
#[cfg(feature = "decrypt")]
fn with_a_stray_in_its_trailer(mut pdf: Vec<u8>) -> Vec<u8> {
    let at = pdf.windows(7).rposition(|w| w == b"trailer").unwrap() + 7;
    pdf.insert(at, b')');
    pdf
}

/// A stray delimiter before a trailer's dictionary is passed over: in the
/// newest trailer, and in the trailers found between the objects when no
/// `startxref` names one.
#[cfg(feature = "decrypt")]
#[test]
fn a_stray_delimiter_does_not_hide_a_trailer() {
    let base = fixture("qpdf_actions_aes128.pdf");
    let pdf = with_a_stray_in_its_trailer(updated(&base, false));
    assert!(members(&pdf).iter().all(|e| e.name != "pdf-encrypted"));
    assert!(!script_of(&pdf).unwrap().contains("exav-js-marker"));

    let mut pdf = with_a_stray_in_its_trailer(base);
    let at = pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
    pdf.truncate(at);
    let at = pdf.iter().position(|&b| b == b'\n').unwrap() + 1;
    pdf.splice(at..at, DECOY.bytes());
    assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
}

/// A linearized file has `/Encrypt` in its first-page trailer and none in
/// the one at the end. pdf.js opens it at the first page whatever its last
/// `startxref` says, as long as `/L` is the length of the file.
#[cfg(feature = "decrypt")]
#[test]
fn a_linearized_file_is_decrypted_by_its_first_page_trailer() {
    let pdf = fixture("qpdf_linearized_objstm_aes128.pdf");
    assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
    let pdf = fixture("qpdf_linearized_aes128.pdf");
    assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
    let end = b"startxref\n216\n%%EOF\n";
    assert!(pdf.ends_with(end));
    let main = pdf.windows(6).rposition(|w| w == b"\nxref\n").unwrap() + 1;
    let mut pdf = pdf[..pdf.len() - end.len()].to_vec();
    pdf.extend_from_slice(format!("startxref\n{main}\n%%EOF").as_bytes());
    assert_eq!(pdf.len(), 1646);
    assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
}

/// A file whose `startxref` names nothing is searched for its trailers, as
/// pdf.js recovers: an encrypted file is decrypted, and a plain one with a
/// trailer that names an encryption dictionary is encrypted by it.
#[cfg(feature = "decrypt")]
#[test]
fn a_file_whose_startxref_names_nothing_is_searched_for_its_trailers() {
    let mut pdf = fixture("qpdf_actions_aes128.pdf");
    let at = pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
    pdf.splice(at + 10.., *b"xyz\n%%EOF\n");
    assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));

    let mut pdf = plain_pdf();
    let at = pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
    pdf.splice(at + 10.., *b"xyz\n%%EOF\n");
    pdf.extend_from_slice(DECOY_TRAILER.as_bytes());
    assert!(members(&pdf).iter().any(|e| e.name == "pdf-encrypted"));
}

/// The script of `qpdf_xref_stream_aes128.pdf`, in the clear.
#[cfg(feature = "decrypt")]
const XREF_STREAM_SCRIPT: &str = "app.alert('js-marker');\n";

/// `qpdf_xref_stream_aes128.pdf` with the `t` of the `endstream` of object 7
/// cut: its stream takes the objects after it, the encryption dictionary
/// (object 8) and the cross-reference stream among them.
#[cfg(feature = "decrypt")]
fn xref_stream_pdf_with_an_open_stream() -> Vec<u8> {
    let mut pdf = fixture("qpdf_xref_stream_aes128.pdf");
    let object = pdf.windows(7).position(|w| w == b"7 0 obj").unwrap();
    let end = pdf[object..]
        .windows(9)
        .position(|w| w == b"endstream")
        .unwrap();
    pdf[object + end + 3] = b'(';
    pdf
}

/// A string or a stream left open by damage takes the objects after it, so
/// the encryption dictionary is not seen among them. pdf.js reads the
/// objects by the offsets of the cross-reference data, finds the dictionary
/// and decrypts the file: the file is read decrypted too, and those members
/// are not cipher text.
#[cfg(feature = "decrypt")]
#[test]
fn an_object_left_open_does_not_hide_the_encryption_dictionary() {
    let pdf = xref_stream_pdf_with_an_open_stream();
    assert_eq!(script_of(&pdf).as_deref(), Some(XREF_STREAM_SCRIPT));
    let found = members(&pdf);
    assert!(
        found
            .iter()
            .any(|e| e.name == "pdf-obj-7-0" && e.data.starts_with(b"BT (PAGE-MARKER-ONE)")),
        "{found:?}"
    );

    // The last object before the dictionary of a file with a table: a
    // string with no end.
    let mut pdf = fixture("qpdf_actions_aes128.pdf");
    let at = pdf
        .windows(15)
        .position(|w| w == b"/Type /Annot >>")
        .unwrap();
    pdf[at + 13] = b'(';
    assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
}

/// The same when the file has no readable trailer: the objects are found by
/// their headers, and the `/ID` is the one of the cross-reference stream
/// that names the dictionary.
#[cfg(feature = "decrypt")]
#[test]
fn an_object_left_open_does_not_hide_the_encryption_of_a_file_with_no_trailer() {
    let mut pdf = xref_stream_pdf_with_an_open_stream();
    let at = pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
    pdf.splice(at + 10.., *b"xyz\n%%EOF\n");
    assert_eq!(script_of(&pdf).as_deref(), Some(XREF_STREAM_SCRIPT));
}

/// A trailer left open in each of many gaps between objects is read as far
/// as the next object, not to the end of the file each time.
#[cfg(feature = "decrypt")]
#[test]
#[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
fn a_trailer_left_open_in_each_gap_is_not_read_to_the_end_each_time() {
    let mut pdf = b"%PDF-1.5\n".to_vec();
    for _ in 0..40_000 {
        pdf.extend_from_slice(b"1 0 obj\n<< /A 1 >>\nendobj\ntrailer\n<< /B (\n");
    }
    let at = pdf.len();
    pdf.extend_from_slice(
        format!(
            "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Root 1 0 R /Encrypt 5 0 R >>\n\
             startxref\n{at}\n%%EOF\n"
        )
        .as_bytes(),
    );
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (cipher, plain_too) = readings_of(&pdf);
        let _ = tx.send(matches!(cipher, Cipher::Plain) && !plain_too);
    });
    let plain = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("did not return within 10 s");
    assert!(plain);
}

/// The second walk finds what a trailer or a cross-reference stream names,
/// not an object that only looks like an encryption dictionary: one that an
/// open string hides from the first walk does not encrypt a file that has
/// no trailer.
#[cfg(feature = "decrypt")]
#[test]
fn an_object_that_looks_like_an_encryption_dictionary_is_not_searched_for_by_headers() {
    let pdf = format!(
        "%PDF-1.5\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n\
         2 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n\
         3 0 obj\n<< /A (\n{DECOY}"
    );
    assert_eq!(script_of(pdf.as_bytes()).as_deref(), Some("app.alert(1)\n"));
}

/// The script of the plain files [`outer_holding`] makes.
#[cfg(feature = "decrypt")]
const OUTER_SCRIPT: &str = "app.alert('outer-marker');";

/// A plain PDF whose object 5 is a stream holding `inner`, uncompressed.
/// Its script is a string of object 4, or the stream 6 that object names.
/// The cross-reference table and trailer are left out without `trailer`,
/// and `startxref` is right only with `startxref_ok`.
#[cfg(feature = "decrypt")]
fn outer_holding(
    inner: &[u8],
    startxref_ok: bool,
    trailer: bool,
    script_in_stream: bool,
) -> Vec<u8> {
    let mut pdf = b"%PDF-1.7\n".to_vec();
    let mut at = Vec::new();
    let mut object = |pdf: &mut Vec<u8>, number: usize, body: &[u8]| {
        at.push((number, pdf.len()));
        pdf.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    };
    object(
        &mut pdf,
        1,
        b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
    );
    object(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    object(
        &mut pdf,
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    );
    let stream = |dict: &str, data: &[u8]| {
        let mut body = format!("<< {dict} /Length {} >>\nstream\n", data.len()).into_bytes();
        body.extend_from_slice(data);
        body.extend_from_slice(b"\nendstream");
        body
    };
    if script_in_stream {
        object(&mut pdf, 4, b"<< /S /JavaScript /JS 6 0 R >>");
        object(&mut pdf, 6, &stream("", OUTER_SCRIPT.as_bytes()));
    } else {
        object(
            &mut pdf,
            4,
            b"<< /S /JavaScript /JS (app.alert\\('outer-marker'\\);) >>",
        );
    }
    object(&mut pdf, 5, &stream("/Type /EmbeddedFile", inner));
    if trailer {
        let start = pdf.len();
        let size = 7;
        let mut table = format!("xref\n0 {size}\n0000000000 65535 f \n");
        for number in 1..size {
            match at.iter().find(|(n, _)| *n == number) {
                Some((_, offset)) => table += &format!("{offset:010} 00000 n \n"),
                None => table += "0000000000 65535 f \n",
            }
        }
        let named = if startxref_ok { start } else { start + 7777 };
        pdf.extend_from_slice(
            format!("{table}trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{named}\n%%EOF\n")
                .as_bytes(),
        );
    }
    pdf
}

/// The layouts of [`outer_holding`] with a wrong `startxref`: whether the
/// file has a trailer, and whether its script is in a stream.
#[cfg(feature = "decrypt")]
const DAMAGED_LAYOUTS: [(bool, bool); 4] =
    [(false, false), (false, true), (true, false), (true, true)];

/// Whether the members hold the outer file's script, whichever way it is
/// written, and the inner file whole.
#[cfg(feature = "decrypt")]
fn holds_both(found: &[Entry], inner: &[u8], script_in_stream: bool) -> (bool, bool) {
    let script = found.iter().any(|e| {
        if script_in_stream {
            e.name == "pdf-obj-6-0" && e.data == OUTER_SCRIPT.as_bytes()
        } else {
            e.name == "pdf-javascript" && e.data == format!("{OUTER_SCRIPT}\n").as_bytes()
        }
    });
    let held = found
        .iter()
        .any(|e| e.name == "pdf-obj-5-0" && e.data == inner);
    (script, held)
}

/// A plain file with no readable trailer that holds an encrypted PDF in a
/// stream is read both ways when the walk by headers finds the held file's
/// encryption: its own script is a member, and so is the held file, whose
/// script is its own.
#[cfg(feature = "decrypt")]
#[test]
fn a_file_whose_encryption_only_the_walk_by_headers_finds_is_read_both_ways() {
    let inner = fixture("qpdf_actions_aes128.pdf");
    for (trailer, script_in_stream) in DAMAGED_LAYOUTS {
        let pdf = outer_holding(&inner, false, trailer, script_in_stream);
        let layout = format!("trailer {trailer}, script in stream {script_in_stream}");
        let (cipher, plain_too) = readings_of(&pdf);
        assert!(cipher.is_keyed() && plain_too, "{layout}");
        let found = members(&pdf);
        let (script, held) = holds_both(&found, &inner, script_in_stream);
        assert!(script, "{layout}: {found:?}");
        assert!(held, "{layout}: {found:?}");
        let member = found.iter().find(|e| e.data == inner).unwrap();
        assert_eq!(script_of(&member.data).as_deref(), Some(FIXTURE_SCRIPT));
        assert!(found.iter().all(|e| e.name != "pdf-encrypted"), "{layout}");
    }
}

/// With a `startxref` that is right the trailer names no encryption, so
/// the file is read once, plain, and the objects are not even walked for
/// the encryption.
#[cfg(feature = "decrypt")]
#[test]
fn a_plain_file_with_a_readable_trailer_is_read_once() {
    let inner = fixture("qpdf_actions_aes128.pdf");
    for script_in_stream in [false, true] {
        let pdf = outer_holding(&inner, true, true, script_in_stream);
        let (cipher, plain_too) = readings_of(&pdf);
        assert!(matches!(cipher, Cipher::Plain) && !plain_too);
        let found = members(&pdf);
        assert_eq!(holds_both(&found, &inner, script_in_stream), (true, true));
        let names: std::collections::HashSet<_> = found.iter().map(|e| &e.name).collect();
        assert_eq!(names.len(), found.len(), "{found:?}");
    }
    let pdf = plain_pdf();
    assert!(!readings_of(&pdf).1);
    assert_eq!(members(&pdf).len(), 1);
}

/// An encrypted file whose first walk finds the dictionary is read once,
/// decrypted only: no member is there twice, and none is plain cipher text.
#[cfg(feature = "decrypt")]
#[test]
fn an_encrypted_file_is_read_once() {
    for name in ["qpdf_actions_aes128.pdf", "qpdf_xref_stream_aes128.pdf"] {
        let pdf = fixture(name);
        let (cipher, plain_too) = readings_of(&pdf);
        assert!(cipher.is_keyed() && !plain_too, "{name}");
        let found = members(&pdf);
        let scripts = found.iter().filter(|e| e.name == "pdf-javascript");
        assert_eq!(scripts.count(), 1, "{name}");
        let mut once = std::collections::HashSet::new();
        for e in &found {
            assert!(once.insert((&e.name, &e.data)), "{name}: {}", e.name);
        }
    }
}

/// A cross-reference stream is not encrypted, so the second reading of a
/// file read both ways has the same member for it as the first: it is
/// emitted once, and the streams that decryption changes are in both
/// readings.
#[cfg(feature = "decrypt")]
#[test]
fn a_member_that_decryption_leaves_as_it_is_is_emitted_once() {
    let pdf = xref_stream_pdf_with_an_open_stream();
    let (cipher, plain_too) = readings_of(&pdf);
    assert!(cipher.is_keyed() && plain_too);
    let found = members(&pdf);
    let named = |name: &str| found.iter().filter(|e| e.name == name).count();
    assert_eq!(named("pdf-obj-9-0"), 1, "{found:?}");
    assert_eq!(named("pdf-obj-7-0"), 2, "{found:?}");
    assert!(
        found
            .iter()
            .any(|e| e.name == "pdf-obj-7-0" && e.data.starts_with(b"BT (PAGE-MARKER-ONE)"))
    );
}

/// A script or a target list the first reading has is not emitted again
/// by the second: here the strings are not encrypted (`/StrF /Identity`).
#[cfg(feature = "decrypt")]
#[test]
fn a_target_list_the_first_reading_has_is_emitted_once() {
    let mut pdf = b"%PDF-1.6\n4 0 obj\n(\nendobj\n".to_vec();
    pdf.extend_from_slice(&strf_identity_head()[b"%PDF-1.6\n".len()..]);
    let hex: String = b"http://evil.example/x"
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    pdf.extend_from_slice(
        format!(
            "92 0 obj\n<{hex}>\nendobj\n93 0 obj\n<< /S /URI /URI 92 0 R >>\nendobj\n\
             trailer\n<< /Root 1 0 R /Encrypt 5 0 R \
             /ID [<4db41f9bda1583e5463f724dd715f4ee> <4db41f9bda1583e5463f724dd715f4ee>] >>\n\
             %%EOF\n"
        )
        .as_bytes(),
    );
    assert!(readings_of(&pdf).1);
    let found = members(&pdf);
    let uris: Vec<_> = found.iter().filter(|e| e.name == "pdf-uris").collect();
    assert_eq!(uris.len(), 1, "{found:?}");
    assert_eq!(uris[0].data, b"http://evil.example/x\n");
}

/// The held file's text for [`no_password_opens_the_encryption_the_walk_by_headers_finds`]:
/// a trailer that names an encryption dictionary which no password opens.
#[cfg(feature = "decrypt")]
fn held_with_a_dictionary_no_password_opens(dictionary: &str) -> Vec<u8> {
    format!("%PDF-1.5\n9 0 obj\n{dictionary}\nendobj\ntrailer\n<< /Root 1 0 R /Encrypt 9 0 R >>\n")
        .into_bytes()
}

/// A dictionary that the walk by headers finds and no password opens (or
/// that does not read as one) leaves the file plain: read once, and not
/// reported as encrypted on that account.
#[cfg(feature = "decrypt")]
#[test]
fn no_password_opens_the_encryption_the_walk_by_headers_finds() {
    let locked = "<< /Filter /Standard /V 1 /R 2 /O (oooooooooooooooooooooooooooooooo) \
                  /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu) /P -4 >>";
    for dictionary in [locked, DAMAGED_DICT] {
        let inner = held_with_a_dictionary_no_password_opens(dictionary);
        for (trailer, script_in_stream) in DAMAGED_LAYOUTS {
            let pdf = outer_holding(&inner, false, trailer, script_in_stream);
            let layout = format!("{dictionary} {trailer} {script_in_stream}");
            let (cipher, plain_too) = readings_of(&pdf);
            assert!(matches!(cipher, Cipher::Plain) && !plain_too, "{layout}");
            let found = members(&pdf);
            assert_eq!(
                holds_both(&found, &inner, script_in_stream),
                (true, true),
                "{layout}: {found:?}"
            );
            assert!(found.iter().all(|e| e.name != "pdf-encrypted"), "{layout}");
            let names: std::collections::HashSet<_> = found.iter().map(|e| &e.name).collect();
            assert_eq!(names.len(), found.len(), "{layout}: {found:?}");
        }
    }
}

/// An object left open by damage hides the trailer from the first walk. The
/// trailer is no text of a stream, so the dictionary it names is the file's:
/// the file is encrypted when that one does not open.
#[cfg(feature = "decrypt")]
#[test]
fn a_trailer_hidden_by_an_open_string_still_encrypts_the_file() {
    let locked = "<< /Filter /Standard /V 1 /R 2 /O (oooooooooooooooooooooooooooooooo) \
                  /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu) /P -4 >>";
    for dictionary in [locked, DAMAGED_DICT] {
        let pdf = format!(
            "%PDF-1.5\n3 0 obj\n<< /Type /Page (\nendobj\n9 0 obj\n{dictionary}\nendobj\n\
             trailer\n<< /Root 1 0 R /Encrypt 9 0 R >>\n"
        );
        let found = members(pdf.as_bytes());
        assert!(
            found.iter().any(|e| e.name == "pdf-encrypted"),
            "{dictionary}: {found:?}"
        );
    }
}

/// Both readings are charged to one budget: a limit of the members that the
/// second reading reaches ends the extraction as any other, after the
/// members of the first were seen.
#[cfg(feature = "decrypt")]
#[test]
fn a_limit_reached_in_the_second_reading_is_reported() {
    let inner = fixture("qpdf_actions_aes128.pdf");
    let pdf = outer_holding(&inner, false, true, false);
    let run = |max_members: u64| {
        let limits = Limits {
            max_members,
            ..Limits::default()
        };
        let mut seen = Vec::new();
        let end = extract_pdf(&pdf, &mut Budget::new(limits), &mut |e, _| {
            seen.push(e.name);
            None
        });
        (end.map(|_| ()), seen)
    };
    let (end, seen) = run(1000);
    assert!(end.is_ok());
    let first = seen.iter().filter(|n| *n == "pdf-obj-5-0").count();
    assert_eq!(first, 2, "{seen:?}");
    // Each reading counts the file's five objects: seven fit the first only.
    let (end, seen) = run(7);
    assert!(end.is_err(), "{seen:?}");
    assert!(seen.iter().any(|n| n == "pdf-obj-5-0"), "{seen:?}");
    assert!(seen.iter().any(|n| n == "pdf-javascript"), "{seen:?}");
}

/// An encryption dictionary that names its filter and its owner entry and
/// has none of `/V`, `/R` and `/U`.
#[cfg(feature = "decrypt")]
const DAMAGED_DICT: &str = "<< /Filter /Standard /O (oooooooooooooooooooooooooooooooo) >>";

/// An `/Encrypt` entry that names a missing object or a value that is not
/// a dictionary leaves the file plain: pdf.js takes it for a file with no
/// encryption and shows it.
#[cfg(feature = "decrypt")]
#[test]
fn an_encrypt_entry_that_names_no_dictionary_leaves_the_file_plain() {
    for (entry, extra) in [
        ("/Encrypt 99 0 R", None),
        ("/Encrypt 7 0 R", Some((7, "42"))),
        ("/Encrypt 7 0 R", Some((7, "[ 1 2 ]"))),
        ("/Encrypt 5", None),
    ] {
        let mut objects = SCRIPT_OBJECTS.to_vec();
        objects.extend(extra);
        let pdf = pdf_of(&objects, entry);
        assert_eq!(
            script_of(&pdf).as_deref(),
            Some("app.alert(1)\n"),
            "{entry} {extra:?}"
        );
        assert!(members(&pdf).iter().all(|e| e.name != "pdf-encrypted"));
    }
}

/// An `/Encrypt` entry that names a dictionary that does not read as an
/// encryption dictionary, directly or by a reference, makes the file an
/// encrypted one that is not opened: pdf.js refuses to open it, and what it
/// holds may be cipher text.
#[cfg(feature = "decrypt")]
#[test]
fn an_encrypt_entry_that_names_a_damaged_dictionary_is_not_a_plain_file() {
    let mut objects = SCRIPT_OBJECTS.to_vec();
    objects.push((5, DAMAGED_DICT));
    for (entry, objects) in [
        ("/Encrypt 5 0 R".to_string(), objects),
        (format!("/Encrypt {DAMAGED_DICT}"), SCRIPT_OBJECTS.to_vec()),
    ] {
        let found = members(&pdf_of(&objects, &entry));
        assert!(found.iter().any(|e| e.name == "pdf-encrypted"), "{entry}");
        assert!(found.iter().all(|e| e.name != "pdf-javascript"), "{entry}");
    }
}

/// An object with no body, before the header of the next one, does not take
/// the numbers of that header: the next object is read.
#[test]
fn an_object_with_no_body_does_not_take_the_next_header() {
    let pdf = b"%PDF-1.5\n5 0 obj\n6 0 obj\n<< /S /JavaScript /JS (second-script) >>\nendobj\n";
    let found = members(pdf);
    let script = found.iter().find(|e| e.name == "pdf-javascript");
    assert_eq!(
        script.map(|e| e.data.as_slice()),
        Some(&b"second-script\n"[..])
    );
}

/// A string closed far on, by a stray parenthesis, takes the objects between
/// its start and its end: reading resumes after the first `endobj`, so the
/// object in between is read.
#[test]
fn an_object_that_ends_past_its_endobj_does_not_take_the_next_one() {
    let pdf = b"%PDF-1.5\n1 0 obj\n(left open\nendobj\n2 0 obj\n\
                << /S /JavaScript /JS (second-script) >>\nendobj\n3 0 obj\n(x))\nendobj\n";
    let found = members(pdf);
    let script = found.iter().find(|e| e.name == "pdf-javascript");
    assert_eq!(
        script.map(|e| e.data.as_slice()),
        Some(&b"second-script\n"[..])
    );
}

/// A reference with no space before its `R` (`2 0R`) is followed, as pdf.js
/// reads it.
#[test]
fn a_reference_with_no_space_before_r_is_followed() {
    let pdf = b"%PDF-1.5\n1 0 obj\n<< /S /JavaScript /JS 2 0R >>\nendobj\n\
                2 0 obj\n(glued-script)\nendobj\n";
    let found = members(pdf);
    let script = found.iter().find(|e| e.name == "pdf-javascript");
    assert_eq!(
        script.map(|e| e.data.as_slice()),
        Some(&b"glued-script\n"[..])
    );
}

/// A PDF with no active content emits no JS/URI members (no false members).
#[test]
fn no_actions_no_members() {
    let pdf = b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF";
    let entries = members(pdf);
    assert!(
        entries
            .iter()
            .all(|e| e.name != "pdf-javascript" && e.name != "pdf-uris")
    );
}

/// A dictionary with a value that is no number where a number should be, a
/// number written as pdf.js reads it, or a key with no value, is still read:
/// its stream is a member.
#[test]
fn a_dictionary_with_odd_values_still_gives_its_stream() {
    let nested = format!("/X {}{}", "<</A ".repeat(40), ">>".repeat(40));
    for dict in [
        nested.as_str(),
        "/X 1.5.3",
        "/X --5",
        "/X +.5",
        "/X 1e5",
        "/X 2.5E-3",
        "/X -x",
        "/X 0x10",
        "/X .",
        "/X 5-",
        "/X 1-2",
    ] {
        let entries = members(&stream_pdf(dict, b"abc"));
        let member = entries.iter().find(|e| e.name == "pdf-obj-1-0");
        assert_eq!(
            member.map(|e| e.data.as_slice()),
            Some(&b"abc"[..]),
            "{dict}"
        );
    }
    // The last key of the dictionary of the object itself.
    let pdf = b"%PDF-1.5\n1 0 obj\n<< /Length 3 /X >>\nstream\nabc\nendstream\nendobj\n";
    let entries = members(pdf);
    assert!(
        entries
            .iter()
            .any(|e| e.name == "pdf-obj-1-0" && e.data == b"abc")
    );
}

const PAYLOAD: &[u8] = b"the payload of a stream whose end is damaged";

/// A PDF of Flate streams: object `n` of `streams` has `length` (`None`: the
/// right one), `keyword` before its data and `end` after it.
fn damaged_pdf(streams: &[(Option<&str>, &str, &str)]) -> Vec<u8> {
    let data = zlib_compress(PAYLOAD);
    let mut pdf = b"%PDF-1.7\n".to_vec();
    for (n, (length, keyword, end)) in streams.iter().enumerate() {
        let length = length.map_or(format!("/Length {}", data.len()), String::from);
        pdf.extend_from_slice(
            format!(
                "{} 0 obj\n<< {length} /Filter /FlateDecode >>\n{keyword}",
                n + 1
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&data);
        pdf.extend_from_slice(end.as_bytes());
    }
    pdf.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    pdf
}

/// The member `name` of `pdf` holds the payload, with `said` as what was not
/// read of it.
fn assert_payload(pdf: &[u8], name: &str, said: bool) {
    let entries = members(pdf);
    let shown = String::from_utf8_lossy(pdf);
    let member = entries.iter().find(|e| e.name == name);
    let member = member.unwrap_or_else(|| panic!("no {name}: {shown}"));
    assert_eq!(member.data, PAYLOAD, "{shown}");
    assert_eq!(member.unsupported.is_some(), said, "{shown}");
}

#[test]
fn a_stream_with_no_endstream_is_read() {
    for end in ["\nendobj\n", "\n", ""] {
        assert_payload(
            &damaged_pdf(&[(None, "stream\n", end)]),
            "pdf-obj-1-0",
            false,
        );
    }
    // With a wrong or missing length too: there is nothing after to cut at.
    for length in ["/Length 5", "/Length 999999", ""] {
        let pdf = damaged_pdf(&[(Some(length), "stream\n", "\nendobj\n")]);
        assert_payload(&pdf, "pdf-obj-1-0", false);
    }
}

#[test]
fn a_stream_with_a_misspelt_endstream_is_read() {
    for end in ["\nendstrea\nendobj\n", "\nendsteam\n", "\r\nenstream\r\n"] {
        for length in [None, Some("/Length 5"), Some("")] {
            let pdf = damaged_pdf(&[(length, "stream\n", end)]);
            assert_payload(&pdf, "pdf-obj-1-0", false);
        }
    }
}

#[test]
fn a_stream_keyword_with_no_end_of_line_is_followed_by_the_data() {
    for keyword in ["stream", "stream ", "stream\t", "stream\r"] {
        for end in ["\nendstream\nendobj\n", "\nendobj\n"] {
            for length in [None, Some("")] {
                let pdf = damaged_pdf(&[(length, keyword, end)]);
                assert_payload(&pdf, "pdf-obj-1-0", false);
            }
        }
    }
}

/// One damaged byte in the keyword leaves it the keyword.
#[test]
fn a_stream_keyword_with_a_damaged_byte_is_read() {
    for keyword in ["stre\0m\n", "Stream\n", "streaM\r\n"] {
        let pdf = damaged_pdf(&[(None, keyword, "\nendstream\nendobj\n")]);
        assert_payload(&pdf, "pdf-obj-1-0", false);
    }
}

/// A reference whose generation is no number for a letter in it is followed.
#[test]
fn a_reference_with_a_damaged_generation_is_followed() {
    for target in ["2 -x R", "2 0x R"] {
        let pdf = format!(
            "%PDF-1.5\n1 0 obj\n<< /S /URI /URI {target} >>\nendobj\n\
             2 0 obj\n(http://evil.example/x)\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
        );
        let found = members(pdf.as_bytes());
        let uris = found.iter().find(|e| e.name == "pdf-uris");
        assert_eq!(
            uris.map(|e| e.data.as_slice()),
            Some(&b"http://evil.example/x\n"[..]),
            "{target}"
        );
    }
}

/// As pdf.js reads it, the data starts on the line after the keyword's.
#[test]
fn the_rest_of_the_stream_keyword_line_is_not_data() {
    let raw = b"%PDF-1.7\n1 0 obj\n<< /Length 7 >>\nstream junk\r\npayload\nendstream\nendobj\n";
    for pdf in [&raw[..], &raw[..raw.len() - "endstream\nendobj\n".len()]] {
        let entries = members(pdf);
        let member = entries.iter().find(|e| e.name == "pdf-obj-1-0").unwrap();
        assert_eq!(member.data, b"payload");
    }
}

/// Neither an `endstream` nor a usable length: the data stops at the next
/// object, which may be short of it, and the scan says so.
#[test]
fn a_stream_cut_at_the_next_object_is_said() {
    let pdf = damaged_pdf(&[
        (Some("/Length 5"), "stream\n", "\nendobj\n"),
        (None, "stream\n", "\nendstream\nendobj\n"),
    ]);
    // The second object has its `endstream`: the first one is read up to it.
    assert_payload(&pdf, "pdf-obj-1-0", false);
    let pdf = damaged_pdf(&[
        (Some("/Length 5"), "stream\n", "\nendobj\n"),
        (Some(""), "stream\n", "\nendobj\n"),
    ]);
    assert_payload(&pdf, "pdf-obj-1-0", true);
    assert_payload(&pdf, "pdf-obj-2-0", false);
}

#[test]
fn a_stream_with_no_end_of_its_own_does_not_take_the_objects_after_it() {
    for length in [None, Some("")] {
        for end in ["\n", "\nendstrea\n"] {
            let pdf = damaged_pdf(&[
                (length, "stream\n", end),
                (None, "stream\n", "\nendstream\nendobj\n"),
            ]);
            assert_payload(&pdf, "pdf-obj-2-0", false);
        }
    }
}

/// A search for `endstream` from each stream to the end of the file took
/// quadratic time.
#[test]
#[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
fn streams_with_no_endstream_are_read_in_one_pass() {
    let mut pdf = b"%PDF-1.7\n".to_vec();
    let data = "a".repeat(512);
    for n in 1..=40_000 {
        pdf.extend_from_slice(
            format!("{n} 0 obj\n<< /Length 999999999 >>stream\n{data}\nendobj\n").as_bytes(),
        );
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(members(&pdf).len());
    });
    let found = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("did not return within 10 s");
    assert_eq!(found, 40_000);
}

/// A PDF of one page in a non-embedded font that is no standard one, its
/// `/Widths` 900 for `A`, with `extra` in the page dictionary.
#[cfg(feature = "text-pdf")]
fn one_page_pdf(extra: &str, content: &str) -> crate::hayro::syntax::Pdf<'static> {
    let pdf = format!(
        "%PDF-1.7\n\
         1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
         2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
         3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] {extra} \
         /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n\
         4 0 obj\n<< /Length {} >>\nstream\n{content}\nendstream\nendobj\n\
         5 0 obj\n<< /Type /Font /Subtype /TrueType /BaseFont /NoSuchFont \
         /FirstChar 65 /LastChar 65 /Widths [900] >>\nendobj\n\
         trailer\n<< /Root 1 0 R >>\n%%EOF",
        content.len()
    );
    crate::hayro::syntax::Pdf::new(pdf.into_bytes()).unwrap()
}

#[cfg(feature = "text-pdf")]
#[test]
fn the_unit_of_a_page_is_positive_and_finite() {
    let unit = |extra: &str| one_page_pdf(extra, "").pages()[0].user_unit();
    assert_eq!(unit("/UserUnit 1.5"), 1.5);
    assert_eq!(unit(""), 1.0);
    assert_eq!(unit("/UserUnit -2"), 1.0);
    assert_eq!(unit("/UserUnit 0"), 1.0);
    let huge = format!("/UserUnit {}", "9".repeat(50));
    assert_eq!(unit(&huge), 1.0);
}

/// Where each glyph ends from its origin, by its transform and advance.
#[cfg(feature = "text-pdf")]
#[test]
fn a_glyph_is_handed_over_with_its_advance() {
    use crate::hayro::interpret::font::GlyphRun;
    use crate::hayro::interpret::{
        BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
        InterpreterCache, InterpreterSettings, SoftMask, interpret_page,
    };
    use kurbo::{Affine, BezPath, Point, Rect};

    struct Widths(Vec<f64>);
    impl<'a> Device<'a> for Widths {
        fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {}
        fn push_clip_path(&mut self, _: &ClipPath) {}
        fn push_transparency_group(
            &mut self,
            _: f32,
            _: Option<SoftMask<'a>>,
            _: BlendMode,
            _: bool,
            _: bool,
        ) {
        }
        fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, _: DrawProps<'a>, _: &DrawMode) {
            for glyph in run.glyphs() {
                let at = glyph.transform() * Point::ZERO;
                let end = glyph.transform() * Point::new(f64::from(glyph.advance()), 0.0);
                self.0.push(end.x - at.x);
            }
        }
        fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
        fn pop_clip(&mut self) {}
        fn pop_transparency_group(&mut self) {}
    }

    // Character spacing is not part of the glyph's width.
    let pdf = one_page_pdf("", "BT /F1 10 Tf 5 Tc 10 10 Td (AA) Tj ET");
    let cache = InterpreterCache::new();
    let mut context = Context::new(
        Affine::IDENTITY,
        Rect::new(0.0, 0.0, 100.0, 100.0),
        &cache,
        pdf.xref(),
        InterpreterSettings::default(),
    );
    let mut device = Widths(Vec::new());
    interpret_page(&pdf.pages()[0], &mut context, &mut device);
    assert_eq!(device.0.len(), 2);
    for width in device.0 {
        assert!((width - 9.0).abs() < 0.001, "{width}");
    }
}

/// What the interpreter hands to a device.
#[cfg(feature = "text-pdf")]
mod drawn {
    use crate::hayro::interpret::font::GlyphRun;
    use crate::hayro::interpret::pattern::Pattern;
    use crate::hayro::interpret::{
        BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
        InterpreterCache, InterpreterSettings, InterpreterWarning, Paint, SoftMask, interpret_page,
    };
    use crate::hayro::syntax::Pdf;
    use kurbo::{Affine, BezPath, PathEl, Rect};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Recorder {
        /// The paths, whether each was drawn hidden, and its dashes.
        paths: Vec<(Vec<PathEl>, bool, usize)>,
        /// The colour and alpha of each path painted with one.
        colours: Vec<[f32; 4]>,
        /// The matrix of each pattern painted, with the tiling ones drawn.
        patterns: Vec<Affine>,
        tiles: usize,
        glyphs: usize,
        clips: usize,
        hidden: bool,
    }

    impl<'a> Device<'a> for Recorder {
        fn draw_path(&mut self, path: &BezPath, props: DrawProps<'a>, mode: &DrawMode) {
            let dashes = match mode {
                DrawMode::Stroke(s) => s.dash_array.len(),
                _ => 0,
            };
            self.paths
                .push((path.elements().to_vec(), self.hidden, dashes));
            match &props.paint {
                Paint::Color(c) => self.colours.push(c.to_rgba().components()),
                Paint::Pattern(p) => match &**p {
                    Pattern::Shading(s) => self.patterns.push(s.matrix),
                    Pattern::Tiling(t) => {
                        self.patterns.push(t.matrix);
                        self.tiles += 1;
                        if self.tiles < 4 {
                            t.interpret(self, Affine::IDENTITY);
                        }
                    }
                },
            }
        }
        fn push_clip_path(&mut self, _: &ClipPath) {
            self.clips += 1;
        }
        fn push_transparency_group(
            &mut self,
            _: f32,
            _: Option<SoftMask<'a>>,
            _: BlendMode,
            _: bool,
            _: bool,
        ) {
        }
        fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, _: DrawProps<'a>, _: &DrawMode) {
            self.glyphs += run.glyphs().len();
        }
        fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
        fn pop_clip(&mut self) {}
        fn pop_transparency_group(&mut self) {}
        fn set_hidden(&mut self, hidden: bool) {
            self.hidden = hidden;
        }
    }

    /// Interprets a page of `content`, whose objects 6 and up are `objects`.
    /// Returns what was drawn and how many parts were said to be left out.
    fn draw(
        catalog: &str,
        page: &str,
        resources: &str,
        content: &str,
        objects: &[String],
    ) -> (Recorder, usize) {
        let mut pdf = format!(
            "%PDF-1.7\n\
             1 0 obj\n<< /Type /Catalog /Pages 2 0 R {catalog} >>\nendobj\n\
             2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
             3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] {page} \
             /Resources << {resources} >> /Contents 4 0 R >>\nendobj\n{}",
            stream(4, "", content)
        );
        objects.iter().for_each(|o| pdf.push_str(o));
        pdf.push_str("trailer\n<< /Root 1 0 R >>\n%%EOF");
        let pdf = Pdf::new(pdf.into_bytes()).unwrap();

        let skipped = Arc::new(Mutex::new(0));
        let count = skipped.clone();
        let settings = InterpreterSettings {
            warning_sink: Arc::new(move |warning| {
                if matches!(warning, InterpreterWarning::Skipped) {
                    *count.lock().unwrap() += 1;
                }
            }),
            ..InterpreterSettings::default()
        };
        let cache = InterpreterCache::new();
        let bounds = Rect::new(0.0, 0.0, 100.0, 100.0);
        let mut context = Context::new(Affine::IDENTITY, bounds, &cache, pdf.xref(), settings);
        let mut drawn = Recorder::default();
        interpret_page(&pdf.pages()[0], &mut context, &mut drawn);
        let skipped = *skipped.lock().unwrap();
        (drawn, skipped)
    }

    fn stream(number: u32, dict: &str, data: &str) -> String {
        format!(
            "{number} 0 obj\n<< {dict} /Length {} >>\nstream\n{data}\nendstream\nendobj\n",
            data.len()
        )
    }

    const FORM: &str = "/Type /XObject /Subtype /Form /BBox [0 0 100 100]";

    #[test]
    fn a_device_n_space_of_none_colorants_still_paints() {
        let space = "/ColorSpace << /N [/DeviceN [/None] /DeviceGray << /FunctionType 2 \
                     /Domain [0 1] /C0 [1] /C1 [0] /N 1 >>] >>";
        let (drawn, _) = draw("", "", space, "/N cs 1 scn 0 0 10 10 re f", &[]);
        assert_eq!(drawn.colours, [[0.0, 0.0, 0.0, 1.0]]);
    }

    #[test]
    fn clip_text_with_nothing_to_draw_still_clips() {
        let font = "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>";
        let clips = |mode: u8| {
            let content = format!("BT /F 10 Tf {mode} Tr ( ) Tj ET");
            draw("", "", font, &content, &[]).0.clips
        };
        assert_eq!(clips(7), clips(0) + 1);
    }

    #[test]
    fn a_nested_form_may_use_an_outer_forms_resources() {
        let shared = format!("{FORM} /Resources 7 0 R");
        let objects = [
            stream(6, &shared, "/Inner Do"),
            "7 0 obj\n<< /XObject << /Inner 8 0 R /Dot 9 0 R >> >>\nendobj\n".to_string(),
            stream(
                8,
                &format!("{FORM} /Resources << /XObject << /Last 10 0 R >> >>"),
                "/Last Do",
            ),
            stream(9, FORM, "10 10 20 20 re f"),
            stream(10, &shared, "/Dot Do"),
        ];
        let (drawn, _) = draw("", "", "/XObject << /Outer 6 0 R >>", "/Outer Do", &objects);
        assert_eq!(drawn.paths.len(), 1);
    }

    #[test]
    fn a_form_that_invokes_itself_is_drawn_once() {
        // With no resources of its own, the form's name is looked up in the page's.
        let form = stream(6, FORM, "10 10 20 20 re f /Fm Do");
        let (drawn, skipped) = draw("", "", "/XObject << /Fm 6 0 R >>", "/Fm Do", &[form]);
        assert_eq!((drawn.paths.len(), skipped), (1, 1));
    }

    #[test]
    fn a_pattern_that_paints_itself_is_drawn_once() {
        let cell = stream(
            6,
            "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
             /Resources << /Pattern << /P 6 0 R >> >>",
            "/Pattern cs /P scn 1 1 8 8 re f",
        );
        let resources = "/Pattern << /P 6 0 R >>";
        let content = "/Pattern cs /P scn 0 0 50 50 re f";
        let (drawn, skipped) = draw("", "", resources, content, &[cell]);
        // The page's path, then the cell's once.
        assert_eq!((drawn.paths.len(), skipped), (2, 1));
    }

    #[test]
    fn a_pattern_stays_where_the_stream_that_set_it_puts_it() {
        let form = stream(
            6,
            &format!("{FORM} /Matrix [2 0 0 2 0 0]"),
            "0 0 10 10 re f",
        );
        let shading = "7 0 obj\n<< /PatternType 2 /Shading << /ShadingType 2 /ColorSpace \
                       /DeviceGray /Coords [0 0 1 0] /Function << /FunctionType 2 /Domain [0 1] \
                       /N 1 >> >> >>\nendobj\n";
        let resources = "/XObject << /F 6 0 R >> /Pattern << /P 7 0 R >>";
        let content = "/Pattern cs /P scn /F Do";
        let (drawn, _) = draw("", "", resources, content, &[form, shading.to_string()]);
        assert_eq!(drawn.patterns, [Affine::IDENTITY]);
    }

    #[test]
    fn an_uncolored_pattern_keeps_its_colour_and_takes_its_own_opacity() {
        let cell = stream(
            6,
            "/PatternType 1 /PaintType 2 /TilingType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
             /Resources << /ExtGState << /G << /ca 0.5 >> >> >>",
            "1 0 0 rg /G gs 1 1 8 8 re f",
        );
        let resources = "/Pattern << /P 6 0 R >> /ColorSpace << /C [/Pattern /DeviceRGB] >>";
        let content = "/C cs 0 1 0 /P scn 0 0 50 50 re f";
        let (drawn, _) = draw("", "", resources, content, &[cell]);
        let [[r, g, b, a]] = drawn.colours[..] else {
            panic!("{:?}", drawn.colours);
        };
        assert_eq!((r, g, b), (0.0, 1.0, 0.0));
        assert!((a - 0.5).abs() < 0.01, "{a}");
    }

    #[test]
    fn an_annotation_of_a_hidden_layer_is_drawn_hidden() {
        let appearance = stream(6, FORM, "0 0 10 10 re f");
        let layer = "7 0 obj\n<< /Type /OCG /Name (l) >>\nendobj\n".to_string();
        let catalog = "/OCProperties << /OCGs [7 0 R] /D << /OFF [7 0 R] >> >>";
        let page = "/Annots [<< /Type /Annot /Subtype /Square /Rect [0 0 10 10] /OC 7 0 R \
                    /AP << /N 6 0 R >> >>]";
        let (drawn, _) = draw(catalog, page, "", "", &[appearance, layer]);
        assert_eq!(drawn.paths.len(), 1);
        assert!(drawn.paths[0].1);
    }

    #[test]
    fn a_line_of_no_length_has_one_only_with_round_caps() {
        let content = "1 J 5 5 m 5 5 l S 0 J 6 6 m 6 6 l S 1 J 7 7 m h S";
        let (drawn, _) = draw("", "", "", content, &[]);
        let length = |at: usize| match drawn.paths[at].0[..2] {
            [PathEl::MoveTo(a), PathEl::LineTo(b)] => (b - a).x,
            _ => panic!("{:?}", drawn.paths[at].0),
        };
        assert!(length(0) > 0.0);
        assert_eq!(length(1), 0.0);
        assert!(length(2) > 0.0);
    }

    #[test]
    fn a_negative_dash_gives_a_solid_line() {
        let content = "[2 -1] 0 d 0 0 m 9 9 l S /G gs 0 0 m 8 9 l S";
        let resources = "/ExtGState << /G << /D [[-3] 0] >> >>";
        let (drawn, _) = draw("", "", resources, content, &[]);
        let dashes: Vec<usize> = drawn.paths.iter().map(|p| p.2).collect();
        assert_eq!(dashes, [0, 0]);
    }

    #[test]
    fn a_quote_operator_with_no_font_still_shows_text() {
        let (drawn, _) = draw("", "", "", "BT (ab) ' ET", &[]);
        assert_eq!(drawn.glyphs, 2);
    }

    #[test]
    fn a_page_box_with_no_area_is_passed_over() {
        let size = |boxes: &str| {
            let pdf = format!(
                "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
                 2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
                 3 0 obj\n<< /Type /Page /Parent 2 0 R {boxes} >>\nendobj\n\
                 trailer\n<< /Root 1 0 R >>\n%%EOF"
            );
            Pdf::new(pdf.into_bytes()).unwrap().pages()[0].render_dimensions()
        };
        assert_eq!(size(""), (612.0, 792.0));
        assert_eq!(size("/MediaBox [0 0 0 0]"), (612.0, 792.0));
        let apart = "/MediaBox [0 0 80 60] /CropBox [90 90 100 100]";
        assert_eq!(size(apart), (80.0, 60.0));
    }
}
