//! A PDF that a reader opens is a PDF whose streams exav reads.
//!
//! Each file here is one that qpdf, pdfium or Acrobat open and show the stream
//! of, with one thing different from the plain layout: bytes before the header,
//! a form feed where a space goes, a filter named by a reference or behind a
//! `/Crypt`, an earlier object that does not end. The stream holds deflated
//! EICAR, so the string is nowhere in the file.

use exav_unpack::{Budget, Format, Limits, detect, extract};
use std::io::Write;

fn payload() -> Vec<u8> {
    [exav_unpack::eicar(), b"\n"].concat().repeat(40)
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// `1 0 obj`'s dictionary text up to `/Length`, then the stream.
fn stream_object(id: u32, dict_extra: &str, raw: &[u8]) -> Vec<u8> {
    let mut o = format!(
        "{id} 0 obj\n<< /Length {} {dict_extra} >>\nstream\n",
        raw.len()
    )
    .into_bytes();
    o.extend_from_slice(raw);
    o.extend_from_slice(b"\nendstream\nendobj\n");
    o
}

fn pdf(lead: &[u8], objects: &[Vec<u8>]) -> Vec<u8> {
    let mut v = lead.to_vec();
    v.extend_from_slice(b"%PDF-1.5\n");
    for o in objects {
        v.extend_from_slice(o);
    }
    v.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    v
}

fn entries(blob: &[u8]) -> Vec<exav_unpack::Entry> {
    let mut budget = Budget::new(Limits::default());
    extract(Format::Pdf, &blob, &mut budget).unwrap()
}

fn finds_the_payload(blob: &[u8]) -> bool {
    let eicar = exav_unpack::eicar();
    assert!(
        !blob.windows(eicar.len()).any(|w| w == eicar),
        "the string must not be in the file's bytes"
    );
    entries(blob)
        .iter()
        .any(|e| e.data.windows(eicar.len()).any(|w| w == eicar))
}

#[test]
fn the_plain_layout_is_read() {
    let p = pdf(
        b"",
        &[stream_object(5, "/Filter /FlateDecode", &zlib(&payload()))],
    );
    assert_eq!(detect(&p), Some(Format::Pdf));
    assert!(finds_the_payload(&p));
}

#[test]
fn bytes_before_the_header_do_not_make_it_another_file() {
    let body = stream_object(5, "/Filter /FlateDecode", &zlib(&payload()));
    for lead in [
        b"\n".to_vec(),
        b"\xEF\xBB\xBF".to_vec(),
        b"Content-Type: application/pdf\r\n\r\n".to_vec(),
        vec![b'x'; 1000],
    ] {
        let p = pdf(&lead, std::slice::from_ref(&body));
        assert_eq!(detect(&p), Some(Format::Pdf), "{} bytes before", lead.len());
        assert!(finds_the_payload(&p), "{} bytes before", lead.len());
    }
}

#[test]
fn a_header_far_in_or_without_a_version_is_not_a_pdf() {
    let body = stream_object(5, "/Filter /FlateDecode", &zlib(&payload()));
    // Past the first kilobyte, no reader takes it for one.
    let far = pdf(&vec![b'x'; 1100], std::slice::from_ref(&body));
    assert_eq!(detect(&far), None);
    // A text that merely mentions the magic.
    assert_eq!(detect(b"the header of a PDF is %PDF- and a version"), None);
}

/// A tar whose first member is a PDF has the magic at byte 512, inside the
/// first kilobyte, and is a tar.
#[cfg(feature = "tar")]
#[test]
fn a_tar_holding_a_pdf_first_is_a_tar() {
    let body = stream_object(5, "/Filter /FlateDecode", &zlib(&payload()));
    let file = pdf(b"", &[body]);
    let mut tar = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(file.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    tar.append_data(&mut h, "report.pdf", &file[..]).unwrap();
    assert_eq!(detect(&tar.into_inner().unwrap()), Some(Format::Tar));
}

#[test]
fn a_form_feed_is_white_space() {
    let z = zlib(&payload());
    let filter = stream_object(5, "/Filter\x0c/FlateDecode", &z);
    assert!(finds_the_payload(&pdf(b"", &[filter])));
    let mut keyword = stream_object(5, "/Filter /FlateDecode", &z);
    keyword.splice(..8, b"5\x0c0\x0cobj\n".iter().copied());
    assert!(finds_the_payload(&pdf(b"", &[keyword])));
}

/// pdf.js reads a sign that no digit follows as 0, and so shows `5 - obj` as
/// `5 0 obj`.
#[test]
fn a_generation_number_that_is_a_lone_sign_is_zero() {
    let mut keyword = stream_object(5, "/Filter /FlateDecode", &zlib(&payload()));
    keyword.splice(..8, b"5 - obj\n".iter().copied());
    assert!(finds_the_payload(&pdf(b"", &[keyword])));
}

/// pdf.js ignores a minus sign inside a number, so `5 0- obj` is `5 0 obj`.
#[test]
fn a_minus_sign_inside_a_number_does_not_end_it() {
    let mut object = stream_object(5, "/Filter /FlateDecode", &zlib(&payload()));
    object.splice(..8, b"5 0- obj\n".iter().copied());
    let members = entries(&pdf(b"", &[object]));
    assert!(
        members.iter().any(|e| e.name == "pdf-obj-5-0"),
        "{members:?}"
    );
}

/// The number and the generation of a reference are read as those of a
/// header: whole numbers however spelled, a sign or a dot alone is 0, a minus
/// sign inside is skipped. Read otherwise, the filter is not found and the
/// stream is not inflated.
#[test]
fn a_reference_is_read_as_a_header_is() {
    let z = zlib(&payload());
    let name = b"7 0 obj\n/FlateDecode\nendobj\n".to_vec();
    for reference in ["7 0.0 R", "7.0 0 R", "7 . R", "7 - R", "7 0- R", "7- 0 R"] {
        let object = stream_object(5, &format!("/Filter {reference}"), &z);
        assert!(
            finds_the_payload(&pdf(b"", &[name.clone(), object])),
            "{reference}"
        );
    }
}

/// pdf.js skips a token where a dictionary key goes, so the `>>` after it
/// still ends the dictionary and the `stream` after that is the object's data.
#[test]
fn a_token_where_a_key_goes_does_not_end_the_dictionary() {
    let z = zlib(&payload());
    for dict in [
        "/Filter /FlateDecode 7",
        "7 /Filter /FlateDecode",
        "/Filter /FlateDecode 5 R",
        "/Filter /FlateDecode [ 1 2 ]",
        "/Filter /FlateDecode (text)",
        "/Filter /FlateDecode /Length 5-",
        "/Filter /FlateDecode obj",
        "/Filter /FlateDecode endobj",
        "/Filter /FlateDecode endstream",
    ] {
        let mut object = format!("5 0 obj\n<< {dict} >>\nstream\n").into_bytes();
        object.extend_from_slice(&z);
        object.extend_from_slice(b"\nendstream\nendobj\n");
        assert!(finds_the_payload(&pdf(b"", &[object])), "{dict}");
    }
}

/// The numbers of the next object's header are not stray tokens of the
/// dictionary before it, which has no `>>`.
#[test]
fn a_dictionary_left_open_does_not_take_the_header_after_it() {
    let z = zlib(&payload());
    let open = b"4 0 obj\n<< /Type /Note /A 1\n".to_vec();
    let next = stream_object(5, "/Filter /FlateDecode", &z);
    assert!(finds_the_payload(&pdf(b"", &[open, next])));
}

/// An `N G obj` with no body and no `endobj`, or the same text in a comment
/// line, is followed by the header of an object: its numbers are not the
/// body of the first.
#[test]
fn an_empty_object_or_a_comment_before_a_header_does_not_hide_it() {
    let z = zlib(&payload());
    for before in ["6 0 obj\n", "%6 0 obj\n", "% a note 6 0 obj\n"] {
        let mut object = before.as_bytes().to_vec();
        object.extend(stream_object(5, "/Filter /FlateDecode", &z));
        let p = pdf(b"", &[object]);
        assert!(finds_the_payload(&p), "{before:?}");
        let members = entries(&p);
        assert!(
            members.iter().any(|e| e.name == "pdf-obj-5-0"),
            "{before:?}"
        );
    }
}

#[test]
fn a_filter_given_by_reference_is_applied() {
    let z = zlib(&payload());
    let name = b"7 0 obj\n/FlateDecode\nendobj\n".to_vec();
    let list = b"8 0 obj\n[ /FlateDecode ]\nendobj\n".to_vec();
    assert!(finds_the_payload(&pdf(
        b"",
        &[name.clone(), stream_object(5, "/Filter 7 0 R", &z)]
    )));
    assert!(finds_the_payload(&pdf(
        b"",
        &[list, stream_object(5, "/Filter 8 0 R", &z)]
    )));
    // The name inside an array, by reference.
    assert!(finds_the_payload(&pdf(
        b"",
        &[name, stream_object(5, "/Filter [ 7 0 R ]", &z)]
    )));
}

#[test]
fn a_filter_given_by_a_reference_to_nothing_is_reported() {
    let z = zlib(&payload());
    let es = entries(&pdf(b"", &[stream_object(5, "/Filter 99 0 R", &z)]));
    assert!(
        es.iter().any(|e| e.unsupported.is_some()),
        "a stream whose filter cannot be found must say so: {es:?}"
    );
}

#[test]
fn the_identity_crypt_filter_is_passed_over() {
    let z = zlib(&payload());
    let p = pdf(
        b"",
        &[stream_object(5, "/Filter [ /Crypt /FlateDecode ]", &z)],
    );
    assert!(finds_the_payload(&p));
}

#[test]
fn a_filter_nothing_decodes_is_reported() {
    let z = zlib(&payload());
    let es = entries(&pdf(
        b"",
        &[stream_object(
            5,
            "/Filter [ /NoSuchDecode /FlateDecode ]",
            &z,
        )],
    ));
    assert!(es.iter().any(|e| e.unsupported.is_some()), "{es:?}");
    // An image codec ends the chain of a picture without a word: nothing
    // follows it to hide.
    let image = "/Subtype /Image /Filter /DCTDecode";
    let es = entries(&pdf(b"", &[stream_object(5, image, &z)]));
    assert!(es.iter().all(|e| e.unsupported.is_none()), "{es:?}");
}

#[test]
fn an_object_that_does_not_end_does_not_hide_the_ones_after_it() {
    let z = zlib(&payload());
    let broken = b"3 0 obj\n<< /Note (this string is never closed >>\nendobj\n".to_vec();
    let p = pdf(b"", &[broken, stream_object(5, "/Filter /FlateDecode", &z)]);
    assert!(finds_the_payload(&p));
}

#[test]
fn a_comment_mark_before_an_object_on_the_same_line_does_not_hide_it() {
    let z = zlib(&payload());
    let mut p = pdf(b"", &[stream_object(4, "", b"plain")]);
    // After the first object's `endobj`, on the line the next one starts on.
    let after = b"endobj\n";
    let at = p.windows(after.len()).position(|w| w == after).unwrap() + after.len();
    let next = stream_object(5, "/Filter /FlateDecode", &z);
    p.splice(at..at, [b"% a note ".as_slice(), &next].concat());
    assert!(finds_the_payload(&p));
}

/// Reading on after an object that does not end costs the bytes read twice. A
/// file of thousands of objects that each leave a string open would cost the
/// square of its size, so the bytes read again are bounded by a share of the
/// extraction limit, and that is reported when it is reached.
#[test]
fn many_objects_that_do_not_end_are_charged_to_the_budget() {
    let mut p = b"%PDF-1.5\n".to_vec();
    for i in 0..6000 {
        p.extend_from_slice(
            format!("{} 0 obj\n<< /A (never closed >>\nendobj\n", i + 1).as_bytes(),
        );
    }
    // The 240 KB file is read again object after object, about 700 MB in all
    // if nothing stopped it.
    let hit = extract(Format::Pdf, &p, &mut Budget::new(Limits::default())).unwrap_err();
    assert!(
        hit.reason.contains("8,388,608 bytes to read again"),
        "{hit}"
    );
}
