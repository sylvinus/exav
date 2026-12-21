//! A saved web page (MHTML, `.mht`): MIME with no mail envelope, read by the
//! email reader. Its parts are members, decoded from their transfer encodings,
//! and carry `CL_TYPE_MHTML` as the container type; the same message with a
//! `From:` header is a mail, and carries `CL_TYPE_MAIL`.

use exav_core::{ScanOptions, Verdict, analyze, loader};

/// Whether the logical signature `ldb` (one `.ldb` line) hits `file`.
fn hits(ldb: &str, file: &[u8]) -> bool {
    let mut b = loader::Builder::new();
    b.add_named_bytes("t.ldb", format!("{ldb}\n").as_bytes(), false);
    matches!(
        analyze(&b.build().unwrap(), file, &ScanOptions::default()).verdict,
        Verdict::Infected { .. }
    )
}

fn page(first_header: &str) -> Vec<u8> {
    format!(
        "{first_header}MIME-Version: 1.0\r\n\
         Content-Type: multipart/related; boundary=\"----=_NextPart_01\"; type=\"text/html\"\r\n\r\n\
         ------=_NextPart_01\r\n\
         Content-Type: text/html; charset=\"utf-8\"\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\
         Content-Location: file:///C:/page.htm\r\n\r\n\
         <html><body>caf=C3=A9</body></html>\r\n\r\n\
         ------=_NextPart_01\r\n\
         Content-Type: image/png\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Content-Location: file:///C:/a.png\r\n\r\n\
         iVBORw0KGgpFWEFWLVBBUlQ=\r\n\r\n\
         ------=_NextPart_01--\r\n"
    )
    .into_bytes()
}

#[test]
fn the_parts_of_a_saved_page_are_decoded_members_of_the_mhtml_container() {
    let hex = |s: &[u8]| s.iter().map(|b| format!("{b:02x}")).collect::<String>();
    // What the quoted-printable and base64 parts say once decoded, and what
    // the file spells.
    let cafe = hex("café".as_bytes());
    let png = hex(b"\x89PNG\r\n\x1a\nEXAV-PART");
    let raw = hex(b"caf=C3=A9");
    let sig = |container: &str, body: &str| {
        format!("Exav.Test;Engine:0-255,Target:0,Container:{container};0;{body}")
    };
    let mht = page("");
    assert!(hits(&sig("CL_TYPE_MHTML", &cafe), &mht));
    assert!(hits(&sig("CL_TYPE_MHTML", &png), &mht));
    // The file as it is spelled is the top level's, whatever its parts' type.
    assert!(hits(&format!("Exav.Test;Target:0;0;{raw}"), &mht));
    assert!(!hits(&sig("CL_TYPE_MHTML", &raw), &mht));
    assert!(!hits(&sig("CL_TYPE_MAIL", &cafe), &mht));
    // With a mail envelope the same parts are a mail's.
    let mail = page("From: a@example.org\r\n");
    assert!(hits(&sig("CL_TYPE_MAIL", &cafe), &mail));
    assert!(!hits(&sig("CL_TYPE_MHTML", &cafe), &mail));
}
