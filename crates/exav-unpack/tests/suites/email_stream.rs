//! Email past the buffer limit, read from a source that is not in memory: a
//! mailbox split message by message, and a message larger than the limit
//! read part by part, its bodies decoded as they are read.

use exav_unpack::source::BlockCache;
use exav_unpack::{Budget, Format, Limits, Member};
use std::io::Cursor;

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR";
const CAP: u64 = 64 * 1024;

/// Name, bytes, read as it went.
type Got = (String, Vec<u8>, bool);

fn walk(blob: &[u8], cap: u64) -> (Vec<Got>, Result<(), String>) {
    let cache = BlockCache::with_sizes(Cursor::new(blob.to_vec()), 4096, 64 * 1024).unwrap();
    let mut limits = Limits::default();
    limits.max_buffer_bytes = cap;
    let mut budget = Budget::new(limits);
    let mut out = Vec::new();
    let end = exav_unpack::walk(
        Format::Email,
        &cache,
        &mut budget,
        &mut |meta, content, _| {
            let (data, streamed) = match content {
                Some(Member::Stream(r)) => {
                    let mut b = Vec::new();
                    r.read_to_end(&mut b).unwrap();
                    (b, true)
                }
                Some(Member::Bytes(b)) => (b, false),
                #[allow(unreachable_patterns)]
                Some(_) => panic!("{}: an unexpected kind of member", meta.name),
                None => (Vec::new(), false),
            };
            assert!(meta.unsupported.is_none(), "{}", meta.name);
            out.push((meta.name.clone(), data, streamed));
            None::<()>
        },
    );
    (out, end.map(|_| ()).map_err(|e| e.to_string()))
}

fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for (i, c) in data.chunks(3).enumerate() {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for k in 0..4 {
            if k <= c.len() {
                s.push(A[(n >> (18 - 6 * k) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
        if i % 19 == 18 {
            s.push_str("\r\n");
        }
    }
    s
}

fn attachment(n: usize) -> Vec<u8> {
    let mut v: Vec<u8> = (0..n as u32)
        .map(|i| (i.wrapping_mul(31) >> 2) as u8)
        .collect();
    v.extend_from_slice(EICAR);
    v
}

fn message(att: &[u8]) -> String {
    format!(
        "From: a@example.com\r\nTo: b@example.com\r\nSubject: big\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed;\r\n boundary=\"OUTER\"\r\n\r\n\
         preamble\r\n--OUTER\r\nContent-Type: text/plain\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\r\n\
         Caf=C3=A9 one=\r\n two\r\nthree\r\n\
         --OUTER\r\nContent-Type: multipart/alternative; boundary=INNER\r\n\r\n\
         --INNER\r\nContent-Type: text/plain\r\n\r\nplain body\r\n\
         --INNER\r\nContent-Type: text/html\r\n\r\n<p>html body</p>\r\n\
         --INNER--\r\nepilogue\r\n\
         --OUTER\r\nContent-Type: application/octet-stream; name=\"a.bin\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--OUTER--\r\n",
        b64(att)
    )
}

fn find<'a>(got: &'a [Got], name: &str) -> &'a Got {
    got.iter().find(|g| g.0 == name).unwrap_or_else(|| {
        panic!(
            "no member {name}: {:?}",
            got.iter().map(|g| &g.0).collect::<Vec<_>>()
        )
    })
}

/// The transfer encoding is the first token of its header, whatever comes
/// around it, and one of two headers that names an encoding is enough. Both
/// readers: the message in memory, and the one read part by part.
#[test]
fn a_transfer_encoding_is_read_by_its_first_token() {
    let coded = b64(b"XXXXXXXX");
    let quoted = "=58=58=58=58=\r\n=58=58=58=58";
    let pad = "p".repeat(600);
    let part = |headers: &str, mime: &str, body: &str| {
        format!(
            "From: a@b\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"out\"\r\n\r\n\
             --out\r\nContent-Type: text/plain\r\n\r\n{pad}\r\n\
             --out\r\nContent-Type: {mime}\r\n{headers}\r\n\r\n{body}\r\n--out--\r\n"
        )
    };
    let decoded = |blob: &str, cap: u64, what: &str| {
        let mut seen = Vec::new();
        let cache =
            BlockCache::with_sizes(Cursor::new(blob.as_bytes().to_vec()), 4096, 64 * 1024).unwrap();
        let mut limits = Limits::default();
        limits.max_buffer_bytes = cap;
        let mut budget = Budget::new(limits);
        exav_unpack::walk(Format::Email, &cache, &mut budget, &mut |_, content, _| {
            match content {
                Some(Member::Stream(r)) => {
                    let mut b = Vec::new();
                    r.read_to_end(&mut b).unwrap();
                    seen.push(b);
                }
                Some(Member::Bytes(b)) => seen.push(b),
                _ => {}
            }
            None::<()>
        })
        .unwrap();
        // The attached message is taken apart in turn.
        if let Some(inner) = seen.iter().find(|d| d.starts_with(b"From: c@d")) {
            let entries =
                exav_unpack::extract(Format::Email, inner, &mut Budget::new(Limits::default()))
                    .unwrap();
            seen.extend(entries.into_iter().map(|e| e.data));
        }
        assert!(
            seen.iter().any(|d| d == b"XXXXXXXX"),
            "{what:?}, cap {cap}: {:?}",
            seen.iter()
                .map(|d| String::from_utf8_lossy(d))
                .collect::<Vec<_>>()
        );
    };
    let cte = "Content-Transfer-Encoding: ";
    let base64 = [
        "base64;",
        "base64,",
        "\"base64\"",
        "base64 (x)",
        "(c) base64",
        "base64 binary",
        "base64\"",
        "base64\u{a0}",
        "\0base64",
        "\x0bbase64",
        "BASE64 ;",
    ];
    // In memory (a cap over the message), then part by part.
    for cap in [CAP, 512] {
        for v in base64 {
            let blob = part(&format!("{cte}{v}"), "application/octet-stream", &coded);
            decoded(&blob, cap, v);
        }
        let blob = part(
            &format!("{cte}quoted-printable;"),
            "application/octet-stream",
            quoted,
        );
        decoded(&blob, cap, "quoted-printable;");
        let inner = format!(
            "From: c@d\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=in\r\n\r\n\
             --in\r\nContent-Type: application/octet-stream\r\n{cte}base64\r\n\r\n{coded}\r\n--in--\r\n"
        );
        let blob = part(
            &format!("{cte}base64;"),
            "message/rfc822",
            &b64(inner.as_bytes()),
        );
        decoded(&blob, cap, "an attached message, base64;");
    }
    // Two headers that disagree: decoded in either order. Read part by part,
    // the body is read once, and the member says so.
    for headers in [
        format!("{cte}base64\r\n{cte}7bit"),
        format!("{cte}7bit\r\n{cte}base64"),
    ] {
        let blob = part(&headers, "application/octet-stream", &coded);
        decoded(&blob, CAP, &headers);
        let cache =
            BlockCache::with_sizes(Cursor::new(blob.into_bytes()), 4096, 64 * 1024).unwrap();
        let mut limits = Limits::default();
        limits.max_buffer_bytes = 512;
        let mut said = Vec::new();
        exav_unpack::walk(
            Format::Email,
            &cache,
            &mut Budget::new(limits),
            &mut |meta, content, _| {
                if let Some(Member::Stream(r)) = content {
                    let mut b = Vec::new();
                    r.read_to_end(&mut b).unwrap();
                    if b == b"XXXXXXXX" {
                        said.push(meta.unsupported);
                    }
                }
                None::<()>
            },
        )
        .unwrap();
        assert!(matches!(said[..], [Some(_)]), "{headers}: {said:?}");
    }
}

/// A message five times the buffer limit: every leaf reached, read as it
/// goes, decoded as the in-memory reader decodes it, the signature at the
/// end of the attachment there.
/// `data` in yEnc lines (yenc.org, 1.3).
fn yenc(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in data.chunks(64) {
        for &b in line {
            let c = b.wrapping_add(42);
            if matches!(c, 0 | b'\n' | b'\r' | b'=') {
                out.extend_from_slice(&[b'=', c.wrapping_add(64)]);
            } else {
                out.push(c);
            }
        }
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// yEnc attachments are decoded, from the body as it lies (a text part's
/// charset not applied), and the parts of one file that a message holds are
/// joined, whichever comes first. Both readers: the message in memory, and the
/// one read part by part.
#[test]
fn yenc_attachments_are_decoded() {
    let whole: Vec<u8> = (0..=255u8).chain(*b"the end").collect();
    let file = attachment(400);
    let (first, second) = file.split_at(410);
    let part = |n: usize, begin: usize, data: &[u8]| {
        let mut p = format!(
            "=ybegin part={n} total=2 line=64 size={} name=two parts.bin\r\n\
             =ypart begin={begin} end={}\r\n",
            file.len(),
            begin + data.len() - 1
        )
        .into_bytes();
        p.extend(yenc(data));
        p.extend_from_slice(format!("=yend size={} part={n}\r\n", data.len()).as_bytes());
        p
    };
    let mut single = b"Here it is.\r\n=ybegin line=64 size=263 name=one.bin\r\n".to_vec();
    single.extend(yenc(&whole));
    single.extend_from_slice(b"=yend size=263\r\n");
    let mut blob = b"From: a@b\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=B\r\n"
        .to_vec();
    for body in [single, part(2, 411, second), part(1, 1, first)] {
        blob.extend_from_slice(b"\r\n--B\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\n");
        blob.extend(body);
    }
    blob.extend_from_slice(b"\r\n--B--\r\n");
    let check = |got: Vec<(&str, &[u8])>| {
        let of = |name: &str| -> Vec<&[u8]> {
            got.iter().filter(|g| g.0 == name).map(|g| g.1).collect()
        };
        assert_eq!(of("one.bin"), [whole.as_slice()]);
        assert_eq!(of("two parts.bin"), [file.as_slice()]);
    };
    let entries =
        exav_unpack::extract(Format::Email, &blob, &mut Budget::new(Limits::default())).unwrap();
    check(
        entries
            .iter()
            .map(|e| (e.name.as_str(), e.data.as_slice()))
            .collect(),
    );
    // Past the buffer limit, which each part is within.
    let (got, end) = walk(&blob, blob.len() as u64 - 1);
    end.unwrap();
    assert!(got.iter().any(|g| g.2), "read part by part");
    check(got.iter().map(|g| (g.0.as_str(), g.1.as_slice())).collect());
}

/// The members of `blob` as `(name, data)`, read in memory, then part by part.
fn both_readers(blob: &[u8]) -> [Vec<(String, Vec<u8>)>; 2] {
    let entries =
        exav_unpack::extract(Format::Email, &blob, &mut Budget::new(Limits::default())).unwrap();
    let (got, end) = walk(blob, blob.len() as u64 - 1);
    end.unwrap();
    [
        entries.into_iter().map(|e| (e.name, e.data)).collect(),
        got.into_iter().map(|g| (g.0, g.1)).collect(),
    ]
}

/// A yEnc file in a part with a transfer encoding is decoded, whatever charset
/// the part names, and so is one that starts before another was ended.
#[test]
fn a_yenc_file_behind_a_transfer_encoding_or_an_unended_one_is_decoded() {
    let file: Vec<u8> = (0..=255u8).collect();
    let mut body = b"=ybegin line=64 size=9 name=cut.bin\r\nabc\r\n\
        =ybegin line=64 size=256 name=one.bin\r\n"
        .to_vec();
    body.extend(yenc(&file));
    body.extend_from_slice(b"=yend size=256\r\n");
    for charset in ["", "; charset=iso-8859-1"] {
        let blob = format!(
            "From: a@b\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
             Content-Type: text/plain{charset}\r\nContent-Transfer-Encoding: base64\r\n\r\n\
             {}\r\n--B--\r\n",
            b64(&body)
        );
        for got in both_readers(blob.as_bytes()) {
            let one = got.iter().find(|g| g.0 == "one.bin").expect("the file");
            assert!(one.1 == file, "{charset}");
        }
    }
}

/// A part that is not the text its type says is handed over byte for byte, as
/// is base64 without its padding, by both readers. With a charset, the text
/// comes too.
#[test]
fn a_binary_file_sent_as_text_keeps_its_bytes() {
    let file: Vec<u8> = b"MZ".iter().copied().chain(0..=255).collect();
    let padded = b64(&file);
    let bare = b64(&file[..256]);
    let bare = bare.trim_end().trim_end_matches('=');
    let quoted: String = file.iter().map(|b| format!("={b:02X}")).collect();
    for (kind, encoding, body, want) in [
        ("text/plain; name=a.exe", "base64", &*padded, &file[..]),
        ("text/html; charset=iso-8859-1", "base64", &padded, &file),
        ("text/plain", "quoted-printable", &quoted, &file),
        ("application/octet-stream", "base64", bare, &file[..256]),
    ] {
        let blob = format!(
            "From: a@b\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
             Content-Type: {kind}\r\nContent-Transfer-Encoding: {encoding}\r\n\
             Content-Disposition: attachment; filename=a.exe\r\n\r\n{body}\r\n--B--\r\n"
        );
        let [held, parts] = both_readers(blob.as_bytes());
        for got in [&held, &parts] {
            let part = got.iter().find(|g| g.0 == "email-part-1").unwrap();
            assert!(part.1 == want, "{kind}: {:?}", part.1);
        }
        let blob = blob.as_bytes();
        let entries =
            exav_unpack::extract(Format::Email, &blob, &mut Budget::new(Limits::default()));
        let text = entries.unwrap().into_iter().find(|e| e.same_member);
        let text = text.map(|e| e.name);
        let want = kind.contains("8859").then_some("email-part-1-text");
        assert_eq!(text.as_deref(), want, "{kind}");
    }
}

/// A file uuencoded into the text of a part is decoded in a message read part
/// by part as in one read whole: in plain text longer than the limit, and in a
/// part with a transfer encoding.
#[cfg(feature = "uuencode")]
#[test]
fn a_uuencoded_file_is_decoded_in_a_message_read_part_by_part() {
    let uu = |name: &str, data: &[u8]| {
        let mut out = format!("begin 644 {name}\r\n").into_bytes();
        for line in data.chunks(45) {
            let enc = |v: u8| if v == 0 { b'`' } else { v + 0x20 };
            out.push(enc(line.len() as u8));
            for group in line.chunks(3) {
                let g = [0, 1, 2].map(|i| group.get(i).copied().unwrap_or(0));
                out.push(enc(g[0] >> 2));
                out.push(enc(((g[0] << 4) | (g[1] >> 4)) & 0x3f));
                out.push(enc(((g[1] << 2) | (g[2] >> 6)) & 0x3f));
                out.push(enc(g[2] & 0x3f));
            }
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"`\r\nend\r\n");
        out
    };
    let first: Vec<u8> = (0..=255u8).collect();
    let second = b"held in an encoded part".to_vec();
    let mut blob = b"From: a@b\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
        Content-Type: text/plain\r\n\r\n"
        .to_vec();
    blob.extend(b"a line of the letter\r\n".repeat(200));
    blob.extend(uu("first.bin", &first));
    blob.extend_from_slice(
        b"\r\n--B\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n",
    );
    blob.extend(uu("second.bin", &second).iter().flat_map(|&b| match b {
        b'=' => b"=3D".to_vec(),
        _ => vec![b],
    }));
    blob.extend_from_slice(b"\r\n--B--\r\n");

    let (got, end) = walk(&blob, 1024);
    end.unwrap();
    assert!(got.iter().any(|g| g.2), "read part by part");
    assert_eq!(find(&got, "first.bin").1, first);
    assert_eq!(find(&got, "second.bin").1, second);

    let entries =
        exav_unpack::extract(Format::Email, &blob, &mut Budget::new(Limits::default())).unwrap();
    for (name, data) in [("first.bin", &first), ("second.bin", &second)] {
        let held = entries.iter().find(|e| e.name == name).unwrap();
        assert_eq!(&held.data, data);
    }
}

#[test]
fn a_message_past_the_limit_is_read_part_by_part() {
    let att = attachment(250_000);
    let blob = message(&att).into_bytes();
    assert!(blob.len() as u64 > 5 * CAP);
    let (got, end) = walk(&blob, CAP);
    end.unwrap();
    assert!(got.iter().all(|g| g.2));
    let a = find(&got, "email-part-5");
    assert_eq!(a.1, att);
    assert!(a.1.ends_with(EICAR));
    assert_eq!(
        find(&got, "email-part-1").1,
        "Café one two\r\nthree".as_bytes()
    );
    assert_eq!(find(&got, "email-part-3").1, b"plain body");
    assert_eq!(find(&got, "email-part-4").1, b"<p>html body</p>");
    assert_eq!(got.len(), 4);

    // The in-memory reader gives the same leaves under the same names.
    let mut budget = Budget::new(Limits::default());
    let whole = exav_unpack::extract(Format::Email, &blob, &mut budget).unwrap();
    for e in &whole {
        let g = find(&got, &e.name);
        assert_eq!(
            String::from_utf8_lossy(&g.1).trim_end(),
            String::from_utf8_lossy(&e.data).trim_end(),
            "{}",
            e.name
        );
    }
    assert_eq!(whole.len(), got.len());
}

/// What a visitor that declines a part leaves unread of its body is decoded to
/// find where the body ends, and charged to the scan as it is: a message of
/// 250 KB of attachment ends the walk as a limit under 100 KB of scan, and
/// does not under 400 KB.
#[test]
fn what_a_visitor_leaves_unread_of_a_part_is_charged_as_it_is_decoded() {
    let blob = message(&attachment(250_000)).into_bytes();
    let run = |max: u64| {
        let cache = BlockCache::with_sizes(Cursor::new(blob.clone()), 4096, 64 * 1024).unwrap();
        let mut limits = Limits::default();
        limits.max_buffer_bytes = CAP;
        limits.max_scanned_bytes = max;
        limits.scanned_bytes_flag = "--flag";
        let mut budget = Budget::new(limits);
        exav_unpack::walk(
            Format::Email,
            &cache,
            &mut budget,
            &mut |meta, content, _| {
                // Every part but the attachment is read.
                if let (true, Some(Member::Stream(r))) = (meta.name != "email-part-5", content) {
                    r.read_to_end(&mut Vec::new()).unwrap();
                }
                None::<()>
            },
        )
    };
    assert!(run(400_000).is_ok());
    let hit = run(100_000).expect_err("the attachment is decoded past the scan limit");
    assert!(hit.reason.contains("--flag"), "{}", hit.reason);
}

/// A mailbox past the limit: each message within it read whole under its own
/// name, one past it read part by part, the last message reached.
#[test]
fn a_mailbox_past_the_limit_is_split_message_by_message() {
    let mut mbox = String::new();
    for i in 0..40 {
        mbox.push_str(&format!(
            "From sender@example.com Mon Jan  1 00:00:00 2024\r\n\
             From: s@example.com\r\nSubject: m{i}\r\n\r\nbody of message {i}\r\n{}\r\n\r\n",
            "x".repeat(2000)
        ));
    }
    mbox.push_str("From sender@example.com Mon Jan  1 00:00:00 2024\r\n");
    mbox.push_str(&message(&attachment(100_000)));
    mbox.push_str("From sender@example.com Mon Jan  1 00:00:00 2024\r\n");
    mbox.push_str(&message(&attachment(1_000)));
    let blob = mbox.into_bytes();
    assert!(blob.len() as u64 > 2 * CAP);
    let (got, end) = walk(&blob, CAP);
    end.unwrap();
    let first = find(&got, "mbox-0/email-part-0");
    assert!(!first.2 && first.1.starts_with(b"body of message 0"));
    assert!(
        find(&got, "mbox-39/email-part-0")
            .1
            .starts_with(b"body of message 39")
    );
    let big = find(&got, "mbox-40/email-part-5");
    assert!(big.2 && big.1 == attachment(100_000));
    let last = find(&got, "mbox-41/email-part-5");
    assert!(!last.2 && last.1.ends_with(EICAR));
}

/// A line of a message's text that starts with `From ` ends it only when a
/// message follows: the parts after it are the message's own, and a real
/// separator after it still starts the next. Read whole and part by part.
#[test]
fn a_from_line_in_the_text_of_a_message_does_not_split_the_mailbox() {
    let from = "From sender@example.com Mon Jan  1 00:00:00 2024\r\n";
    let (first, second) = (attachment(300), attachment(400));
    let text = "three\r\n--OUTER\r\nContent-Type: multipart/alternative";
    let first_message = message(&first).replace(
        text,
        &text.replace("three\r\n", "three\r\nFrom the start of the year\r\n"),
    );
    assert_ne!(first_message, message(&first));
    let mbox = format!("{from}{first_message}\r\n{from}{}", message(&second)).into_bytes();
    for cap in [CAP, 1024] {
        let (got, end) = walk(&mbox, cap);
        end.unwrap();
        assert_eq!(find(&got, "mbox-0/email-part-5").1, first, "{cap}");
        assert_eq!(find(&got, "mbox-1/email-part-5").1, second, "{cap}");
        assert!(
            find(&got, "mbox-0/email-part-1")
                .1
                .ends_with(b"three\r\nFrom the start of the year"),
            "{cap}"
        );
        assert_eq!(got.len(), 8, "{cap}");
    }
}

/// Cut through the attachment, a message gives the part of it that is there,
/// and no error: what is missing is not in the file.
#[test]
fn a_cut_message_gives_what_it_holds() {
    let att = attachment(250_000);
    let blob = message(&att).into_bytes();
    let cut = &blob[..blob.len() * 3 / 4];
    let (got, end) = walk(cut, CAP);
    end.unwrap();
    let a = find(&got, "email-part-5");
    assert!(a.1.len() > 100_000 && att.starts_with(&a.1));
}

/// A header block larger than the buffer limit is not held: the walk stops,
/// and says why.
#[test]
fn a_header_block_past_the_limit_is_a_limit() {
    let mut blob = String::from("From: a@example.com\r\n");
    for i in 0..4000 {
        blob.push_str(&format!("X-Filler-{i}: {}\r\n", "y".repeat(40)));
    }
    blob.push_str("\r\nbody\r\n");
    let (_, end) = walk(blob.as_bytes(), CAP);
    assert!(end.unwrap_err().contains("header block"));
}

/// A text past the limit that starts like a mail and has no empty line has no
/// header block to hold: it is read as the text it is, and nothing is a limit.
#[test]
fn a_text_with_no_empty_line_past_the_limit_is_not_a_limit() {
    let mut blob = String::from("From: a@example.com\r\n");
    for i in 0..4000 {
        blob.push_str(&format!("X-Filler-{i}: {}\r\n", "y".repeat(40)));
    }
    let (_, end) = walk(blob.as_bytes(), CAP);
    assert_eq!(end, Ok(()));
}

/// A byte outside the base64 alphabet is skipped, as the mail readers do: `-`
/// and `_` too, which only the URL-safe alphabet has. Read whole or part by
/// part, the same body gives the same attachment.
#[test]
fn base64_skips_what_is_outside_its_alphabet_whole_or_by_parts() {
    let att = attachment(250_000);
    let clean = b64(&att);
    let mut dirty = clean.clone();
    dirty.insert(5000, '_');
    dirty.insert(1, '-');
    dirty.insert(3, '*');
    let blob = message(&att).replace(&clean, &dirty).into_bytes();
    assert!(blob.len() as u64 > 4 * CAP);

    let (got, end) = walk(&blob, CAP);
    end.unwrap();
    assert!(find(&got, "email-part-5").1 == att, "by parts");

    let mut budget = Budget::new(Limits::default());
    let whole = exav_unpack::extract(Format::Email, &blob, &mut budget).unwrap();
    let decoded: Vec<&str> = whole
        .iter()
        .filter(|e| e.data == att)
        .map(|e| e.name.as_str())
        .collect();
    assert!(
        decoded.iter().any(|n| n.starts_with("email-part-5")),
        "whole: {:?}",
        whole.iter().map(|e| &e.name).collect::<Vec<_>>()
    );
}

/// A message of `depth` multiparts, each the only part of the one around it,
/// the innermost holding a text leaf of 100,000 bytes and the signature. The
/// boundaries have the same width: a delimiter is `--` and a boundary anywhere
/// in a line, so one that starts another would be taken for it.
fn nested(depth: usize) -> Vec<u8> {
    let mut m = String::from("From: a@example.com\r\nMIME-Version: 1.0\r\n");
    for i in 0..depth {
        m.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"B{i:04}\"\r\n\r\n--B{i:04}\r\n"
        ));
    }
    m.push_str("Content-Type: text/plain\r\n\r\n");
    m.push_str(&"x".repeat(100_000));
    m.push_str(std::str::from_utf8(EICAR).unwrap());
    for i in (0..depth).rev() {
        m.push_str(&format!("\r\n--B{i:04}--\r\n"));
    }
    m.into_bytes()
}

/// A member: name, why not whole, bytes.
type Reported = (String, Option<&'static str>, Vec<u8>);

/// Every member of `blob` walked under `CAP`.
fn reported(blob: &[u8]) -> Vec<Reported> {
    reported_at(blob, CAP)
}

/// Every member of `blob` walked under a buffer limit of `cap`.
fn reported_at(blob: &[u8], cap: u64) -> Vec<Reported> {
    let cache = BlockCache::with_sizes(Cursor::new(blob.to_vec()), 4096, 64 * 1024).unwrap();
    let mut limits = Limits::default();
    limits.max_buffer_bytes = cap;
    let mut budget = Budget::new(limits);
    let mut out = Vec::new();
    exav_unpack::walk(
        Format::Email,
        &cache,
        &mut budget,
        &mut |meta, content, _| {
            let mut data = Vec::new();
            match content {
                Some(Member::Stream(r)) => {
                    r.read_to_end(&mut data).unwrap();
                }
                Some(Member::Bytes(b)) => data = b,
                #[allow(unreachable_patterns)]
                _ => {}
            }
            out.push((meta.name.clone(), meta.unsupported, data));
            None::<()>
        },
    )
    .unwrap();
    out
}

/// Multiparts within the nesting setting (16 by default) are taken apart, the
/// signature in the innermost found.
#[test]
fn multiparts_within_the_nesting_setting_are_taken_apart() {
    let ok = reported(&nested(16));
    assert!(ok.iter().all(|m| m.1.is_none()));
    assert!(has(&ok, EICAR));
}

/// An attachment whose base64 is pieces encoded apart, each padded, decodes
/// as the in-memory reader decodes it: padding ends a quantum.
#[test]
fn base64_padded_in_the_middle_decodes_as_in_memory() {
    let one = attachment(100_001);
    let two = attachment(100_000);
    let mut blob = message(&one).into_bytes();
    let joined = format!("{}\r\n{}", b64(&one), b64(&two));
    blob = String::from_utf8(blob)
        .unwrap()
        .replace(&b64(&one), &joined)
        .into_bytes();
    assert!(b64(&one).trim_end().ends_with('='));
    let (got, end) = walk(&blob, CAP);
    end.unwrap();
    let mut want = one.clone();
    want.extend_from_slice(&two);
    assert!(find(&got, "email-part-5").1 == want);
    let mut budget = Budget::new(Limits::default());
    let whole = exav_unpack::extract(Format::Email, &blob, &mut budget).unwrap();
    let w = whole.iter().find(|e| e.name == "email-part-5").unwrap();
    assert!(w.data == want);
}

/// The same with a byte outside the alphabet, which the parser in memory
/// does not decode past: its own lenient decoding ends a quantum at the
/// padding too.
#[test]
fn base64_padded_in_the_middle_with_a_stray_byte_decodes_as_in_memory() {
    let one = attachment(100_001);
    let two = attachment(100_000);
    let mut dirty = b64(&two);
    dirty.insert(7, '*');
    let joined = format!("{}\r\n{dirty}", b64(&one));
    let blob = message(&one).replace(&b64(&one), &joined).into_bytes();
    let mut want = one.clone();
    want.extend_from_slice(&two);
    let (got, end) = walk(&blob, CAP);
    end.unwrap();
    assert!(find(&got, "email-part-5").1 == want, "by parts");
    let mut budget = Budget::new(Limits::default());
    let whole = exav_unpack::extract(Format::Email, &blob, &mut budget).unwrap();
    assert!(
        whole
            .iter()
            .any(|e| e.name.starts_with("email-part-5") && e.data == want),
        "whole: {:?}",
        whole.iter().map(|e| &e.name).collect::<Vec<_>>()
    );
}

/// Every member of `blob` read in memory.
fn in_memory(blob: &[u8]) -> Vec<Reported> {
    let mut budget = Budget::new(Limits::default());
    exav_unpack::extract(Format::Email, &blob, &mut budget)
        .unwrap()
        .into_iter()
        .map(|e| (e.name, e.unsupported, e.data))
        .collect()
}

/// Names, reasons and sizes, for a failure message.
fn brief(members: &[Reported]) -> Vec<(&str, Option<&str>, usize)> {
    members
        .iter()
        .map(|m| (m.0.as_str(), m.1, m.2.len()))
        .collect()
}

fn has(members: &[Reported], needle: &[u8]) -> bool {
    members
        .iter()
        .any(|m| m.2.windows(needle.len()).any(|w| w == needle))
}

/// A message of that `Content-Type` and body.
fn mime(content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
         Content-Type: {content_type}\r\n\r\n{body}"
    )
    .into_bytes()
}

/// A filler part longer than `CAP`, then an attachment whose base64 holds the
/// signature: the message is read part by part, and the signature is found
/// only if the parts are told apart and the second is decoded.
fn filler_and_attachment(open: &str, close: &str, attachment_headers: &str) -> String {
    format!(
        "{open}\r\nContent-Type: text/plain\r\n\r\n{}\r\n{open}\r\n{attachment_headers}\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n{close}\r\n",
        "x".repeat(100_000),
        b64(EICAR)
    )
}

/// The two parts of [`filler_and_attachment`] as `delim` delimits them.
fn two_parts(delim: &str) -> String {
    filler_and_attachment(
        &format!("--{delim}"),
        &format!("--{delim}--"),
        "Content-Type: application/octet-stream\r\n",
    )
}

/// Both parts, told apart and the second decoded, nothing reported.
fn assert_told_apart(who: &str, got: &[Reported]) {
    let names: Vec<_> = got.iter().map(|m| m.0.as_str()).collect();
    assert_eq!(names, ["email-part-1", "email-part-2"], "{who}");
    assert!(got.iter().all(|m| m.1.is_none()), "{who}: {:?}", brief(got));
    assert!(got[1].2 == EICAR, "{who}: {} bytes", got[1].2.len());
}

/// Past the buffer limit and within it, a message with the signature in plain
/// text and a multipart header that finds no delimiter: the body comes out as
/// one part, with the reason, and its bytes.
#[test]
fn a_multipart_with_no_delimiter_is_handed_over_and_reported() {
    let eicar = std::str::from_utf8(EICAR).unwrap();
    let long = format!("{}\r\n{eicar}\r\n", "x".repeat(100_000));
    let short = format!("preamble\r\n{eicar}\r\n");
    let other =
        format!("preamble\r\n--OTHER\r\nContent-Type: text/plain\r\n\r\n{eicar}\r\n--OTHER--\r\n");
    for (what, body) in [
        ("long", &long),
        ("short", &short),
        ("other boundary", &other),
    ] {
        for ct in ["multipart/mixed; boundary=\"NOPE\"", "multipart/mixed"] {
            let blob = mime(ct, body);
            for (who, got) in [("in memory", in_memory(&blob)), ("walked", reported(&blob))] {
                let what = format!("{what}, {ct}, {who}");
                assert_eq!(got.len(), 1, "{what}: {:?}", brief(&got));
                assert_eq!(got[0].0, "email-part-0", "{what}");
                assert!(got[0].1.is_some_and(|r| r.contains("not found")), "{what}");
                assert!(has(&got, EICAR), "{what}");
            }
        }
    }
}

/// A multipart inside another one, its own delimiter never coming: its body
/// runs up to the delimiter of the one around it, and the parts after it are
/// still read.
#[test]
fn a_nested_multipart_with_no_delimiter_is_handed_over_up_to_the_outer_delimiter() {
    let eicar = std::str::from_utf8(EICAR).unwrap();
    let body = format!(
        "--OUT\r\nContent-Type: text/plain\r\n\r\n{}\r\n--OUT\r\n\
         Content-Type: multipart/mixed; boundary=\"NOPE\"\r\n\r\ninner {eicar}\r\n\
         --OUT\r\nContent-Type: text/plain\r\n\r\nafter\r\n--OUT--\r\n",
        "x".repeat(100_000)
    );
    let blob = mime("multipart/mixed; boundary=\"OUT\"", &body);
    for (who, got) in [
        ("in memory", in_memory(&blob)),
        ("by parts", reported(&blob)),
    ] {
        let names: Vec<_> = got.iter().map(|m| m.0.as_str()).collect();
        assert_eq!(
            names,
            ["email-part-1", "email-part-2", "email-part-3"],
            "{who}"
        );
        assert!(got[1].1.is_some_and(|r| r.contains("not found")), "{who}");
        assert_eq!(got[1].2, format!("inner {eicar}").as_bytes(), "{who}");
        assert!(got[0].1.is_none() && got[2].1.is_none(), "{who}");
        assert_eq!(got[2].2, b"after", "{who}");
    }
}

/// A multipart whose body is blank has nothing to report.
#[test]
fn a_multipart_with_a_blank_body_is_not_reported() {
    let blob = mime("multipart/mixed; boundary=\"NOPE\"", &"\r\n".repeat(50_000));
    assert!(blob.len() as u64 > CAP);
    assert!(reported(&blob).iter().all(|m| m.1.is_none()));
    assert!(in_memory(&blob).iter().all(|m| m.1.is_none()));
}

/// The same inside a mailbox: the message is read whole when it fits the
/// limit, part by part when it does not, under the name of its place.
#[test]
fn a_multipart_with_no_delimiter_in_a_mailbox_is_handed_over_and_reported() {
    let eicar = std::str::from_utf8(EICAR).unwrap();
    let from = "From sender@example.com Mon Jan  1 00:00:00 2024\r\n";
    let filler = |i: usize| {
        format!(
            "{from}From: s@example.com\r\nSubject: m{i}\r\n\r\n{}\r\n\r\n",
            "x".repeat(30_000)
        )
    };
    let target = |pad: usize| {
        let body = format!("{}\r\n{eicar}\r\n", "y".repeat(pad));
        format!(
            "{from}{}",
            String::from_utf8(mime("multipart/mixed; boundary=\"NOPE\"", &body)).unwrap()
        )
    };
    let mbox = format!(
        "{}{}{}{}",
        filler(0),
        target(100),
        filler(2),
        target(100_000)
    );
    let got = reported(mbox.as_bytes());
    for name in ["mbox-1/email-part-0", "mbox-3/email-part-0"] {
        let m = got
            .iter()
            .find(|m| m.0 == name)
            .unwrap_or_else(|| panic!("{name}: {:?}", brief(&got)));
        assert!(m.1.is_some_and(|r| r.contains("not found")), "{name}");
        assert!(m.2.windows(EICAR.len()).any(|w| w == EICAR), "{name}");
    }
    assert!(
        got.iter().filter(|m| m.1.is_some()).count() == 2,
        "{:?}",
        brief(&got)
    );
}

/// A boundary longer than the piece a line is read in is still a delimiter:
/// both readers tell the parts apart. 65,532 is the longest whose closing
/// delimiter fit in a piece before the piece grew with the boundary.
#[test]
fn a_boundary_longer_than_a_line_piece_is_read_by_both_readers() {
    for len in [65_532usize, 65_533, 70_000, 140_000] {
        let boundary = "b".repeat(len);
        let blob = mime(
            &format!("multipart/mixed; boundary=\"{boundary}\""),
            &two_parts(&boundary).replace(&"x".repeat(100_000), "hello"),
        );
        let cap = len as u64 * 2;
        assert!(blob.len() as u64 > cap, "{len}");
        assert_told_apart(&format!("in memory, {len}"), &in_memory(&blob));
        assert_told_apart(&format!("by parts, {len}"), &reported_at(&blob, cap));
    }
}

/// A boundary folded onto the next line, next to its `=`, quoted or not: both
/// readers tell the parts apart.
#[test]
fn a_boundary_folded_onto_the_next_line_is_read_by_both_readers() {
    for (what, ct) in [
        ("quoted, after =", "multipart/mixed; boundary=\r\n \"XYZ\""),
        ("bare, after =", "multipart/mixed; boundary=\r\n XYZ"),
        ("before =", "multipart/mixed; boundary\r\n =XYZ"),
        ("LF only", "multipart/mixed; boundary=\n \"XYZ\""),
        ("tab", "multipart/mixed; boundary=\r\n\t\"XYZ\""),
        (
            "after trailing space",
            "multipart/mixed; boundary= \r\n \"XYZ\"",
        ),
        ("twice", "multipart/mixed;\r\n boundary=\r\n \"XYZ\""),
        ("after ;", "multipart/mixed;\r\n boundary=\"XYZ\""),
    ] {
        let blob = mime(ct, &two_parts("XYZ"));
        assert!(blob.len() as u64 > CAP);
        assert_told_apart(&format!("in memory, {what}"), &in_memory(&blob));
        assert_told_apart(&format!("by parts, {what}"), &reported(&blob));
    }
}

/// A boundary with no `;` before it, on the line or the next one, after the
/// type or a parameter: both readers tell the parts apart. Inside quotes, or
/// as the value of a parameter, the word is no boundary.
#[test]
fn a_boundary_with_no_semicolon_before_it_is_read_by_both_readers() {
    for ct in [
        "multipart/mixed boundary=XYZ",
        "multipart/mixed   Boundary = \"XYZ\"",
        "multipart/mixed\r\n boundary=\"XYZ\"",
        "multipart/mixed\r\n\tboundary=\r\n XYZ",
        "multipart/mixed; charset=utf-8 boundary=XYZ",
        "multipart/mixed; name=\"a b\"\r\n  boundary=XYZ",
    ] {
        let blob = mime(ct, &two_parts("XYZ"));
        assert_told_apart(&format!("in memory, {ct}"), &in_memory(&blob));
        assert_told_apart(&format!("by parts, {ct}"), &reported(&blob));
    }
    for ct in [
        "multipart/mixed; name=\"a boundary=XYZ\"",
        "multipart/mixed; name= boundary=XYZ",
    ] {
        let blob = mime(ct, &two_parts("XYZ"));
        for got in [in_memory(&blob), reported(&blob)] {
            assert_eq!(got.len(), 1, "{ct}: {:?}", brief(&got));
            assert!(got[0].1.is_some_and(|r| r.contains("not found")), "{ct}");
        }
    }
}

/// A fold next to the `=` of a `name` that comes before the boundary in the
/// same header.
#[test]
fn a_name_folded_before_the_boundary_does_not_hide_it() {
    for ct in [
        "multipart/mixed; name=\r\n \"x\"; boundary=\"XYZ\"",
        "multipart/mixed; name=\r\n x; boundary=XYZ",
        "multipart/mixed; name\r\n = x; boundary=\r\n XYZ",
    ] {
        let blob = mime(ct, &two_parts("XYZ"));
        assert_told_apart("in memory", &in_memory(&blob));
        assert_told_apart("by parts", &reported(&blob));
    }
}

/// `name` and `filename` folded onto the next line, quoted or not. Neither
/// reader names a member after them, so the attachment is read the same.
#[test]
fn a_name_and_a_filename_folded_onto_the_next_line_leave_the_attachment_read() {
    for (what, name, filename) in [
        ("quoted", "name=\r\n \"a.com\"", "filename=\r\n \"a.com\""),
        ("bare", "name=\r\n a.com", "filename=\r\n a.com"),
        ("before =", "name\r\n =\"a.com\"", "filename\r\n =\"a.com\""),
        (
            "in the quotes",
            "name=\"\r\n a.com\"",
            "filename=\"\r\n a.com\"",
        ),
        (
            "continuations",
            "name*0=\"a\";\r\n name*1=\".com\"",
            "filename*0=\"a\";\r\n filename*1=\".com\"",
        ),
    ] {
        let headers = format!(
            "Content-Type: application/octet-stream; {name}\r\n\
             Content-Disposition: attachment; {filename}\r\n"
        );
        let blob = mime(
            "multipart/mixed; boundary=\"XYZ\"",
            &filler_and_attachment("--XYZ", "--XYZ--", &headers),
        );
        assert_told_apart(&format!("in memory, {what}"), &in_memory(&blob));
        assert_told_apart(&format!("by parts, {what}"), &reported(&blob));
    }
}

/// The members of `blob` read in memory and part by part: the same names,
/// reasons and bytes (but for the line break that ends a part).
fn assert_read_alike(what: &str, blob: &[u8]) {
    assert!(blob.len() as u64 > CAP, "{what}");
    let trim = |m: Vec<Reported>| -> Vec<Reported> {
        m.into_iter()
            .map(|(n, r, d)| (n, r, d.trim_ascii_end().to_vec()))
            .collect()
    };
    let (mem, got) = (trim(in_memory(blob)), trim(reported(blob)));
    assert!(
        mem == got,
        "{what}: in memory {:?}, by parts {:?}",
        brief(&mem),
        brief(&got)
    );
}

/// A boundary the in-memory parser reads is read by the part-by-part reader
/// too, and the message gives the same members: a fold after the opening
/// quote, RFC 2231 forms, a `;` in a quoted parameter, a delimiter inside a
/// line, longer than the boundary, followed by blanks or by text, or indented.
#[test]
fn a_boundary_the_in_memory_parser_reads_is_read_by_parts() {
    for (what, ct, open, close) in [
        (
            "fold after the quote",
            "multipart/mixed; boundary=\"\r\n XYZ\"",
            "--XYZ",
            "--XYZ--",
        ),
        (
            "continuation",
            "multipart/mixed; boundary*0=\"XY\"; boundary*1=\"Z\"",
            "--XYZ",
            "--XYZ--",
        ),
        (
            "extended",
            "multipart/mixed; boundary*=utf-8''XYZ",
            "--XYZ",
            "--XYZ--",
        ),
        (
            "semicolon in a quoted name",
            "multipart/mixed; name=\"a; boundary=FAKE\"; boundary=XYZ",
            "--XYZ",
            "--XYZ--",
        ),
        (
            "inside a line",
            "multipart/mixed; boundary=XYZ",
            "text--XYZ",
            "text--XYZ--",
        ),
        (
            "longer",
            "multipart/mixed; boundary=XYZ",
            "--XYZ-extra",
            "--XYZ-extra--",
        ),
        (
            "blanks after",
            "multipart/mixed; boundary=XYZ",
            "--XYZ  \t",
            "--XYZ--  ",
        ),
        (
            "indented",
            "multipart/mixed; boundary=XYZ",
            "  --XYZ",
            "  --XYZ--",
        ),
        (
            "text after",
            "multipart/mixed; boundary=XYZ",
            "--XYZ Content-Language: en",
            "--XYZ--",
        ),
        (
            "quoted with a space",
            "multipart/mixed; boundary=\"X Y;Z\"",
            "--X Y;Z",
            "--X Y;Z--",
        ),
        (
            "continuations and an extended value",
            "multipart/mixed; boundary*0*=us-ascii''X%59; boundary*1=Z",
            "--XYZ",
            "--XYZ--",
        ),
    ] {
        let blob = mime(
            ct,
            &filler_and_attachment(open, close, "Content-Type: application/octet-stream\r\n"),
        );
        assert!(has(&in_memory(&blob), EICAR), "{what}");
        assert!(has(&reported(&blob), EICAR), "{what}");
        // The closing the parser in memory adds for a delimiter that only
        // starts with the boundary gives it an empty part after the others.
        if what != "longer" {
            assert_read_alike(what, &blob);
        }
    }
}

/// What follows a delimiter on its line is read as the first header line of
/// the part, as in memory: here the only one, the transfer encoding.
#[test]
fn text_after_a_delimiter_is_the_first_header_of_its_part() {
    let body = format!(
        "--XYZ\r\nContent-Type: text/plain\r\n\r\n{}\r\n--XYZ Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--XYZ--\r\n",
        "x".repeat(100_000),
        b64(EICAR)
    );
    let blob = mime("multipart/mixed; boundary=XYZ", &body);
    assert!(has(&in_memory(&blob), EICAR));
    assert!(has(&reported(&blob), EICAR));
    assert_read_alike("header after the delimiter", &blob);
}

/// A delimiter at the end of a line that is cut into pieces (a body with no
/// line break, a base64 attachment on one line) is found wherever the cut
/// falls, and so is the `--` that closes it.
#[test]
fn a_delimiter_after_a_line_cut_into_pieces_is_found_where_the_cut_falls() {
    let eicar = std::str::from_utf8(EICAR).unwrap();
    // A piece is 64 KiB and what is held back: sweep the cut across the
    // delimiter and the `--` after it.
    for pad in 65_520..65_545 {
        let line = "y".repeat(pad);
        let body = format!(
            "--XYZ\r\nContent-Type: text/plain\r\n\r\n{line}--XYZ\r\n\
             Content-Type: text/plain\r\n\r\n{line}{eicar}--XYZ--\r\nepilogue"
        );
        let blob = mime("multipart/mixed; boundary=XYZ", &body);
        let got = reported(&blob);
        let names: Vec<_> = got.iter().map(|m| m.0.as_str()).collect();
        assert_eq!(names, ["email-part-1", "email-part-2"], "{pad}");
        assert_eq!(got[0].2.len(), pad, "{pad}");
        assert!(got[1].2.ends_with(EICAR), "{pad}");
        assert_read_alike(&format!("{pad}"), &blob);
    }
}

/// What a delimiter at the start of a line closes: the multipart it is of, not
/// one whose boundary it only starts with.
#[test]
fn a_boundary_that_starts_another_is_told_from_it_by_the_innermost() {
    let eicar = std::str::from_utf8(EICAR).unwrap();
    let body = format!(
        "--OUT\r\nContent-Type: multipart/mixed; boundary=OUT_IN\r\n\r\n\
         --OUT_IN\r\nContent-Type: text/plain\r\n\r\n{}\r\n--OUT_IN\r\n\
         Content-Type: text/plain\r\n\r\n{eicar}\r\n--OUT_IN--\r\n\
         --OUT\r\nContent-Type: text/plain\r\n\r\nafter\r\n--OUT--\r\n",
        "x".repeat(100_000)
    );
    let blob = mime("multipart/mixed; boundary=OUT", &body);
    assert_read_alike("inner longer", &blob);
    let got = reported(&blob);
    assert!(got.iter().any(|m| m.2 == EICAR) && got.iter().any(|m| m.2 == b"after"));
}

/// The fold is only undone for a multipart the parser could not take apart: a
/// line of a body that looks like a header keeps its break.
#[test]
fn a_body_line_that_looks_like_a_folded_header_keeps_its_break() {
    let text = "Content-Type: x; boundary=\r\n  y\r\nend";
    let blob = mime("text/plain", text);
    let got = in_memory(&blob);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].2, text.as_bytes());
}

/// A message attached to a message past the buffer limit is taken apart where
/// it lies, as in memory: `message/rfc822` and `message/global` as they stand,
/// and a part of a digest that has no type. Its parts are named after it, and
/// the signature in one is found. Encoded, both readers hand over the decoded
/// bytes, and nothing is said.
#[test]
fn an_attached_message_is_taken_apart_by_parts() {
    // A body of two paragraphs: a blank line in it ends no headers.
    let inner = "From: c@example.com\r\nSubject: s\r\n\r\nattached\r\n\r\nsecond";
    let filler = "x".repeat(100_000);
    for (what, outer, headers, body, said) in [
        (
            "rfc822",
            "multipart/mixed",
            "Content-Type: message/rfc822\r\n",
            inner.to_string(),
            true,
        ),
        (
            "global",
            "multipart/mixed",
            "Content-Type: message/global\r\n",
            inner.to_string(),
            true,
        ),
        (
            "digest, no type",
            "multipart/digest",
            "",
            inner.to_string(),
            true,
        ),
        (
            "digest, typed",
            "multipart/digest",
            "Content-Type: text/plain\r\n",
            inner.to_string(),
            false,
        ),
        (
            "mixed, no type",
            "multipart/mixed",
            "",
            inner.to_string(),
            false,
        ),
        (
            "rfc822, base64",
            "multipart/mixed",
            "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n",
            b64(inner.as_bytes()),
            false,
        ),
    ] {
        let parts = format!(
            "--OUT\r\n{headers}\r\n{body}\r\n--OUT\r\nContent-Type: text/plain\r\n\r\n{filler}\r\n--OUT--\r\n"
        );
        let blob = mime(&format!("{outer}; boundary=\"OUT\""), &parts);
        let got = reported(&blob);
        let mem = in_memory(&blob);
        assert!(got.iter().all(|m| m.1.is_none()), "{what}");
        assert!(mem.iter().all(|m| m.1.is_none()), "{what}");
        let names: Vec<_> = got.iter().map(|m| m.0.as_str()).collect();
        if said {
            // The body of the attached message, named after it.
            assert_eq!(names, ["email-part-1-0", "email-part-2"], "{what}");
            assert_eq!(got[0].2, b"attached\r\n\r\nsecond", "{what}");
            assert_read_alike(what, &blob);
        } else {
            assert_eq!(names, ["email-part-1", "email-part-2"], "{what}");
            assert!(got[0].2.starts_with(b"From: c@example.com"), "{what}");
        }
    }
}

/// An attached message in the shapes real ones come in, and in the ones
/// that are not: each gives the members the reader in memory gives.
#[test]
fn attached_messages_are_read_as_they_are_in_memory() {
    let eicar = std::str::from_utf8(EICAR).unwrap();
    let filler = "x".repeat(100_000);
    let own_multipart = format!(
        "From: c@example.com\r\nContent-Type: multipart/mixed; boundary=\"IN\"\r\n\r\n\
         pre\r\n--IN\r\nContent-Type: text/plain\r\n\r\none\r\n--IN\r\n\
         Content-Transfer-Encoding: base64\r\nContent-Type: application/octet-stream\r\n\r\n{}\r\n--IN--\r\nepilogue",
        b64(EICAR)
    );
    let level3 = format!(
        "From: c@example.com\r\nContent-Type: multipart/mixed; boundary=\"IN\"\r\n\r\n\
         --IN\r\nContent-Type: message/rfc822\r\n\r\nFrom: d@example.com\r\n\r\ndeep {eicar}\r\n\
         --IN\r\nContent-Type: text/plain\r\n\r\nsecond\r\n--IN--\r\n"
    );
    let digest = "From: c@example.com\r\nContent-Type: multipart/digest; boundary=\"DG\"\r\n\r\n\
                  --DG\r\n\r\nFrom: e@example.com\r\n\r\ndigest part\r\n--DG--\r\n";
    for (what, inner) in [
        ("plain", format!("From: c@example.com\r\n\r\nbody {eicar}")),
        ("own multipart", own_multipart),
        ("three levels", level3),
        ("a digest inside", digest.to_string()),
        (
            "headers folded",
            "From: c@example.com\r\nSubject: a\r\n b\r\nContent-Type: text/plain;\r\n charset=us-ascii\r\n\r\nfolded".to_string(),
        ),
        ("a blank line first", format!("\r\nafter a blank {eicar}")),
        ("empty", String::new()),
        ("junk lines", format!("junk\r\nmore junk\r\n\r\ntext {eicar}")),
    ] {
        let parts = format!(
            "--OUT\r\nContent-Type: message/rfc822\r\n\r\n{inner}\r\n--OUT\r\n\
             Content-Type: text/plain\r\n\r\n{filler}\r\n--OUT--\r\n"
        );
        let blob = mime("multipart/mixed; boundary=\"OUT\"", &parts);
        let signed = !matches!(what, "headers folded" | "empty" | "a digest inside");
        assert_eq!(has(&reported(&blob), EICAR), signed, "{what}");
        assert_read_alike(what, &blob);
    }
}

/// Messages that are each the whole body of the one around it end at one
/// delimiter. The parts of the multiparts they are in, before them and after
/// them, are all read.
#[test]
fn the_parts_around_messages_that_end_together_are_all_read() {
    let part = |s: &str| format!("Content-Type: text/plain\r\n\r\n{s}\r\n");
    let filler = part(&"x".repeat(100_000));
    for levels in 1..=4usize {
        for kind in ["rfc822", "Global"] {
            for inner in ["From: c@example.com\r\n\r\ninnermost", ""] {
                let chain = format!("Content-Type: message/{kind}\r\n\r\n").repeat(levels) + inner;
                let inn = format!(
                    "--INN\r\n{}--INN\r\n{chain}\r\n--INN\r\n{}--INN--\r\n",
                    part("first"),
                    part("second")
                );
                // Alone in its multipart, where nothing tells its end but the
                // closing delimiter.
                let alone = format!("--INN\r\n{chain}\r\n--INN--\r\n");
                for (inn, marks) in [(inn, &["first", "second"][..]), (alone, &[])] {
                    let parts = format!(
                        "--OUT\r\n{}--OUT\r\nContent-Type: multipart/mixed; boundary=\"INN\"\r\n\r\n\
                         {inn}--OUT\r\n{}--OUT\r\n{filler}--OUT--\r\n",
                        part("before"),
                        part("after")
                    );
                    let blob = mime("multipart/mixed; boundary=\"OUT\"", &parts);
                    let what = format!("{levels} {kind} {} {marks:?}", inner.len());
                    let got = in_memory(&blob);
                    for mark in marks.iter().chain(&["before", "after"]) {
                        let n = got.iter().filter(|m| m.2 == mark.as_bytes()).count();
                        assert_eq!(n, 1, "{what}: {mark}, {:?}", brief(&got));
                    }
                    assert_eq!(has(&got, b"innermost"), !inner.is_empty(), "{what}");
                    assert_read_alike(&what, &blob);
                }
            }
        }
    }
}

/// An attached message whose headers never end before the next delimiter has
/// no headers to take apart: its lines are a text part, with the signature.
/// (The parser in memory reads them as header lines and drops the ones that
/// have no colon: the reader adds its lines as a part, see the test of both
/// readers below.)
#[test]
fn an_attached_message_with_no_end_to_its_headers_is_a_text_part() {
    let eicar = std::str::from_utf8(EICAR).unwrap();
    let parts = format!(
        "--OUT\r\nContent-Type: message/rfc822\r\n\r\nhello\r\nthere {eicar}\r\n--OUT\r\n\
         Content-Type: text/plain\r\n\r\n{}\r\n--OUT--\r\n",
        "x".repeat(100_000)
    );
    let got = reported(&mime("multipart/mixed; boundary=\"OUT\"", &parts));
    let names: Vec<_> = got.iter().map(|m| m.0.as_str()).collect();
    assert_eq!(names, ["email-part-1", "email-part-2"]);
    assert_eq!(got[0].2, format!("hello\r\nthere {eicar}").as_bytes());
    assert!(got.iter().all(|m| m.1.is_none()));
}

/// Both readers walk `blob` under a nesting setting of `depth` and a buffer
/// limit of `CAP`: the members, or the reason the walk stopped.
fn read_to_depth(
    blob: &[u8],
    depth: u32,
) -> (Result<Vec<Reported>, String>, Result<Vec<Reported>, String>) {
    let mut limits = Limits::default();
    limits.max_recursion = depth;
    let mut budget = Budget::new(limits.clone());
    let mem = exav_unpack::extract(Format::Email, &blob, &mut budget)
        .map(|v| {
            v.into_iter()
                .map(|e| (e.name, e.unsupported, e.data))
                .collect()
        })
        .map_err(|e| e.to_string());
    limits.max_buffer_bytes = CAP;
    let cache = BlockCache::with_sizes(Cursor::new(blob.to_vec()), 4096, 64 * 1024).unwrap();
    let mut budget = Budget::new(limits);
    let mut out = Vec::new();
    let end = exav_unpack::walk(
        Format::Email,
        &cache,
        &mut budget,
        &mut |meta, content, _| {
            let mut data = Vec::new();
            match content {
                Some(Member::Stream(r)) => {
                    r.read_to_end(&mut data).unwrap();
                }
                Some(Member::Bytes(b)) => data = b,
                #[allow(unreachable_patterns)]
                _ => {}
            }
            out.push((meta.name.clone(), meta.unsupported, data));
            None::<()>
        },
    );
    (mem, end.map(|_| out).map_err(|e| e.to_string()))
}

/// Messages attached to messages are read down to the nesting setting and no
/// further, by both readers alike.
#[test]
fn messages_attached_to_messages_are_read_to_the_nesting_setting_by_both_readers() {
    let eicar = std::str::from_utf8(EICAR).unwrap();
    let chain = |levels: usize| {
        let mut inner = format!("From: z@example.com\r\n\r\n{}{eicar}", "x".repeat(100_000));
        for i in 0..levels {
            inner = format!(
                "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=\"L{i:03}\"\r\n\r\n\
                 --L{i:03}\r\nContent-Type: message/rfc822\r\n\r\n{inner}\r\n--L{i:03}--\r\n"
            );
        }
        inner.into_bytes()
    };
    // From 2: at a setting of 0 the multipart of the message is the first stop.
    for levels in 2..=5usize {
        let blob = chain(levels);
        // Read to the depth of the chain.
        let (mem, got) = read_to_depth(&blob, levels as u32);
        let (mem, got) = (mem.unwrap(), got.unwrap());
        assert!(has(&mem, EICAR) && has(&got, EICAR), "{levels}");
        assert_eq!(brief(&mem), brief(&got), "{levels}");
        // One less: both stop, with the same words.
        let (mem, got) = read_to_depth(&blob, levels as u32 - 1);
        let (mem, got) = (mem.unwrap_err(), got.unwrap_err());
        assert!(mem.contains("attached to messages"), "{levels}: {mem}");
        assert_eq!(mem, got, "{levels}");
    }
}

/// The multiparts open at once in a message are read down to the nesting
/// setting and no further, by both readers alike: past it is a limit stop, not
/// a part handed over whole. Siblings do not add up.
#[test]
fn multiparts_are_read_to_the_nesting_setting_by_both_readers() {
    // Past 64, the depth the streamed reader used to stop at.
    for depth in [1usize, 2, 5, 16, 17, 65, 100] {
        let blob = nested(depth);
        let (mem, got) = read_to_depth(&blob, depth as u32);
        let (mem, got) = (mem.unwrap(), got.unwrap());
        assert!(has(&mem, EICAR) && has(&got, EICAR), "{depth}");
        assert!(got.iter().all(|m| m.1.is_none()), "{depth}");
        assert_eq!(brief(&mem), brief(&got), "{depth}");
        let (mem, got) = read_to_depth(&blob, depth as u32 - 1);
        let (mem, got) = (mem.unwrap_err(), got.unwrap_err());
        assert!(
            mem.contains("multiparts nested in multiparts"),
            "{depth}: {mem}"
        );
        assert_eq!(mem, got, "{depth}");
    }

    // In an attached message: counted for the message, not added to the ones
    // around it.
    let inner = String::from_utf8(nested(3)).unwrap();
    let blob = mime(
        "multipart/mixed; boundary=\"OUT\"",
        &format!("--OUT\r\nContent-Type: message/rfc822\r\n\r\n{inner}\r\n--OUT--\r\n"),
    );
    let (mem, got) = read_to_depth(&blob, 3);
    let (mem, got) = (mem.unwrap(), got.unwrap());
    assert!(has(&mem, EICAR) && has(&got, EICAR));
    assert_eq!(brief(&mem), brief(&got));
    let (mem, got) = read_to_depth(&blob, 2);
    assert!(mem.unwrap_err().contains("multiparts nested in multiparts"));
    assert!(got.unwrap_err().contains("multiparts nested in multiparts"));

    let alt = |i: usize| {
        format!(
            "--OUT\r\nContent-Type: multipart/alternative; boundary=\"A{i}\"\r\n\r\n\
             --A{i}\r\nContent-Type: text/plain\r\n\r\n{}\r\n--A{i}\r\n\
             Content-Type: text/plain\r\n\r\nsecond {i}\r\n--A{i}--\r\n",
            "x".repeat(30_000)
        )
    };
    let body = format!("{}{}{}--OUT--\r\n", alt(1), alt(2), alt(3));
    let blob = mime("multipart/mixed; boundary=\"OUT\"", &body);
    let (mem, got) = read_to_depth(&blob, 2);
    assert_eq!(brief(&mem.unwrap()), brief(&got.unwrap()));
    let (mem, got) = read_to_depth(&blob, 1);
    assert!(mem.unwrap_err().contains("multiparts nested in multiparts"));
    assert!(got.unwrap_err().contains("multiparts nested in multiparts"));
}

/// An attached message that holds a multipart with a folded boundary.
#[test]
fn a_boundary_folded_in_an_attached_message_is_read() {
    let inner = format!(
        "From: c@example.com\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\r\n \"IN\"\r\n\r\n{}",
        two_parts("IN")
    );
    let body = format!("--OUT\r\nContent-Type: message/rfc822\r\n\r\n{inner}\r\n--OUT--\r\n");
    let got = in_memory(&mime("multipart/mixed; boundary=\"OUT\"", &body));
    assert!(has(&got, EICAR), "{:?}", brief(&got));
    assert!(got.iter().all(|m| m.1.is_none()), "{:?}", brief(&got));
}

/// An attached message with no empty line to end its headers before the next
/// delimiter: the parser in memory reads its lines as header lines and drops
/// those with no colon, and takes the headers of the part after it for its
/// own. Both readers scan its lines, and what follows it, as they are: the
/// members in memory are those by parts, the part after it named inside the
/// attached message (the parser's own reading) and not after it.
#[test]
fn an_attached_message_with_no_end_to_its_headers_is_scanned_by_both_readers() {
    let eicar = std::str::from_utf8(EICAR).unwrap();
    let filler = "x".repeat(100_000);
    let next = format!(
        "\r\n--OUT\r\nContent-Type: application/octet-stream\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--OUT--\r\n",
        b64(b"another attachment")
    );
    for (what, inner, ends) in [
        (
            "header, junk",
            format!("Subject: x\r\njunk {eicar}\r\nmore"),
            false,
        ),
        ("junk", format!("junk {eicar}\r\nmore"), false),
        ("junk, header", format!("junk {eicar}\r\nSubject: x"), false),
        ("LF only", format!("Subject: x\njunk {eicar}\nmore"), false),
        ("header only", "Subject: x".to_string(), false),
        // The empty line ends the headers: the junk is dropped by both.
        (
            "header, junk, blank",
            format!("Subject: x\r\njunk\r\n\r\nbody {eicar}"),
            true,
        ),
    ] {
        for (tag, tail) in [("last", "\r\n--OUT--\r\n"), ("then a part", next.as_str())] {
            let parts = format!(
                "--OUT\r\nContent-Type: text/plain\r\n\r\n{filler}\r\n--OUT\r\n\
                 Content-Type: message/rfc822\r\n\r\n{inner}{tail}"
            );
            let blob = mime("multipart/mixed; boundary=\"OUT\"", &parts);
            let (mem, got) = (in_memory(&blob), reported(&blob));
            let who = format!("{what}, {tag}");
            assert_eq!(has(&mem, EICAR), inner.contains(eicar), "{who}");
            assert_eq!(has(&got, EICAR), inner.contains(eicar), "{who}");
            let trim = |d: &[u8]| d.trim_ascii_end().to_vec();
            for m in &got {
                assert!(
                    mem.iter().any(|h| trim(&h.2) == trim(&m.2)),
                    "{who}: by parts {:?} is not in memory {:?}",
                    brief(&got),
                    brief(&mem)
                );
            }
            if tag == "last" || ends {
                assert_read_alike(&who, &blob);
            }
        }
    }

    // In a message that is itself attached, a part after it taken in.
    let level2 = format!(
        "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=\"IN\"\r\n\r\n\
         --IN\r\nContent-Type: message/rfc822\r\n\r\nSubject: x\r\njunk {eicar}\r\n\
         --IN\r\nContent-Type: text/plain\r\n\r\nafter\r\n--IN--\r\n"
    );
    let parts = format!(
        "--OUT\r\nContent-Type: text/plain\r\n\r\n{filler}\r\n--OUT\r\n\
         Content-Type: message/rfc822\r\n\r\n{level2}\r\n--OUT--\r\n"
    );
    let blob = mime("multipart/mixed; boundary=\"OUT\"", &parts);
    let (mem, got) = (in_memory(&blob), reported(&blob));
    assert!(has(&mem, EICAR) && has(&got, EICAR), "{:?}", brief(&mem));
    for m in &got {
        assert!(
            mem.iter()
                .any(|h| h.2.trim_ascii_end() == m.2.trim_ascii_end())
        );
    }
}

/// What a walk of `src` under a buffer limit of `cap` gives of each message of
/// `blob` when the lines no part holds are asked for: the members that are
/// those lines, as name and bytes, and the names of the others.
fn lines_of(
    src: &dyn exav_unpack::ByteSource,
    cap: u64,
    ask: bool,
) -> (Vec<(String, Vec<u8>)>, Vec<String>) {
    let mut limits = Limits::default();
    limits.max_buffer_bytes = cap;
    let mut budget = Budget::new(limits);
    budget.set_unheld_lines(ask);
    let (mut lines, mut parts) = (Vec::new(), Vec::new());
    exav_unpack::walk(Format::Email, src, &mut budget, &mut |meta, content, _| {
        let mut data = Vec::new();
        match content {
            Some(Member::Stream(r)) => {
                r.read_to_end(&mut data).unwrap();
            }
            Some(Member::Bytes(b)) => data = b,
            #[allow(unreachable_patterns)]
            _ => {}
        }
        match meta.unheld_lines {
            true => lines.push((meta.name.clone(), data)),
            false => parts.push(meta.name.clone()),
        }
        None::<()>
    })
    .unwrap();
    (lines, parts)
}

/// The members that are the lines of a message: name and bytes.
type Lines = Vec<(String, Vec<u8>)>;

/// [`lines_of`] for `blob` held in memory, and read part by part (`CAP`).
fn lines_both(blob: &[u8]) -> (Lines, Lines) {
    let cache = BlockCache::with_sizes(Cursor::new(blob.to_vec()), 4096, 64 * 1024).unwrap();
    let by_parts = lines_of(&cache, CAP, true).0;
    let in_memory = lines_of(&blob, u64::MAX, true).0;
    (in_memory, by_parts)
}

/// The number of lines of `bytes`.
fn breaks(bytes: &[u8]) -> usize {
    bytes.iter().filter(|&&c| c == b'\n').count()
}

/// A message of `body` in a multipart, followed by a filler that is longer than
/// `CAP`, so that it is read part by part past it.
fn big(headers: &str, body: &str, eol: &str) -> Vec<u8> {
    let filler = "x".repeat(100_000);
    format!(
        "From: a@example.com{eol}{headers}{eol}{eol}{body}\
         --OUT{eol}Content-Type: text/plain{eol}{eol}{filler}{eol}--OUT--{eol}epilogue{eol}"
    )
    .into_bytes()
}

/// The lines no part holds are the same read in memory and part by part, keep
/// the line breaks of the message so that a line is numbered as in it, and
/// together with the parts hold every line of the message once.
#[test]
fn the_lines_no_part_holds_are_the_same_in_both_readers_and_hold_each_line_once() {
    let ct = "Content-Type: multipart/mixed; boundary=\"OUT\"";
    let part = "--OUT\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"a.txt\"\r\n\r\none\r\ntwo\r\n";
    let nested = "--OUT\r\nContent-Type: multipart/alternative; boundary=\"IN\"\r\n\r\npre\r\n\
                  --IN\r\nContent-Type: text/plain\r\n\r\nplain\r\n--IN\r\nContent-Type: text/html\r\n\r\n<b>html</b>\r\n--IN--\r\nmid\r\n";
    let attached = "--OUT\r\nContent-Type: message/rfc822\r\n\r\nFrom: c@example.com\r\nSubject: inner\r\n\
                    Content-Type: multipart/mixed; boundary=\"AT\"\r\n\r\nattached preamble\r\n--AT\r\n\
                    Content-Type: text/plain\r\n\r\ninner body\r\n--AT--\r\nattached epilogue\r\n";
    let mut shapes: Vec<(&str, Vec<u8>)> = vec![
        ("crlf", big(ct, &format!("preamble\r\n{part}"), "\r\n")),
        (
            "lf",
            big(ct, &format!("preamble\n{part}").replace("\r\n", "\n"), "\n"),
        ),
        ("nested", big(ct, nested, "\r\n")),
        ("attached", big(ct, attached, "\r\n")),
        ("no preamble", big(ct, part, "\r\n")),
    ];
    // The boundary is folded next to its `=`: the parser reads the message
    // again with the fold removed, and what it gives is in the bytes of that.
    shapes.push((
        "folded boundary",
        big(
            "Content-Type: multipart/mixed; boundary=\r\n \"OUT\"",
            part,
            "\r\n",
        ),
    ));
    shapes.push((
        "folded boundary, twice",
        big(
            "Content-Type: multipart/mixed;\r\n boundary=\r\n \"OUT\"",
            "preamble\r\n--OUT\r\nContent-Type: text/plain; name=\r\n \"x\"\r\n\r\none\r\n",
            "\r\n",
        ),
    ));
    // The last delimiter is not the closing one, and none is the boundary's.
    let filler = "x".repeat(100_000);
    shapes.push((
        "not closed",
        mime(
            "multipart/mixed; boundary=\"OUT\"",
            &format!(
                "--OUT\r\nContent-Type: text/plain\r\n\r\n{filler}\r\n--OUT\r\n\
                 Content-Type: text/plain\r\n\r\nlast\r\n"
            ),
        ),
    ));
    shapes.push((
        "no delimiter",
        mime(
            "multipart/mixed; boundary=\"NONE\"",
            &format!("no delimiter\r\nin the body\r\n{filler}\r\n"),
        ),
    ));
    for (what, blob) in shapes {
        assert!(blob.len() as u64 > CAP, "{what}");
        let (mem, parts) = lines_both(&blob);
        assert_eq!(mem, parts, "{what}: in memory and by parts");
        assert_eq!(mem[0].0, "headers", "{what}");
        // The first is the message as it lies: its line breaks all stay.
        assert_eq!(breaks(&mem[0].1), breaks(&blob), "{what}");
        // Every non-blank line is in the lines of a message or in a part.
        let held = in_memory(&blob).into_iter().map(|m| m.2);
        let found = mem.into_iter().map(|m| m.1).chain(held);
        let mut have: Vec<Vec<u8>> = found
            .flat_map(|bytes| {
                bytes
                    .split(|&c| c == b'\n')
                    .map(|l| l.trim_ascii_end().to_vec())
                    .collect::<Vec<_>>()
            })
            .filter(|l| !l.is_empty())
            .collect();
        let mut want: Vec<Vec<u8>> = blob
            .split(|&c| c == b'\n')
            .map(|l| l.trim_ascii_end().to_vec())
            .filter(|l| !l.is_empty())
            .collect();
        have.sort();
        want.sort();
        assert!(
            have == want,
            "{what}: {} lines found, {} in the message",
            have.len(),
            want.len()
        );
    }
}

/// A mailbox: each message has its own lines, from the line that starts it.
/// The one within the buffer limit and the one past it are given the same.
#[test]
fn a_message_of_a_mailbox_has_the_line_that_starts_it_in_its_lines() {
    let small = "From a@x Mon Jan  1 00:00:00 2024\nFrom: a@x\nSubject: one\n\nbody\n\n";
    let large = format!(
        "From b@y Mon Jan  1 00:00:01 2024\nFrom: b@y\nSubject: two\n\n{}\n",
        "x".repeat(100_000)
    );
    let blob = format!("{small}{large}").into_bytes();
    let cache = BlockCache::with_sizes(Cursor::new(blob.clone()), 4096, 64 * 1024).unwrap();
    let (lines, parts) = lines_of(&cache, CAP, true);
    assert_eq!(parts, ["mbox-0/email-part-0", "mbox-1/email-part-0"]);
    let names: Vec<_> = lines.iter().map(|l| l.0.as_str()).collect();
    assert_eq!(names, ["mbox-0/headers", "mbox-1/headers"]);
    // `body` is held, and the break after it stays: the empty line is line 6.
    assert_eq!(
        lines[0].1,
        b"From a@x Mon Jan  1 00:00:00 2024\nFrom: a@x\nSubject: one\n\n\n\n"
    );
    assert_eq!(
        lines[1].1,
        b"From b@y Mon Jan  1 00:00:01 2024\nFrom: b@y\nSubject: two\n\n\n"
    );
    // Held in memory, the same.
    assert_eq!(lines_of(&blob.as_slice(), u64::MAX, true).0, lines);
}

/// A message attached to a message has lines of its own, numbered from its
/// first line, and the message it is attached to does not have them.
#[test]
fn a_message_attached_to_a_message_has_its_own_lines() {
    let filler = "x".repeat(100_000);
    let parts = format!(
        "--OUT\r\nContent-Type: message/rfc822\r\n\r\nFrom: c@example.com\r\nSubject: inner\r\n\r\n\
         attached\r\n--OUT\r\nContent-Type: text/plain\r\n\r\n{filler}\r\n--OUT--\r\n"
    );
    let blob = mime("multipart/mixed; boundary=\"OUT\"", &parts);
    let (mem, by_parts) = lines_both(&blob);
    assert_eq!(mem, by_parts);
    let names: Vec<_> = mem.iter().map(|l| l.0.as_str()).collect();
    assert_eq!(names, ["headers", "email-part-1/headers"]);
    assert_eq!(mem[1].1, b"From: c@example.com\r\nSubject: inner\r\n\r\n");
    let outer = String::from_utf8_lossy(&mem[0].1);
    assert!(!outer.contains("Subject: inner"), "{outer}");
    assert!(outer.contains("Content-Type: message/rfc822"), "{outer}");
    // Encoded, it is the bytes it decodes to that the lines are of, in memory.
    let inner = "From: c@example.com\r\nSubject: inner\r\n\r\nattached";
    let parts = format!(
        "--OUT\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--OUT--\r\n",
        b64(inner.as_bytes())
    );
    let blob = mime("multipart/mixed; boundary=\"OUT\"", &parts);
    let lines = lines_of(&blob.as_slice(), u64::MAX, true).0;
    let names: Vec<_> = lines.iter().map(|l| l.0.as_str()).collect();
    assert_eq!(names, ["headers", "email-part-1/headers"]);
    assert_eq!(lines[1].1, b"From: c@example.com\r\nSubject: inner\r\n\r\n");
}

/// Nothing is given unless it is asked for, and what is given besides the
/// lines is the same.
#[test]
fn the_lines_no_part_holds_are_given_only_when_asked_for() {
    let blob = big(
        "Content-Type: multipart/mixed; boundary=\"OUT\"",
        "--OUT\r\nContent-Type: text/plain\r\n\r\none\r\n",
        "\r\n",
    );
    let cache = BlockCache::with_sizes(Cursor::new(blob.clone()), 4096, 64 * 1024).unwrap();
    for (what, src, cap) in [
        ("by parts", &cache as &dyn exav_unpack::ByteSource, CAP),
        ("in memory", &blob.as_slice(), u64::MAX),
    ] {
        let (asked, with) = lines_of(src, cap, true);
        let (unasked, without) = lines_of(src, cap, false);
        assert!(unasked.is_empty(), "{what}");
        assert_eq!(asked.len(), 1, "{what}");
        assert_eq!(with, without, "{what}");
    }
}
