//! A file that arrives in pieces, fed as the worker's host feeds it.

use std::path::{Path, PathBuf};

use super::*;

/// Ranges closer than this are read as one, as the host does.
const JOIN: f64 = 65536.0;

/// Feeds `wanted` in pieces of at most `piece` bytes; how many were read.
fn give(data: &[u8], wanted: &[f64], piece: usize) -> u64 {
    // The host joins neighbours, and counts on their order.
    assert!(wanted.is_sorted(), "{wanted:?}");
    let mut joined: Vec<(usize, usize)> = Vec::new();
    for pair in wanted.chunks(2) {
        match joined.last_mut() {
            Some(last) if pair[0] - (last.1 as f64) < JOIN => last.1 = pair[1] as usize,
            _ => joined.push((pair[0] as usize, pair[1] as usize)),
        }
    }
    let mut read = 0;
    for (from, to) in joined {
        for at in (from..to).step_by(piece) {
            let end = to.min(at + piece);
            feed(at as f64, data[at..end].to_vec()).unwrap();
            read += (end - at) as u64;
        }
    }
    read
}

/// Opens `data` by pieces.
fn open_by(data: &[u8], piece: usize, read: &mut u64) -> Result<(), Kind> {
    open_ranged(data.len() as f64)?;
    for _ in 0..1000 {
        if open_step(None)?.is_some() {
            return Ok(());
        }
        let wanted = missing();
        assert!(!wanted.is_empty(), "nothing asked for");
        *read += give(data, &wanted, piece);
    }
    panic!("never opened");
}

fn page_of(data: &[u8], page: f64, piece: usize, read: &mut u64) -> Result<(), Kind> {
    for _ in 0..1000 {
        let wanted = page_needs(page)?;
        if wanted.is_empty() {
            return Ok(());
        }
        *read += give(data, &wanted, piece);
    }
    panic!("page {page} never complete");
}

/// A reading of the model, asked again as long as it needs more.
fn model<T>(
    data: &[u8],
    piece: usize,
    mut run: impl FnMut(&mut Open) -> Result<T, Kind>,
) -> Result<T, Kind> {
    for _ in 0..1000 {
        match checked(false, &mut run) {
            Err(Kind::Need) => {
                give(data, &missing(), piece);
            }
            other => return other,
        }
    }
    panic!("never read");
}

/// What a page shows: its first tile, small, its text and links, and the
/// outline.
type Shown = (Vec<u8>, String, String, String);

fn shown(data: &[u8], page: f64, piece: Option<usize>) -> Result<Shown, Kind> {
    if let Some(piece) = piece {
        page_of(data, page, piece, &mut 0)?;
    }
    let piece = piece.unwrap_or(1 << 20);
    let tile = model(data, piece, |o| {
        let [w, h] = o.page_size(page)?;
        let scale = f64::from(120.0 / w.max(h).max(1.0));
        let side = |v: f32| (f64::from(v) * scale).floor().max(1.0);
        o.tile(page, scale, 0.0, 0.0, side(w), side(h), WHITE, None, None)
    })?;
    let text = model(data, piece, |o| o.text(page))?;
    let links = model(data, piece, |o| o.links(page))?;
    let outline = model(data, piece, |o| o.outline(3.0, 200.0))?;
    let text = text.runs.iter().map(|r| r.text.as_str()).collect();
    Ok((tile.pixels, text, places(links), places(outline)))
}

/// Destination ids number the lookups, a reading asked again included: what
/// each leads to is compared.
fn places(mut json: String) -> String {
    let mut n = 0;
    while json.contains("\"dest\":\"d") && n < 10_000 {
        let id = format!("d{n}");
        let to = opened(|o| Ok(o.destination(&id)))
            .unwrap()
            .unwrap_or_default();
        json = json.replace(&format!("\"dest\":\"{id}\""), &format!("\"to\":{to}"));
        n += 1;
    }
    json
}

/// Each worker holds one document: a thread each.
fn alone<T: Send + 'static>(run: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(run).join().unwrap()
}

#[test]
fn every_fixture_is_the_same_whole_and_by_pieces_of_1_kb() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<PathBuf> = [
        "../exav-unpack/tests/fixtures/pdf",
        "../exav-unpack/test_data/pdf",
        // Downloaded for the demo: not there in every checkout.
        "demo/public/examples",
    ]
    .iter()
    .filter_map(|dir| std::fs::read_dir(root.join(dir)).ok())
    .flatten()
    .map(|entry| entry.unwrap().path())
    .filter(|path| path.extension().is_some_and(|e| e == "pdf"))
    .collect();
    files.sort();
    let (mut same, mut whole_instead) = (0, std::collections::BTreeSet::new());
    for file in &files {
        let data = std::fs::read(file).unwrap();
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        let pages = {
            let data = data.clone();
            alone(move || {
                open_document(data, None).map(|_| opened(|o| Ok(o.document.page_count())).unwrap())
            })
        };
        let Ok(pages) = pages else {
            let data = data.clone();
            let by_pieces = alone(move || open_by(&data, 1024, &mut 0));
            assert!(
                by_pieces == Err(pages.unwrap_err()) || by_pieces == Err(Kind::Whole),
                "{name}: {by_pieces:?}"
            );
            continue;
        };
        for page in [0, pages - 1] {
            let page = f64::from(page);
            let whole = {
                let data = data.clone();
                alone(move || {
                    open_document(data.clone(), None).unwrap();
                    shown(&data, page, None).unwrap()
                })
            };
            let pieces = {
                let data = data.clone();
                alone(move || {
                    open_by(&data, 1024, &mut 0)?;
                    shown(&data, page, Some(1024))
                })
            };
            match pieces {
                Ok(pieces) => {
                    assert!(pieces.0 == whole.0, "{name} page {page}: pixels differ");
                    assert_eq!(pieces.1, whole.1, "{name} page {page}");
                    assert_eq!(pieces.2, whole.2, "{name} page {page}");
                    assert_eq!(pieces.3, whole.3, "{name} page {page}");
                    same += 1;
                }
                Err(Kind::Whole) => {
                    whole_instead.insert(name.clone());
                }
                Err(other) => panic!("{name} page {page}: {other:?}"),
            }
        }
    }
    assert!(same > 20, "{same}");
    // These two have offsets in their tables that are not where the objects are.
    assert_eq!(
        whole_instead.iter().map(String::as_str).collect::<Vec<_>>(),
        ["linearized_2page.pdf", "qpdf_named_crypt_filter_aes128.pdf"]
    );
}

/// Pages of a megabyte of content each, one of them far longer than the rest
/// of the file is read for.
fn large() -> (Vec<u8>, usize) {
    let filler = format!("%{}\n", "x".repeat(1 << 20));
    let content = format!("{filler}0 0 1 rg 10 10 50 50 re f");
    let contents = vec![content.as_str(); 100];
    (pdf("", &contents, "", &[]), content.len())
}

#[test]
fn a_large_file_is_opened_by_a_small_part_of_it() {
    let (data, content) = large();
    assert!(data.len() > 100 << 20);
    let mut read = 0;
    open_by(&data, 1 << 30, &mut read).unwrap();
    for page in [0.0, 89.0] {
        page_of(&data, page, 1 << 30, &mut read).unwrap();
        let tile = checked(true, |o| {
            o.tile(page, 1.0, 0.0, 0.0, 100.0, 100.0, WHITE, None, None)
        })
        .unwrap();
        // The square, blue.
        assert_eq!(tile.pixels[(60 * 100 + 30) * 4 + 2], 255);
    }
    let besides = read.saturating_sub(2 * content as u64);
    println!("{read} of {} read, {besides} besides two pages", data.len());
    assert!(besides < data.len() as u64 / 50, "{read}");
}

#[test]
fn tables_that_do_not_check_out_ask_for_the_whole_file() {
    let mut data = drawing();
    // The entry of the first page's content, three bytes into its object.
    let at = data.windows(5).position(|w| w == b"xref\n").unwrap();
    let table = String::from_utf8(data.split_off(at)).unwrap();
    let entry = table.lines().nth(6).unwrap();
    let offset: usize = entry[..10].parse().unwrap();
    let moved = entry.replacen(&entry[..10], &format!("{:010}", offset + 3), 1);
    data.extend_from_slice(table.replacen(entry, &moved, 1).as_bytes());
    let by_pieces = data.clone();
    let page = alone(move || {
        open_by(&by_pieces, 1024, &mut 0)?;
        page_of(&by_pieces, 0.0, 1024, &mut 0)
    });
    assert_eq!(page, Err(Kind::Whole));
    // Read whole, it opens.
    open(data);
}

#[test]
fn a_file_in_pieces_over_the_limit_is_refused() {
    set_limits(1e8, 1e8, 1e8, 1e8, 20.0, 1000.0).unwrap();
    assert_eq!(open_ranged(1001.0), Err(Kind::Limit));
    assert_eq!(open_ranged(1000.0), Ok(()));
}

#[test]
fn destinations_looked_up_by_name_do_not_count_as_outline_entries() {
    let items: Vec<String> = (0..5)
        .map(|i| {
            // Objects 5.. are the entries.
            let next = if i < 4 {
                format!("/Next {} 0 R", 7 + i)
            } else {
                String::new()
            };
            format!("<< /Title (T{i}) /Parent 5 0 R /Dest (n{i}) {next} >>")
        })
        .collect();
    let mut extra = vec!["<< /Type /Outlines /First 6 0 R /Last 10 0 R >>".to_string()];
    extra.extend(items);
    // A tree of names, one node a name: object 11 and its leaves.
    let kids: Vec<String> = (0..5).map(|i| format!("{} 0 R", 12 + i)).collect();
    extra.push(format!("<< /Kids [{}] >>", kids.join(" ")));
    extra.extend(
        (0..5).map(|i| format!("<< /Limits [(n{i}) (n{i})] /Names [(n{i}) [3 0 R /Fit]] >>")),
    );
    // With one page, the extra objects start at 5.
    open(pdf(
        "/Outlines 5 0 R /Names << /Dests 11 0 R >>",
        &["0 g"],
        "",
        &extra,
    ));
    let all = opened(|o| o.outline(3.0, 5.0)).unwrap();
    assert_eq!(all.matches("\"dest\"").count(), 5, "{all}");
    assert!(!all.contains("cut"), "{all}");
    let three = opened(|o| o.outline(3.0, 3.0)).unwrap();
    assert_eq!(three.matches("\"title\"").count(), 3, "{three}");
    assert!(three.ends_with("\"cut\":true}"), "{three}");
}

/// The size of the objects told apart by what is read: far more than the gap
/// read through.
const LARGE: usize = 300_000;

fn stream(dict: &str, data: &str) -> String {
    format!(
        "<< {dict} /Length {} >>\nstream\n{data}\nendstream",
        data.len()
    )
}

/// A large object, told by the character that fills it.
fn large_stream(dict: &str, fill: char) -> String {
    stream(dict, &fill.to_string().repeat(LARGE))
}

fn image(fill: char) -> String {
    large_stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB \
         /BitsPerComponent 8",
        fill,
    )
}

/// Draws `page` of `data` by pieces, and says which of the large objects
/// filled with `fills` were read for it.
fn read_for(data: Vec<u8>, page: u32, fills: &'static [char]) -> Vec<bool> {
    alone(move || {
        open_by(&data, 1024, &mut 0).unwrap();
        let page = f64::from(page);
        let mut ranges = Vec::new();
        loop {
            let wanted = page_needs(page).unwrap();
            if wanted.is_empty() {
                break;
            }
            give(&data, &wanted, 1 << 20);
            ranges.extend(wanted);
        }
        let tile = checked(true, |o| {
            o.tile(page, 1.0, 0.0, 0.0, 100.0, 100.0, WHITE, None, None)
        });
        assert!(tile.is_ok(), "{:?}", tile.err());
        fills
            .iter()
            .map(|fill| {
                let run = [*fill as u8; 64];
                let at = data.windows(64).position(|w| w == run).unwrap() + LARGE / 2;
                ranges
                    .chunks(2)
                    .any(|r| r[0] as usize <= at && at < r[1] as usize)
            })
            .collect()
    })
}

/// A file of pages that all have the resources `resources`, object `5 + 2 *
/// (pages - 1)` on, then `extra`, then an end long enough that opening reads
/// none of them.
fn shared(contents: &[&str], page_extra: &str, resources: &str, mut extra: Vec<String>) -> Vec<u8> {
    let first = 3 + 2 * contents.len();
    extra.insert(0, resources.to_string());
    extra.push(large_stream("", 'z'));
    let page_extra = format!("/Resources {first} 0 R {page_extra}");
    pdf("", contents, &page_extra, &extra)
}

#[test]
fn a_page_reads_only_what_it_names_of_a_shared_dictionary() {
    // Objects: 7 the dictionary, 8 and 9 the images.
    let data = shared(
        &["q 10 0 0 10 0 0 cm /A Do Q", "q 10 0 0 10 0 0 cm /B Do Q"],
        "",
        "<< /XObject << /A 8 0 R /B 9 0 R >> >>",
        vec![image('a'), image('b')],
    );
    assert_eq!(read_for(data.clone(), 0, &['a', 'b']), [true, false]);
    assert_eq!(read_for(data, 1, &['a', 'b']), [false, true]);
}

#[test]
fn a_form_without_resources_takes_those_of_the_page() {
    // Objects: 5 the dictionary, 6 the form, 7 and 8 the images.
    let data = shared(
        &["/F Do"],
        "",
        "<< /XObject << /F 6 0 R /A 7 0 R /B 8 0 R >> >>",
        vec![
            stream(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100]",
                "q 10 0 0 10 0 0 cm /A Do Q",
            ),
            image('a'),
            image('b'),
        ],
    );
    assert_eq!(read_for(data, 0, &['a', 'b']), [true, false]);
}

#[test]
fn an_image_used_only_inside_a_form_is_read() {
    // Objects: 5 the dictionary, 6 the form, 7 and 8 the images.
    let data = shared(
        &["/F Do"],
        "",
        "<< /XObject << /F 6 0 R /B 8 0 R >> >>",
        vec![
            stream(
                "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
                 /Resources << /XObject << /A 7 0 R /B 8 0 R >> >>",
                "q 10 0 0 10 0 0 cm /A Do Q",
            ),
            image('a'),
            image('b'),
        ],
    );
    assert_eq!(read_for(data, 0, &['a', 'b']), [true, false]);
}

#[test]
fn a_font_used_only_in_an_appearance_is_read() {
    // Objects: 5 the dictionary, 6 the annotation, 7 its appearance, then two
    // fonts with their programs.
    let font = |program: u32| {
        format!(
            "<< /Type /Font /Subtype /TrueType /BaseFont /X /FontDescriptor << /Type \
             /FontDescriptor /FontName /X /Flags 4 /FontFile2 {program} 0 R >> >>"
        )
    };
    let data = shared(
        &["0 g"],
        "/Annots [6 0 R]",
        "<< /Font << /A 8 0 R /B 9 0 R >> >>",
        vec![
            "<< /Type /Annot /Subtype /Stamp /Rect [0 0 50 50] /AP << /N 7 0 R >> >>".to_string(),
            stream(
                "/Type /XObject /Subtype /Form /BBox [0 0 50 50]",
                "BT /A 12 Tf 5 5 Td (x) Tj ET",
            ),
            font(10),
            font(11),
            large_stream("", 'a'),
            large_stream("", 'b'),
        ],
    );
    assert_eq!(read_for(data, 0, &['a', 'b']), [true, false]);
}
