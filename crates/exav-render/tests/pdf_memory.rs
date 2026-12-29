//! What drawing a page holds at its peak.

use std::io::Write;

use exav_render::draw::{DrawLimits, Gap, View, draw};
use exav_render::formats::pdf::{Document, Use, load};

mod memory_common;

use memory_common::{alone, peak_of};

const WIDTH: usize = 9_000;
const HEIGHT: usize = 10_000;

/// A page of 900 by 1000 points covered by an indexed image of `WIDTH` by
/// `HEIGHT`: 90 MB of samples, a few hundred kilobytes deflated.
fn page() -> Vec<u8> {
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    let rows: [Vec<u8>; 2] = [0, 1].map(|shift| {
        (0..WIDTH)
            .map(|x| (((x / 100) + shift) % 2) as u8)
            .collect()
    });
    for y in 0..HEIGHT {
        z.write_all(&rows[y / 100 % 2]).unwrap();
    }
    let image = z.finish().unwrap();
    let content = "q 900 0 0 1000 0 0 cm /I Do Q";

    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    let mut object = |out: &mut Vec<u8>, dict: &str, data: Option<&[u8]>| {
        offsets.push(out.len());
        write!(out, "{} 0 obj\n{dict}\n", offsets.len()).unwrap();
        if let Some(data) = data {
            out.extend_from_slice(b"stream\n");
            out.extend_from_slice(data);
            out.extend_from_slice(b"\nendstream\n");
        }
        out.extend_from_slice(b"endobj\n");
    };
    object(&mut out, "<< /Type /Catalog /Pages 2 0 R >>", None);
    object(&mut out, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None);
    object(
        &mut out,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 900 1000] /Contents 4 0 R \
/Resources << /XObject << /I 5 0 R >> >> >>",
        None,
    );
    object(
        &mut out,
        &format!("<< /Length {} >>", content.len()),
        Some(content.as_bytes()),
    );
    object(
        &mut out,
        &format!(
            "<< /Type /XObject /Subtype /Image /Width {WIDTH} /Height {HEIGHT} \
/ColorSpace [/Indexed /DeviceRGB 1 <000000ffffff>] /BitsPerComponent 8 \
/Filter /FlateDecode /Length {} >>",
            image.len()
        ),
        Some(&image),
    );
    let table = out.len();
    write!(out, "xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1).unwrap();
    for offset in &offsets {
        writeln!(out, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        out,
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n",
        offsets.len() + 1
    )
    .unwrap();
    out
}

/// A PDF of `objects`, numbered from 1, the first its catalog.
fn of(objects: &[String]) -> Vec<u8> {
    let mut out = String::from("%PDF-1.7\n");
    for (i, body) in objects.iter().enumerate() {
        out.push_str(&format!("{} 0 obj\n{body}\nendobj\n", i + 1));
    }
    out.push_str("trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    out.into_bytes()
}

fn stream(dict: &str, data: &str) -> String {
    format!(
        "<< {dict} /Length {} >>\nstream\n{data}\nendstream",
        data.len()
    )
}

/// One page of 100 by 100 points that draws `content`, with `extra` from
/// object 5 on.
fn one_page(content: &str, resources: &str, extra: &[String]) -> Vec<u8> {
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R \
/Resources << {resources} >> >>"
        ),
        stream("", content),
    ];
    objects.extend_from_slice(extra);
    of(&objects)
}

/// What opening `data` and drawing its first page hold at their peak, besides
/// the file, in megabytes.
fn drawing_holds(data: Vec<u8>, limits: &DrawLimits) -> usize {
    let file = data.len();
    let (peak, ()) = peak_of(|| {
        let Ok(pdf) = load(data, None, limits) else {
            return;
        };
        let document = Document::new(&pdf, limits.clone());
        let Ok(scene) = document.scene(0, Use::Screen) else {
            return;
        };
        let view = View::page(scene.size, 1.0);
        let _ = draw(&scene, &view, limits, &|| false);
    });
    peak.saturating_sub(file) >> 20
}

/// Each case is a file of a few kilobytes to a megabyte that repeats something:
/// what is repeated is held once, or counted against a limit.
#[test]
fn what_a_small_file_repeats_is_not_held_as_many_times() {
    let _alone = alone();
    let limits = DrawLimits {
        max_buffer_bytes: Some(16 << 20),
        max_scene_bytes: Some(16 << 20),
        ..DrawLimits::default()
    };
    let mut over = Vec::new();
    let mut holds = |what: &str, data: Vec<u8>, bound: usize| {
        let held = drawing_holds(data, &limits);
        if held >= bound {
            over.push(format!("{what}: {held} MB held, over {bound}"));
        }
    };

    let fonts: String = (0..5_000).map(|i| format!("/F{i} 4 0 R ")).collect();
    let kids: String = (0..3_000).map(|i| format!("{} 0 R ", 5 + i)).collect();
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        format!(
            "<< /Type /Pages /Kids [{kids}] /Count 3000 /MediaBox [0 0 100 100] \
/Resources << /Font << {fonts} >> >> >>"
        ),
        "null".to_string(),
        "<< /Type /Font >>".to_string(),
    ];
    objects.resize(3_004, "<< /Type /Page /Parent 2 0 R >>".to_string());
    holds("inherited resources", of(&objects), 24);

    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents [{}] >>",
            "4 0 R ".repeat(500)
        ),
    ];
    objects.push(stream("", &" ".repeat(1 << 20)));
    holds("one stream many times in a page", of(&objects), 48);

    let helvetica = "/Font << /F << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >>";
    let content = format!(
        "BT /F 12 Tf 7 Tr ({}) Tj {}",
        "a".repeat(500),
        "q 0 Tc ".repeat(2_000)
    );
    holds(
        "the text that clips",
        one_page(&content, helvetica, &[]),
        64,
    );

    // Drawn over each other: what is off the page is not kept.
    let content = format!(
        "BT /F 12 Tf 1 Tr -6.67 Tc 9 9 Td ({}) Tj ET",
        "g".repeat(30_000)
    );
    holds(
        "a run of stroked text",
        one_page(&content, helvetica, &[]),
        24,
    );

    let content = "/OC /a BDC 0 0 1 1 re f ".repeat(8_000);
    let layer = "<< /Type /OCG /Name (a) >>".to_string();
    holds(
        "a layer entered again and again",
        one_page(&content, "/Properties << /a 5 0 R >>", &[layer]),
        48,
    );

    let widths = format!("[{}]", "1 ".repeat(20_000));
    let extra = [
        "<< /Type /Font /Subtype /Type0 /BaseFont /A /Encoding /Identity-H \
/DescendantFonts [6 0 R] >>"
            .to_string(),
        format!(
            "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /A /CIDSystemInfo \
<< /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /W [{}] >>",
            "0 7 0 R ".repeat(1_000)
        ),
        widths,
    ];
    holds(
        "one array of widths many times",
        one_page("BT /F 12 Tf (ab) Tj ET", "/Font << /F 5 0 R >>", &extra),
        48,
    );
    assert!(over.is_empty(), "{over:#?}");
}

/// Groups inside each other each take surfaces of the size of the page: past a
/// few they are held to the limit on pixels, and the page says so.
#[test]
fn groups_inside_each_other_are_held_to_the_pixel_limit() {
    let _alone = alone();
    let n = 40;
    let forms: Vec<String> = (0..n)
        .map(|i| {
            let (resources, content) = if i + 1 < n {
                let next = format!("/Resources << /XObject << /X {} 0 R >> >>", 6 + i);
                (next, "0 0 50 50 re f /X Do")
            } else {
                (String::new(), "1 0 0 rg 0 0 100 100 re f")
            };
            stream(
                &format!(
                    "/Type /XObject /Subtype /Form /BBox [0 0 100 100] {resources} \
/Group << /S /Transparency /K true >>"
                ),
                content,
            )
        })
        .collect();
    let data = one_page("/X Do", "/XObject << /X 5 0 R >>", &forms);
    let limits = DrawLimits {
        max_output_pixels: Some(4_000_000),
        ..DrawLimits::default()
    };
    let (peak, gaps) = peak_of(|| {
        let pdf = load(data, None, &limits).unwrap();
        let document = Document::new(&pdf, limits.clone());
        let scene = document.scene(0, Use::Screen).unwrap();
        let view = View::page(scene.size, 10.0);
        draw(&scene, &view, &limits, &|| false).unwrap().gaps
    });
    assert_eq!(gaps, [Gap::OutputSize]);
    let held = peak >> 20;
    assert!(held < 128, "{held} MB held");
}

/// A sampled function of one bit a sample takes four bytes for each here.
#[test]
fn a_sampled_function_is_held_to_the_buffer_limit() {
    let _alone = alone();
    let samples = "FF".repeat(4 << 20);
    let extra = [stream(
        "/FunctionType 0 /Domain [0 1] /Range [0 1] /Size [33554432] /BitsPerSample 1 \
/Filter /ASCIIHexDecode",
        &samples,
    )];
    let data = one_page(
        "/S cs 1 scn 0 0 9 9 re f",
        "/ColorSpace << /S [/Separation /a /DeviceGray 5 0 R] >>",
        &extra,
    );
    let limits = DrawLimits {
        max_buffer_bytes: Some(16 << 20),
        ..DrawLimits::default()
    };
    let held = drawing_holds(data, &limits);
    assert!(held < 48, "{held} MB held");
}

/// The table of a file is a stream like the others: it decodes to no more than
/// a buffer may hold.
#[test]
fn a_cross_reference_stream_is_held_to_the_buffer_limit() {
    let _alone = alone();
    let deflated = |data: &mut dyn std::io::Read| {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::copy(data, &mut z).unwrap();
        z.finish().unwrap()
    };
    let table = deflated(&mut std::io::Read::take(std::io::repeat(0), 200 << 20));
    let table = deflated(&mut table.as_slice());
    let mut out = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>\nendobj\n"
        .to_vec();
    let start = out.len();
    write!(
        out,
        "4 0 obj\n<< /Type /XRef /Size 5 /W [1 2 1] /Root 1 0 R \
/Filter [/FlateDecode /FlateDecode] /Length {} >>\nstream\n",
        table.len()
    )
    .unwrap();
    out.extend_from_slice(&table);
    write!(out, "\nendstream\nendobj\nstartxref\n{start}\n%%EOF\n").unwrap();
    let limits = DrawLimits {
        max_buffer_bytes: Some(8 << 20),
        ..DrawLimits::default()
    };
    let held = drawing_holds(out, &limits);
    assert!(held < 64, "{held} MB held");
}

#[test]
fn a_large_picture_is_drawn_without_being_held_whole() {
    let _alone = alone();
    let data = page();
    let file = data.len();
    let limits = DrawLimits::default();
    let (peak, drawn) = peak_of(|| {
        let pdf = load(data, None, &limits).unwrap();
        let document = Document::new(&pdf, limits.clone());
        let scene = document.scene(0, Use::Screen).unwrap();
        let view = View::page(scene.size, 1_000.0 / 900.0);
        draw(&scene, &view, &limits, &|| false).unwrap()
    });
    assert_eq!(drawn.gaps, []);
    assert_eq!(drawn.width, 1_000);
    // The picture's checks are there.
    let pixel = |x: usize| drawn.pixels[(505 * 1_000 + x) * 4];
    let row: Vec<u8> = (0..100).map(pixel).collect();
    assert!(
        row.iter().any(|&g| g < 20) && row.iter().any(|&g| g > 235),
        "{row:?}"
    );
    let drawn_pixels = usize::from(drawn.width) * usize::from(drawn.height);
    let bound = file + 8 * drawn_pixels + (64 << 20);
    assert!(peak < bound, "{peak} bytes held, over {bound}");
}
