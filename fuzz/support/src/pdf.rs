//! A PDF written from a fuzz input, for the `pdf_ops` target.
//!
//! Byte mutations of a PDF rarely get past a compressed stream and never write
//! the same operator a hundred thousand times. Here the input is a list of
//! three-byte records, `kind count argument`: each writes a piece of page
//! content, repeated, or an object it uses, so that growth and nesting are one
//! mutation away. The first byte is left to the target.
//!
//! The document has one page. Content goes into one of [`STREAMS`] streams,
//! chosen by a record: stream 0 is the page's, the others are used as forms,
//! as the cells of tiling patterns and, the last, as a Type 3 glyph. All share
//! one resource dictionary.

/// Content streams a record can write into.
pub const STREAMS: usize = 8;
/// Most bytes of one content stream, and of all of them. A form of a chain is
/// a stream and a few bytes more: together under the targets' 4 MiB buffer.
const STREAM_BYTES: usize = (4 << 20) - 64;
const TOTAL_BYTES: usize = 8 << 20;
/// Most forms of a chain, each drawing the next, and of functions.
const CHAIN: usize = 64;
const FUNCTIONS: usize = 256;

/// Kinds of record: the first byte of one, modulo this.
pub const KINDS: u8 = 18;

/// A count from one byte: 1 to about 1.8 million, a step of a quarter.
pub fn count(c: u8) -> usize {
    ((4 + usize::from(c & 3)) << (usize::from(c >> 2) % 21)) >> 2
}

#[derive(Default)]
struct Content {
    streams: [Vec<u8>; STREAMS],
    at: usize,
    written: usize,
    /// The samples of each sampled function asked for.
    functions: Vec<usize>,
    /// The stream a chain of forms repeats, and how many forms.
    chain: Option<(usize, usize)>,
}

impl Content {
    fn put(&mut self, bytes: &[u8]) -> bool {
        let stream = &mut self.streams[self.at];
        if stream.len() + bytes.len() > STREAM_BYTES || self.written + bytes.len() > TOTAL_BYTES {
            return false;
        }
        stream.extend_from_slice(bytes);
        self.written += bytes.len();
        true
    }

    /// `n` times what `piece` writes for its turn, as far as the room goes.
    fn repeat(&mut self, n: usize, mut piece: impl FnMut(usize) -> String) {
        for i in 0..n {
            if !self.put(piece(i).as_bytes()) {
                return;
            }
        }
    }

    fn record(&mut self, kind: u8, c: u8, a: u8) {
        let n = count(c);
        let pick = usize::from(a);
        match kind % KINDS {
            // Path segments, left open.
            0 => {
                self.put(b"1 1 m\n");
                self.repeat(n, |i| {
                    let (x, y) = (i % 197, i % 89);
                    match pick % 3 {
                        0 => format!("{x} {y} l\n"),
                        1 => format!("{x} {y} {y} {x} 9 9 c\n"),
                        _ => format!("{x} {y} 3 3 re\n"),
                    }
                });
            }
            // Painting and clipping operators.
            1 => {
                const OPS: [&str; 10] = ["f", "f*", "S", "B", "B*", "b", "n", "W n", "W* n", "h"];
                let op = OPS[pick % OPS.len()];
                self.repeat(n, |_| format!("{op}\n"));
            }
            // Clips that are no rectangle, each its own.
            2 => self.repeat(n, |i| format!("1 1 m 190 {} l 90 180 l h W n\n", i % 101)),
            // Strings of glyphs in one text object, in any rendering mode.
            3 => {
                self.begin_text(pick);
                self.repeat(n, |_| "(abcdefghijklmnopqrstuvwx) Tj\n".into());
                self.put(b"ET\n");
            }
            // One array of strings.
            4 => {
                self.begin_text(pick);
                self.put(b"[");
                self.repeat(n, |_| "(aaaaaaaa)".into());
                self.put(b"] TJ ET\n");
            }
            // One long string.
            5 => {
                self.begin_text(pick);
                self.put(b"(");
                self.repeat(n.div_ceil(8), |_| "aaaaaaaa".into());
                self.put(b") Tj ET\n");
            }
            // Saved states, or restored ones.
            6 => {
                let op = if a & 1 == 0 { "q\n" } else { "Q\n" };
                self.repeat(n, |_| op.into());
            }
            7 => self.repeat(n, |_| {
                if a & 1 == 0 {
                    "1 0 0 1 0.5 0.5 cm\n".into()
                } else {
                    "1.01 0 0 1.01 0 0 cm\n".into()
                }
            }),
            // Alpha, a blend mode, a soft mask.
            8 => self.repeat(n, |_| format!("/G{} gs\n", pick % 3)),
            // Forms.
            9 => self.repeat(n, |_| format!("/X{} Do\n", 1 + pick % (STREAMS - 1))),
            10 => self.at = pick % STREAMS,
            // Fills with a tiling pattern.
            11 => self.repeat(n, |_| {
                format!(
                    "/Pattern cs /P{} scn 0 0 200 200 re f\n",
                    1 + pick % (STREAMS - 1)
                )
            }),
            12 => self.repeat(n, |_| "/H0 sh\n".into()),
            // Colour spaces whose tint is a sampled function, each another.
            13 => {
                let samples = count(a).clamp(2, 1 << 20);
                for _ in 0..n.min(FUNCTIONS - self.functions.len()) {
                    let i = self.functions.len();
                    self.functions.push(samples);
                    if !self.put(format!("/S{i} cs 0.5 scn 1 1 9 9 re f\n").as_bytes()) {
                        return;
                    }
                }
            }
            // A dash array.
            14 => {
                self.put(b"[");
                self.repeat(n, |_| format!("{} ", 1 + pick % 3));
                self.put(b"] 0 d 0 0 m 200 200 l S\n");
            }
            // Inline pictures.
            15 => {
                let w = 1 + pick % 64;
                let data = "\u{1}".repeat(w * w);
                self.repeat(n, |_| {
                    format!("BI /W {w} /H {w} /CS /G /BPC 8 ID {data}\nEI\n")
                });
            }
            // Marked content, opened or closed.
            16 => self.repeat(n, |i| match a % 3 {
                0 => "/Span << /MCID 1 >> BDC\n".into(),
                1 => "EMC\n".into(),
                _ => format!("/OC /O{} BDC\n", i % 4),
            }),
            // Forms drawing each other in a chain.
            _ => {
                self.chain = Some((pick % STREAMS, n.min(CHAIN)));
                self.put(b"/C0 Do\n");
            }
        }
    }

    fn begin_text(&mut self, pick: usize) {
        let font = if pick & 8 == 0 { "F0" } else { "T3" };
        self.put(format!("BT /{font} 12 Tf {} Tr 20 20 Td\n", pick % 8).as_bytes());
    }
}

/// Writes a zlib stream of the bytes.
pub type Deflate<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;

fn stream_object(dict: &str, data: &[u8], deflate: Option<Deflate<'_>>) -> Vec<u8> {
    let packed = deflate.map(|f| f(data));
    let filter = if packed.is_some() {
        "/Filter /FlateDecode "
    } else {
        ""
    };
    let data = packed.as_deref().unwrap_or(data);
    let mut out = format!("<< {dict}{filter}/Length {} >>\nstream\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\nendstream");
    out
}

/// The document `records` describe. `group`: its forms are transparency
/// groups. `deflate` compresses the streams.
pub fn write(records: &[u8], group: bool, deflate: Option<Deflate<'_>>) -> Vec<u8> {
    let mut content = Content::default();
    for &[kind, c, a] in records.as_chunks::<3>().0.iter().take(64) {
        content.record(kind, c, a);
    }
    let Content {
        streams,
        functions,
        chain,
        ..
    } = content;

    // Objects 1 to 6: catalog, page tree, page, resources, two fonts.
    let mut objects: Vec<Vec<u8>> = vec![Vec::new(); 6];
    let add = |objects: &mut Vec<Vec<u8>>, body: Vec<u8>| {
        objects.push(body);
        objects.len()
    };
    let contents = add(&mut objects, stream_object("", &streams[0], deflate));

    let group = if group {
        "/Group << /S /Transparency >> "
    } else {
        ""
    };
    let form =
        format!("/Type /XObject /Subtype /Form /BBox [0 0 200 200] /Resources 4 0 R {group}");
    let mut xobjects = String::new();
    let mut patterns = String::new();
    let mut first_form = 0;
    for (k, data) in streams.iter().enumerate().skip(1) {
        let at = add(&mut objects, stream_object(&form, data, deflate));
        if k == 1 {
            first_form = at;
        }
        xobjects += &format!("/X{k} {at} 0 R ");
        let cell = "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 20 20] /XStep 20 \
                    /YStep 20 /Resources 4 0 R ";
        let at = add(&mut objects, stream_object(cell, data, deflate));
        patterns += &format!("/P{k} {at} 0 R ");
    }
    if let Some((of, len)) = chain {
        for i in 0..len {
            let mut data = streams[of].clone();
            if i + 1 < len {
                data.extend_from_slice(format!("\n/C{} Do\n", i + 1).as_bytes());
            }
            let at = add(&mut objects, stream_object(&form, &data, deflate));
            xobjects += &format!("/C{i} {at} 0 R ");
        }
    }

    let glyph = add(
        &mut objects,
        stream_object("", &streams[STREAMS - 1], deflate),
    );
    let mut spaces = String::new();
    for (i, samples) in functions.iter().enumerate() {
        let dict = format!(
            "/FunctionType 0 /Domain [0 1] /Range [0 1 0 1 0 1] /Size [{samples}] \
             /BitsPerSample 8 "
        );
        let data = vec![0u8; samples * 3];
        let at = add(&mut objects, stream_object(&dict, &data, deflate));
        spaces += &format!("/S{i} [/Separation /N{i} /DeviceRGB {at} 0 R] ");
    }

    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>".to_vec();
    objects[1] = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec();
    objects[2] = format!(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources 4 0 R \
         /Contents {contents} 0 R >>"
    )
    .into_bytes();
    objects[3] = format!(
        "<< /Font << /F0 5 0 R /T3 6 0 R >> /XObject << {xobjects}>> \
         /Pattern << {patterns}>> /ColorSpace << {spaces}>> \
         /ExtGState << /G0 << /ca 0.5 /CA 0.5 >> /G1 << /BM /Multiply >> \
         /G2 << /SMask << /S /Luminosity /G {first_form} 0 R >> >> >> \
         /Shading << /H0 << /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 200 200] \
         /Function << /FunctionType 2 /Domain [0 1] /N 1 >> >> >> >>"
    )
    .into_bytes();
    objects[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec();
    objects[5] = format!(
        "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 750 750] \
         /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a {glyph} 0 R >> \
         /Encoding << /Differences [97 /a] >> /FirstChar 97 /LastChar 97 /Widths [750] \
         /Resources 4 0 R >>"
    )
    .into_bytes();

    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    let size = objects.len() + 1;
    out.extend_from_slice(format!("xref\n0 {size}\n0000000000 65535 f \n").as_bytes());
    for at in offsets {
        out.extend_from_slice(format!("{at:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(records: &[u8]) -> String {
        String::from_utf8_lossy(&write(records, false, None)).into_owned()
    }

    #[test]
    fn a_count_byte_reaches_from_one_to_over_a_million() {
        assert_eq!(count(0), 1);
        assert_eq!(count(4), 2);
        assert_eq!(count(9), 5);
        assert!((0..=255).map(count).max().unwrap() > 1_000_000);
    }

    #[test]
    fn a_record_repeats_its_piece_in_the_stream_chosen() {
        let pdf = text(&[2, 8, 0, 10, 0, 1, 1, 8, 2]);
        assert_eq!(pdf.matches("h W n").count(), 4);
        // Stream 1 is the form and the pattern cell.
        assert_eq!(pdf.lines().filter(|l| *l == "S").count(), 8);
    }

    #[test]
    fn a_chain_is_forms_that_draw_the_next() {
        let pdf = text(&[17, 8, 1]);
        assert!(pdf.contains("/C0 Do") && pdf.contains("/C3 Do"));
        assert!(!pdf.contains("/C4 Do"));
    }

    // A form over the targets' buffer limit is refused, and its chain with it.
    #[test]
    fn a_form_of_a_full_stream_fits_the_targets_buffer() {
        // Stream 1 filled, then a chain of it.
        let pdf = write(&[10, 0, 1, 16, 83, 1, 17, 8, 1], false, None);
        let text = String::from_utf8(pdf).unwrap();
        let longest = text
            .split("/Length ")
            .skip(1)
            .map(|s| s.split(' ').next().unwrap().parse::<usize>().unwrap())
            .max()
            .unwrap();
        assert!(longest > 4_000_000 && longest <= 4 << 20, "{longest}");
    }

    #[test]
    fn the_room_for_content_is_bounded() {
        // The largest count there is.
        let many = [0u8, 83, 0].repeat(64);
        assert_eq!(count(83), (0..=255).map(count).max().unwrap());
        assert!(write(&many, false, None).len() < 2 * TOTAL_BYTES);
    }
}
