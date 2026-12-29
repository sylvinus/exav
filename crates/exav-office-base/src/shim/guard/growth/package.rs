//! Office files written from their parts.

const HEAD: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#;
const OFFICE: &str = "http://schemas.openxmlformats.org/officeDocument/2006";
const PACKAGE: &str = "http://schemas.openxmlformats.org/package/2006";

/// `text(0) + text(1) + ...`, `n` of them.
pub fn times(n: usize, text: impl Fn(usize) -> String) -> String {
    (0..n).map(text).collect()
}

fn crc32(parts: &[&[u8]]) -> u32 {
    let table: [u32; 256] = std::array::from_fn(|i| {
        (0..8).fold(i as u32, |c, _| {
            (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg())
        })
    });
    !parts.iter().copied().flatten().fold(!0, |crc: u32, byte| {
        (crc >> 8) ^ table[(crc as u8 ^ byte) as usize]
    })
}

/// A square PNG of one grey and about `bytes` pixels, its data not compressed.
pub fn png(bytes: usize) -> Vec<u8> {
    let size = bytes.isqrt().max(1) as u32;
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |kind: &[u8], data: &[u8]| {
        out.extend((data.len() as u32).to_be_bytes());
        out.extend(kind);
        out.extend(data);
        out.extend(crc32(&[kind, data]).to_be_bytes());
    };
    let mut header = [size.to_be_bytes(), size.to_be_bytes()].concat();
    header.extend([8, 0, 0, 0, 0]);
    chunk(b"IHDR", &header);
    let rows = vec![0; (size as usize + 1) * size as usize];
    let mut data = vec![0x78, 0x01];
    let blocks = rows.chunks(0xFFFF);
    let last = blocks.len() - 1;
    for (i, block) in blocks.enumerate() {
        data.push(u8::from(i == last));
        data.extend((block.len() as u16).to_le_bytes());
        data.extend((!(block.len() as u16)).to_le_bytes());
        data.extend(block);
    }
    // Adler-32 of zeros.
    let sum = (rows.len() % 65521) as u32;
    data.extend(((sum << 16) | 1).to_be_bytes());
    chunk(b"IDAT", &data);
    chunk(b"IEND", b"");
    out
}

#[derive(Default)]
pub struct Package {
    parts: Vec<(String, Vec<u8>)>,
    types: String,
    /// The part they are of, and the `Relationship` elements.
    relations: Vec<(String, String)>,
}

impl Package {
    /// A part of the content type `application/vnd.openxmlformats-officedocument.KIND+xml`.
    pub fn part(mut self, name: &str, kind: &str, xml: &str) -> Self {
        self.types += &format!(
            r#"<Override PartName="/{name}" ContentType="application/vnd.openxmlformats-officedocument.{kind}+xml"/>"#
        );
        self.parts
            .push((name.into(), format!("{HEAD}{xml}").into_bytes()));
        self
    }

    /// Another content for a part that is there.
    pub fn replace(mut self, name: &str, xml: &str) -> Self {
        for (part, data) in &mut self.parts {
            if part == name {
                *data = format!("{HEAD}{xml}").into_bytes();
            }
        }
        self
    }

    pub fn data(mut self, name: &str, data: Vec<u8>) -> Self {
        self.parts.push((name.into(), data));
        self
    }

    /// A relationship of the part `from` (empty: of the package).
    pub fn relation(mut self, from: &str, id: &str, kind: &str, target: &str) -> Self {
        let xml = format!(
            r#"<Relationship Id="{id}" Type="{OFFICE}/relationships/{kind}" Target="{target}"/>"#
        );
        match self.relations.iter_mut().find(|(part, _)| part == from) {
            Some((_, all)) => *all += &xml,
            None => self.relations.push((from.into(), xml)),
        }
        self
    }

    /// The file: a ZIP of Stored members.
    pub fn zip(mut self) -> Vec<u8> {
        for (from, relations) in std::mem::take(&mut self.relations) {
            let (folder, file) = from.rsplit_once('/').unwrap_or(("", &from));
            let slash = if folder.is_empty() { "" } else { "/" };
            self.parts.push((
                format!("{folder}{slash}_rels/{file}.rels"),
                format!(r#"{HEAD}<Relationships xmlns="{PACKAGE}/relationships">{relations}</Relationships>"#)
                    .into_bytes(),
            ));
        }
        let types = format!(
            r#"{HEAD}<Types xmlns="{PACKAGE}/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/>{}</Types>"#,
            self.types
        );
        self.parts
            .insert(0, ("[Content_Types].xml".into(), types.into_bytes()));

        let mut out = Vec::new();
        let mut directory = Vec::new();
        for (name, data) in &self.parts {
            let offset = out.len() as u32;
            let mut common = vec![20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0];
            common.extend(crc32(&[data]).to_le_bytes());
            common.extend((data.len() as u32).to_le_bytes());
            common.extend((data.len() as u32).to_le_bytes());
            common.extend((name.len() as u16).to_le_bytes());
            common.extend([0, 0]);
            out.extend(b"PK\x03\x04");
            out.extend(&common);
            out.extend(name.as_bytes());
            out.extend(data);
            directory.extend(b"PK\x01\x02\x14\x00");
            directory.extend(&common);
            directory.extend([0; 10]);
            directory.extend(offset.to_le_bytes());
            directory.extend(name.as_bytes());
        }
        let start = out.len() as u32;
        let count = self.parts.len() as u16;
        out.extend(&directory);
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend(count.to_le_bytes());
        out.extend(count.to_le_bytes());
        out.extend((directory.len() as u32).to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend([0, 0]);
        out
    }
}
