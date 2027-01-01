use sha2::{Digest, Sha256};

use super::{Error, decode};

/// A small font written for these tests, with `glyf`, `loca` and `hmtx`
/// transformed, composite glyphs and an empty one.
const TRANSFORMS: &[u8] = include_bytes!("../../tests/fixtures/woff2/transforms.woff2");
const TINOS: &[u8] = include_bytes!("../../../exav-viewer/assets/fonts/Tinos-Regular.woff2");

/// The tables of an sfnt by tag, `head` without its `checkSumAdjustment`.
fn hashes(sfnt: &[u8]) -> Vec<(String, String)> {
    let be32 = |at: usize| u32::from_be_bytes(sfnt[at..at + 4].try_into().unwrap()) as usize;
    let count = usize::from(u16::from_be_bytes([sfnt[4], sfnt[5]]));
    (0..count)
        .map(|i| {
            let at = 12 + 16 * i;
            let tag = String::from_utf8_lossy(&sfnt[at..at + 4]).into_owned();
            let mut table = sfnt[be32(at + 8)..][..be32(at + 12)].to_vec();
            if tag == "head" {
                table[8..12].fill(0);
            }
            let hash = Sha256::digest(&table);
            (tag, hash.iter().map(|b| format!("{b:02x}")).collect())
        })
        .collect()
}

fn check(data: &[u8], want: &[(&str, &str)]) {
    let got = hashes(&decode(data, 1 << 24).unwrap());
    let want: Vec<_> = want
        .iter()
        .map(|&(t, h)| (t.to_string(), h.to_string()))
        .collect();
    assert_eq!(got, want);
}

/// The hashes are of what fontTools 4.57 gives for the same file.
#[rustfmt::skip]
#[test]
fn tables_are_those_fonttools_gives() {
    check(
        TRANSFORMS,
        &[
            ("OS/2", "356489dfa4fa7f6fbd92e96043b5e96f866fcc506b08782846ba2586ca68e124"),
            ("cmap", "0492a795e3216a6727c52d7436a5ded89d22218c3d1b81f861f8dbb1cc2a51e3"),
            ("glyf", "0215acfd2aa6657be200b5e3efe08f1233b55b6cdbe68353394efda1234bd665"),
            ("head", "29e2b2bdecf2bb36401698501ec0dd9dc31dcc2ded452768db5106ea80b8126c"),
            ("hhea", "cfcacc393ce2be3c2b671ee12f1fde0f869aced0d7d7a6c5b596bb1ee5a88f68"),
            ("hmtx", "75fc961d0b9acddb1f860099f5143633fbed70b38489529d218af986c709f6e0"),
            ("loca", "66538ac6f57360a8d89152a8ae12f27f2a42a2f5a5f5b2e507ae14cc14c46dcf"),
            ("maxp", "3d33676e83e91eabf96fcd9d30819cb713a1817990b50d5b62b80ed57108bc4d"),
            ("name", "de3d3a65ea5f628b66f8f2deb8f6b52c1a990e12df00f4fb03a5ffd332cb3327"),
            ("post", "031a983443a229f9b679c9a580f6e37e6f45138c9a57d00af4ae9805a3ac88df"),
        ],
    );
    check(
        TINOS,
        &[
            ("Debg", "85335b97cafa07a3414071a2437898c1b98f268642e59b3f2f21edac5db749bd"),
            ("GDEF", "523cbf05ee8e56fe2ef71669bee4cbff7a9c0abc63b19c6afb28112e45330aba"),
            ("GPOS", "9f584dba13b5249d355f62ed1747d24849c0cbc4c738a91e61bcdbd71650949f"),
            ("GSUB", "4ee270b4d1ec39d831b63b7adc0d9c5b8726b4dba52fe9c6deb4e82d21e1befb"),
            ("OS/2", "dde075544fa13d49fe85720023dd9422678fcd92d1ba3b605be0110dc961df66"),
            ("cmap", "afbe6b3973927961a52ac199b9bab614f3f598e4f7dbb82e4efb287935a255f1"),
            ("cvt ", "09e057dbdf08c262e985481ce8af090cceed20b50938d382bad596177d517b58"),
            ("fpgm", "910b6d373690b3b1a4ace03e16e2a14a9d5c73a91fa00a46ed13cd4207d9820f"),
            ("gasp", "4ca731f86ad506ac0e320283dc9461926346de3c4d91d539ea7f6620d3826940"),
            ("glyf", "c0d50535a3f8ffaa9b75487f3a4a1f6d07ec55f22b7ac73db713696c2005106c"),
            ("head", "ae4562a5dfe59359092039039e09491516e02730a6fc62462a382c5dcfd10b79"),
            ("hhea", "f8ed0635c6513ff1e81017fa81685f8c56fec12b7b209cabbcd2ffb243d23820"),
            ("hmtx", "f8e85feca6cfdf4ab147a055b82e42e8d87e9e9865b2bcda3e35e76b07f4f369"),
            ("loca", "581775aa6795b87a69ca343e4996ea4d960cf46624c9e1911258bb744d4ce3d9"),
            ("maxp", "2d2756070f795e86a7998c99a82180e504ac756b4b309ae1b65debad58d81835"),
            ("name", "2b70793a19e878480c43b465c3a498d95c244e2641f96a8a831e996ec3c2752e"),
            ("post", "a3fb0d45dce9c74ad1801ca50f069ac7b6c612ae2af62970c0bb7e82fa2864b5"),
            ("prep", "d68123980146f029272ce577bc1d9bd9615f0b02ff1e09a6751e79ca407cfaa1"),
        ],
    );
}

#[test]
fn a_cut_file_is_refused() {
    // The last bytes pad the file to four.
    for len in 0..TRANSFORMS.len() - 3 {
        assert!(decode(&TRANSFORMS[..len], 1 << 24).is_err(), "cut at {len}");
    }
}

#[test]
fn a_size_that_lies_or_a_low_limit_is_refused() {
    // `totalSfntSize` of 100, with the brotli stream unchanged.
    let mut small = TINOS.to_vec();
    small[16..20].copy_from_slice(&100u32.to_be_bytes());
    assert_eq!(decode(&small, 1 << 30), Err(Error::TooLarge));
    assert_eq!(decode(TINOS, 100_000), Err(Error::TooLarge));
}

#[test]
fn a_table_listed_twice_is_refused() {
    let mut file = b"wOF2\0\x01\0\0".to_vec();
    file.extend([0; 4]);
    file.extend([0, 2, 0, 0]);
    file.extend(64u32.to_be_bytes());
    file.extend(1u32.to_be_bytes());
    file.extend([0; 24]);
    // Two entries of tag 0 (`cmap`), empty, and the empty brotli stream.
    file.extend([0, 0, 0, 0, 0x06]);
    assert_eq!(
        decode(&file, 1 << 20),
        Err(Error::Damaged("a table is listed twice"))
    );
}
