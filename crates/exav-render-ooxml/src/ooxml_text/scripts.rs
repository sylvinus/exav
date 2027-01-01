// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
/// The CJK coverage bucket a BCP 47 language tag selects for Han text: `ja` Japanese,
/// `ko` Korean, `zh` with `Hant` or region TW/HK/MO Traditional, other `zh` Simplified.
pub fn han_script_for_language(tag: &str) -> Option<&'static str> {
    let mut parts = tag.split(['-', '_']).filter(|part| !part.is_empty());
    let language = parts.next()?;
    if language.eq_ignore_ascii_case("ja") {
        return Some("cjk-jp");
    }
    if language.eq_ignore_ascii_case("ko") {
        return Some("cjk-kr");
    }
    if !language.eq_ignore_ascii_case("zh") {
        return None;
    }
    let mut traditional = false;
    for part in parts {
        if part.eq_ignore_ascii_case("hans") {
            return Some("cjk-sc");
        }
        if ["hant", "tw", "hk", "mo"]
            .iter()
            .any(|tag| part.eq_ignore_ascii_case(tag))
        {
            traditional = true;
        }
    }
    Some(if traditional { "cjk-tc" } else { "cjk-sc" })
}

/// Whether `ch` belongs to a script whose glyphs depend on the characters around
/// its cluster: cursive joining, or Indic-style syllables and reordering. Text in
/// these scripts cannot be shaped cluster by cluster, nor echoed per character.
pub fn is_joining_or_indic(ch: char) -> bool {
    matches!(ch as u32,
        // Arabic to Arabic Extended, including Syriac, NKo and Mandaic.
        0x0600..=0x08ff
        // Devanagari to Sinhala.
        | 0x0900..=0x0dff
        // Tibetan, Myanmar.
        | 0x0f00..=0x109f
        // Tagalog to Khmer, Mongolian, Limbu to Tai Tham.
        | 0x1700..=0x18af | 0x1900..=0x1aaf
        // Balinese to Lepcha.
        | 0x1b00..=0x1c4f
        // Syloti Nagri to Saurashtra, Kayah Li to Javanese, Cham, Meetei Mayek.
        | 0xa800..=0xa8df | 0xa900..=0xa9df | 0xaa00..=0xaa7f | 0xaae0..=0xaaff | 0xabc0..=0xabff
        // Arabic presentation forms.
        | 0xfb50..=0xfdff | 0xfe70..=0xfefc
        // Manichaean, Psalter Pahlavi, Hanifi Rohingya, Arabic Extended-C to Elymaic.
        | 0x10ac0..=0x10aff | 0x10b80..=0x10baf | 0x10d00..=0x10d3f | 0x10ec0..=0x10fff
        // Brahmi and the historic Indic scripts.
        | 0x11000..=0x11fff
        // Adlam.
        | 0x1e900..=0x1e95f)
}

/// Script coverage buckets for paragraph text, preserving context across runs.
pub fn paragraph_scripts_with_han_fallback<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    include_han_fallback: bool,
) -> Vec<String> {
    paragraph_scripts_with_languages(
        texts.into_iter().map(|text| (text, None)),
        include_han_fallback,
    )
}

/// Script coverage buckets for a paragraph's runs, each with the language that decides its
/// Han characters. Kana and Hangul anywhere in the paragraph keep deciding as before; a run
/// whose language maps through [`han_script_for_language`] takes that bucket instead, and
/// `include_han_fallback` adds Simplified only for Han in runs without such a language.
pub fn paragraph_scripts_with_languages<'a>(
    texts: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
    include_han_fallback: bool,
) -> Vec<String> {
    scripts_of(&mut texts.into_iter(), include_han_fallback)
}

fn scripts_of<'a>(
    texts: &mut dyn Iterator<Item = (&'a str, Option<&'a str>)>,
    include_han_fallback: bool,
) -> Vec<String> {
    let mut han_unknown = false;
    let mut han_buckets = [false; 4];
    let mut kana = false;
    let mut hangul = false;
    let mut arabic = false;
    let mut hebrew = false;
    let mut intl = Vec::new();
    for (text, language) in texts {
        let mut han = false;
        for character in text.chars() {
            let point = character as u32;
            match point {
                0x0590..=0x05ff | 0xfb1d..=0xfb4f => hebrew = true,
                0x0600..=0x06ff
                | 0x0750..=0x077f
                | 0x0870..=0x08ff
                | 0xfb50..=0xfdff
                | 0xfe70..=0xfeff => arabic = true,
                0x1100..=0x11ff
                | 0x3130..=0x318f
                | 0xa960..=0xa97f
                | 0xac00..=0xd7ff
                | 0xffa0..=0xffdc => hangul = true,
                0x3040..=0x30ff | 0x31f0..=0x31ff | 0xff66..=0xff9f => kana = true,
                0x3000..=0x303f
                | 0x3400..=0x4dbf
                | 0x4e00..=0x9fff
                | 0xf900..=0xfaff
                | 0xfe30..=0xfe4f
                | 0xff00..=0xff65
                | 0x20000..=0x3ffff => han = true,
                _ => {}
            }
            let script = match point {
                0x0e00..=0x0e7f => Some("thai"),
                0x0e80..=0x0eff => Some("lao"),
                0x1780..=0x17ff | 0x19e0..=0x19ff => Some("khmer"),
                0x1000..=0x109f | 0xa9e0..=0xa9ff | 0xaa60..=0xaa7f | 0x116d0..=0x116ff => {
                    Some("myanmar")
                }
                0x0900..=0x097f | 0xa8e0..=0xa8ff | 0x11b00..=0x11b5f => Some("devanagari"),
                0x0980..=0x09ff => Some("bengali"),
                0x0a00..=0x0a7f => Some("gurmukhi"),
                0x0a80..=0x0aff => Some("gujarati"),
                0x0b00..=0x0b7f => Some("oriya"),
                0x0b80..=0x0bff | 0x11fc0..=0x11fff => Some("tamil"),
                0x0c00..=0x0c7f => Some("telugu"),
                0x0c80..=0x0cff => Some("kannada"),
                0x0d00..=0x0d7f => Some("malayalam"),
                0x0d80..=0x0dff | 0x111e0..=0x111ff => Some("sinhala"),
                0x0530..=0x058f | 0xfb13..=0xfb17 => Some("armenian"),
                0x10a0..=0x10ff | 0x1c90..=0x1cbf | 0x2d00..=0x2d2f => Some("georgian"),
                0x1200..=0x137f
                | 0x1380..=0x139f
                | 0x2d80..=0x2ddf
                | 0xab00..=0xab2f
                | 0x1e7e0..=0x1e7ff => Some("ethiopic"),
                0x0f00..=0x0fff => Some("tibetan"),
                0x1800..=0x18af | 0x11660..=0x1167f => Some("mongolian"),
                0x0700..=0x074f | 0x0860..=0x086f => Some("syriac"),
                0x0780..=0x07bf => Some("thaana"),
                0x13a0..=0x13ff | 0xab70..=0xabbf => Some("cherokee"),
                0x2d30..=0x2d7f => Some("tifinagh"),
                _ => None,
            };
            let Some(script) = script else {
                continue;
            };
            if !intl.contains(&script) {
                intl.push(script);
            }
        }
        if han {
            match language.and_then(han_script_for_language) {
                Some("cjk-jp") => han_buckets[0] = true,
                Some("cjk-kr") => han_buckets[1] = true,
                Some("cjk-tc") => han_buckets[2] = true,
                Some(_) => han_buckets[3] = true,
                None => han_unknown = true,
            }
        }
    }
    let mut scripts = Vec::new();
    if kana || han_buckets[0] {
        scripts.push("cjk-jp".to_owned());
    }
    if hangul || han_buckets[1] {
        scripts.push("cjk-kr".to_owned());
    }
    if han_buckets[2] {
        scripts.push("cjk-tc".to_owned());
    }
    if han_buckets[3] || (han_unknown && (include_han_fallback || (!kana && !hangul))) {
        scripts.push("cjk-sc".to_owned());
    }
    if arabic {
        scripts.push("arabic".to_owned());
    }
    if hebrew {
        scripts.push("hebrew".to_owned());
    }
    scripts.extend(intl.into_iter().map(str::to_owned));
    scripts
}

