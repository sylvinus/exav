// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Metrics of the faces Word ships but this package does not bundle, keyed by
//! the requested family. Read off `head` and `hhea` of Word's own copies and
//! cross-checked against the font programs it embeds in its exports. A family
//! with no entry keeps its substitute's own metrics.
//!
//! A family is listed with vertical metrics only when its span is the same
//! under either reading of Word's line rule. Gigi is the measured
//! counter-example — its span is 1.382 em against the last-resort face's
//! 1.150, and correcting it alone lands one corpus document on an extra page.
//!
//! [`crate::family_metrics`] width tables take precedence over `advance_scale`.
//! Their outline and fallback scale is computed against the supplied face over
//! a-z weighted by English letter frequency plus one space per 5.1 letters.
//! Without a table, `advance_scale` stays `1.0` unless that ratio was measured
//! against the substitute the host supplies.
//! East Asian tables keep outlines and untabulated advances at scale `1.0`.
//!
//! A family Word has no face for carries its substitute's metrics, taken from
//! the document's `w:altName` or identified against Word's reference render.

use crate::ooxml_text::font_store::RequestedLineMetrics;

/// Canonical spelling of an already lowercased and trimmed Word family.
pub(crate) fn requested_family_name(family: &str) -> &str {
    match family {
        "ｍｓ 明朝" => "ms mincho",
        "ｍｓ ｐ明朝" => "ms pmincho",
        "ｍｓ ゴシック" => "ms gothic",
        "ｍｓ ｐゴシック" => "ms pgothic",
        _ => family,
    }
}

const fn ea(units_per_em: u16, hhea_ascender: i16, hhea_descender: i16) -> RequestedLineMetrics {
    RequestedLineMetrics {
        units_per_em,
        hhea_ascender,
        hhea_descender,
        hhea_line_gap: 0,
        east_asian: true,
        advance_scale: 1.0,
    }
}

const fn latin(
    units_per_em: u16,
    hhea_ascender: i16,
    hhea_descender: i16,
    hhea_line_gap: i16,
) -> RequestedLineMetrics {
    RequestedLineMetrics {
        units_per_em,
        hhea_ascender,
        hhea_descender,
        hhea_line_gap,
        east_asian: false,
        advance_scale: 1.0,
    }
}

/// [`latin`] for a family whose advance ratio against its substitute has been
/// measured off the font program Word embeds in its own export.
const fn latin_scaled(
    units_per_em: u16,
    hhea_ascender: i16,
    hhea_descender: i16,
    hhea_line_gap: i16,
    advance_scale: f32,
) -> RequestedLineMetrics {
    RequestedLineMetrics {
        units_per_em,
        hhea_ascender,
        hhea_descender,
        hhea_line_gap,
        east_asian: false,
        advance_scale,
    }
}

/// The classic 256-unit Japanese and Simplified Chinese bitmap-era faces, all
/// exactly one em from ascender to descender.
const JIS_256: RequestedLineMetrics = ea(256, 220, -36);
/// Batang/Gulim and their fixed-pitch variants — also exactly one em.
const KOREAN_1024: RequestedLineMetrics = ea(1024, 879, -145);
/// MingLiU and its variants — one em at 1024 units.
const MINGLIU_1024: RequestedLineMetrics = ea(1024, 820, -204);
/// Word measures Yu Gothic and Yu Mincho with the same hhea pair across weights.
const YU_2048: RequestedLineMetrics = ea(2048, 1802, -455);
/// Malgun Gothic.
const MALGUN_2048: RequestedLineMetrics = ea(2048, 2229, -495);
/// NanumGothic, the Office cloud font Word downloads for `나눔고딕`.
const NANUM_GOTHIC_1000: RequestedLineMetrics = ea(1000, 844, -156);
/// NanumMyeongjo, the Office cloud font Word downloads for `나눔명조`.
const NANUM_MYEONGJO_1024: RequestedLineMetrics = ea(1024, 819, -205);
/// Arial Unicode MS, Word's fallback for a Hangul family it has no face for.
const ARIAL_UNICODE_2048: RequestedLineMetrics = ea(2048, 2189, -555);

/// Requested family (lowercased) -> the vertical metrics Word measures it with.
const EAST_ASIAN_FACES: &[(&[&str], RequestedLineMetrics)] = &[
    // Japanese — MS Mincho / MS Gothic and their proportional variants.
    (
        &[
            "ms mincho",
            "ms pmincho",
            "ms gothic",
            "ms pgothic",
            "ms ui gothic",
        ],
        JIS_256,
    ),
    (&["meiryo", "メイリオ"], ea(2048, 2171, -901)),
    (&["meiryo ui"], ea(2048, 2171, -430)),
    (
        &[
            "yu gothic",
            "yu gothic medium",
            "yu gothic light",
            "游ゴシック",
            "游ゴシック light",
            "yu mincho",
            "游明朝",
            "yu mincho light",
            "yu mincho demibold",
            "游明朝 light",
            "游明朝 demibold",
        ],
        YU_2048,
    ),
    (
        &["yu gothic ui", "yu gothic ui semilight"],
        ea(2048, 2210, -514),
    ),
    // BIZ UD, Ryumin and HG Pop: Office ships no Mac face, and Word lays every one of
    // them out with Yu Gothic (measured off its own exports).
    (
        &[
            "biz udゴシック",
            "biz udpゴシック",
            "biz udgothic",
            "biz udpgothic",
            "biz ud明朝 medium",
            "biz udp明朝 medium",
            "biz udmincho medium",
            "biz udpmincho medium",
            "ryuminpr5-regular",
            "hg創英角ﾎﾟｯﾌﾟ体",
            "hgp創英角ﾎﾟｯﾌﾟ体",
            "hgs創英角ﾎﾟｯﾌﾟ体",
        ],
        YU_2048,
    ),
    (
        &["ud デジタル 教科書体 np-b", "ud digi kyokasho np-b"],
        ea(2048, 1802, -567),
    ),
    // The other HG faces share the 256-unit design of MS Gothic/Mincho.
    (
        &[
            "hg丸ｺﾞｼｯｸm-pro",
            "hgmarugothicmpro",
            "hgpｺﾞｼｯｸm",
            "hgpgothicm",
            "hgp創英角ｺﾞｼｯｸub",
            "hgpsoeikakugothicub",
        ],
        JIS_256,
    ),
    // Simplified Chinese — the SimSun family shares the JIS 256-unit design.
    (
        &[
            "simsun",
            "nsimsun",
            "simhei",
            "kaiti",
            "fangsong",
            "宋体",
            "新宋体",
            "黑体",
            "楷体",
            "仿宋",
        ],
        JIS_256,
    ),
    (&["microsoft yahei", "微软雅黑"], ea(2048, 2167, -536)),
    (&["microsoft yahei ui"], ea(2048, 2080, -521)),
    (&["dengxian", "等线"], ea(2048, 1659, -475)),
    // Traditional Chinese.
    (&["microsoft jhenghei", "微軟正黑體"], ea(2048, 2203, -521)),
    (
        &[
            "mingliu",
            "pmingliu",
            "mingliu_hkscs",
            "mingliu-extb",
            "pmingliu-extb",
            "新細明體",
            "細明體",
            "dfkai-sb",
            "標楷體",
        ],
        MINGLIU_1024,
    ),
    // Korean.
    (&["malgun gothic", "맑은 고딕"], MALGUN_2048),
    (
        &[
            "batang",
            "batangche",
            "gungsuh",
            "gungsuhche",
            "gulim",
            "gulimche",
            "dotum",
            "dotumche",
            "바탕",
            "바탕체",
            "궁서",
            "궁서체",
            "굴림",
            "굴림체",
            "돋움",
            "돋움체",
        ],
        KOREAN_1024,
    ),
    (
        &["나눔고딕", "nanumgothic", "nanum gothic"],
        NANUM_GOTHIC_1000,
    ),
    (
        &["나눔명조", "nanummyeongjo", "nanum myeongjo"],
        NANUM_MYEONGJO_1024,
    ),
    // Jeju Gothic: Word ships none and falls back to Malgun Gothic.
    (&["제주고딕"], MALGUN_2048),
    // HCR Dotum: Word ships none; both corpus documents alias it to Batang.
    (&["한컴돋움"], KOREAN_1024),
    // Polaris/Hancom Batang compatibility face; Word falls back to Arial Unicode MS.
    (&["폴라리스새바탕-함초롬바탕호환"], ARIAL_UNICODE_2048),
];

/// Segoe UI's Light, Semilight, Semibold, Symbol and Emoji families share its vertical design.
const SEGOE_UI_2048: RequestedLineMetrics = latin(2048, 2210, -514, 0);

/// Requested Latin family (lowercased) -> the vertical metrics Word measures
/// it with. Every entry's span is unambiguous (see the module doc).
const LATIN_FACES: &[(&[&str], RequestedLineMetrics)] = &[
    (&["lato"], latin(2000, 1974, -426, 0)),
    (&["open sans"], latin(2048, 2189, -600, 0)),
    (&["source sans pro"], latin(1000, 984, -273, 0)),
    (&["playfair display"], latin(1000, 1082, -251, 0)),
    (
        &[
            "segoe ui",
            "segoe ui light",
            "segoe ui semilight",
            "segoe ui semibold",
            "segoe ui symbol",
            "segoe ui emoji",
        ],
        SEGOE_UI_2048,
    ),
    (
        &[
            "aptos",
            "aptos display",
            "aptos narrow",
            "aptos light",
            "aptos semibold",
        ],
        latin(2048, 1923, -577, 0),
    ),
    (&["tahoma"], latin(2048, 2049, -423, 0)),
    (&["verdana"], latin(2048, 2059, -430, 0)),
    (&["trebuchet ms"], latin(2048, 1923, -455, 0)),
    (&["symbol"], latin(2048, 2059, -450, 0)),
    (&["wingdings"], latin(2048, 1841, -432, 0)),
    (&["lucida sans unicode"], latin(2048, 2246, -901, 0)),
    (&["georgia"], latin(2048, 1878, -449, 0)),
    (&["comic sans ms"], latin(2048, 2257, -597, 0)),
    (&["century"], latin(2048, 2019, -442, 0)),
    (&["century gothic"], latin(2048, 1989, -451, 0)),
    (&["century schoolbook"], latin(2048, 2018, -443, 0)),
    (&["arial narrow"], latin(2048, 1888, -431, 0)),
    (&["arial black"], latin(2048, 2254, -634, 0)),
    (&["consolas"], latin(2048, 1521, -527, 350)),
    (&["franklin gothic book"], latin(2048, 1877, -445, 0)),
    (&["garamond"], latin(2048, 1765, -539, 0)),
    (&["gill sans mt"], latin(2048, 1903, -472, 0)),
    (&["palatino linotype"], latin(2048, 2150, -613, 0)),
    (&["tw cen mt"], latin(2048, 1753, -477, 0)),
    (&["tw cen mt condensed"], latin(2048, 1694, -494, 0)),
    (&["agency fb"], latin(2048, 1889, -410, 0)),
    (&["cambria"], latin(2048, 1946, -455, 0)),
    (&["cambria math"], latin(2048, 1595, -455, 353)),
    (&["calibri light"], latin(2048, 1536, -512, 452)),
    (&["roboto"], latin(2048, 1900, -500, 0)),
    (&["simplified arabic"], latin(2048, 2416, -979, 0)),
    (&["traditional arabic"], latin(2048, 2036, -1025, 0)),
    // Lucida Bright runs 1.113x the last-resort Liberation Sans it falls back
    // to: its advances over a-z, weighted by English letter frequency and one
    // space per 5.1 letters, against Liberation Sans's. Measured off the
    // subset Word embeds in its own export of `oxi-en-creative-01`. The ratio
    // is the regular face's; Demi measures 1.068 and Italic 1.093, and running
    // text is overwhelmingly regular. Lucida Sans keeps the same span but is a
    // different design, so it stays unscaled until it is measured too.
    (&["lucida bright"], latin_scaled(2048, 1900, -432, 0, 1.113)),
    (&["lucida sans"], latin(2048, 1900, -432, 0)),
    (&["lucida calligraphy"], latin(2048, 1900, -666, 0)),
    (&["wingdings 3"], latin(2048, 1900, -432, 0)),
    (&["vijaya"], latin(2048, 1487, -575, 0)),
];

/// Bold faces whose span differs from their family's regular face, read off
/// the bold font programs Word embeds.
const BOLD_FACES: &[(&[&str], RequestedLineMetrics)] = &[
    (&["simplified arabic"], latin(2048, 2416, -989, 0)),
    (&["traditional arabic"], latin(2048, 2095, -1044, 0)),
];

/// [`requested_line_metrics`] for a face of the given weight: a bold face
/// listed in [`BOLD_FACES`] measures with its own span.
pub fn requested_line_metrics_styled(family: &str, bold: bool) -> Option<RequestedLineMetrics> {
    let key = family.trim().to_lowercase();
    let key = requested_family_name(&key);
    bold.then(|| BOLD_FACES.iter().find(|(names, _)| names.contains(&key)))
        .flatten()
        .map(|&(_, metrics)| metrics)
        .or_else(|| requested_line_metrics(key))
}

/// Vertical metrics Word measures `family` with, or `None` for a family this
/// table does not cover. Matching is case-insensitive and trimmed, the same
/// normalization hosts apply to a `w:rFonts` name.
pub fn requested_line_metrics(family: &str) -> Option<RequestedLineMetrics> {
    let key = family.trim().to_lowercase();
    let key = requested_family_name(&key);
    EAST_ASIAN_FACES
        .iter()
        .chain(LATIN_FACES)
        .find(|(names, _)| names.contains(&key))
        .map(|&(_, metrics)| metrics)
}

