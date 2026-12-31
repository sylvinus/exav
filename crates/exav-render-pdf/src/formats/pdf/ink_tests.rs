//! Overprint, compositing in CMYK and rendering intents. The colour a
//! DeviceCMYK value shows as is the profile's, so what a page should look like
//! is another page that paints the inks the standard's formulas give.

use super::tests::{at, near, page, stream};
use super::{Document, Use, load};
use crate::draw::{DrawLimits, Gap, PageView, View, draw, in_tiles};

const GS: &str = "/ExtGState << /O << /OP true /op true /OPM 1 >> \
/Z << /OP true /op true /OPM 0 >> /S << /OP true /OPM 1 >> \
/F << /OP true /op false /OPM 1 >> \
/H << /ca 0.5 >> /Mul << /BM /Multiply >> /Hue << /BM /Hue >> /Lum << /BM /Luminosity >> \
/Dif << /BM /Difference >> >>";

/// A spot ink that looks like yellow, and the process inks by name.
const SPACES: &str = "/ColorSpace << \
/Spot [/Separation /Own /DeviceCMYK << /FunctionType 2 /Domain [0 1] /C0 [0 0 0 0] \
/C1 [0 0 1 0] /N 1 >>] \
/K [/Separation /Black /DeviceCMYK << /FunctionType 2 /Domain [0 1] /C0 [0 0 0 0] \
/C1 [0 0 0 1] /N 1 >>] \
/None [/Separation /None /DeviceGray << /FunctionType 2 /Domain [0 1] /N 1 >>] \
/All [/Separation /All /DeviceGray << /FunctionType 2 /Domain [0 1] /C0 [1] /C1 [0] /N 1 >>] \
>>";

fn resources() -> String {
    format!("{GS} {SPACES}")
}

/// `data` claiming to be PDF/X, so that its overprint is simulated.
fn print_file(data: Vec<u8>) -> Vec<u8> {
    let text = String::from_utf8(data).unwrap();
    let claim = "/Root 1 0 R /Info << /GTS_PDFXVersion (PDF/X-4) >> >>";
    text.replace("/Root 1 0 R >>", claim).into_bytes()
}

fn drawn(data: Vec<u8>) -> crate::draw::Drawn {
    super::tests::drawn(print_file(data))
}

fn drawn_with(
    data: Vec<u8>,
    limits: DrawLimits,
    layers: Option<std::collections::HashSet<crate::draw::LayerId>>,
) -> crate::draw::Drawn {
    super::tests::drawn_with(print_file(data), limits, layers)
}

#[test]
fn overprint_is_simulated_only_in_a_file_that_claims_pdf_x() {
    // Cyan over magenta with overprint mode 1 leaves both; knocked out, cyan.
    let content = "0 1 0 0 k 0 0 100 100 re f /O gs 1 0 0 0 k 0 0 100 100 re f";
    let data = page(content, &resources(), &[]);
    let at_middle = |data| at(&super::tests::drawn(data), 50, 50);
    let both = colour("1 1 0 0 k");
    let knocked_out = colour("1 0 0 0 k");
    alike(at_middle(print_file(data.clone())), both);
    alike(at_middle(data.clone()), knocked_out);
    // An output intent alone is no claim; XMP metadata is one.
    let text = String::from_utf8(data).unwrap();
    let catalog = "<< /Type /Catalog /Pages 2 0 R >>";
    let intent = "<< /Type /Catalog /Pages 2 0 R /OutputIntents [<< /S /GTS_PDFX >>] >>";
    let plain = text.replace(catalog, intent).into_bytes();
    alike(at_middle(plain), knocked_out);
    let xmp = stream(
        "/Type /Metadata /Subtype /XML",
        "<pdfxid:GTS_PDFXVersion>PDF/X-4</pdfxid:GTS_PDFXVersion>",
    );
    let marked = "<< /Type /Catalog /Pages 2 0 R /Metadata 5 0 R >>".to_string();
    let data = super::tests::assemble(&[
        marked,
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R \
             /Resources << {} >> >>",
            resources()
        ),
        stream("", content),
        xmp,
    ]);
    alike(at_middle(data), both);
}

fn drawn_page(content: &str) -> crate::draw::Drawn {
    drawn(page(content, &resources(), &[]))
}

/// The colour of a square painted by `paint` alone.
fn colour(paint: &str) -> [u8; 3] {
    at(&drawn_page(&format!("{paint} 0 0 100 100 re f")), 50, 50)
}

/// The colour where `over` is painted on `under`.
fn overlap(under: &str, over: &str) -> [u8; 3] {
    let content = format!("{under} 10 10 60 60 re f {over} 30 30 60 60 re f");
    at(&drawn_page(&content), 50, 50)
}

#[track_caller]
fn alike(got: [u8; 3], want: [u8; 3]) {
    assert!(
        got.iter().zip(want).all(|(&g, w)| g.abs_diff(w) <= 3),
        "{got:?}, not {want:?}"
    );
}

/// ISO 32000-2 11.7.4.3: with OPM 1, a component of DeviceCMYK that is 0
/// leaves the backdrop's; with OPM 0 every component is painted.
#[test]
fn overprint_mode_one_leaves_the_components_that_are_zero() {
    let magenta = "0 1 0 0 k";
    let out = overlap(magenta, "/O gs 1 0 0 0 k");
    alike(out, colour("1 1 0 0 k"));
    let out = overlap(magenta, "/Z gs 1 0 0 0 k");
    alike(out, colour("1 0 0 0 k"));
    let out = overlap(magenta, "1 0 0 0 k");
    alike(out, colour("1 0 0 0 k"));
    // White in mode 1 paints nothing.
    let out = overlap(magenta, "/O gs 0 0 0 0 k");
    alike(out, colour(magenta));
    // The same for a stroke, which /op does not govern.
    let content = "0 1 0 0 k 10 10 60 60 re f /S gs 1 0 0 0 K 20 w 0 40 m 100 40 l S";
    alike(at(&drawn_page(content), 40, 60), colour("1 1 0 0 k"));
    let content = "0 1 0 0 k 10 10 60 60 re f /F gs 1 0 0 0 k 30 30 60 60 re f";
    alike(at(&drawn_page(content), 50, 50), colour("1 0 0 0 k"));
}

/// Table 146: a Separation or DeviceN paints the colorants it names and no
/// other; DeviceGray and RGB paint every process ink.
#[test]
fn overprint_paints_the_inks_a_space_names() {
    let cyan = "1 0 0 0 k";
    let black = "/O gs /K cs 0.5 scn";
    alike(overlap(cyan, black), colour("1 0 0 0.5 k"));
    alike(overlap(cyan, "/Z gs /K cs 0.5 scn"), colour("1 0 0 0.5 k"));
    // Without overprint the other inks are knocked out.
    alike(overlap(cyan, "/K cs 0.5 scn"), colour("0 0 0 0.5 k"));
    alike(overlap(cyan, "/O gs 0.5 g"), colour("0.5 g"));
    // None paints nothing, All every ink.
    alike(overlap(cyan, "/O gs /None cs 1 scn"), colour(cyan));
    alike(overlap(cyan, "/O gs /All cs 1 scn"), colour("1 1 1 1 k"));
}

/// A spot ink is a plane of its own: it lies on the process inks, which it
/// leaves only when overprinting. Its colour darkens what is under it by what
/// it looks like alone.
#[test]
fn a_spot_ink_is_kept_apart() {
    let cyan = "1 0 0 0 k";
    let spot = "/Spot cs 1 scn";
    let (under, ink, paper) = (colour(cyan), colour("0 0 1 0 k"), colour("0 0 0 0 k"));
    let both: [u8; 3] = std::array::from_fn(|i| {
        (u32::from(under[i]) * u32::from(ink[i]) / u32::from(paper[i])) as u8
    });
    alike(overlap(cyan, &format!("/O gs {spot}")), both);
    alike(overlap(cyan, spot), ink);
    // A process colour over it, mode 1, leaves the spot.
    let content = format!("{spot} 10 10 60 60 re f /O gs 1 0 0 0 k 30 30 60 60 re f");
    alike(at(&drawn_page(&content), 50, 50), both);
    // 11.7.4.2: under Difference a spot ink composites as Normal.
    let data = crate::formats::pdf::tests::pdf_with_page(
        "/Group << /S /Transparency /CS /DeviceCMYK >>",
        "/Spot cs 0.25 scn 10 10 60 60 re f /O gs /Dif gs /Spot cs 0.5 scn 30 30 60 60 re f",
        &resources(),
        &[],
    );
    alike(at(&drawn(data), 50, 50), colour("/Spot cs 0.5 scn"));
}

/// 11.4.7: what a page whose group is DeviceCMYK composites, it composites in
/// CMYK, each ink by the blend of 1 - tint (11.3.5).
#[test]
fn a_cmyk_page_group_composites_in_its_inks() {
    let group = "/Group << /S /Transparency /CS /DeviceCMYK >>";
    let draw = |content: &str, group: &str| {
        let data = crate::formats::pdf::tests::pdf_with_page(group, content, &resources(), &[]);
        at(&drawn(data), 50, 50)
    };
    let two = |under: &str, over: &str| format!("{under} 10 10 60 60 re f {over} 30 30 60 60 re f");
    // (1 - 0.5)(1 - 0.2) = 0.4, so 0.6 of cyan and of magenta.
    let multiply = two("0.5 0.2 0 0 k", "/Mul gs 0.2 0.5 0 0 k");
    alike(draw(&multiply, group), colour("0.6 0.6 0 0 k"));
    assert_ne!(draw(&multiply, ""), draw(&multiply, group));
    // Half black over cyan: half of each.
    let half = two("1 0 0 0 k", "/H gs 0 0 0 1 k");
    alike(draw(&half, group), colour("0.5 0 0 0.5 k"));
    // 11.3.5.3: black is the backdrop's under Hue, the source's under
    // Luminosity.
    let hue = two("0 0 0 0.5 k", "/Hue gs 0 0 0 0 k");
    alike(draw(&hue, group), colour("0 0 0 0.5 k"));
    let luminosity = two("0 0 0 0.5 k", "/Lum gs 0 0 0 0 k");
    alike(draw(&luminosity, group), colour("0 0 0 0 k"));
}

/// Pictures, stencils, shadings and tiling patterns overprint as fills do; a
/// picture or shading in DeviceCMYK paints all four inks whatever OPM says.
#[test]
fn pictures_shadings_and_patterns_overprint() {
    let spot_image = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace [/Separation /Black /DeviceGray << /FunctionType 2 /Domain [0 1] /N 1 >>] \
/Filter /ASCIIHexDecode",
        "80>",
    );
    let cmyk_image = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace /DeviceCMYK /Filter /ASCIIHexDecode",
        "00ff0000>",
    );
    let stencil = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ImageMask true \
/Filter /ASCIIHexDecode",
        "00>",
    );
    let shading = "<< /ShadingType 2 /ColorSpace /DeviceN /Coords [0 0 100 0] \
/Function << /FunctionType 2 /Domain [0 1] /C0 [0.5] /C1 [0.5] /N 1 >> /Extend [true true] >>"
        .replace(
            "/DeviceN",
            "[/DeviceN [/Black] /DeviceGray << /FunctionType 2 /Domain [0 1] /N 1 >>]",
        );
    let cell = stream(
        "/PatternType 1 /PaintType 2 /TilingType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
/Resources << >>",
        "0 0 10 10 re f",
    );
    let magenta_shading = "<< /ShadingType 2 /ColorSpace /DeviceCMYK /Coords [0 0 100 0] \
/Function << /FunctionType 2 /Domain [0 1] /C0 [0 1 0 0] /C1 [0 1 0 0] /N 1 >> \
/Extend [true true] >>"
        .to_string();
    let res = format!(
        "{GS} /XObject << /S 5 0 R /C 6 0 R /M 7 0 R >> /Shading << /G 8 0 R /H 10 0 R >> \
/Pattern << /P 9 0 R >> /ColorSpace << /U [/Pattern /DeviceCMYK] >>"
    );
    let extra = [
        spot_image,
        cmyk_image,
        stencil,
        shading,
        cell,
        magenta_shading,
    ];
    let painted = |mark: &str| {
        let content = format!("1 0 0 0 k 10 10 60 60 re f {mark}");
        at(&drawn(page(&content, &res, &extra)), 50, 50)
    };
    // The sample 0x80 is a tint of 128/255.
    alike(
        painted("/O gs q 60 0 0 60 30 30 cm /S Do Q"),
        colour("1 0 0 0.502 k"),
    );
    alike(
        painted("/O gs q 60 0 0 60 30 30 cm /C Do Q"),
        colour("0 1 0 0 k"),
    );
    alike(
        painted("/O gs 1 0 0 0 k 0 0 0 1 k q 60 0 0 60 30 30 cm /M Do Q"),
        colour("1 0 0 1 k"),
    );
    alike(
        painted("/O gs q 30 30 60 60 re W n /G sh Q"),
        colour("1 0 0 0.5 k"),
    );
    alike(
        painted("/O gs /U cs 0 1 0 0 /P scn 30 30 60 60 re f"),
        colour("1 1 0 0 k"),
    );
    // On a page composited in inks, a DeviceCMYK shading paints its own four.
    // A black square over it keeps those inks.
    let under = painted("/O gs q 30 30 60 60 re W n /H sh Q 0 0 0 0.5 k 45 45 10 10 re f");
    alike(under, colour("0 1 0 0.5 k"));
}

/// 11.5.3: the luminosity of a mask whose group is DeviceCMYK is computed from
/// its inks, not from the colours the profile shows.
#[test]
fn a_cmyk_soft_mask_is_read_in_cmyk() {
    let mask = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /CS /DeviceCMYK >> /Resources << >>",
        "1 0 0 0 k 0 0 100 100 re f",
    );
    let res = "/ExtGState << /G << /SMask << /S /Luminosity /G 5 0 R >> >> >>";
    let content = "/G gs 0 g 0 0 100 100 re f";
    let out = drawn(page(content, res, &[mask]));
    // Cyan has luminosity 0.59 + 0.11 = 0.7: black at that opacity over white.
    near(&out, 50, 50, [77, 77, 77]);
}

/// An inked page drawn in bands is the page drawn at once.
#[test]
fn an_inked_page_in_bands_is_the_page_at_once() {
    let content = "1 0 0 0 k 10 10 60 60 re f /O gs /Spot cs 1 scn 30 30 60 60 re f \
/H gs 0 1 0 0 k 3 w 0 0 m 100 100 l S";
    let limits = DrawLimits::default();
    let data = print_file(page(content, &resources(), &[]));
    let pdf = load(data, None, &limits).unwrap();
    let document = Document::new(&pdf, limits.clone());
    let scene = document.scene(0, Use::Screen).unwrap();
    assert!(scene.inks.is_some());
    let shown = PageView::new(scene.size, 2.0);
    let whole = draw(&scene, &View::page(scene.size, 2.0), &limits, &|| false).unwrap();
    let mut pieces = Vec::new();
    let mut append = |rows: &[u8]| {
        pieces.extend_from_slice(rows);
        true
    };
    in_tiles(
        &scene,
        &shown,
        &limits,
        &|| false,
        &mut append,
        64,
        shown.width * 12,
    )
    .unwrap();
    assert_eq!(pieces, whole.pixels);
}

/// The spots past what the scene limit holds are painted in their alternate
/// spaces, and the page says so.
#[test]
fn inks_past_the_scene_limit_are_not_kept_apart() {
    // Enough operations that the scenes, not the reader, are what counts.
    let content = format!(
        "{}1 0 0 0 k 10 10 60 60 re f 0 1 0 0 k 5 70 20 20 re f \
/O gs /Spot cs 1 scn 30 30 60 60 re f 1 0 0 0 k 10 75 10 10 re f",
        "0 0 1 1 re f ".repeat(2000)
    );
    // A limit that holds the passes of the process inks only: the cyan square
    // over the magenta one still overprints there.
    let knocked = colour("1 0 0 0 k");
    let out = (1..200)
        .map(|step| {
            let limits = DrawLimits {
                max_scene_bytes: Some((step * 8) << 10),
                ..DrawLimits::default()
            };
            drawn_with(page(&content, &resources(), &[]), limits, None)
        })
        .find(|out| out.gaps == [Gap::Inks] && at(out, 15, 20) != knocked)
        .expect("a limit that holds the process inks and no spot");
    alike(at(&out, 50, 50), colour("0 0 1 0 k"));
    alike(at(&out, 15, 20), colour("1 1 0 0 k"));
}

/// A page is recorded in inks only where an overprint keeps an ink something
/// put under it: else once, in RGB.
#[test]
fn an_ordinary_page_has_no_passes() {
    let limits = DrawLimits::default();
    for (content, inked) in [
        // No overprint, or one that names every ink.
        (
            "0 1 0 0 k 20 20 60 60 re f /H gs 1 0 0 0 k 30 30 60 60 re f",
            false,
        ),
        (
            "0 1 0 0 k 20 20 60 60 re f /O gs 1 1 1 1 k 30 30 60 60 re f",
            false,
        ),
        // Nothing under it, paper painted white included.
        ("/O gs 1 0 0 0 k 30 30 60 60 re f", false),
        (
            "1 1 1 rg 0 0 100 100 re f /O gs 1 0 0 0 k 30 30 60 60 re f",
            false,
        ),
        // Black over black: the inks it keeps are not under it.
        (
            "0 0 0 1 k 20 20 60 60 re f /O gs 0 0 0 1 k 30 30 60 60 re f",
            false,
        ),
        (
            "0 g 20 20 60 60 re f /O gs 0 0 0 1 k 30 30 60 60 re f",
            false,
        ),
        // Magenta under cyan.
        (
            "0 1 0 0 k 20 20 60 60 re f /O gs 1 0 0 0 k 30 30 60 60 re f",
            true,
        ),
        // Cyan beside it, not under it.
        (
            "0 1 0 0 k 0 0 20 20 re f /O gs 1 0 0 0 k 60 60 30 30 re f",
            false,
        ),
    ] {
        let data = print_file(page(content, &resources(), &[]));
        let pdf = load(data, None, &limits).unwrap();
        let document = Document::new(&pdf, limits.clone());
        let scene = document.scene(0, Use::Screen).unwrap();
        assert_eq!(scene.inks.is_some(), inked, "{content}");
    }
}

/// 8.6.5.8: a CMYK profile with its own tables for each intent shows a colour
/// by the table of the intent in force.
#[test]
fn the_rendering_intent_picks_the_profile_table() {
    // Tables that give every CMYK value one grey, a shade an intent.
    let profile = grey_profile([200, 100, 50]);
    let hex: String = profile.iter().map(|b| format!("{b:02x}")).collect();
    let space = stream("/N 4 /Filter /ASCIIHexDecode", &format!("{hex}>"));
    let res = "/ColorSpace << /P [/ICCBased 5 0 R] >>";
    let shade = |set: &str| {
        let content = format!("{set} /P cs 0 0 0 0 scn 0 0 100 100 re f");
        at(
            &drawn(page(&content, res, std::slice::from_ref(&space))),
            50,
            50,
        )[1]
    };
    let perceptual = shade("/Perceptual ri");
    let relative = shade("/RelativeColorimetric ri");
    let saturation = shade("/Saturation ri");
    assert_eq!(shade(""), perceptual);
    assert!(
        perceptual > relative && relative > saturation,
        "{perceptual} {relative} {saturation}"
    );
    // The same through an ExtGState's /RI and a picture's /Intent.
    let image = stream(
        "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace [/ICCBased 5 0 R] /Intent /Saturation /Filter /ASCIIHexDecode",
        "00000000>",
    );
    let res = "/ColorSpace << /P [/ICCBased 5 0 R] >> /XObject << /I 6 0 R >> \
/ExtGState << /R << /RI /RelativeColorimetric >> >>";
    let extra = [space, image];
    let shade = |content: &str| at(&drawn(page(content, res, &extra)), 50, 50)[1];
    assert_eq!(shade("/R gs /P cs 0 0 0 0 scn 0 0 100 100 re f"), relative);
    assert_eq!(shade("/R gs q 100 0 0 100 0 0 cm /I Do Q"), saturation);
}

/// A page with a CMYK group, drawn.
fn in_cmyk_group(content: &str, resources: &str, extra: &[String]) -> crate::draw::Drawn {
    drawn(crate::formats::pdf::tests::pdf_with_page(
        "/Group << /S /Transparency /CS /DeviceCMYK >>",
        content,
        resources,
        extra,
    ))
}

/// A CMYK group with RGB colours in it composites in RGB, so that they are not
/// taken through inks and back.
#[test]
fn a_cmyk_group_with_rgb_colours_composites_in_rgb() {
    let content = "1 0 0 rg 10 10 60 60 re f /H gs 0 1 0 0 k 30 30 60 60 re f";
    let got = in_cmyk_group(content, &resources(), &[]);
    let want = drawn_page(content);
    for (x, y) in [(20, 80), (50, 50)] {
        alike(at(&got, x, y), at(&want, x, y));
    }
}

/// Where only an overprint changes a CMYK page, the rest is as read: gray
/// black is not turned into the black ink's colour.
#[test]
fn a_cmyk_page_without_see_through_keeps_what_overprint_leaves() {
    let content = "0 1 0 0 k 20 20 60 60 re f q /O gs 1 0 0 0 k 30 30 50 50 re f Q \
0 g 35 35 10 10 re f";
    let got = in_cmyk_group(content, &resources(), &[]);
    alike(at(&got, 40, 60), [0, 0, 0]);
    alike(at(&got, 60, 40), colour("1 1 0 0 k"));
}

/// Only the part of a page where the inks matter is composited in them.
#[test]
fn inks_are_drawn_only_where_they_change_something() {
    let content = "0 g 5 5 20 20 re f /H gs 0 1 0 0 k 60 60 20 20 re f";
    let got = in_cmyk_group(content, &resources(), &[]);
    alike(at(&got, 15, 85), [0, 0, 0]);
}

/// CMYK values of a profile other than the one DeviceCMYK is shown with go
/// through it on the way to inks, except black alone.
#[test]
fn cmyk_of_another_profile_is_converted_to_inks() {
    let profile = grey_profile([200, 100, 50]);
    let hex: String = profile.iter().map(|b| format!("{b:02x}")).collect();
    let space = stream("/N 4 /Filter /ASCIIHexDecode", &format!("{hex}>"));
    let res = format!("{GS} /ColorSpace << /P [/ICCBased 5 0 R] >>");
    let shown = |values: &str| {
        // An overprint that paints nothing: the inks show what is under it.
        let content =
            format!("/P cs {values} scn 10 10 60 60 re f /O gs 0 0 0 0 k 10 10 60 60 re f");
        at(
            &in_cmyk_group(&content, &res, std::slice::from_ref(&space)),
            40,
            60,
        )
    };
    let plain = |values: &str| {
        let content = format!("/P cs {values} scn 0 0 100 100 re f");
        let extra = std::slice::from_ref(&space);
        at(&drawn(page(&content, &res, extra)), 50, 50)
    };
    alike(shown("0.5 0 0 0"), plain("0.5 0 0 0"));
    alike(shown("0 0 0 1"), colour("0 0 0 1 k"));
}

/// Inks are shown with the profile of DeviceCMYK. A page with CMYK of another
/// profile composites in RGB, or the part composited would show as a
/// rectangle.
#[test]
fn a_cmyk_group_with_another_profile_composites_in_rgb() {
    let profile = grey_profile([200, 100, 50]);
    let hex: String = profile.iter().map(|b| format!("{b:02x}")).collect();
    let space = stream("/N 4 /Filter /ASCIIHexDecode", &format!("{hex}>"));
    let res = format!("{GS} /ColorSpace << /P [/ICCBased 5 0 R] >>");
    // Multiplying by no ink changes nothing. The profile shows black alone as
    // a grey.
    let content = "/P cs 0 0 0 1 scn 0 0 100 100 re f /Mul gs 0 0 0 0 k 30 30 40 40 re f";
    let got = in_cmyk_group(content, &res, std::slice::from_ref(&space));
    alike(at(&got, 50, 50), at(&got, 10, 50));
}

/// An isolated group is composited apart, and its overprints keep what the
/// group itself painted.
#[test]
fn an_isolated_group_overprints_within_itself() {
    let form = stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] \
/Group << /S /Transparency /I true >> /Resources << /ExtGState << /O << /OP true /op true \
/OPM 1 >> >> >>",
        "0 1 0 0 k 10 10 60 60 re f /O gs 1 0 0 0 k 30 30 60 60 re f",
    );
    let res = "/XObject << /F 5 0 R >>";
    let content = "0 0 1 0 k 0 0 100 100 re f /F Do";
    let out = drawn(page(content, res, &[form]));
    alike(at(&out, 50, 50), colour("1 1 0 0 k"));
    // Outside what the group painted before, the page is knocked out.
    alike(at(&out, 80, 20), colour("1 0 0 0 k"));
}

/// The bytes of a DeviceGray or DeviceCMYK picture are its inks on a page
/// composited in them.
#[test]
fn a_device_picture_paints_its_inks_on_an_inked_page() {
    let image = |space: &str, data: &str| {
        stream(
            &format!(
                "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 \
/ColorSpace /{space} /Filter /ASCIIHexDecode"
            ),
            data,
        )
    };
    let res = format!("{GS} /XObject << /G 5 0 R /C 6 0 R >>");
    let extra = [image("DeviceGray", "40>"), image("DeviceCMYK", "40000000>")];
    // The magenta square over the picture makes the page inked.
    let painted = |name: &str| {
        let content = format!("q 80 0 0 80 10 10 cm /{name} Do Q /O gs 0 1 0 0 k 30 30 40 40 re f");
        at(&drawn(page(&content, &res, &extra)), 50, 50)
    };
    alike(painted("G"), colour("0 1 0 0.749 k"));
    alike(painted("C"), colour("0.251 1 0 0 k"));
}

/// Two inkings that show alike on screen are each painted with their own inks.
#[test]
fn colours_that_show_alike_keep_their_own_inks() {
    let (full, less) = ("1 1 1 1 k", "0.9 0.9 0.9 1 k");
    assert_eq!(colour(full), colour(less));
    assert_ne!(colour("1 1 1 0 k"), colour("0.9 0.9 0.9 0 k"));
    // The black ink is painted away, which leaves the three under it.
    let content = format!(
        "{full} 10 10 30 30 re f {less} 60 60 30 30 re f /O gs /K cs 0 scn 0 0 100 100 re f"
    );
    let out = drawn_page(&content);
    alike(at(&out, 25, 75), colour("1 1 1 0 k"));
    alike(at(&out, 75, 25), colour("0.9 0.9 0.9 0 k"));
}

/// A transfer function changes the inks a colour paints, and no others.
#[test]
fn a_transfer_function_changes_the_inks_painted() {
    let half = "<< /FunctionType 2 /Domain [0 1] /C0 [0.5] /C1 [0.5] /N 1 >>";
    let res = format!("/ExtGState << /O << /OP true /op true >> /T << /TR2 {half} >> >> {SPACES}");
    let content = "1 0 0 0 k 10 10 60 60 re f /O gs /T gs /K cs 1 scn 30 30 60 60 re f";
    let got = at(&drawn(page(content, &res, &[])), 50, 50);
    alike(got, colour("1 0 0 0.5 k"));
}

/// Two spots painted in different parts of a page are each kept there.
#[test]
fn spots_in_different_areas_are_each_kept() {
    let other = "/Other [/Separation /Two /DeviceCMYK << /FunctionType 2 /Domain [0 1] \
/C0 [0 0 0 0] /C1 [0 1 0 0] /N 1 >>]";
    let res = format!(
        "{GS} /ColorSpace << /Spot [/Separation /Own /DeviceCMYK \
<< /FunctionType 2 /Domain [0 1] /C0 [0 0 0 0] /C1 [0 0 1 0] /N 1 >>] {other} >>"
    );
    let content = "1 0 0 0 k 0 0 20 20 re f 1 0 0 0 k 80 80 20 20 re f \
/O gs /Spot cs 1 scn 5 5 10 10 re f /Other cs 1 scn 85 85 10 10 re f";
    let out = drawn(page(content, &res, &[]));
    alike(
        at(&out, 10, 90),
        overlap("1 0 0 0 k", "/O gs /Spot cs 1 scn"),
    );
    let (under, ink, paper) = (
        colour("1 0 0 0 k"),
        colour("0 1 0 0 k"),
        colour("0 0 0 0 k"),
    );
    let both: [u8; 3] = std::array::from_fn(|i| {
        (u32::from(under[i]) * u32::from(ink[i]) / u32::from(paper[i])) as u8
    });
    alike(at(&out, 90, 10), both);
}

/// An ICC v2 CMYK output profile whose A2B tables give `shades` of grey for
/// the perceptual, relative and saturation intents.
fn grey_profile(shades: [u8; 3]) -> Vec<u8> {
    let table = |shade: u8| {
        let mut t = b"mft1\0\0\0\0".to_vec();
        t.extend_from_slice(&[4, 3, 2, 0]);
        for i in 0..9 {
            let one: u32 = if i % 4 == 0 { 0x1_0000 } else { 0 };
            t.extend_from_slice(&one.to_be_bytes());
        }
        for _ in 0..4 {
            t.extend((0..=255u8).collect::<Vec<u8>>());
        }
        // Lab: the lightness, and no colour.
        for _ in 0..16 {
            t.extend_from_slice(&[shade, 128, 128]);
        }
        for _ in 0..3 {
            t.extend((0..=255u8).collect::<Vec<u8>>());
        }
        t
    };
    let tables: Vec<Vec<u8>> = shades.iter().map(|&s| table(s)).collect();
    let mut header = vec![0; 128];
    header[8..12].copy_from_slice(&[2, 0x40, 0, 0]);
    header[12..16].copy_from_slice(b"prtr");
    header[16..20].copy_from_slice(b"CMYK");
    header[20..24].copy_from_slice(b"Lab ");
    header[36..40].copy_from_slice(b"acsp");
    // D50.
    header[68..80].copy_from_slice(&[0, 0, 0xf6, 0xd6, 0, 1, 0, 0, 0, 0, 0xd3, 0x2d]);
    let count = tables.len() as u32;
    let mut out = header;
    out.extend_from_slice(&count.to_be_bytes());
    let mut offset = 128 + 4 + 12 * tables.len();
    for (name, table) in [b"A2B0", b"A2B1", b"A2B2"].iter().zip(&tables) {
        out.extend_from_slice(*name);
        out.extend_from_slice(&(offset as u32).to_be_bytes());
        out.extend_from_slice(&(table.len() as u32).to_be_bytes());
        offset += table.len().next_multiple_of(4);
    }
    for table in &tables {
        out.extend_from_slice(table);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    let size = out.len() as u32;
    out[..4].copy_from_slice(&size.to_be_bytes());
    out
}

/// A DeviceN with `/None` beside a spot colorant, which `/Colorants` does not
/// describe, is painted in the alternate space: its transform may take the
/// colour from the `/None` value. With `/Colorants` the spot is an ink, and
/// `/None` paints nothing.
#[test]
fn a_device_n_with_none_beside_a_spot_is_painted_by_what_is_known_of_the_spot() {
    // Magenta from the second value alone.
    let transform = stream(
        "/FunctionType 4 /Domain [0 1 0 1] /Range [0 1 0 1 0 1 0 1]",
        "{ exch pop 0 exch 0 0 }",
    );
    let painted = |attributes: &str| {
        let res = format!(
            "{GS} /ColorSpace << /N2 [/DeviceN [/Own /None] /DeviceCMYK 5 0 R {attributes}] >>"
        );
        let data = crate::formats::pdf::tests::pdf_with_page(
            "/Group << /S /Transparency /CS /DeviceCMYK >>",
            // An overprint that paints nothing: the inks show what is under it.
            "/N2 cs 1 1 scn 10 10 60 60 re f /O gs 0 0 0 0 k 10 10 60 60 re f",
            &res,
            std::slice::from_ref(&transform),
        );
        at(&drawn(data), 40, 60)
    };
    alike(painted(""), colour("0 1 0 0 k"));
    let yellow = "<< /Colorants << /Own [/Separation /Own /DeviceCMYK << /FunctionType 2 \
/Domain [0 1] /C0 [0 0 0 0] /C1 [0 0 1 0] /N 1 >>] >> >>";
    alike(painted(yellow), colour("0 0 1 0 k"));
}

/// Without a CMYK group, what overprint does not change keeps the colour the
/// page has in RGB, which the inks of a press may not reach.
#[test]
fn an_rgb_page_keeps_its_colours_where_overprint_changes_nothing() {
    let content = "0 1 0 rg 0 0 20 20 re f 1 0 0 0 k 30 30 30 30 re f \
/O gs 0 1 0 0 k 40 40 30 30 re f";
    near(&drawn_page(content), 10, 90, [0, 255, 0]);
}

/// `All` paints the process inks: the plane of a spot ink used on the page does
/// not add its colour.
#[test]
fn all_adds_no_spot_colour_on_an_inked_page() {
    // Multiply in a CMYK group has the page drawn in inks.
    let content = "/Spot cs 1 scn 80 80 10 10 re f /Mul gs /All cs 0.5 scn 30 30 60 60 re f";
    let data = crate::formats::pdf::tests::pdf_with_page(
        "/Group << /S /Transparency /CS /DeviceCMYK >>",
        content,
        &resources(),
        &[],
    );
    near(&drawn(data), 50, 50, colour("0.5 0.5 0.5 0.5 k"));
}

#[test]
fn a_none_colorant_paints_nothing_on_an_inked_page() {
    let content = "1 0 0 0 k 10 10 60 60 re f /None cs 1 scn 30 30 60 60 re f \
/O gs /Spot cs 1 scn 80 80 10 10 re f";
    // In a CMYK group, so that the pixel is read from the inks.
    let data = crate::formats::pdf::tests::pdf_with_page(
        "/Group << /S /Transparency /CS /DeviceCMYK >>",
        content,
        &resources(),
        &[],
    );
    near(&drawn(data), 50, 50, colour("1 0 0 0 k"));
}
