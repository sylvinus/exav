//! What `pdf_draw` and `pdf_ops` do with a PDF, under limits the input
//! chooses and a ceiling on the memory it may take.

use std::time::Duration;

use exav_fuzz_support::alloc::bounded;
use exav_render::draw::{DrawLimits, View, draw};
use exav_render::pdf::{Document, FindOptions, Use, load};

/// `choice` 0 is the usual small set: 4 MiB a buffer and a scene, half a
/// second a page. Without a page time, what only the clock bounds shows as
/// memory past the ceiling or as a run that does not end.
pub fn limits(choice: u8) -> DrawLimits {
    let mut l = DrawLimits::default();
    l.max_output_pixels = Some(1 << 20);
    l.max_picture_pixels = Some(1 << 20);
    l.max_buffer_bytes = Some([4 << 20, 4 << 20, 64 << 10, 16 << 20][usize::from(choice & 3)]);
    l.max_scene_bytes =
        Some([4 << 20, 1 << 20, 64 << 10, 16 << 20][usize::from((choice >> 2) & 3)]);
    l.max_page_time = [
        Some(Duration::from_millis(500)),
        Some(Duration::from_millis(500)),
        // `run` spends it up to five times a page, on two pages: under the 10 s
        // a campaign allows.
        Some(Duration::from_millis(800)),
        None,
    ][usize::from((choice >> 4) & 3)];
    l
}

/// The most a run may hold beyond the file it is given: a fixed part for the
/// fonts, the pixels and their surfaces, and a multiple of the limits.
fn ceiling(l: &DrawLimits) -> usize {
    let buffer = l.max_buffer_bytes.unwrap_or(0) as usize;
    let scene = l.max_scene_bytes.unwrap_or(0) as usize;
    (48 << 20) + 4 * buffer + 4 * scene
}

pub fn check(data: Vec<u8>, limits: DrawLimits) {
    bounded(ceiling(&limits), || run(data, limits));
}

fn run(data: Vec<u8>, limits: DrawLimits) {
    let Ok(pdf) = load(data, None, &limits) else {
        return;
    };
    let document = Document::new(&pdf, limits.clone());
    for page in 0..document.page_count().min(2) {
        for use_ in [Use::Screen, Use::Print] {
            let Ok(scene) = document.scene(page, use_) else {
                continue;
            };
            let longest = f64::from(scene.size[0].max(scene.size[1])).max(1.0);
            let view = View::page(scene.size, (256.0 / longest).min(1.0));
            if let Ok(drawn) = draw(&scene, &view, &limits, &|| false) {
                let pixels = usize::from(drawn.width) * usize::from(drawn.height);
                assert_eq!(drawn.pixels.len(), pixels * 4);
            }
        }
        if let Ok(text) = document.text(page) {
            assert_eq!(text.order.len(), text.runs.len());
            for run in &text.runs {
                assert_eq!(run.xs.len(), run.text.chars().count());
            }
            text.plain();
            text.find("e", FindOptions::default());
        }
    }
}
