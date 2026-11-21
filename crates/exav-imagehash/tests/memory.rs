//! A very wide, one-pixel-high image hashes in memory of the order of its own
//! size. The resampling weights are `ksize` per output pixel, and `ksize` grows
//! with the image, so all of them held at once were many times the image.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use exav_imagehash::{Error, Hasher, Params, Preset};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is the system allocator's, with the sizes counted around it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc` is `System.alloc`'s.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        p
    }

    // Forwarded, so that a block shrunk in place is counted as the system
    // allocator does it, not as a copy beside the old block.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's contract for `realloc` is `System.realloc`'s.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size >= layout.size() {
                let live = LIVE.fetch_add(new_size - layout.size(), Ordering::Relaxed) + new_size
                    - layout.size();
                PEAK.fetch_max(live, Ordering::Relaxed);
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller passes a block of this allocator, that is of
        // `System`, with its layout: `System.dealloc`'s contract.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// The counters are the process's: one test at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A wide line through ClamAV's resize holds no more than the budget it was
/// given (the caller's own pixels apart), and a budget below what it needs
/// refuses it before the resize allocates.
#[test]
fn a_wide_line_stays_within_its_budget() {
    const WIDTH: u32 = 1_000_000;
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let gray: Vec<u8> = (0..WIDTH).map(|x| (x % 251) as u8).collect();
    let run = |budget: u64| {
        let hasher = Hasher::with_params(Params {
            max_decode_bytes: budget,
            ..Params::CLAMAV
        })
        .unwrap();
        PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
        let base = LIVE.load(Ordering::Relaxed);
        let r = hasher.hash_gray(WIDTH, 1, &gray);
        (r, PEAK.load(Ordering::Relaxed) - base)
    };
    // 32 rows of `f32` for each of the million columns: 128 MB.
    let budget = 140 * 1024 * 1024;
    let (hash, peak) = run(budget);
    assert!(hash.is_ok());
    assert!(peak as u64 <= budget, "peak {} MB", peak >> 20);
    assert!(
        peak > 120 * 1024 * 1024,
        "the resize ran: {} MB",
        peak >> 20
    );
    let (hash, peak) = run(100 * 1024 * 1024);
    assert_eq!(hash, Err(Error::TooLarge));
    assert!(peak < 8 * 1024 * 1024, "peak {} MB", peak >> 20);
}

#[test]
fn a_four_megapixel_line_hashes_in_a_few_times_its_size() {
    const WIDTH: u32 = 4_000_000;
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let gray: Vec<u8> = (0..WIDTH).map(|x| (x % 251) as u8).collect();
    let before = PEAK.load(Ordering::Relaxed);
    PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
    let hash = Hasher::new(Preset::ImagehashPhash)
        .hash_gray(WIDTH, 1, &gray)
        .unwrap();
    let peak = PEAK.load(Ordering::Relaxed);
    assert!(!hash.to_string().is_empty());
    // The weights of every output pixel at once were 288 MB for this line.
    assert!(
        peak < 100 * 1024 * 1024,
        "peak {} MB (before: {})",
        peak >> 20,
        before >> 20
    );
}

/// A layout that is greyed into a new buffer is charged for it with its
/// pixels, and refused before the copy is made; one greyed in place is not.
#[test]
fn a_separate_grey_copy_is_counted_before_it_is_made() {
    use image::{DynamicImage, ImageBuffer, ImageFormat};
    const W: u32 = 1000;
    const GREY: u64 = (W * W) as u64;
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let png = |img: DynamicImage| {
        let mut c = std::io::Cursor::new(Vec::new());
        img.write_to(&mut c, ImageFormat::Png).unwrap();
        c.into_inner()
    };
    let rgb16 = png(DynamicImage::ImageRgb16(ImageBuffer::from_fn(
        W,
        W,
        |x, y| image::Rgb([(x * 64) as u16, (y * 63) as u16, (x ^ y) as u16 * 7]),
    )));
    let la8 = png(DynamicImage::ImageLumaA8(ImageBuffer::from_fn(
        W,
        W,
        |x, y| image::LumaA([(x ^ y) as u8, (x + y) as u8]),
    )));
    let run = |preset: Preset, png: &[u8], budget: u64| {
        let hasher = Hasher::with_params(Params {
            max_decode_bytes: budget,
            ..preset.params()
        })
        .unwrap();
        let base = LIVE.load(Ordering::Relaxed);
        PEAK.store(base, Ordering::Relaxed);
        let r = hasher.hash(png);
        (r, (PEAK.load(Ordering::Relaxed) - base) as u64)
    };
    // 16-bit RGB, to grey through strips of rows (174 of them, of the 1000 a
    // row of 6,000 bytes lets in 1 MiB): the grey pixels and a strip as
    // cropped (6 bytes a pixel) and as RGB8 (3).
    let pixels16 = 6 * GREY;
    let strip = 174 * u64::from(W) * 9;
    let charge = pixels16 + GREY + strip;
    let (ok, peak) = run(Preset::ClamAv, &rgb16, charge);
    assert!(ok.is_ok());
    assert!(peak <= charge, "peak {peak}, charge {charge}");
    assert!(peak > pixels16 + GREY, "the copy was made: {peak}");
    let (refused, peak) = run(Preset::ClamAv, &rgb16, charge - 1);
    assert_eq!(refused, Err(Error::TooLarge));
    assert!(peak < pixels16 + GREY / 2, "the copy was not made: {peak}");
    // 8-bit grey with alpha: in place for ClamAV's grey, a copy for Pillow's.
    let pixels8 = 2 * GREY;
    let (ok, peak) = run(Preset::ClamAv, &la8, pixels8);
    assert!(ok.is_ok());
    assert!(peak < pixels8 + GREY / 2, "greyed in place: {peak}");
    let (ok, peak) = run(Preset::ImagehashPhash, &la8, pixels8 + GREY);
    assert!(ok.is_ok());
    assert!(
        peak <= pixels8 + GREY && peak > pixels8 + GREY / 2,
        "{peak}"
    );
    let (refused, peak) = run(Preset::ImagehashPhash, &la8, pixels8 + GREY - 1);
    assert_eq!(refused, Err(Error::TooLarge));
    assert!(peak < pixels8 + GREY / 2, "the copy was not made: {peak}");
}
