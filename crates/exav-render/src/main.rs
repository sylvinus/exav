//! `exav-render FILE -o page.png`: pages of a PDF, or a layout of a DWG or
//! DXF drawing, drawn into PNG files.
//!
//! A picture is drawn in bands and written as it is drawn, beside the output,
//! and takes its name once whole. The command holds the Latin, Greek and
//! Cyrillic fonts of @exav/viewer.
//!
//! Built with feature `office-draw`, it also draws the pages, sheets and slides
//! of Office files.
//!
//! `--thumbnail` writes a small picture instead, of an image too
//! (`exav_render::thumbnail`).
//!
//! Exit codes:
//!   0  every page asked for, or the drawing, is drawn whole
//!   1  drawn, but something is missing or approximated, said on stderr
//!   2  a page or the file is not drawn, or a usage or IO error

#![forbid(unsafe_code)]

#[cfg(feature = "office-draw")]
#[path = "main/office.rs"]
mod office;

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::ops::RangeInclusive;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use exav_render::cad::draw::{self, Lineweight, Picture};
use exav_render::draw::scene::Scene;
use exav_render::draw::{DrawLimits, Gap, LayerId, PageView, draw_bands};
use exav_render::dwg::{Document as DwgDocument, Drawing, Kind};
use exav_render::pdf::{Document, OpenError, Use, load};
use exav_render::view::{self, Size};
use exav_render::{fonts, thumbnail};
use exav_unpack::hayro::syntax::Pdf;
use exav_unpack::pdf::{Bounds, Model};

const WHOLE: u8 = 0;
const WITH_GAPS: u8 = 1;
const NOT_DRAWN: u8 = 2;

/// Sets the effort spent making a PNG file small, from 0 to 9; the pixels are
/// the same at each. 6 and 9 are png's `Balanced` and `High`.
fn set_level<W: Write>(encoder: &mut png::Encoder<'_, W>, level: u8) {
    match level {
        0 => encoder.set_compression(png::Compression::NoCompression),
        1 => encoder.set_compression(png::Compression::Fast),
        level => {
            encoder.set_filter(png::Filter::Adaptive);
            encoder.set_deflate_compression(png::DeflateCompression::Level(level));
        }
    }
}

const ABOUT: &str = if cfg!(feature = "office-draw") {
    "draw PDF pages, DWG or DXF drawings and Office files into PNG files"
} else {
    "draw PDF pages and DWG or DXF drawings into PNG files"
};

#[derive(Parser)]
#[command(name = "exav-render", about = ABOUT, long_about = None, version)]
struct Cli {
    /// The file to draw; `-` reads standard input.
    file: PathBuf,

    /// The PNG file to write; `-` writes to standard output. With several
    /// pages the name must hold `%d`, which becomes the page number.
    #[arg(short = 'o', long, value_name = "FILE.png")]
    output: PathBuf,

    /// The pages to draw, from 1: `3`, `1,4` or `2-5` (default 1). Of an Office
    /// file, its pages, sheets or slides. Not for a drawing.
    #[arg(long, value_name = "LIST")]
    page: Option<String>,

    /// What to draw, as the JSON @exav/viewer's `pictures.raster` takes:
    /// `longEdge`, `width`, `height`, `region`, `fit`, `use`, `background`,
    /// `pages` and `layers` (`{"NAME": false}`); for a drawing `layout` and
    /// `lineweight` in place of `use` and `pages`; for an Office file neither
    /// `use` nor `layers`, and no transparency. `@FILE` reads it from FILE,
    /// `-` from standard input. `--page`, `--width`, `--dpi` and `--scale` win
    /// over it.
    #[arg(long, value_name = "JSON|@FILE|-")]
    view: Option<String>,

    /// Write a thumbnail that fits in the box, `256` or `320x180`, with the
    /// file's proportions: of a picture (never enlarged), a PDF's first page or
    /// a drawing's model space.
    #[arg(
        long,
        value_name = "N|WxH",
        group = "size",
        conflicts_with_all = ["view", "page", "xrefs"]
    )]
    thumbnail: Option<thumbnail::Size>,

    /// The folder that holds the drawings a DWG or DXF refers to. A reference
    /// is looked up there by the last part of its name; only a file of that
    /// folder is read, and a symbolic link out of it is not followed.
    #[arg(long, value_name = "DIR")]
    xrefs: Option<PathBuf>,

    /// Most drawings read from `--xrefs`, those that are referred to in turn
    /// included (default 64). `off` or `0` sets no limit.
    #[arg(
        long = "max-xrefs",
        env = "EXAV_RENDER_MAX_XREFS",
        value_name = "N|off"
    )]
    max_xrefs: Option<String>,

    /// Pixels a point; 1 is 72 pixels an inch (the default). A drawing has
    /// points on a paper layout only; its model space takes `--width`.
    #[arg(long, group = "size")]
    scale: Option<f64>,

    /// Pixels an inch.
    #[arg(long, group = "size")]
    dpi: Option<f64>,

    /// The width of each picture, in pixels.
    #[arg(long, value_name = "PIXELS", group = "size")]
    width: Option<u32>,

    /// How hard to compress the PNG files, from 0 (not at all) to 9. A higher
    /// level writes smaller files and takes longer. The default, 1, takes about
    /// 40% less time than 6 for files about 16% larger.
    #[arg(
        long,
        env = "EXAV_RENDER_COMPRESSION",
        value_name = "LEVEL",
        value_parser = clap::value_parser!(u8).range(0..=9),
        default_value_t = 1
    )]
    compression: u8,

    /// Overwrite an output file that exists.
    #[arg(short = 'f', long)]
    force: bool,

    /// Draw with the fonts of DIR where the file does not hold its own, before
    /// the built-in ones: those its `fonts.json` lists, or its TTF, OTF, TTC
    /// and WOFF2 files. For a drawing, the font files only, and after the
    /// built-in ones; for an Office file, the font files other than TTC. May be
    /// given several times; the variable separates
    /// directories as `PATH` does.
    #[arg(
        long = "fonts",
        value_name = "DIR",
        env = "EXAV_RENDER_FONTS",
        value_delimiter = if cfg!(windows) { ';' } else { ':' }
    )]
    fonts: Vec<PathBuf>,

    /// Read passwords for an encrypted PDF or Office file from FILE, one a
    /// line.
    #[arg(
        long = "passwords-from",
        value_name = "FILE",
        env = "EXAV_PASSWORDS_FROM"
    )]
    passwords_from: Option<PathBuf>,

    /// Most pixels one page may have (default 100000000). A larger one is not
    /// drawn. `off` or `0` sets no limit.
    #[arg(
        long = "max-output-pixels",
        env = "EXAV_RENDER_MAX_OUTPUT_PIXELS",
        value_name = "N|off"
    )]
    max_output_pixels: Option<String>,

    /// Most pixels a picture in the file may declare (default 1000000000). A
    /// larger one is left out. `off` or `0` sets no limit.
    #[arg(
        long = "max-picture-pixels",
        env = "EXAV_RENDER_MAX_PICTURE_PIXELS",
        value_name = "N|off"
    )]
    max_picture_pixels: Option<String>,

    /// Most bytes one stream of the file may decode to, with K/M/G/T suffixes
    /// (default 256M). A longer one is cut. `off` or `0` sets no limit.
    #[arg(
        long = "max-object-bytes",
        env = "EXAV_RENDER_MAX_OBJECT_BYTES",
        value_name = "SIZE|off"
    )]
    max_object_bytes: Option<String>,

    /// Most bytes held for the content of one page, its pictures included,
    /// with K/M/G/T suffixes (default 512M). A page past it is cut. `off` or
    /// `0` sets no limit.
    #[arg(
        long = "max-scene-bytes",
        env = "EXAV_RENDER_MAX_SCENE_BYTES",
        value_name = "SIZE|off"
    )]
    max_scene_bytes: Option<String>,

    /// Most seconds spent on one page (default 20). A page past it is written
    /// as far as it got. An Office file has a limit on the work in place of
    /// the time. `off` or `0` sets no limit on either.
    #[arg(
        long = "max-page-secs",
        env = "EXAV_RENDER_MAX_PAGE_SECS",
        value_name = "SECS|off"
    )]
    max_page_secs: Option<String>,

    /// Largest file read, with K/M/G/T suffixes (default 1G). `off` or `0`
    /// sets no limit.
    #[arg(
        long = "max-extracted-bytes",
        env = "EXAV_RENDER_MAX_EXTRACTED_BYTES",
        value_name = "SIZE|off"
    )]
    max_extracted_bytes: Option<String>,

    /// Most entities read from a drawing, block contents included (default
    /// 1000000). The rest are left out. `off` or `0` sets no limit.
    #[arg(
        long = "max-entities",
        env = "EXAV_RENDER_MAX_ENTITIES",
        value_name = "N|off"
    )]
    max_entities: Option<String>,

    /// Most strokes and fill corners one layout of a drawing makes (default
    /// 8000000). The rest is left out. `off` or `0` sets no limit.
    #[arg(
        long = "max-primitives",
        env = "EXAV_RENDER_MAX_PRIMITIVES",
        value_name = "N|off"
    )]
    max_primitives: Option<String>,

    /// Most bytes the compressed sections of a DWG may expand to, with K/M/G/T
    /// suffixes (default 512M). A longer file is not drawn. `off` or `0` sets
    /// no limit.
    #[arg(
        long = "max-decompressed-bytes",
        env = "EXAV_RENDER_MAX_DECOMPRESSED_BYTES",
        value_name = "SIZE|off"
    )]
    max_decompressed_bytes: Option<String>,

    /// Most font files read from the `--fonts` directories (default 1000). More
    /// is an error. `off` or `0` sets no limit.
    #[arg(
        long = "max-font-files",
        env = "EXAV_RENDER_MAX_FONT_FILES",
        value_name = "N|off"
    )]
    max_font_files: Option<String>,
}

/// A number with, for a size, an optional K/M/G/T suffix (base 1024). `off`
/// and `0` are no limit.
fn limit(flag: &str, value: &str, size: bool) -> Result<Option<u64>, String> {
    let s = value.trim();
    if s.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let (digits, shift) = match s.char_indices().last() {
        Some((i, 'k' | 'K')) if size => (&s[..i], 10),
        Some((i, 'm' | 'M')) if size => (&s[..i], 20),
        Some((i, 'g' | 'G')) if size => (&s[..i], 30),
        Some((i, 't' | 'T')) if size => (&s[..i], 40),
        _ => (s, 0),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1 << shift))
        .map(|n| (n != 0).then_some(n))
        .ok_or_else(|| {
            let what = if size { "a size" } else { "a number" };
            format!("{flag}: expected {what} or `off`, got `{s}`")
        })
}

/// The limit of `flag`, `default` when not given.
fn given(
    value: &Option<String>,
    flag: &str,
    default: u64,
    size: bool,
) -> Result<Option<u64>, String> {
    value
        .as_ref()
        .map_or(Ok(Some(default)), |v| limit(flag, v, size))
}

impl Cli {
    fn max_entities(&self) -> Result<Option<u64>, String> {
        given(&self.max_entities, "--max-entities", 1_000_000, false)
    }

    fn max_xrefs(&self) -> Result<Option<u64>, String> {
        given(&self.max_xrefs, "--max-xrefs", 64, false)
    }

    fn max_font_files(&self) -> Result<Option<u64>, String> {
        given(&self.max_font_files, "--max-font-files", 1000, false)
    }

    fn max_primitives(&self) -> Result<Option<u64>, String> {
        given(&self.max_primitives, "--max-primitives", 8_000_000, false)
    }

    fn max_decompressed_bytes(&self) -> Result<Option<u64>, String> {
        given(
            &self.max_decompressed_bytes,
            "--max-decompressed-bytes",
            512 << 20,
            true,
        )
    }

    fn limits(&self) -> Result<DrawLimits, String> {
        let mut limits = DrawLimits::default();
        let set = |into: &mut Option<u64>, flag, value: &Option<String>, size| {
            if let Some(v) = value {
                *into = limit(flag, v, size)?;
            }
            Ok::<_, String>(())
        };
        set(
            &mut limits.max_output_pixels,
            "--max-output-pixels",
            &self.max_output_pixels,
            false,
        )?;
        set(
            &mut limits.max_picture_pixels,
            "--max-picture-pixels",
            &self.max_picture_pixels,
            false,
        )?;
        set(
            &mut limits.max_buffer_bytes,
            "--max-object-bytes",
            &self.max_object_bytes,
            true,
        )?;
        set(
            &mut limits.max_scene_bytes,
            "--max-scene-bytes",
            &self.max_scene_bytes,
            true,
        )?;
        set(
            &mut limits.max_extracted_bytes,
            "--max-extracted-bytes",
            &self.max_extracted_bytes,
            true,
        )?;
        if let Some(v) = &self.max_page_secs {
            limits.max_page_time = limit("--max-page-secs", v, false)?.map(Duration::from_secs);
        }
        Ok(limits)
    }
}

/// `1,4-6` as ranges of page numbers from 1.
fn page_ranges(name: &str, list: &str) -> Result<Vec<RangeInclusive<u32>>, String> {
    let bad = || format!("{name}: expected numbers and ranges like `1,4-6`, got `{list}`");
    list.split(',')
        .map(|part| {
            let (from, to) = part.split_once('-').unwrap_or((part, part));
            let number = |s: &str| s.trim().parse::<u32>().ok().filter(|&n| n > 0);
            match (number(from), number(to)) {
                (Some(from), Some(to)) if from <= to => Ok(from..=to),
                _ => Err(bad()),
            }
        })
        .collect()
}

fn read_all(cli: &Cli, limits: &DrawLimits) -> Result<Vec<u8>, String> {
    let shown = cli.file.display();
    let source: Box<dyn Read> = if cli.file == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(&cli.file).map_err(|e| format!("{shown}: {e}"))?)
    };
    let max = limits.max_extracted_bytes.unwrap_or(u64::MAX);
    let mut data = Vec::new();
    source
        .take(max.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| format!("{shown}: {e}"))?;
    if data.len() as u64 > max {
        return Err(format!("{shown}: over --max-extracted-bytes"));
    }
    Ok(data)
}

fn is_pdf(data: &[u8]) -> bool {
    data[..data.len().min(1024)]
        .windows(5)
        .any(|w| w == b"%PDF-")
}

/// The passwords of `--passwords-from`.
fn passwords(cli: &Cli, limits: &DrawLimits) -> Result<Vec<String>, String> {
    let Some(list) = &cli.passwords_from else {
        return Ok(Vec::new());
    };
    let max = limits.max_buffer_bytes.unwrap_or(u64::MAX);
    exav_unpack::read_password_list(list, max)
        .map_err(|e| format!("--passwords-from {}: {e}", list.display()))
}

/// Opens with no password, then with each of `--passwords-from`.
fn open(cli: &Cli, mut data: Vec<u8>, limits: &DrawLimits) -> Result<Pdf<'static>, String> {
    let mut passwords = self::passwords(cli, limits)?;
    passwords.insert(0, String::new());
    let last = passwords.len() - 1;
    for (i, password) in passwords.iter().enumerate() {
        let data = if i == last {
            std::mem::take(&mut data)
        } else {
            data.clone()
        };
        match load(data, Some(password), limits) {
            Ok(pdf) => return Ok(pdf),
            Err(OpenError::Password) if i < last => {}
            Err(e) => return Err(format!("{}: {e}", cli.file.display())),
        }
    }
    unreachable!("the last password returns")
}

/// A file written beside its final name, removed unless it takes it.
struct Partial {
    path: PathBuf,
    named: bool,
}

impl Partial {
    fn create(target: &Path) -> io::Result<(Self, File)> {
        let mut name = std::ffi::OsString::from(".");
        name.push(target.file_name().unwrap_or_default());
        name.push(format!(".{}.tmp", std::process::id()));
        let path = target.with_file_name(name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        Ok((Self { path, named: false }, file))
    }

    fn rename(mut self, target: &Path) -> io::Result<()> {
        fs::rename(&self.path, target)?;
        self.named = true;
        Ok(())
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        if !self.named {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// The view of `--view`, held to `--max-object-bytes`.
fn read_view(cli: &Cli, limits: &DrawLimits, of: view::Of) -> Result<view::View, String> {
    let Some(text) = &cli.view else {
        return Ok(view::View::default());
    };
    let max = limits.max_buffer_bytes.unwrap_or(u64::MAX);
    let from = text.strip_prefix('@').unwrap_or(text);
    let source: Box<dyn Read> = if from == "-" {
        if cli.file == Path::new("-") {
            return Err("--view -: standard input is the file to draw".into());
        }
        Box::new(io::stdin().lock())
    } else if from.len() < text.len() {
        Box::new(File::open(from).map_err(|e| format!("--view {from}: {e}"))?)
    } else {
        Box::new(text.as_bytes())
    };
    let mut json = Vec::new();
    source
        .take(max.saturating_add(1))
        .read_to_end(&mut json)
        .map_err(|e| format!("--view: {e}"))?;
    if json.len() as u64 > max {
        return Err("--view: over --max-object-bytes".into());
    }
    view::parse(&json, of).map_err(|e| format!("--view: {e}"))
}

/// The RGB bytes of the RGBA pixels of `rows`, written into `rgb`. A fixed
/// width a pixel lets the compiler copy several at a time.
fn drop_alpha<'a>(rows: &[u8], rgb: &'a mut Vec<u8>) -> &'a [u8] {
    let pixels = rows.as_chunks::<4>().0;
    rgb.resize(pixels.len() * 3, 0);
    for (out, p) in rgb.as_chunks_mut::<3>().0.iter_mut().zip(pixels) {
        *out = [p[0], p[1], p[2]];
    }
    rgb
}

fn not_written(e: impl std::fmt::Display) -> String {
    format!("cannot write the picture: {e}")
}

/// A PNG file of eight bits a sample, at the level of `--compression`.
fn png_writer<'a>(
    cli: &Cli,
    out: &'a mut dyn Write,
    [width, height]: [u32; 2],
    color: png::ColorType,
) -> Result<png::Writer<&'a mut dyn Write>, String> {
    let mut encoder = png::Encoder::new(out, width, height);
    encoder.set_color(color);
    encoder.set_depth(png::BitDepth::Eight);
    set_level(&mut encoder, cli.compression);
    encoder.write_header().map_err(not_written)
}

/// Draws `part` of a scene as PNG into `out`; returns what is missing.
fn write_png(
    cli: &Cli,
    scene: &Scene<'_>,
    part: &PageView,
    limits: &DrawLimits,
    deadline: Option<Instant>,
    out: &mut dyn Write,
) -> Result<Vec<Gap>, String> {
    let channels = if part.background[3] == 255 { 3 } else { 4 };
    let color = if channels == 3 {
        png::ColorType::Rgb
    } else {
        png::ColorType::Rgba
    };
    let mut writer = png_writer(cli, out, [part.width, part.height], color)?;
    let mut stream = writer.stream_writer().map_err(not_written)?;
    let failed = Cell::new(None);
    let mut rgb = Vec::new();
    let gaps = draw_bands(
        scene,
        part,
        limits,
        &|| deadline.is_some_and(|end| Instant::now() >= end),
        &mut |rows| {
            let pixels = if channels == 4 {
                rows
            } else {
                drop_alpha(rows, &mut rgb)
            };
            stream
                .write_all(pixels)
                .map_err(|e| failed.set(Some(e)))
                .is_ok()
        },
    )
    .map_err(|g| g.to_string())?;
    if let Some(e) = failed.take() {
        return Err(not_written(e));
    }
    stream.finish().map_err(not_written)?;
    Ok(gaps)
}

/// The size of `--width`, `--dpi` or `--scale`.
fn size_flag(cli: &Cli) -> Option<Size> {
    match (cli.width, cli.dpi, cli.scale) {
        (Some(width), ..) => Some(Size::Width(width)),
        (_, Some(dpi), _) => Some(Size::Scale(dpi / 72.0)),
        (.., Some(scale)) => Some(Size::Scale(scale)),
        _ => None,
    }
}

fn check_pixels(width: u32, height: u32, limits: &DrawLimits) -> Result<(), String> {
    let pixels = u64::from(width) * u64::from(height);
    if limits.max_output_pixels.is_some_and(|max| pixels > max) {
        return Err(format!(
            "{width} x {height} pixels is over --max-output-pixels"
        ));
    }
    Ok(())
}

/// Draws one page as PNG into `out`; returns whether it is whole.
fn draw_page(
    cli: &Cli,
    asked: &view::View,
    document: &Document<'_>,
    number: u32,
    hidden: &Option<HashSet<LayerId>>,
    out: &mut dyn Write,
) -> Result<bool, String> {
    let limits = document.limits();
    // One deadline for reading the page and for drawing all its bands.
    let deadline = limits
        .max_page_time
        .and_then(|t| Instant::now().checked_add(t));
    let size = document
        .page_size(number - 1)
        .ok_or("there is no such page")?;
    let use_ = if asked.print { Use::Print } else { Use::Screen };
    let scene = document
        .scene(number - 1, use_)
        .map_err(|g| g.to_string())?;
    let flag = size_flag(cli).or((!asked.has_size()).then_some(Size::Scale(1.0)));
    let plan = view::plan(asked, size, flag, limits.max_output_pixels)?;
    check_pixels(plan.width, plan.height, limits)?;
    let part = PageView {
        scale: plan.scale,
        origin: plan.origin,
        width: plan.width,
        height: plan.height,
        background: asked.background.unwrap_or([255; 4]),
        hidden_layers: hidden.clone(),
    };
    let gaps = write_png(cli, &scene, &part, limits, deadline, out)?;
    for gap in &gaps {
        eprintln!("exav-render: page {number}: {gap}");
    }
    Ok(gaps.is_empty())
}

/// The layers a PDF's pages leave out once `--view` names some: those the file
/// hides for this use, changed as asked. A name it has on several layers means
/// all of them. `None` when the view names none.
fn hidden_layers(pdf: &Pdf<'_>, asked: &view::View) -> Result<Option<HashSet<LayerId>>, String> {
    if asked.layers.is_empty() {
        return Ok(None);
    }
    let layers = Model::new(pdf).layers(&Bounds::default()).value;
    let mut hidden = layers.hidden(asked.print);
    for (name, shown) in &asked.layers {
        let mut named = layers.groups.iter().filter(|l| l.name == *name).peekable();
        if named.peek().is_none() {
            return Err(format!("no layer \"{name}\""));
        }
        for layer in named {
            if *shown {
                hidden.remove(&layer.id);
            } else {
                hidden.insert(layer.id);
            }
        }
    }
    Ok(Some(
        hidden
            .into_iter()
            .map(|id| LayerId(id.obj_number, id.gen_number))
            .collect(),
    ))
}

/// Writes one picture with `draw` to `target`, or to standard output.
fn write_picture(
    target: Option<&Path>,
    draw: impl FnOnce(&mut dyn Write) -> Result<bool, String>,
) -> Result<bool, String> {
    let Some(target) = target else {
        let mut out = BufWriter::new(io::stdout().lock());
        let whole = draw(&mut out)?;
        out.flush()
            .map_err(|e| format!("cannot write to standard output: {e}"))?;
        return Ok(whole);
    };
    let at = |e: io::Error| format!("{}: {e}", target.display());
    let (partial, file) = Partial::create(target).map_err(at)?;
    let mut out = BufWriter::new(file);
    let whole = draw(&mut out)?;
    out.into_inner().map_err(|e| at(e.into_error()))?;
    partial.rename(target).map_err(at)?;
    Ok(whole)
}

/// `--thumbnail`: what [`thumbnail::render`] gives, written to `--output`.
/// The limits are those of the other pictures.
fn run_thumbnail(cli: &Cli, size: thumbnail::Size) -> Result<u8, String> {
    let drawing = cli.limits()?;
    let limits = thumbnail::Limits {
        time: drawing.max_page_time,
        // The box asked for is bounded by --max-output-pixels, checked below.
        max_edge: None,
        max_pixels: drawing.max_picture_pixels,
        max_bytes: drawing.max_buffer_bytes,
        max_scene_bytes: drawing.max_scene_bytes,
        max_input_bytes: drawing.max_extracted_bytes,
        max_entities: cli.max_entities()?,
        max_primitives: cli.max_primitives()?,
        max_decompressed_bytes: cli.max_decompressed_bytes()?,
        max_font_files: cli.max_font_files()?,
    };
    check_pixels(size.width, size.height, &drawing)?;
    let target = targets(cli, &[1])?;
    let target = target.first().and_then(Option::as_deref);
    let data = read_all(cli, &drawing)?;
    let mut fonts =
        thumbnail::Fonts::load(&cli.fonts, &limits).map_err(|e| format!("--fonts {e}"))?;
    let passwords = passwords(cli, &drawing)?;
    let made = thumbnail::render(&data, size, &limits, &mut fonts, &passwords)
        .map_err(|reason| format!("{}: no thumbnail: {reason}", cli.file.display()))?;
    write_picture(target, |out| {
        out.write_all(&made.png).map_err(not_written)?;
        Ok(true)
    })?;
    if made.gaps {
        eprintln!("exav-render: part of the content is missing from the picture");
    }
    Ok(if made.gaps { WITH_GAPS } else { WHOLE })
}

/// The file of `names`, listed by their lower case, that a reference means. The
/// drawing wrote a path of the machine that made it, of which only the last
/// part is used, matched without regard to case when no name is equal; `.dwg`
/// is added to a part with no extension, as in the viewer.
fn referenced<'a>(names: &'a HashMap<String, Vec<String>>, reference: &str) -> Option<&'a str> {
    // `:` too: `C:name` is a name on drive C.
    let last = reference.rsplit(['/', '\\', ':']).next()?;
    let find = |wanted: &str| {
        let alike = names.get(&wanted.to_lowercase())?;
        alike.iter().find(|n| *n == wanted).or(alike.first())
    };
    find(last)
        .or_else(|| {
            (!last.contains('.'))
                .then(|| find(&format!("{last}.dwg")))
                .flatten()
        })
        .map(String::as_str)
}

/// The bytes of the file `name` of the folder `root` (a canonical path): an
/// ordinary file that is in it once links are followed.
fn read_within(root: &Path, name: &str, max: u64) -> Result<Vec<u8>, String> {
    let file = root.join(name).canonicalize().map_err(|e| e.to_string())?;
    if !file.starts_with(root) {
        return Err("a link out of the folder".into());
    }
    // A FIFO would wait for a writer.
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("not a file".into());
    }
    let mut data = Vec::new();
    File::open(&file)
        .and_then(|f| f.take(max.saturating_add(1)).read_to_end(&mut data))
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > max {
        return Err("over --max-extracted-bytes".into());
    }
    Ok(data)
}

/// Binds into `document` the drawings its external references name, from the
/// folder of `--xrefs`. One that is not found or not read is left out, and
/// counted by [`draw::left_out`].
fn bind_xrefs(
    cli: &Cli,
    folder: &Path,
    document: &mut DwgDocument,
    reader: &exav_render::cad::Limits,
    limits: &DrawLimits,
) -> Result<(), String> {
    let at = |e: io::Error| format!("--xrefs {}: {e}", folder.display());
    let root = folder.canonicalize().map_err(at)?;
    let mut names = Vec::new();
    for entry in fs::read_dir(&root).map_err(at)? {
        if let Ok(name) = entry.map_err(at)?.file_name().into_string() {
            names.push(name);
        }
    }
    names.sort();
    let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
    for name in names {
        by_name.entry(name.to_lowercase()).or_default().push(name);
    }
    let max_files = cli.max_xrefs()?.unwrap_or(u64::MAX);
    let max_bytes = limits.max_extracted_bytes.unwrap_or(u64::MAX);
    let mut read = 0;
    // The paths that fill nothing.
    let mut failed = HashSet::new();
    // A drawing bound in may refer to others, and to one already read: the
    // paths are listed again after each round. A round that binds nothing is
    // the last, and each binding goes one level deeper into a bounded depth.
    loop {
        let mut filled = false;
        for path in document.xref_paths() {
            let key = path.to_ascii_lowercase();
            if failed.contains(&key) {
                continue;
            }
            let Some(name) = referenced(&by_name, &path) else {
                failed.insert(key);
                continue;
            };
            if read == max_files {
                eprintln!("exav-render: --max-xrefs: the other drawings referred to are not read");
                return Ok(());
            }
            read += 1;
            let bound = read_within(&root, name, max_bytes).and_then(|data| {
                document
                    .attach_xref(&path, &data, reader)
                    .map_err(|e| e.to_string())
            });
            match bound {
                Ok(0) => {
                    failed.insert(key);
                }
                Ok(_) => filled = true,
                Err(e) => {
                    eprintln!("exav-render: --xrefs: {name:?}: {e}");
                    failed.insert(key);
                }
            }
        }
        if !filled {
            return Ok(());
        }
    }
}

/// What the drawing shows when no region is asked ([`draw::whole`]).
fn whole_drawing(drawing: &Drawing) -> view::Rect {
    let [x, y, width, height] = draw::whole(drawing);
    view::Rect {
        x,
        y,
        width,
        height,
    }
}

/// A distance to read: whole units, or powers of ten past a billion.
fn units(v: f64) -> String {
    if v < 1.0 {
        format!("{v:.2}")
    } else if v < 1e9 {
        format!("{v:.0}")
    } else {
        format!("{v:.1e}")
    }
}

fn run_drawing(cli: &Cli, data: &[u8], limits: &DrawLimits) -> Result<u8, String> {
    if cli.page.is_some() {
        return Err("--page: not for a drawing; a layout is named in --view".into());
    }
    let asked = read_view(cli, limits, view::Of::Drawing)?;
    let shown = cli.file.display();
    let deadline = limits
        .max_page_time
        .and_then(|t| Instant::now().checked_add(t));
    let buffer = limits.max_buffer_bytes.unwrap_or(u64::MAX);
    let mut reader = exav_render::cad::limits_within(buffer);
    reader.max_entities = cli
        .max_entities()?
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    reader.max_decompressed_bytes = cli.max_decompressed_bytes()?.unwrap_or(u64::MAX);
    let mut document =
        DwgDocument::parse_with(data, &reader).map_err(|e| format!("{shown}: {e}"))?;
    if let Some(folder) = &cli.xrefs {
        bind_xrefs(cli, folder, &mut document, &reader, limits)?;
    }

    let layout = asked.layout.as_deref().unwrap_or("");
    if !layout.is_empty()
        && !document
            .layouts()
            .iter()
            .any(|l| !l.is_model && l.name == layout)
    {
        return Err(format!("{shown}: no layout \"{layout}\""));
    }
    let background = asked.background.unwrap_or([255; 4]);
    // What indexed colours and ink are chosen against: the background, or the
    // viewer's light ground where there is none.
    let ground = match background {
        [_, _, _, 0] => [255; 3],
        [r, g, b, _] => [r, g, b],
    };
    let budget = cli
        .max_primitives()?
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let drawing =
        document.tessellate_within((!layout.is_empty()).then_some(layout), Some(ground), budget);
    if let Some(name) = draw::unknown_layer(&drawing, &asked.layers) {
        return Err(format!("{shown}: no layer \"{name}\""));
    }
    let mm = drawing.sheet.mm_per_unit;
    let points_per_unit = (mm > 0.0).then_some(mm * 72.0 / 25.4);
    let plan = view::plan_drawing(
        &asked,
        whole_drawing(&drawing),
        points_per_unit,
        size_flag(cli),
        limits.max_output_pixels,
    )?;
    check_pixels(plan.width, plan.height, limits)?;
    // Past a few f32 steps of the coordinates a pixel, vertices snap and lines
    // wobble (`checkScale`).
    let [min_x, min_y, max_x, max_y] = drawing.extents.map(f64::from);
    let size = (max_x - min_x).max(max_y - min_y).max(1e-9);
    let reach = [min_x, min_y, max_x, max_y]
        .into_iter()
        .fold(size, |m, v| m.max(v.abs()));
    if plan.units < reach * (-21f64).exp2() {
        return Err("the region is too small for the drawing's precision".into());
    }
    let picture = Picture {
        width: plan.width,
        height: plan.height,
        center: plan.center,
        units: plan.units,
        ground,
        opaque: background[3] == 255,
        lineweight: if asked.scaled {
            Lineweight::Scaled
        } else {
            Lineweight::Screen
        },
        layers: asked.layers.clone(),
    };
    let max = limits.max_buffer_bytes.unwrap_or(u64::MAX);
    let mut fonts = fonts::drawing(&cli.fonts, cli.max_font_files()?, max)
        .map_err(|e| format!("--fonts {e}"))?;
    let (scene, missing) = draw::scene(&drawing, &picture, &mut fonts, limits);
    let part = PageView {
        scale: 1.0,
        origin: [0.0, 0.0],
        width: plan.width,
        height: plan.height,
        background,
        hidden_layers: None,
    };
    let targets = targets(cli, &[1])?;
    let target = targets.first().and_then(Option::as_deref);
    let whole = write_picture(target, |out| {
        let gaps = write_png(cli, &scene, &part, limits, deadline, out)?;
        for gap in &gaps {
            eprintln!("exav-render: {gap}");
        }
        for c in &missing.0 {
            eprintln!("exav-render: no font has U+{:04X}", u32::from(*c));
        }
        let left = draw::left_out(&drawing);
        for line in &left {
            eprintln!("exav-render: {line}");
        }
        // Said, but not a gap: the drawing is whole, the picture framed.
        let w = &drawing.warnings;
        if asked.region.is_none() && w.outside_view > 0 {
            eprintln!(
                "exav-render: entities outside the picture: {}, up to {} drawing units away",
                w.outside_view,
                units(w.outside_reach)
            );
        }
        Ok(gaps.is_empty() && left.is_empty())
    })?;
    Ok(if whole { WHOLE } else { WITH_GAPS })
}

/// The file of each page, `None` for standard output.
fn targets(cli: &Cli, pages: &[u32]) -> Result<Vec<Option<PathBuf>>, String> {
    if cli.output == Path::new("-") {
        return match pages.len() {
            1 => Ok(vec![None]),
            _ => Err("-o -: standard output takes one page".into()),
        };
    }
    let pattern = cli.output.to_str().filter(|name| name.contains("%d"));
    if pattern.is_none() && pages.len() > 1 {
        return Err("-o: several pages need `%d` in the file name, as in `page-%d.png`".into());
    }
    pages
        .iter()
        .map(|page| {
            let path = match pattern {
                Some(name) => PathBuf::from(name.replace("%d", &page.to_string())),
                None => cli.output.clone(),
            };
            if !cli.force && path.symlink_metadata().is_ok() {
                return Err(format!(
                    "{}: the file exists (--force overwrites it)",
                    path.display()
                ));
            }
            Ok(Some(path))
        })
        .collect()
}

/// The pages asked for, and the name of the option that says them.
fn asked_pages(
    cli: &Cli,
    asked: &view::View,
) -> Result<(&'static str, Vec<RangeInclusive<u32>>), String> {
    let (from, list) = match (&cli.page, &asked.pages) {
        (Some(list), _) => ("--page", list.as_str()),
        (None, Some(list)) => ("pages", list.as_str()),
        (None, None) => ("--page", "1"),
    };
    Ok((from, page_ranges(from, list)?))
}

fn run(cli: &Cli) -> Result<u8, String> {
    if let Some(size) = cli.thumbnail {
        return run_thumbnail(cli, size);
    }
    let limits = cli.limits()?;
    let data = read_all(cli, &limits)?;
    if Kind::detect(&data).is_some() {
        return run_drawing(cli, &data, &limits);
    }
    #[cfg(feature = "office-draw")]
    if let Some(kind) = office::kind(&data) {
        return office::run(cli, &data, kind, &limits);
    }
    if !is_pdf(&data) {
        let known = if cfg!(feature = "office-draw") {
            "PDF, DWG, DXF or Office file"
        } else {
            "PDF, DWG or DXF"
        };
        return Err(format!("{}: not a {known}", cli.file.display()));
    }
    if cli.xrefs.is_some() {
        return Err("--xrefs: not for a PDF".into());
    }
    let asked = read_view(cli, &limits, view::Of::Pdf)?;
    let (from, ranges) = asked_pages(cli, &asked)?;
    let pdf = open(cli, data, &limits)?;
    let hidden = hidden_layers(&pdf, &asked)?;
    let document = Document::new(&pdf, limits);
    let max = document.limits().max_buffer_bytes.unwrap_or(u64::MAX);
    let fonts =
        fonts::pdf(&cli.fonts, cli.max_font_files()?, max).map_err(|e| format!("--fonts {e}"))?;
    document.set_font_source(Some(Arc::new(fonts)));
    let count = document.page_count();
    let mut pages = Vec::new();
    for range in ranges {
        if *range.end() > count {
            return Err(format!(
                "{from} {}: the file has {count} page(s)",
                range.end()
            ));
        }
        pages.extend(range);
        // Each page once: a repeated range adds nothing and costs memory.
        pages.sort_unstable();
        pages.dedup();
    }
    let targets = targets(cli, &pages)?;
    let mut status = WHOLE;
    for (&number, target) in pages.iter().zip(&targets) {
        let written = write_picture(target.as_deref(), |out| {
            draw_page(cli, &asked, &document, number, &hidden, out)
        });
        match written {
            Ok(true) => {}
            Ok(false) => status = status.max(WITH_GAPS),
            Err(e) => {
                eprintln!("exav-render: page {number}: not drawn: {e}");
                status = NOT_DRAWN;
            }
        }
    }
    Ok(status)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let status = match catch_unwind(AssertUnwindSafe(|| run(&cli))) {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => {
            eprintln!("exav-render: {e}");
            NOT_DRAWN
        }
        Err(_) => {
            eprintln!("exav-render: the renderer failed, and the failure was contained");
            NOT_DRAWN
        }
    };
    ExitCode::from(status)
}
