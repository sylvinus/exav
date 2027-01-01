//! A view of a page as JSON, for the `exav-render` command: the `RasterOptions`
//! of @exav/viewer (`ts/core/types.ts`), with `pages` and `layers` for what
//! the viewer says by a call. Names, meanings and refusals are the viewer's
//! (`ts/core/pictures.ts`, `ts/cad/raster.ts`). Only what the file has is
//! taken.

use crate::formats::json::{self, Value};

/// The names of `RasterOptions`.
pub const OPTIONS: [&str; 10] = [
    "longEdge",
    "width",
    "height",
    "region",
    "layout",
    "fit",
    "lineweight",
    "use",
    "background",
    "signal",
];
/// The names of a rectangle region (`RasterRect`).
pub const RECT: [&str; 4] = ["x", "y", "width", "height"];
/// The names of a camera region (`CameraRegion`).
pub const CAMERA: [&str; 5] = ["position", "target", "up", "projection", "aspect"];
/// The names that are not of `RasterOptions`.
pub const ELSEWHERE: [&str; 2] = ["pages", "layers"];

/// The largest coordinate or size taken, as the viewer's.
const BOUND: f64 = 1e15;
const MAX_SIZE: f64 = 1e9;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Fit {
    #[default]
    Contain,
    Cover,
}

/// A rectangle: of a page, in fractions of it from its top left; of a drawing,
/// in its units with y up.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl Rect {
    pub const PAGE: Self = Self {
        x: 0.0,
        y: 0.0,
        width: 1.0,
        height: 1.0,
    };
}

#[derive(Debug, Default, PartialEq)]
pub struct View {
    pub long_edge: Option<f64>,
    pub width: Option<f64>,
    pub height: Option<f64>,
    pub region: Option<Rect>,
    pub fit: Fit,
    /// `use` is "print".
    pub print: bool,
    /// Straight RGBA behind the page.
    pub background: Option<[u8; 4]>,
    /// As `--page` takes them.
    pub pages: Option<String>,
    /// A drawing's layout; model space without one.
    pub layout: Option<String>,
    /// `lineweight` is "scaled".
    pub scaled: bool,
    /// Layers shown or hidden apart from what the file says, by name.
    pub layers: Vec<(String, bool)>,
}

impl View {
    pub fn has_size(&self) -> bool {
        self.long_edge.is_some() || self.width.is_some() || self.height.is_some()
    }
}

/// The size of a picture, and the region it shows.
#[derive(Debug, PartialEq)]
pub struct Plan {
    /// Pixels a point.
    pub scale: f64,
    /// Where the picture starts, in pixels of the page at `scale`.
    pub origin: [f64; 2],
    pub width: u32,
    pub height: u32,
}

/// A size asked for on the command line, which stands in for the view's.
#[derive(Debug, Clone, Copy)]
pub enum Size {
    /// Pixels a point.
    Scale(f64),
    Width(u32),
}

fn members<'a>(value: &'a Value, what: &str) -> Result<&'a [(String, Value)], String> {
    let Value::Obj(members) = value else {
        return Err(format!("{what} is a JSON object"));
    };
    for (i, (name, _)) in members.iter().enumerate() {
        if members[..i].iter().any(|(n, _)| n == name) {
            return Err(format!("`{name}` is given twice"));
        }
    }
    Ok(members)
}

fn size(name: &str, value: &Value) -> Result<f64, String> {
    value
        .f64()
        .filter(|&n| n > 0.0 && n <= MAX_SIZE)
        .ok_or_else(|| format!("{name} must be a positive number"))
}

fn region(value: &Value, kind: &str) -> Result<Rect, String> {
    if value.str() == Some("current") {
        return Err("region \"current\": nothing is in view to draw".into());
    }
    let members = members(value, "region")?;
    if let Some((name, _)) = members
        .iter()
        .find(|(n, _)| !RECT.contains(&n.as_str()) && !CAMERA.contains(&n.as_str()))
    {
        return Err(format!("`region.{name}`: not a name of a region"));
    }
    if members.iter().any(|(n, _)| CAMERA.contains(&n.as_str())) {
        return Err(format!("region: a camera is not for {kind}"));
    }
    let number = |name| {
        value
            .get(name)
            .and_then(Value::f64)
            .filter(|n| n.abs() <= BOUND)
    };
    match (number("x"), number("y"), number("width"), number("height")) {
        (Some(x), Some(y), Some(width), Some(height)) if width > 0.0 && height > 0.0 => Ok(Rect {
            x,
            y,
            width,
            height,
        }),
        _ => Err("region is a rectangle: x, y, and a width and height over 0".into()),
    }
}

/// `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, `rgb()`, `rgba()` or
/// `transparent`.
fn colour(text: &str) -> Option<[u8; 4]> {
    if text == "transparent" {
        return Some([0; 4]);
    }
    if let Some(hex) = text.strip_prefix('#') {
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let (per, count) = match hex.len() {
            3 | 4 => (1, hex.len()),
            6 | 8 => (2, hex.len() / 2),
            _ => return None,
        };
        let mut out = [255; 4];
        for (i, channel) in out.iter_mut().enumerate().take(count) {
            let n = u8::from_str_radix(&hex[i * per..(i + 1) * per], 16).ok()?;
            *channel = if per == 1 { n * 17 } else { n };
        }
        return Some(out);
    }
    let lower = text.to_ascii_lowercase();
    let inside = lower
        .strip_prefix("rgba(")
        .or_else(|| lower.strip_prefix("rgb("))?
        .strip_suffix(')')?;
    let parts: Vec<&str> = inside
        .split(|c: char| c.is_ascii_whitespace() || c == ',' || c == '/')
        .filter(|p| !p.is_empty())
        .collect();
    if !matches!(parts.len(), 3 | 4) {
        return None;
    }
    let mut out = [255; 4];
    for (i, part) in parts.iter().enumerate() {
        // A channel counts to 255 and an opacity to 1; either may be a percent.
        let full = if i < 3 { 255.0 } else { 1.0 };
        let (number, unit) = match part.strip_suffix('%') {
            Some(number) => (number, 100.0),
            None => (*part, full),
        };
        let n: f64 = number.parse().ok().filter(|n: &f64| n.is_finite())?;
        out[i] = (n / unit * 255.0).round().clamp(0.0, 255.0) as u8;
    }
    Some(out)
}

/// What a view is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Of {
    Pdf,
    Drawing,
    /// Pages, sheets or slides.
    Office,
}

/// Reads a view. A name that is not known, or that what it is of has no use
/// for, is an error that names it.
pub fn parse(bytes: &[u8], of: Of) -> Result<View, String> {
    let root = json::parse(bytes).map_err(|e| format!("not JSON: {e}"))?;
    let mut view = View::default();
    let kind = match of {
        Of::Pdf => "a PDF",
        Of::Drawing => "a drawing",
        Of::Office => "an Office file",
    };
    for (name, value) in members(&root, "a view")? {
        match name.as_str() {
            "longEdge" => view.long_edge = Some(size(name, value)?),
            "width" => view.width = Some(size(name, value)?),
            "height" => view.height = Some(size(name, value)?),
            "region" => view.region = Some(region(value, kind)?),
            "layout" if of == Of::Drawing => {
                view.layout = Some(value.str().ok_or("layout is a layout's name")?.to_string())
            }
            "lineweight" if of == Of::Drawing => {
                view.scaled = match value.str() {
                    Some("screen") => false,
                    Some("scaled") => true,
                    _ => return Err("lineweight is screen or scaled".into()),
                }
            }
            "layers" if of != Of::Office => {
                for (layer, shown) in members(value, "layers")? {
                    let shown = match shown {
                        Value::Bool(shown) => *shown,
                        _ => return Err(format!("`layers.{layer}` is true or false")),
                    };
                    view.layers.push((layer.clone(), shown));
                }
            }
            "fit" => {
                view.fit = match value.str() {
                    Some("contain") => Fit::Contain,
                    Some("cover") => Fit::Cover,
                    _ => return Err("fit is contain or cover".into()),
                }
            }
            "use" if of == Of::Pdf => {
                view.print = match value.str() {
                    Some("screen") => false,
                    Some("print") => true,
                    _ => return Err("use is screen or print".into()),
                }
            }
            "background" => {
                view.background = Some(value.str().and_then(colour).ok_or(
                    "background is transparent, a hex colour, rgb() or rgba(): \
                     the command reads no other colour",
                )?)
            }
            "pages" if of != Of::Drawing => {
                view.pages = Some(
                    value
                        .str()
                        .ok_or("pages is text such as \"1,4-6\"")?
                        .to_string(),
                )
            }
            "layout" | "lineweight" | "use" | "pages" | "layers" => {
                return Err(format!("`{name}`: not for {kind}"));
            }
            "signal" => return Err("`signal`: a view as JSON has none".into()),
            _ => return Err(format!("`{name}`: not a name of a view")),
        }
    }
    if view.long_edge.is_some() && (view.width.is_some() || view.height.is_some()) {
        return Err("longEdge, or width and height, not both".into());
    }
    Ok(view)
}

/// `rect` changed to a picture whose width over height is `aspect`, about its
/// centre: "contain" grows it, "cover" cuts it. `unit` is the page's size.
fn fit_rect(rect: Rect, aspect: f64, fit: Fit, unit: [f64; 2]) -> Rect {
    let (w, h) = (rect.width * unit[0], rect.height * unit[1]);
    let have = w / h;
    if !(w > 0.0 && h > 0.0) || (have - aspect).abs() <= 1e-9 * aspect {
        return rect;
    }
    let from_height = match fit {
        Fit::Contain => aspect > have,
        Fit::Cover => aspect < have,
    };
    let width = if from_height { h * aspect } else { w } / unit[0];
    let height = if from_height { h } else { w / aspect } / unit[1];
    Rect {
        x: rect.x + (rect.width - width) / 2.0,
        y: rect.y + (rect.height - height) / 2.0,
        width,
        height,
    }
}

/// A whole number of pixels, at least one.
fn pixels(n: f64) -> u32 {
    n.round().max(1.0) as u32
}

/// The size the view asks for of a region whose width over height is `aspect`
/// (`rasterSize`).
fn view_size(view: &View, aspect: f64, max_pixels: Option<u64>) -> Result<(u32, u32), String> {
    if !(aspect.is_finite() && aspect > 0.0) {
        return Err("the region has no size".into());
    }
    Ok(match (view.long_edge, view.width, view.height) {
        (Some(edge), ..) => {
            let edge = f64::from(pixels(edge));
            let (mut w, mut h) = if aspect >= 1.0 {
                (pixels(edge), pixels(edge / aspect))
            } else {
                (pixels(edge * aspect), pixels(edge))
            };
            let all = f64::from(w) * f64::from(h);
            if let Some(max) = max_pixels.filter(|&max| all > max as f64) {
                let k = (max as f64 / all).sqrt();
                w = ((f64::from(w) * k).floor() as u32).max(1);
                h = ((f64::from(h) * k).floor() as u32).max(1);
            }
            (w, h)
        }
        (None, Some(w), Some(h)) => (pixels(w), pixels(h)),
        (None, Some(w), None) => (pixels(w), pixels(f64::from(pixels(w)) / aspect)),
        (None, None, Some(h)) => (pixels(f64::from(pixels(h)) * aspect), pixels(h)),
        (None, None, None) => {
            return Err("a size is needed: longEdge, or width and/or height".into());
        }
    })
}

/// What a picture of a drawing shows.
#[derive(Debug, PartialEq)]
pub struct DrawingPlan {
    pub width: u32,
    pub height: u32,
    /// Drawing units a pixel.
    pub units: f64,
    /// The centre of the picture, in drawing units.
    pub center: [f64; 2],
}

/// The longer side of a drawing's picture when no size is asked and it has no
/// paper.
pub const DRAWING_LONG_EDGE: f64 = 2048.0;

/// The size and region of a picture of a drawing (`planExport` and
/// `exportView`). `full` is what is shown without a region, in drawing units,
/// y up. `points_per_unit` is how many points a drawing unit of a paper layout
/// is, `None` for model space, which has no physical size.
pub fn plan_drawing(
    view: &View,
    full: Rect,
    points_per_unit: Option<f64>,
    asked: Option<Size>,
    max_pixels: Option<u64>,
) -> Result<DrawingPlan, String> {
    let mut region = view.region.unwrap_or(full);
    let asked = match asked {
        None if !view.has_size() && points_per_unit.is_some() => Some(Size::Scale(1.0)),
        asked => asked,
    };
    let (width, height);
    if let Some(asked) = asked {
        let per_unit = match asked {
            Size::Scale(scale) => {
                scale
                    * points_per_unit.ok_or(
                        "--scale and --dpi are for a paper layout: model space has no \
                         physical size, so give --width or a size in --view",
                    )?
            }
            Size::Width(w) => f64::from(w) / region.width,
        };
        if !(per_unit.is_finite() && per_unit > 0.0) {
            return Err("the scale, resolution and width must be over 0".into());
        }
        let side = |units: f64| (units * per_unit - 0.001).ceil().max(1.0) as u32;
        (width, height) = (side(region.width), side(region.height));
    } else {
        let mut view_of = View {
            long_edge: view.long_edge,
            width: view.width,
            height: view.height,
            ..View::default()
        };
        if !view.has_size() {
            view_of.long_edge = Some(DRAWING_LONG_EDGE);
        }
        (width, height) = view_size(&view_of, region.width / region.height, max_pixels)?;
        if view.width.is_some() && view.height.is_some() {
            region = fit_rect(
                region,
                f64::from(width) / f64::from(height),
                view.fit,
                [1.0, 1.0],
            );
        }
    }
    // Whole pixels are a hair off the region's shape, and the picture has one
    // scale: the region is widened by that hair.
    let units = (region.width / f64::from(width)).max(region.height / f64::from(height));
    if !(units.is_finite() && units > 0.0) {
        return Err("the region has no size".into());
    }
    Ok(DrawingPlan {
        width,
        height,
        units,
        center: [
            region.x + region.width / 2.0,
            region.y + region.height / 2.0,
        ],
    })
}

/// The size of a picture of `view`'s region of a page of `page` points.
/// `asked`, when given, stands in for the view's size. A `longEdge` is brought
/// down to `max_pixels`; a `width` and `height` past it are left for the
/// caller to refuse.
pub fn plan(
    view: &View,
    page: [f32; 2],
    asked: Option<Size>,
    max_pixels: Option<u64>,
) -> Result<Plan, String> {
    let page = page.map(f64::from);
    let mut region = view.region.unwrap_or(Rect::PAGE);
    let points = [region.width * page[0], region.height * page[1]];
    let (scale, width, height);
    if let Some(asked) = asked {
        scale = match asked {
            Size::Scale(scale) => scale,
            Size::Width(width) => f64::from(width) / points[0],
        };
        // A size read from a file may be a hair over a whole number of pixels.
        let side = |points: f64| (points * scale - 0.001).ceil().max(1.0) as u32;
        (width, height) = (side(points[0]), side(points[1]));
    } else {
        (width, height) = view_size(view, points[0] / points[1], max_pixels)?;
        if view.width.is_some() && view.height.is_some() {
            region = fit_rect(region, f64::from(width) / f64::from(height), view.fit, page);
        }
        // From the longer side, which rounding changes the least.
        scale = if width >= height {
            f64::from(width) / (region.width * page[0])
        } else {
            f64::from(height) / (region.height * page[1])
        };
    }
    if !(scale.is_finite() && scale > 0.0) {
        return Err("the scale, resolution and width must be over 0".into());
    }
    Ok(Plan {
        scale,
        origin: [region.x * page[0] * scale, region.y * page[1] * scale],
        width,
        height,
    })
}
