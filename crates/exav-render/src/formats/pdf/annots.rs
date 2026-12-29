//! Annotations and form fields. One with an appearance stream is drawn from it;
//! for the others the content is made from their own entries, as pdf.js does
//! (ISO 32000-2 12.5 and 12.7). Values are shown, never editable.

mod bidi;
#[cfg(test)]
pub(super) mod tests;

use std::cell::OnceCell;
use std::collections::HashMap;
use std::f64::consts::{FRAC_PI_2, FRAC_PI_6, PI};
use std::fmt::Write;
use std::rc::Rc;

use exav_unpack::hayro::interpret::{Context, RectExt, StopFn, interpret_annotation};
use exav_unpack::hayro::syntax::Pdf;
use exav_unpack::hayro::syntax::object::dict::keys::{ANNOTS, AP, AS, F, N, RECT, SUBTYPE};
use exav_unpack::hayro::syntax::object::{
    Array, Dict, MaybeRef, Name, Object, ObjectIdentifier, Rect as PdfRect, Stream,
    String as PdfString,
};
use exav_unpack::hayro::syntax::page::{Page, Rotation};
use exav_unpack::pdf::{
    Bounds, Canvas, Code, Field, FieldKind, Fields, Model, Paint, TextFont, Value, Widget,
    decode_text_string, draw_appearance,
};
use kurbo::{Affine, Point, Rect, Vec2};

use super::record::Recorder;
use crate::draw::Gap;

/// What a page is drawn for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Use {
    #[default]
    Screen,
    Print,
}

/// Not to be shown when the subtype is one the standard does not name.
const INVISIBLE: u32 = 1;
/// The annotation types of ISO 32000-1, Table 169, and those PDF 2.0 adds.
const STANDARD: [&[u8]; 28] = [
    b"Text",
    b"Link",
    b"FreeText",
    b"Line",
    b"Square",
    b"Circle",
    b"Polygon",
    b"PolyLine",
    b"Highlight",
    b"Underline",
    b"Squiggly",
    b"StrikeOut",
    b"Stamp",
    b"Caret",
    b"Ink",
    b"Popup",
    b"FileAttachment",
    b"Sound",
    b"Movie",
    b"Widget",
    b"Screen",
    b"PrinterMark",
    b"TrapNet",
    b"Watermark",
    b"3D",
    b"Redact",
    b"Projection",
    b"RichMedia",
];
const HIDDEN: u32 = 2;
const PRINT: u32 = 4;
const NO_ROTATE: u32 = 16;
const NO_VIEW: u32 = 32;
/// The bit of `/Ff` that makes a button a radio button.
const RADIO: u32 = 1 << 15;

/// How far the control points of a quarter of a circle are from its ends.
const KAPPA: f64 = 0.5523;

type Board<'c, 'a, 'l> = Canvas<'c, 'a, Recorder<'a, 'l>>;

struct Index {
    fields: Fields,
    /// The form was not read whole.
    cut: bool,
    /// The field and widget of each widget annotation.
    widgets: HashMap<ObjectIdentifier, (usize, usize)>,
}

/// The form of a document, read once and when first needed.
pub(super) struct Forms<'a> {
    pdf: &'a Pdf<'a>,
    index: OnceCell<Index>,
    /// Whether the icons of notes are drawn.
    pub(super) notes: bool,
}

impl<'a> Forms<'a> {
    pub(super) fn new(pdf: &'a Pdf<'a>) -> Self {
        Self {
            pdf,
            index: OnceCell::new(),
            notes: true,
        }
    }

    fn acro_form(&self) -> Option<Dict<'a>> {
        let xref = self.pdf.xref();
        xref.get::<Dict<'a>>(xref.root_id())?
            .get::<Dict<'a>>(b"AcroForm")
    }

    fn index(&self) -> &Index {
        self.index.get_or_init(|| {
            let read = Model::new(self.pdf).fields(&Bounds::default());
            let fields = read.value;
            let mut widgets = HashMap::new();
            for (f, field) in fields.fields.iter().enumerate() {
                for (w, widget) in field.widgets.iter().enumerate() {
                    if let Some(id) = widget.annotation {
                        widgets.insert(id, (f, w));
                    }
                }
            }
            Index {
                fields,
                cut: read.cut.any(),
                widgets,
            }
        })
    }

    fn widget(&self, annotation: Option<ObjectIdentifier>) -> Option<(&Field, &Widget)> {
        let index = self.index();
        let &(f, w) = index.widgets.get(&annotation?)?;
        let field = &index.fields.fields[f];
        Some((field, &field.widgets[w]))
    }
}

/// What one page's annotations share.
struct Sheet<'a, 'f> {
    forms: &'f Forms<'a>,
    form_resources: Option<Dict<'a>>,
    fonts: HashMap<Vec<u8>, Option<Rc<TextFont<'a>>>>,
    helvetica: Option<Option<Rc<TextFont<'a>>>>,
    any: Option<Option<Rc<TextFont<'a>>>>,
}

/// Draws the annotations of `page` over its content.
pub(super) fn draw<'a>(
    page: &Page<'a>,
    forms: &Forms<'a>,
    use_: Use,
    context: &mut Context<'a>,
    recorder: &mut Recorder<'a, '_>,
    stopped: &dyn Fn() -> bool,
) {
    let Some(annotations) = page.raw().get::<Array<'a>>(ANNOTS) else {
        return;
    };
    let form = forms.acro_form();
    let need_appearances = form
        .as_ref()
        .and_then(|f| f.get::<bool>(b"NeedAppearances"))
        .unwrap_or(false);
    let mut sheet = Sheet {
        forms,
        form_resources: form.and_then(|f| f.get::<Dict<'a>>(b"DR")),
        fonts: HashMap::new(),
        helvetica: None,
        any: None,
    };
    let resources = page.resources();
    for member in annotations.raw_iter() {
        if stopped() {
            break;
        }
        let (id, annot) = match member {
            MaybeRef::Ref(r) => (
                Some(ObjectIdentifier::from(r)),
                forms.pdf.xref().get::<Dict<'a>>(r.into()),
            ),
            MaybeRef::NotRef(Object::Dict(d)) => (None, Some(d)),
            MaybeRef::NotRef(_) => (None, None),
        };
        let Some(annot) = annot else {
            continue;
        };
        let flags = annot.get::<u32>(F).unwrap_or(0);
        let shown = flags & HIDDEN == 0
            && match use_ {
                Use::Screen => flags & NO_VIEW == 0,
                Use::Print => flags & PRINT != 0,
            };
        if !shown {
            continue;
        }
        let kind = annot.get::<Name<'_>>(SUBTYPE);
        let kind = kind.as_ref().map_or(&[][..], |n| n.as_ref());
        if flags & INVISIBLE != 0 && !STANDARD.contains(&kind) {
            continue;
        }
        let widget = kind == b"Widget";
        let regenerate = widget
            && need_appearances
            && forms.widget(id).is_some_and(|(field, _)| {
                matches!(
                    field.kind,
                    FieldKind::Text | FieldKind::ComboBox | FieldKind::ListBox
                ) && !matches!(&field.value, Value::None)
            });
        // A reply is read in the note it answers.
        if kind == b"Text" && (!forms.notes || annot.contains_key(b"IRT")) {
            continue;
        }
        // One whose appearance cannot be drawn is made as one with none: a
        // button that is off and has none for that shows its box, if it has
        // one, and any other annotation in that state nothing.
        let off = off_state(&annot);
        if off && !widget {
            continue;
        }
        // A note behaves as NoRotate whatever its flags say (12.5.6.4).
        let turn = (flags & NO_ROTATE != 0 || kind == b"Text")
            .then(|| annot.get::<PdfRect>(RECT))
            .flatten()
            .and_then(|rect| upright(page.rotation(), rect.to_kurbo()));
        let mut one = |context: &mut Context<'a>, recorder: &mut Recorder<'a, '_>| {
            if !regenerate && !off && interpret_annotation(&annot, &resources, context, recorder) {
                return;
            }
            if widget {
                sheet.widget(&annot, id, context, recorder);
            } else {
                let seen = page.intersected_crop_box();
                let seen = Rect::new(seen.x0, seen.y0, seen.x1, seen.y1);
                sheet.markup(kind, &annot, seen, context, recorder);
            }
        };
        match turn {
            Some(turn) => context.under(turn, recorder, one),
            None => one(context, recorder),
        }
    }
}

/// What keeps an annotation upright on a page turned by `rotation`: a turn the
/// other way about the upper left corner of its box `rect`, in user space.
pub(super) fn upright(rotation: Rotation, rect: Rect) -> Option<Affine> {
    let angle = match rotation {
        Rotation::None => return None,
        Rotation::Horizontal => FRAC_PI_2,
        Rotation::Flipped => PI,
        Rotation::FlippedHorizontal => -FRAC_PI_2,
    };
    let rect = rect.abs();
    Some(Affine::rotate_about(angle, Point::new(rect.x0, rect.y1)))
}

/// Whether the appearance has states and none for the one the annotation is
/// in: a button that is off and draws nothing then.
fn off_state(annot: &Dict<'_>) -> bool {
    let Some(Object::Dict(states)) = annot
        .get::<Dict<'_>>(AP)
        .and_then(|ap| ap.get::<Object<'_>>(N))
    else {
        return false;
    };
    let state = annot.get::<Name<'_>>(AS);
    let state = state.as_ref().map(|s| s.as_ref());
    state.is_none_or(|s| s == b"Off")
        && state.and_then(|s| states.get::<Stream<'_>>(s)).is_none()
        && states.get::<Stream<'_>>(b"Off").is_none()
}

fn numbers(dict: &Dict<'_>, key: &[u8]) -> Vec<f64> {
    dict.get::<Array<'_>>(key).map_or_else(Vec::new, |a| {
        a.iter::<f64>().filter(|n| n.is_finite()).collect()
    })
}

fn text_of(dict: &Dict<'_>, key: &[u8]) -> Option<String> {
    Some(decode_text_string(&dict.get::<PdfString<'_>>(key)?))
}

fn name_of(dict: &Dict<'_>, key: &[u8]) -> Option<Vec<u8>> {
    Some(dict.get::<Name<'_>>(key)?.as_ref().to_vec())
}

/// The colour at `key`: `default` when there is none, nothing when the array is
/// empty or of no known space.
fn color(dict: &Dict<'_>, key: &[u8], default: &[f64]) -> Option<Vec<f64>> {
    let c = if dict.contains_key(key) {
        numbers(dict, key)
    } else {
        default.to_vec()
    };
    matches!(c.len(), 1 | 3 | 4).then_some(c)
}

fn paint_op(color: &[f64], stroke: bool) -> String {
    let op = match (color.len(), stroke) {
        (1, false) => "g",
        (1, true) => "G",
        (3, false) => "rg",
        (3, true) => "RG",
        (_, false) => "k",
        (_, true) => "K",
    };
    let mut out = String::new();
    for c in color {
        let _ = write!(out, "{:.4} ", c.clamp(0.0, 1.0));
    }
    out + op
}

struct Border {
    width: f64,
    dash: Vec<f64>,
    underline: bool,
    /// The strength of a cloudy edge, 0 for a plain one.
    cloud: f64,
    /// The radii of the corners, across and up.
    corners: (f64, f64),
    /// The file says something of a border.
    said: bool,
}

fn border(annot: &Dict<'_>) -> Border {
    let mut out = Border {
        width: 1.0,
        dash: Vec::new(),
        underline: false,
        cloud: 0.0,
        corners: (0.0, 0.0),
        said: false,
    };
    if let Some(bs) = annot.get::<Dict<'_>>(b"BS") {
        out.said = true;
        out.width = bs.get::<f64>(b"W").unwrap_or(1.0);
        match name_of(&bs, b"S").as_deref() {
            Some(b"D") => {
                out.dash = numbers(&bs, b"D");
                if out.dash.is_empty() {
                    out.dash = vec![3.0];
                }
            }
            Some(b"U") => out.underline = true,
            _ => {}
        }
    } else if let Some(array) = annot.get::<Array<'_>>(b"Border") {
        let mut items = array.iter::<Object<'_>>();
        let mut radius = || {
            let number = items.next().and_then(Object::into_number);
            number.map_or(0.0, |n| n.as_f64())
        };
        out.corners = (radius(), radius());
        let width = items.next();
        // Without its three numbers it says nothing.
        out.said = width.is_some();
        let width = width.and_then(Object::into_number);
        out.width = width.map_or(1.0, |n| n.as_f64());
        if let Some(dash) = items.next().and_then(Object::into_array) {
            out.dash = dash.iter::<f64>().take(16).collect();
        }
    }
    out.width = if out.width.is_finite() {
        out.width.max(0.0)
    } else {
        1.0
    };
    out.dash.retain(|n| n.is_finite() && *n >= 0.0);
    out.dash.truncate(16);
    // A dash array of zeros only is not allowed (8.4.3.6): the border it
    // styles is not drawn, as in pdf.js.
    if !out.dash.is_empty() && out.dash.iter().all(|&n| n == 0.0) {
        out.dash.clear();
        out.width = 0.0;
    }
    if let Some(be) = annot.get::<Dict<'_>>(b"BE")
        && name_of(&be, b"S").as_deref() == Some(b"C")
    {
        out.cloud = be.get::<f64>(b"I").unwrap_or(0.0).clamp(0.0, 4.0);
        // The standard goes from 0 to 2; a bulge of no size would never end.
        if out.cloud > 0.0 {
            out.cloud = out.cloud.max(0.25);
        }
    }
    out
}

/// Content stream operators, no longer than the room the scene has left and
/// written until the page is told to stop.
struct Content {
    out: String,
    room: u64,
    stop: Option<StopFn>,
}

impl Content {
    fn new(board: &mut Board<'_, '_, '_>) -> Self {
        Self {
            out: String::new(),
            room: board.device().room(),
            stop: board.stop(),
        }
    }

    fn full(&self) -> bool {
        self.out.len() as u64 >= self.room || self.stop.as_ref().is_some_and(|stop| stop())
    }

    fn op(&mut self, op: &str) {
        if !self.full() {
            self.out.push_str(op);
            self.out.push('\n');
        }
    }

    fn move_to(&mut self, p: Point) {
        self.op(&format!("{:.3} {:.3} m", p.x, p.y));
    }

    fn line_to(&mut self, p: Point) {
        self.op(&format!("{:.3} {:.3} l", p.x, p.y));
    }

    fn curve_to(&mut self, a: Point, b: Point, c: Point) {
        self.op(&format!(
            "{:.3} {:.3} {:.3} {:.3} {:.3} {:.3} c",
            a.x, a.y, b.x, b.y, c.x, c.y
        ));
    }

    fn rect(&mut self, r: Rect) {
        self.op(&format!(
            "{:.3} {:.3} {:.3} {:.3} re",
            r.x0,
            r.y0,
            r.width(),
            r.height()
        ));
    }

    /// A rectangle with corners of the radii `(across, up)`.
    fn rounded(&mut self, r: Rect, (a, b): (f64, f64)) {
        let (a, b) = (a.min(r.width() / 2.0), b.min(r.height() / 2.0));
        if !(a > 0.0 && b > 0.0) {
            return self.rect(r);
        }
        let (ka, kb) = (a * (1.0 - KAPPA), b * (1.0 - KAPPA));
        let p = Point::new;
        self.move_to(p(r.x0 + a, r.y0));
        self.line_to(p(r.x1 - a, r.y0));
        self.curve_to(p(r.x1 - ka, r.y0), p(r.x1, r.y0 + kb), p(r.x1, r.y0 + b));
        self.line_to(p(r.x1, r.y1 - b));
        self.curve_to(p(r.x1, r.y1 - kb), p(r.x1 - ka, r.y1), p(r.x1 - a, r.y1));
        self.line_to(p(r.x0 + a, r.y1));
        self.curve_to(p(r.x0 + ka, r.y1), p(r.x0, r.y1 - kb), p(r.x0, r.y1 - b));
        self.line_to(p(r.x0, r.y0 + b));
        self.curve_to(p(r.x0, r.y0 + kb), p(r.x0 + ka, r.y0), p(r.x0 + a, r.y0));
        self.op("h");
    }

    fn ellipse(&mut self, r: Rect) {
        let c = r.center();
        let (a, b) = (r.width() / 2.0, r.height() / 2.0);
        let (ka, kb) = (a * KAPPA, b * KAPPA);
        let p = |x: f64, y: f64| Point::new(c.x + x, c.y + y);
        self.move_to(p(a, 0.0));
        self.curve_to(p(a, kb), p(ka, b), p(0.0, b));
        self.curve_to(p(-ka, b), p(-a, kb), p(-a, 0.0));
        self.curve_to(p(-a, -kb), p(-ka, -b), p(0.0, -b));
        self.curve_to(p(ka, -b), p(a, -kb), p(a, 0.0));
        self.op("h");
    }

    fn polygon(&mut self, points: &[Point], close: bool) {
        for (i, &p) in points.iter().enumerate() {
            if self.full() {
                return;
            }
            if i == 0 {
                self.move_to(p);
            } else {
                self.line_to(p);
            }
        }
        if close {
            self.op("h");
        }
    }

    /// A closed outline of bulges along the sides of a polygon.
    fn cloud(&mut self, points: &[Point], strength: f64) {
        let chord = 8.0 * strength;
        let twice_area: f64 = (0..points.len())
            .map(|i| {
                let (a, b) = (points[i], points[(i + 1) % points.len()]);
                a.x * b.y - b.x * a.y
            })
            .sum();
        let side = if twice_area >= 0.0 { 1.0 } else { -1.0 };
        let Some(&first) = points.first() else {
            return;
        };
        self.move_to(first);
        for i in 0..points.len() {
            let (a, b) = (points[i], points[(i + 1) % points.len()]);
            let along = b - a;
            let count = (along.hypot() / chord).round().max(1.0);
            let step = along / count;
            let out = Vec2::new(step.y, -step.x) * side * 0.6;
            let mut n = 0.0;
            while n < count && !self.full() {
                let from = a + step * n;
                let to = from + step;
                self.curve_to(from + out, to + out, to);
                n += 1.0;
            }
        }
        self.op("h");
    }

    /// The end of a line at `tip`, `out` pointing away from the line.
    fn ending(&mut self, style: &[u8], tip: Point, out: Vec2, width: f64, fill: bool) {
        let side = Vec2::new(-out.y, out.x);
        let paint = if fill { "b" } else { "s" };
        let arrow = 9.0 * width;
        let half = arrow * FRAC_PI_6.tan();
        let r = 3.0 * width;
        match style {
            b"OpenArrow" | b"ClosedArrow" | b"ROpenArrow" | b"RClosedArrow" => {
                let back = if style.starts_with(b"R") {
                    out * arrow
                } else {
                    -out * arrow
                };
                self.move_to(tip + back + side * half);
                self.line_to(tip);
                self.line_to(tip + back - side * half);
                self.op(if style.ends_with(b"ClosedArrow") {
                    paint
                } else {
                    "S"
                });
            }
            b"Square" => {
                let corner = |a: f64, b: f64| tip + out * a * r + side * b * r;
                let points = [
                    corner(1.0, 1.0),
                    corner(-1.0, 1.0),
                    corner(-1.0, -1.0),
                    corner(1.0, -1.0),
                ];
                self.polygon(&points, true);
                self.op(paint);
            }
            b"Diamond" => {
                let points = [tip + out * r, tip + side * r, tip - out * r, tip - side * r];
                self.polygon(&points, true);
                self.op(paint);
            }
            b"Circle" => {
                self.ellipse(Rect::from_center_size(tip, (2.0 * r, 2.0 * r)));
                self.op(paint);
            }
            b"Butt" => {
                self.move_to(tip + side * r);
                self.line_to(tip - side * r);
                self.op("S");
            }
            b"Slash" => {
                // At 60 degrees to the line.
                let d = side * (3f64.sqrt() / 2.0) + out * 0.5;
                self.move_to(tip + d * r);
                self.line_to(tip - d * r);
                self.op("S");
            }
            _ => {}
        }
    }
}

fn corners(r: Rect) -> [Point; 4] {
    [(r.x0, r.y0), (r.x1, r.y0), (r.x1, r.y1), (r.x0, r.y1)].map(Point::from)
}

fn points(numbers: &[f64]) -> Vec<Point> {
    numbers
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[x, y]| Point::new(x, y))
        .collect()
}

/// The boxes of `/QuadPoints`, or the rectangle.
fn quads(annot: &Dict<'_>, rect: Rect) -> Vec<Rect> {
    let n = numbers(annot, b"QuadPoints");
    let out: Vec<Rect> = n
        .as_chunks::<8>()
        .0
        .iter()
        .map(|q| {
            let xs = [q[0], q[2], q[4], q[6]];
            let ys = [q[1], q[3], q[5], q[7]];
            let least = |v: [f64; 4]| v.into_iter().fold(f64::INFINITY, f64::min);
            let most = |v: [f64; 4]| v.into_iter().fold(f64::NEG_INFINITY, f64::max);
            Rect::new(least(xs), least(ys), most(xs), most(ys))
        })
        .collect();
    if out.is_empty() && rect.area() > 0.0 {
        vec![rect]
    } else {
        out
    }
}

/// The rectangle less its `/RD` differences.
fn inner(annot: &Dict<'_>, rect: Rect) -> Rect {
    match numbers(annot, b"RD")[..] {
        [l, t, r, b]
            if l >= 0.0
                && t >= 0.0
                && r >= 0.0
                && b >= 0.0
                && l + r < rect.width()
                && t + b < rect.height() =>
        {
            Rect::new(rect.x0 + l, rect.y0 + b, rect.x1 - r, rect.y1 - t)
        }
        _ => rect,
    }
}

fn line_endings(annot: &Dict<'_>) -> [Vec<u8>; 2] {
    let mut names = annot
        .get::<Array<'_>>(b"LE")
        .into_iter()
        .flat_map(|a| a.iter::<Name<'_>>().map(|n| n.as_ref().to_vec()).take(2))
        .collect::<Vec<_>>();
    // A callout has one name, not an array.
    if names.is_empty() {
        names.extend(name_of(annot, b"LE"));
    }
    names.resize(2, Vec::new());
    [std::mem::take(&mut names[0]), std::mem::take(&mut names[1])]
}

/// The ends of an open path, styled.
fn endings(c: &mut Content, path: &[Point], styles: &[Vec<u8>; 2], width: f64, fill: bool) {
    let [.., second_last, last] = path[..] else {
        return;
    };
    for (style, tip, from) in [
        (&styles[0], path[0], path[1]),
        (&styles[1], last, second_last),
    ] {
        let out = tip - from;
        if out.hypot() > 1e-6 {
            c.ending(style, tip, out.normalize(), width, fill);
        }
    }
}

/// Counts content against the scene's limit and draws it.
fn run(board: &mut Board<'_, '_, '_>, c: Content) {
    let bytes = if c.full() { usize::MAX } else { c.out.len() };
    if !c.out.is_empty() && board.device().charge(bytes) {
        board.ops(c.out.as_bytes());
    }
}

/// A default appearance: the font, its size and the colour of text.
struct Appearance {
    font: Option<Vec<u8>>,
    size: f32,
    color: String,
}

fn default_appearance(da: &str) -> Appearance {
    let mut out = Appearance {
        font: None,
        size: 0.0,
        color: "0 g".to_string(),
    };
    let mut operands: Vec<&str> = Vec::new();
    for token in da.split_ascii_whitespace() {
        let count = match token {
            "g" => 1,
            "rg" => 3,
            "k" => 4,
            "Tf" => 2,
            _ => {
                if operands.len() > 8 {
                    operands.remove(0);
                }
                operands.push(token);
                continue;
            }
        };
        if let Some(at) = operands.len().checked_sub(count) {
            let args = &operands[at..];
            if token == "Tf" {
                out.font = args[0].strip_prefix('/').map(|n| n.as_bytes().to_vec());
                out.size = args[1]
                    .parse()
                    .ok()
                    .filter(|s: &f32| *s > 0.0 && s.is_finite())
                    .unwrap_or(0.0);
            } else {
                // Rust reads "inf" and "NaN" as numbers too.
                let c: Vec<f64> = args
                    .iter()
                    .filter_map(|a| a.parse().ok())
                    .filter(|n: &f64| n.is_finite())
                    .collect();
                if c.len() == count {
                    out.color = paint_op(&c, false);
                }
            }
        }
        operands.clear();
    }
    out
}

/// A font of [`Fonts`].
#[derive(Clone, Copy, PartialEq)]
enum Writer {
    Own,
    Helvetica,
    Any,
}

/// A character to show: the font it is in and its code there.
#[derive(Clone, Copy)]
struct Letter {
    writer: Writer,
    code: Code,
    space: bool,
    /// As [`bidi::Read::level`].
    level: u8,
    mark: bool,
}

/// The fonts a piece of text is written with: the first that has the character.
struct Fonts<'a> {
    /// The field's.
    own: Option<Rc<TextFont<'a>>>,
    helvetica: Option<Rc<TextFont<'a>>>,
    /// The caller's fonts.
    any: Option<Rc<TextFont<'a>>>,
}

impl<'a> Fonts<'a> {
    fn font(&self, writer: Writer) -> Option<&TextFont<'a>> {
        match writer {
            Writer::Own => self.own.as_deref(),
            Writer::Helvetica => self.helvetica.as_deref(),
            Writer::Any => self.any.as_deref(),
        }
    }

    fn letters(&self, text: &str, board: &mut Board<'_, 'a, '_>) -> Vec<Letter> {
        // Counted before it is built: the same value may be shown by any number
        // of widgets.
        if !board
            .device()
            .charge(text.len().saturating_mul(size_of::<Letter>()))
        {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(text.len());
        for bidi::Read { ch: c, level } in bidi::read(text) {
            if c.is_control() {
                continue;
            }
            if bidi::needs_a_shaper(c) {
                board.missing_font();
            }
            let found = [Writer::Own, Writer::Helvetica, Writer::Any]
                .into_iter()
                .find_map(|writer| Some((writer, self.font(writer)?.code(c)?)));
            match found {
                Some((writer, code)) => out.push(Letter {
                    writer,
                    code,
                    space: c == ' ',
                    level,
                    mark: bidi::is_mark(c),
                }),
                None => board.missing_font(),
            }
        }
        out
    }

    /// Shows one line, given in the order it is read.
    fn show(
        &self,
        board: &mut Board<'_, 'a, '_>,
        letters: &[Letter],
        size: f32,
        color: &str,
        (mut x, y): (f64, f64),
    ) {
        let mut turned;
        let letters = if letters.iter().any(|l| l.level > 0) {
            turned = letters.to_vec();
            bidi::visual(&mut turned, |l| (l.level, l.mark));
            &turned
        } else {
            letters
        };
        // Those of `Any` each at their place, as its codes ask.
        for part in letters.chunk_by(|a, b| a.writer == b.writer && a.writer != Writer::Any) {
            if let Some(font) = self.font(part[0].writer) {
                let bytes: Vec<u8> = part.iter().flat_map(|l| l.code.bytes()).copied().collect();
                board.text(font, size, color, (x, y), &bytes);
            }
            x += width(part, size);
        }
    }
}

fn width(letters: &[Letter], size: f32) -> f64 {
    let units: f64 = letters.iter().map(|l| f64::from(l.code.advance)).sum();
    units * f64::from(size) / 1000.0
}

/// Lines no wider than `wide`, broken at spaces where there are some.
fn wrap(letters: &[Letter], size: f32, wide: f64) -> Vec<&[Letter]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut used = 0.0;
    let mut broken = None;
    let mut i = 0;
    while i < letters.len() {
        let l = letters[i];
        let w = f64::from(l.code.advance) * f64::from(size) / 1000.0;
        if used + w > wide && i > start && !l.space {
            let at = broken.filter(|&b| b > start).unwrap_or(i);
            lines.push(&letters[start..at]);
            start = at;
            used = width(&letters[start..i], size);
            broken = None;
            continue;
        }
        used += w;
        if l.space {
            broken = Some(i + 1);
        }
        i += 1;
    }
    lines.push(&letters[start..]);
    lines
}

fn aligned(quadding: i64, box_width: f64, pad: f64, text_width: f64) -> f64 {
    match quadding {
        1 => (box_width - text_width) / 2.0,
        2 => box_width - pad - text_width,
        _ => pad,
    }
}

const LINE: f64 = 1.15;

/// Paragraphs wrapped from the top of `area` down, at `size` or, for 0, at the
/// largest size up to 12 that fits.
fn block<'a>(
    board: &mut Board<'_, 'a, '_>,
    fonts: &Fonts<'a>,
    text: &str,
    (size, color): (f32, &str),
    quadding: i64,
    area: Rect,
) {
    let paragraphs: Vec<Vec<Letter>> = text
        .split("\r\n")
        .flat_map(|s| s.split(['\r', '\n']))
        .map(|p| fonts.letters(p, board))
        .collect();
    let wide = area.width();
    let size = if size > 0.0 {
        size
    } else {
        let fits = |size: f32| {
            let lines: usize = paragraphs.iter().map(|p| wrap(p, size, wide).len()).sum();
            lines as f64 * LINE * f64::from(size) <= area.height()
        };
        (5..=12u8)
            .rev()
            .map(f32::from)
            .find(|&s| board.stopped() || fits(s))
            .unwrap_or(4.0)
    };
    let mut y = area.y1 - 0.85 * f64::from(size);
    for paragraph in &paragraphs {
        for line in wrap(paragraph, size, wide) {
            if y < area.y0 - f64::from(size) || board.stopped() {
                return;
            }
            let x = area.x0 + aligned(quadding, wide, 0.0, width(line, size));
            fonts.show(board, line, size, color, (x, y));
            y -= LINE * f64::from(size);
        }
    }
}

/// One line in the middle of a box `w` by `h`, at `size` or one that fits.
fn single<'a>(
    board: &mut Board<'_, 'a, '_>,
    fonts: &Fonts<'a>,
    text: &str,
    (size, color): (f32, &str),
    quadding: i64,
    (w, h): (f64, f64),
) {
    let letters = fonts.letters(text, board);
    let size = if size > 0.0 {
        size
    } else {
        let tall = ((h - 2.0) / 1.2).max(1.0) as f32;
        let wide = width(&letters, tall);
        if wide > w - 4.0 && w > 4.0 {
            (f64::from(tall) * (w - 4.0) / wide) as f32
        } else {
            tall
        }
    };
    let x = aligned(quadding, w, 2.0, width(&letters, size));
    let y = (h - f64::from(size)) / 2.0 + 0.22 * f64::from(size);
    fonts.show(board, &letters, size, color, (x, y));
}

impl<'a> Sheet<'a, '_> {
    fn helvetica(&mut self, board: &mut Board<'_, 'a, '_>) -> Option<Rc<TextFont<'a>>> {
        self.helvetica
            .get_or_insert_with(|| TextFont::helvetica(board).map(Rc::new))
            .clone()
    }

    /// The fonts for the font `name` of the annotation's or the form's `/DR`.
    fn fonts(
        &mut self,
        annot: &Dict<'a>,
        name: Option<&[u8]>,
        board: &mut Board<'_, 'a, '_>,
    ) -> Fonts<'a> {
        let own = name.and_then(|name| {
            let own_resources = annot.get::<Dict<'a>>(b"DR");
            let fonts = own_resources
                .as_ref()
                .or(self.form_resources.as_ref())?
                .get::<Dict<'a>>(b"Font")?;
            let id = fonts.get_ref(name).map(ObjectIdentifier::from);
            let key = match id {
                Some(id) => format!("{} {}", id.obj_number, id.gen_number).into_bytes(),
                None if own_resources.is_none() => name.to_vec(),
                None => return TextFont::load(&fonts.get::<Dict<'a>>(name)?, board).map(Rc::new),
            };
            self.fonts
                .entry(key)
                .or_insert_with(|| {
                    TextFont::load(&fonts.get::<Dict<'a>>(name)?, board).map(Rc::new)
                })
                .clone()
        });
        Fonts {
            own,
            helvetica: self.helvetica(board),
            any: self
                .any
                .get_or_insert_with(|| TextFont::any(board).map(Rc::new))
                .clone(),
        }
    }

    /// A form field's widget.
    fn widget(
        &mut self,
        annot: &Dict<'a>,
        id: Option<ObjectIdentifier>,
        context: &mut Context<'a>,
        recorder: &mut Recorder<'a, '_>,
    ) {
        let Some(rect) = annot.get::<PdfRect>(RECT).map(|r| r.to_kurbo().abs()) else {
            return;
        };
        if rect.area() <= 0.0 {
            return;
        }
        let mk = annot.get::<Dict<'a>>(b"MK").unwrap_or_default();
        let background = color(&mk, b"BG", &[]);
        let edge = color(&mk, b"BC", &[]);
        let forms = self.forms;
        let found = forms.widget(id);
        let is_button = name_of(annot, b"FT").as_deref() == Some(b"Btn");
        if found.is_none() && !(is_button && off_state(annot)) {
            // A value that is not reached: in the widget, in a parent of one
            // written inside the page's list, or past what was read of the form.
            let signature = name_of(annot, b"FT").as_deref() == Some(b"Sig");
            let value = annot.contains_key(b"V") && !signature;
            let parent = id.is_none() && annot.contains_key(b"Parent");
            if value || parent || forms.index().cut {
                recorder.gap(Gap::Annotation);
            }
        }
        let style = border(annot);
        let turn = mk.get::<i64>(b"R").unwrap_or(0).rem_euclid(360);
        let (mut w, mut h) = (rect.width(), rect.height());
        let rotation = match turn {
            90 => Affine::new([0.0, 1.0, -1.0, 0.0, w, 0.0]),
            180 => Affine::new([-1.0, 0.0, 0.0, -1.0, w, h]),
            270 => Affine::new([0.0, -1.0, 1.0, 0.0, 0.0, h]),
            _ => Affine::IDENTITY,
        };
        if matches!(turn, 90 | 270) {
            std::mem::swap(&mut w, &mut h);
        }
        let paint = Paint {
            transform: Affine::translate(rect.origin().to_vec2()) * rotation,
            opacity: 1.0,
            multiply: false,
        };
        recorder.adjust = true;
        draw_appearance(annot, paint, context, recorder, |board| {
            let area = Rect::new(0.0, 0.0, w, h);
            let radio = match found {
                Some((field, _)) => field.kind == FieldKind::Radio,
                None => is_button && annot.get::<u32>(b"Ff").unwrap_or(0) & RADIO != 0,
            };
            let mut c = Content::new(board);
            let line = if edge.is_some() { style.width } else { 0.0 };
            if let Some(fill) = &background {
                c.op(&paint_op(fill, false));
                if radio {
                    c.ellipse(area);
                } else {
                    c.rect(area);
                }
                c.op("f");
            }
            if let Some(edge) = edge.as_ref().filter(|_| line > 0.0) {
                c.op(&paint_op(edge, true));
                c.op(&format!("{line:.3} w"));
                if radio {
                    c.ellipse(area.inset(-line / 2.0));
                    c.op("S");
                } else if style.underline {
                    c.move_to(Point::new(0.0, line / 2.0));
                    c.line_to(Point::new(w, line / 2.0));
                    c.op("S");
                } else {
                    c.rect(area.inset(-line / 2.0));
                    c.op("S");
                }
            }
            if !c.out.is_empty() {
                board.ops(c.out.as_bytes());
            }
            let Some((field, widget)) = found else {
                return;
            };
            let da = widget
                .da
                .as_deref()
                .or(field.da.as_deref())
                .unwrap_or_default();
            let da = default_appearance(da);
            let inside = area.inset(-line.max(1.0));
            // No room inside the border: the field's own box still clips.
            let room = inside.width() > 0.0 && inside.height() > 0.0;
            let clip = Some(if room { inside } else { area });
            match field.kind {
                FieldKind::CheckBox | FieldKind::Radio => {
                    let on = match widget.state.as_deref() {
                        Some(state) => state != "Off",
                        None => match &field.value {
                            // A radio button of unknown name is not marked:
                            // the value names one button of its group.
                            Value::Name(v) => {
                                v != "Off" && widget.export.as_ref().map_or(!radio, |e| e == v)
                            }
                            _ => false,
                        },
                    };
                    if on {
                        let mark = text_of(&mk, b"CA");
                        let mark = mark.as_deref().unwrap_or(if radio { "l" } else { "4" });
                        button(board, mark, &da.color, area);
                    }
                }
                FieldKind::PushButton => {
                    let Some(caption) = text_of(&mk, b"CA").filter(|t| !t.is_empty()) else {
                        return;
                    };
                    let fonts = self.fonts(annot, da.font.as_deref(), board);
                    board.within(Affine::IDENTITY, clip, |board| {
                        let how = (da.size, da.color.as_str());
                        single(board, &fonts, &caption, how, 1, (w, h));
                    });
                }
                FieldKind::Text => {
                    let (Value::Text(value) | Value::Name(value)) = &field.value else {
                        return;
                    };
                    if value.is_empty() {
                        return;
                    }
                    let fonts = self.fonts(annot, da.font.as_deref(), board);
                    board.within(Affine::IDENTITY, clip, |board| {
                        text_field(board, &fonts, field, value, widget.quadding, &da, (w, h));
                    });
                }
                FieldKind::ComboBox | FieldKind::ListBox => {
                    // What a combo box shows: its option, or text of its own.
                    let own = match &field.value {
                        Value::Text(v) | Value::Name(v) => Some(v),
                        Value::List(list) => list.first(),
                        Value::None => None,
                    };
                    let option = field.chosen.first().and_then(|&i| field.options.get(i));
                    let shown = option.map(|o| &o.display).or(own);
                    if field.kind == FieldKind::ComboBox && shown.is_none() {
                        return;
                    }
                    let fonts = self.fonts(annot, da.font.as_deref(), board);
                    let top = annot.get::<usize>(b"TI").unwrap_or(0);
                    board.within(Affine::IDENTITY, clip, |board| {
                        if field.kind == FieldKind::ListBox {
                            list(board, &fonts, field, top, &da, (w, h));
                        } else if let Some(shown) = shown {
                            let how = (da.size, da.color.as_str());
                            single(board, &fonts, shown, how, widget.quadding, (w, h));
                        }
                    });
                }
                FieldKind::Signature | FieldKind::Unknown => {}
            }
        });
        recorder.adjust = false;
    }

    /// The other annotations.
    fn markup(
        &mut self,
        kind: &[u8],
        annot: &Dict<'a>,
        seen: Rect,
        context: &mut Context<'a>,
        recorder: &mut Recorder<'a, '_>,
    ) {
        // A popup is a window of its own.
        if kind == b"Popup" {
            return;
        }
        let rect = annot
            .get::<PdfRect>(RECT)
            .map_or(Rect::ZERO, |r| r.to_kurbo().abs());
        let flat = rect.area() <= 0.0;
        let drawn = match kind {
            b"Highlight" | b"Underline" | b"StrikeOut" | b"Squiggly" => {
                !flat || annot.contains_key(b"QuadPoints")
            }
            b"Line" | b"PolyLine" | b"Polygon" | b"Ink" | b"Text" => true,
            b"Square" | b"Circle" | b"FreeText" | b"Stamp" | b"Caret" | b"FileAttachment" => !flat,
            // The standard has a border of 1 for a link that says nothing of
            // one; readers draw none, and files count on it.
            b"Link" => !flat && border(annot).said,
            _ => {
                if !flat {
                    recorder.gap(Gap::Annotation);
                }
                false
            }
        };
        if !drawn {
            return;
        }
        let geometry = match kind {
            b"Line" => Some(&b"L"[..]),
            b"PolyLine" | b"Polygon" => Some(&b"Vertices"[..]),
            b"Ink" => Some(&b"InkList"[..]),
            _ => None,
        };
        let captioned = kind == b"Line" && annot.get::<bool>(b"Cap") == Some(true);
        let caption = text_of(annot, b"Contents").filter(|t| captioned && !t.is_empty());
        // The pictures of stamps and attachments are the viewer's own.
        if matches!(kind, b"Stamp" | b"FileAttachment")
            || geometry.is_some_and(|key| !annot.contains_key(key))
        {
            recorder.gap(Gap::Annotation);
        }
        let opacity = annot
            .get::<f64>(b"CA")
            .filter(|a| a.is_finite())
            .map_or(1.0, |a| a.clamp(0.0, 1.0)) as f32;
        let paint = Paint {
            transform: Affine::IDENTITY,
            opacity,
            multiply: kind == b"Highlight",
        };
        // The frames and boxes; the lines an annotation is made of stay where
        // they are.
        recorder.adjust = matches!(kind, b"Link" | b"Square" | b"FreeText");
        draw_appearance(annot, paint, context, recorder, |board| {
            if kind == b"FreeText" {
                self.free_text(annot, rect, board);
                return;
            }
            let caption = caption.and_then(|text| self.caption(annot, &text, board));
            let mut c = Content::new(board);
            let gap = caption.as_ref().and_then(|c| c.gap);
            markup_content(&mut c, kind, annot, rect, seen, gap);
            run(board, c);
            if kind == b"Stamp" {
                self.stamp_name(annot, rect, board);
            }
            if let Some(caption) = caption {
                board.within(caption.place, None, |board| {
                    let Caption { fonts, letters, .. } = &caption;
                    fonts.show(board, letters, CAPTION, &caption.color, (0.0, 0.0));
                });
            }
        });
        recorder.adjust = false;
    }

    /// The name of a stamp with no picture of its own, in its box.
    fn stamp_name(&mut self, annot: &Dict<'a>, rect: Rect, board: &mut Board<'_, 'a, '_>) {
        let Some(ink) = color(annot, b"C", &[1.0, 0.0, 0.0]) else {
            return;
        };
        let name = name_of(annot, b"Name");
        let name = String::from_utf8_lossy(name.as_deref().unwrap_or(b"Draft"));
        let fonts = self.fonts(annot, None, board);
        let (w, h) = (rect.width(), rect.height());
        let place = Affine::translate((rect.x0, rect.y0));
        board.within(place, Some(Rect::new(0.0, 0.0, w, h)), |board| {
            single(
                board,
                &fonts,
                &name,
                (0.0, &paint_op(&ink, false)),
                1,
                (w, h),
            );
        });
    }

    /// The caption of a line: in it, or above it when `/CP` says so or the
    /// line is too short. It is turned with the line, never upside down.
    fn caption(
        &mut self,
        annot: &Dict<'a>,
        text: &str,
        board: &mut Board<'_, 'a, '_>,
    ) -> Option<Caption<'a>> {
        let color = paint_op(&color(annot, b"C", &[0.0; 3])?, false);
        let (_, [a, b]) = line_of(annot)?;
        let fonts = self.fonts(annot, None, board);
        let letters = fonts.letters(text, board);
        if letters.is_empty() {
            return None;
        }
        let (long, wide) = ((b - a).hypot(), width(&letters, CAPTION));
        let size = f64::from(CAPTION);
        let (along, up) = match numbers(annot, b"CO")[..] {
            [x, y] => (x, y),
            _ => (0.0, 0.0),
        };
        let inline = name_of(annot, b"CP").is_none_or(|p| p != b"Top") && wide + size < long;
        let middle = long / 2.0 + along;
        let gap = (inline && up.abs() < size / 2.0).then(|| {
            let half = wide / 2.0 + size / 4.0;
            [middle - half, middle + half].map(|d| d.clamp(0.0, long))
        });
        // The baseline from the middle of the letters, or clear of the line.
        let base = if inline { -0.36 * size } else { 0.4 * size };
        let turned = b.x < a.x;
        let place = Affine::translate(a.to_vec2())
            * Affine::rotate((b - a).atan2())
            * Affine::translate((middle, up))
            * Affine::rotate(if turned { std::f64::consts::PI } else { 0.0 })
            * Affine::translate((-wide / 2.0, base));
        Some(Caption {
            fonts,
            letters,
            color,
            place,
            gap,
        })
    }

    fn free_text(&mut self, annot: &Dict<'a>, rect: Rect, board: &mut Board<'_, 'a, '_>) {
        let style = border(annot);
        let area = inner(annot, rect);
        let da = text_of(annot, b"DA").unwrap_or_default();
        let da = default_appearance(&da);
        let stroke = stroke_of(&da.color);
        let width = style.width;
        let mut c = Content::new(board);
        if let Some(fill) = color(annot, b"C", &[]) {
            c.op(&paint_op(&fill, false));
            c.rect(area);
            c.op("f");
        }
        if width > 0.0 {
            c.op(&stroke);
            c.op(&format!("{width:.3} w"));
            c.rect(area.inset(-width / 2.0));
            c.op("S");
        }
        // `/CL` has a meaning for a callout only.
        let callout = match name_of(annot, b"IT") {
            Some(intent) if intent == b"FreeTextCallout" => points(&numbers(annot, b"CL")),
            _ => Vec::new(),
        };
        if callout.len() > 1 {
            let width = width.max(1.0);
            c.op(&stroke);
            c.op(&stroke.to_lowercase());
            c.op(&format!("{width:.3} w"));
            c.polygon(&callout, false);
            c.op("S");
            let [first, _] = line_endings(annot);
            let out = callout[0] - callout[1];
            if out.hypot() > 1e-6 {
                c.ending(&first, callout[0], out.normalize(), width, true);
            }
        }
        run(board, c);
        let contents = text_of(annot, b"Contents").unwrap_or_default();
        if contents.is_empty() {
            return;
        }
        let fonts = self.fonts(annot, da.font.as_deref(), board);
        let pad = width + 2.0;
        let inside = area.inset(-pad);
        if inside.width() <= 0.0 || inside.height() <= 0.0 {
            return;
        }
        let quadding = annot.get::<i64>(b"Q").unwrap_or(0);
        let size = if da.size > 0.0 { da.size } else { 12.0 };
        board.within(Affine::IDENTITY, Some(area), |board| {
            let how = (size, da.color.as_str());
            block(board, &fonts, &contents, how, quadding, inside);
        });
    }
}

/// The size of a line's caption, for which the file has no entry.
const CAPTION: f32 = 9.0;

/// The caption of a line, `place` taking its start to the page.
struct Caption<'a> {
    fonts: Fonts<'a>,
    letters: Vec<Letter>,
    color: String,
    place: Affine,
    /// Where the line is left out for it, from the line's start.
    gap: Option<[f64; 2]>,
}

/// The two points a line measures, and the ends of the line, which leader
/// lines (`/LL`) move to the side of them.
fn line_of(annot: &Dict<'_>) -> Option<([Point; 2], [Point; 2])> {
    let [a, b] = *points(&numbers(annot, b"L")).first_chunk()?;
    let leader = annot.get::<f64>(b"LL").filter(|l| l.is_finite());
    let along = b - a;
    let side = match leader {
        Some(leader) if along.hypot() > 1e-6 => Vec2::new(-along.y, along.x).normalize() * leader,
        _ => Vec2::ZERO,
    };
    Some(([a, b], [a + side, b + side]))
}

/// The stroking form of a fill colour made by [`paint_op`].
fn stroke_of(fill: &str) -> String {
    let (values, op) = fill.rsplit_once(' ').unwrap_or(("0", "g"));
    format!("{values} {}", op.to_uppercase())
}

/// `seen` is what of the page's space can show, `gap` where a line is left out
/// for its caption.
fn markup_content(
    c: &mut Content,
    kind: &[u8],
    annot: &Dict<'_>,
    rect: Rect,
    seen: Rect,
    gap: Option<[f64; 2]>,
) {
    let style = border(annot);
    let interior = color(annot, b"IC", &[]);
    match kind {
        b"Highlight" => {
            if let Some(fill) = color(annot, b"C", &[1.0, 1.0, 0.0]) {
                c.op(&paint_op(&fill, false));
                for q in quads(annot, rect) {
                    c.rect(q);
                }
                c.op("f");
            }
        }
        b"Underline" | b"StrikeOut" | b"Squiggly" => {
            let Some(line) = color(annot, b"C", &[0.0; 3]) else {
                return;
            };
            c.op(&paint_op(&line, true));
            c.op("1 w");
            for q in quads(annot, rect) {
                if c.full() {
                    break;
                }
                let y = if kind == b"StrikeOut" {
                    q.y0 + q.height() / 2.0
                } else {
                    q.y0
                };
                if kind == b"Squiggly" {
                    let dy = q.height() / 6.0;
                    // Only the part that can show has its teeth written.
                    let (from, to) = (q.x0.max(seen.x0 - 2.0), q.x1.min(seen.x1 + 2.0));
                    if from >= to {
                        continue;
                    }
                    c.move_to(Point::new(from, y + dy));
                    let mut teeth = 1.0;
                    while !c.full() {
                        let x = from + 2.0 * teeth;
                        let low = teeth % 2.0 != 0.0;
                        c.line_to(Point::new(x, y + if low { 0.0 } else { dy }));
                        if x >= to {
                            break;
                        }
                        teeth += 1.0;
                    }
                } else {
                    c.move_to(Point::new(q.x0, y));
                    c.line_to(Point::new(q.x1, y));
                }
                c.op("S");
            }
        }
        b"Square" | b"Circle" => {
            let line = color(annot, b"C", &[0.0; 3]).filter(|_| style.width > 0.0);
            let half = line.as_ref().map_or(0.0, |_| style.width / 2.0);
            let area = inner(annot, rect).inset(-half);
            let op = match (&interior, &line) {
                (Some(_), Some(_)) => "b",
                (Some(_), None) => "f",
                (None, Some(_)) => "s",
                (None, None) => return,
            };
            state(c, &style, line.as_deref(), interior.as_deref());
            if style.cloud > 0.0 {
                let around: Vec<Point> = if kind == b"Square" {
                    corners(area).to_vec()
                } else {
                    (0..32)
                        .map(|i| {
                            let (sin, cos) =
                                (f64::from(i) * std::f64::consts::TAU / 32.0).sin_cos();
                            area.center()
                                + Vec2::new(cos * area.width() / 2.0, sin * area.height() / 2.0)
                        })
                        .collect()
                };
                c.cloud(&around, style.cloud);
            } else if kind == b"Square" {
                c.rect(area);
            } else {
                c.ellipse(area);
            }
            c.op(op);
        }
        b"Line" => {
            let (Some((ends, [a, b])), Some(line)) =
                (line_of(annot), color(annot, b"C", &[0.0; 3]))
            else {
                return;
            };
            let width = if style.width > 0.0 { style.width } else { 1.0 };
            state(c, &style, Some(&line), interior.as_deref());
            c.op(&format!("{width:.3} w"));
            let extra = annot
                .get::<f64>(b"LLE")
                .filter(|l| l.is_finite())
                .map_or(0.0, |l| l.max(0.0));
            for (from, to) in [(ends[0], a), (ends[1], b)] {
                let leader = to - from;
                if leader.hypot() > 1e-6 {
                    c.move_to(from);
                    c.line_to(to + leader.normalize() * extra);
                    c.op("S");
                }
            }
            let pieces = match gap {
                Some([from, to]) => {
                    let long = (b - a).hypot();
                    [(a, a.lerp(b, from / long)), (a.lerp(b, to / long), b)].to_vec()
                }
                None => vec![(a, b)],
            };
            for (from, to) in pieces {
                c.move_to(from);
                c.line_to(to);
                c.op("S");
            }
            let styles = line_endings(annot);
            endings(c, &[a, b], &styles, width, interior.is_some());
        }
        b"PolyLine" | b"Polygon" => {
            let at = points(&numbers(annot, b"Vertices"));
            if at.len() < 2 {
                return;
            }
            let closed = kind == b"Polygon";
            let line = color(annot, b"C", &[0.0; 3]).filter(|_| style.width > 0.0 || !closed);
            let fill = interior.filter(|_| closed);
            let width = if style.width > 0.0 { style.width } else { 1.0 };
            let op = match (&fill, &line) {
                (Some(_), Some(_)) => "b",
                (Some(_), None) => "f",
                (None, Some(_)) => {
                    if closed {
                        "s"
                    } else {
                        "S"
                    }
                }
                (None, None) => return,
            };
            state(c, &style, line.as_deref(), fill.as_deref());
            c.op(&format!("{width:.3} w"));
            if closed && style.cloud > 0.0 {
                c.cloud(&at, style.cloud);
            } else {
                c.polygon(&at, false);
            }
            c.op(op);
            if !closed {
                let inside = color(annot, b"IC", &[]);
                if let Some(fill) = &inside {
                    c.op(&paint_op(fill, false));
                }
                c.op("[] 0 d");
                endings(c, &at, &line_endings(annot), width, inside.is_some());
            }
        }
        b"Ink" => {
            let Some(line) = color(annot, b"C", &[0.0; 3]) else {
                return;
            };
            let width = if style.width > 0.0 { style.width } else { 1.0 };
            state(c, &style, Some(&line), None);
            c.op(&format!("{width:.3} w 1 J 1 j"));
            let Some(strokes) = annot.get::<Array<'_>>(b"InkList") else {
                return;
            };
            for stroke in strokes.filter_iter::<Array<'_>>() {
                if c.full() {
                    break;
                }
                let n: Vec<f64> = stroke.iter::<f64>().filter(|n| n.is_finite()).collect();
                let mut at = points(&n);
                if let [only] = at[..] {
                    at.push(only + Vec2::new(0.001, 0.0));
                }
                c.polygon(&at, false);
                c.op("S");
            }
        }
        b"Link" => {
            let Some(line) = color(annot, b"C", &[0.0; 3]).filter(|_| style.width > 0.0) else {
                return;
            };
            // A frame wider than half the link would hide it: 1, as pdf.js has.
            let mut style = style;
            if style.width > rect.width().min(rect.height()) / 2.0 {
                style.width = 1.0;
            }
            state(c, &style, Some(&line), None);
            let half = style.width / 2.0;
            if style.underline {
                c.move_to(Point::new(rect.x0, rect.y0 + half));
                c.line_to(Point::new(rect.x1, rect.y0 + half));
            } else {
                c.rounded(rect.inset(-half), style.corners);
            }
            c.op("S");
        }
        b"Text" => note(c, annot, rect),
        b"FileAttachment" => {
            if let Some(ink) = color(annot, b"C", &[0.25; 3]) {
                pin(c, &ink, rect);
            }
        }
        b"Stamp" => {
            if let Some(line) = color(annot, b"C", &[1.0, 0.0, 0.0]) {
                state(c, &style, Some(&line), None);
                c.rect(rect.inset(-style.width / 2.0));
                c.op("S");
            }
        }
        b"Caret" => {
            if let Some(fill) = color(annot, b"C", &[0.0; 3]) {
                let r = inner(annot, rect);
                let top = Point::new(r.x0 + r.width() / 2.0, r.y1);
                let neck = Point::new(top.x, r.y0 + r.height() * 0.4);
                c.op(&paint_op(&fill, false));
                c.move_to(Point::new(r.x0, r.y0));
                c.curve_to(Point::new(top.x, r.y0), neck, top);
                c.curve_to(neck, Point::new(top.x, r.y0), Point::new(r.x1, r.y0));
                c.op("f");
            }
        }
        _ => {}
    }
}

/// The sign of an attached file: a pin, filling `rect`.
fn pin(c: &mut Content, ink: &[f64], rect: Rect) {
    let at = |x: f64, y: f64| Point::new(rect.x0 + x * rect.width(), rect.y0 + y * rect.height());
    c.op(&paint_op(ink, false));
    c.op(&paint_op(ink, true));
    c.op(&format!("{:.3} w", rect.width().min(rect.height()) / 10.0));
    c.ellipse(Rect::from_points(at(0.25, 0.55), at(0.75, 0.95)));
    c.op("f");
    c.move_to(at(0.2, 0.55));
    c.line_to(at(0.8, 0.55));
    c.move_to(at(0.5, 0.55));
    c.line_to(at(0.5, 0.05));
    c.op("S");
}

/// The icon of a note, 20 points a side: a sheet with lines of text, at the
/// upper left corner of `rect`. The same whatever icon the note names.
fn note(c: &mut Content, annot: &Dict<'_>, rect: Rect) {
    let at = |x: f64, y: f64| Point::new(rect.x0 + x, rect.y1 - y);
    let sheet = color(annot, b"C", &[]).unwrap_or_else(|| vec![1.0, 0.9, 0.4]);
    c.op(&paint_op(&sheet, false));
    c.op("0.25 G");
    c.op("1 w");
    c.rect(Rect::from_points(at(1.5, 2.5), at(18.5, 17.5)));
    c.op("B");
    for (y, end) in [(6.5, 15.5), (10.0, 15.5), (13.5, 11.0)] {
        c.move_to(at(4.5, y));
        c.line_to(at(end, y));
        c.op("S");
    }
}

fn state(c: &mut Content, style: &Border, line: Option<&[f64]>, fill: Option<&[f64]>) {
    if let Some(line) = line {
        c.op(&paint_op(line, true));
        c.op(&format!("{:.3} w", style.width));
        if !style.dash.is_empty() {
            let dash: Vec<String> = style.dash.iter().map(|d| format!("{d:.3}")).collect();
            c.op(&format!("[{}] 0 d", dash.join(" ")));
        }
    }
    if let Some(fill) = fill {
        c.op(&paint_op(fill, false));
    }
}

/// The mark of a check box or radio button that is on. `mark` is the character
/// of ZapfDingbats the field names.
fn button(board: &mut Board<'_, '_, '_>, mark: &str, color: &str, area: Rect) {
    let side = area.width().min(area.height());
    let r = Rect::from_center_size(area.center(), (side, side));
    let at = |x: f64, y: f64| Point::new(r.x0 + x * side, r.y0 + y * side);
    let mut c = Content::new(board);
    c.op(color);
    c.op(&stroke_of(color));
    c.op(&format!("{:.3} w", side * 0.12));
    match mark {
        "l" => {
            c.ellipse(r.inset(-side * 0.25));
            c.op("f");
        }
        "n" => {
            c.rect(r.inset(-side * 0.25));
            c.op("f");
        }
        "u" => {
            c.polygon(
                &[at(0.5, 0.8), at(0.8, 0.5), at(0.5, 0.2), at(0.2, 0.5)],
                true,
            );
            c.op("f");
        }
        "8" => {
            c.polygon(&[at(0.22, 0.22), at(0.78, 0.78)], false);
            c.polygon(&[at(0.22, 0.78), at(0.78, 0.22)], false);
            c.op("S");
        }
        _ => {
            c.polygon(&[at(0.2, 0.52), at(0.4, 0.28), at(0.8, 0.76)], false);
            c.op("S");
        }
    }
    board.ops(c.out.as_bytes());
}

fn text_field<'a>(
    board: &mut Board<'_, 'a, '_>,
    fonts: &Fonts<'a>,
    field: &Field,
    value: &str,
    quadding: i64,
    da: &Appearance,
    (w, h): (f64, f64),
) {
    const MULTILINE: u32 = 1 << 12;
    const PASSWORD: u32 = 1 << 13;
    let max = field
        .max_len
        .map(|m| usize::try_from(m).unwrap_or(usize::MAX));
    let cut = max
        .and_then(|m| value.char_indices().nth(m))
        .map_or(value, |(end, _)| &value[..end]);
    let dots;
    let value = if field.flags & PASSWORD != 0 {
        let dot = if fonts
            .helvetica
            .as_ref()
            .is_some_and(|f| f.code('\u{2022}').is_some())
        {
            "\u{2022}"
        } else {
            "*"
        };
        if !board.device().charge(cut.len().saturating_mul(dot.len())) {
            return;
        }
        dots = dot.repeat(cut.chars().count());
        &dots
    } else {
        cut
    };
    let color = da.color.as_str();
    match max {
        Some(cells) if field.comb && cells > 0 => {
            let letters = fonts.letters(value, board);
            let cell = w / cells as f64;
            let size = if da.size > 0.0 {
                da.size
            } else {
                let widest = letters
                    .iter()
                    .fold(0.0f32, |m, l| m.max(l.code.advance))
                    .max(1.0);
                (((h - 2.0) / 1.2).min(cell * 1000.0 / f64::from(widest))).max(1.0) as f32
            };
            let y = (h - f64::from(size)) / 2.0 + 0.22 * f64::from(size);
            for (i, letter) in letters.iter().enumerate() {
                if board.stopped() {
                    break;
                }
                let one = std::slice::from_ref(letter);
                let x = cell * i as f64 + (cell - width(one, size)) / 2.0;
                fonts.show(board, one, size, color, (x, y));
            }
        }
        _ if field.flags & MULTILINE != 0 => {
            let area = Rect::new(2.0, 1.0, (w - 2.0).max(2.0), (h - 1.0).max(1.0));
            block(board, fonts, value, (da.size, color), quadding, area);
        }
        _ => single(board, fonts, value, (da.size, color), quadding, (w, h)),
    }
}

/// A list box: the options from `top` down, the chosen ones marked.
fn list<'a>(
    board: &mut Board<'_, 'a, '_>,
    fonts: &Fonts<'a>,
    field: &Field,
    top: usize,
    da: &Appearance,
    (w, h): (f64, f64),
) {
    let size = if da.size > 0.0 {
        da.size
    } else {
        let lines = field.options.len().max(1) as f64;
        ((h - 2.0) / (LINE * lines)).clamp(4.0, 12.0) as f32
    };
    let step = LINE * f64::from(size);
    let mut y = h - 1.0;
    for (i, option) in field.options.iter().enumerate().skip(top) {
        if y <= 0.0 || board.stopped() {
            break;
        }
        y -= step;
        if field.chosen.binary_search(&i).is_ok() {
            let mark = format!("0.6 0.7569 0.8549 rg 0 {y:.3} {w:.3} {step:.3} re f");
            board.ops(mark.as_bytes());
        }
        let letters = fonts.letters(&option.display, board);
        let base = y + 0.25 * f64::from(size);
        fonts.show(board, &letters, size, &da.color, (2.0, base));
    }
}
