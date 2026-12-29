use crate::hayro::interpret::budget::PageMemory;
use crate::hayro::smallvec::SmallVec;
use crate::hayro::syntax::content::ops::{LineCap, LineJoin, Transform};
use crate::hayro::syntax::object::Array;
use std::sync::Arc;

/// A dash array this short is not counted: the state stack, which keeps them,
/// has a bounded depth.
const SHORT_DASHES: usize = 16;

/// `None`: there is no room for the array.
pub(crate) fn convert_dash_array(array: &Array<'_>, memory: &PageMemory) -> Option<Arc<[f32]>> {
    let len = array.iter::<f32>().count();
    let bytes = (len * size_of::<f32>()) as u64;
    // Counted as long as the page is read: any number of states may share it.
    if len > SHORT_DASHES && !memory.take(2 * bytes) {
        return None;
    }
    let mut dashes: SmallVec<[f32; 4]> = SmallVec::with_capacity(len);
    dashes.extend(array.iter::<f32>());
    if len > SHORT_DASHES {
        memory.give(bytes);
    }
    // kurbo never ends on a negative length: such a line is drawn solid.
    if dashes.iter().any(|n| *n < 0.0) {
        return Some(Arc::default());
    }
    // kurbo drops a dash of length zero.
    for n in dashes.iter_mut() {
        if *n == 0.0 {
            *n = 0.01;
        }
    }
    Some(Arc::from(dashes.as_slice()))
}

pub(crate) fn convert_transform(t: Transform) -> kurbo::Affine {
    kurbo::Affine::new([
        t.0.as_f64(),
        t.1.as_f64(),
        t.2.as_f64(),
        t.3.as_f64(),
        t.4.as_f64(),
        t.5.as_f64(),
    ])
}

pub(crate) fn convert_line_cap(lc: LineCap) -> kurbo::Cap {
    match lc.0.as_i64() {
        0 => kurbo::Cap::Butt,
        1 => kurbo::Cap::Round,
        2 => kurbo::Cap::Square,
        _ => kurbo::Cap::Butt,
    }
}

pub(crate) fn convert_line_join(lc: LineJoin) -> kurbo::Join {
    match lc.0.as_i64() {
        0 => kurbo::Join::Miter,
        1 => kurbo::Join::Round,
        2 => kurbo::Join::Bevel,
        _ => kurbo::Join::Miter,
    }
}
