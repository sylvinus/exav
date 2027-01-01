// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Pictures a sheet's drawings anchor: placed and clipped like charts, and
//! stacked among the charts of their drawing in anchor order.

use crate::xlsx_model::{PictureCrop, SheetChart, SheetPicture};

use crate::xlsx_render::Viewport;
use crate::xlsx_render::chart::{plot_rect_to_rect, resolve_chart_anchor, viewport_geometry};
use crate::xlsx_render::display_list::{DrawCmd, ImageCrop, Rect};
use crate::xlsx_render::geometry::GridGeometry;

/// The pictures one frame shows, each painted once, in anchor order.
pub(crate) struct PictureLayer<'a> {
    pending: Vec<Option<(&'a SheetPicture, DrawCmd)>>,
}

impl<'a> PictureLayer<'a> {
    pub(crate) fn new(
        pictures: &'a [SheetPicture],
        geometry: &GridGeometry,
        viewport: &Viewport,
        frozen_rows: u32,
        frozen_cols: u32,
    ) -> Self {
        let pending = pictures
            .iter()
            .filter_map(|picture| {
                picture_command(picture, geometry, viewport, frozen_rows, frozen_cols)
                    .map(|command| Some((picture, command)))
            })
            .collect();
        Self { pending }
    }

    /// Paints the pictures `chart`'s drawing stacks beneath it.
    pub(crate) fn paint_below(&mut self, chart: &SheetChart, commands: &mut Vec<DrawCmd>) {
        for slot in &mut self.pending {
            if slot.as_ref().is_some_and(|(picture, _)| {
                picture.drawing == chart.drawing && picture.anchor_index < chart.anchor_index
            }) && let Some((_, command)) = slot.take()
            {
                commands.push(command);
            }
        }
    }

    /// Paints every picture no chart covered.
    pub(crate) fn paint_rest(self, commands: &mut Vec<DrawCmd>) {
        commands.extend(
            self.pending
                .into_iter()
                .flatten()
                .map(|(_, command)| command),
        );
    }
}

/// `None` when the anchor does not resolve, the picture is outside the
/// viewport, or its crop leaves nothing.
fn picture_command(
    picture: &SheetPicture,
    geometry: &GridGeometry,
    viewport: &Viewport,
    frozen_rows: u32,
    frozen_cols: u32,
) -> Option<DrawCmd> {
    let resolved = resolve_chart_anchor(picture.anchor, geometry, frozen_rows, frozen_cols).ok()?;
    let (frame, clip) = viewport_geometry(resolved, geometry, viewport, frozen_rows, frozen_cols)?;
    let (crop, rect) = placement(picture.crop, plot_rect_to_rect(frame)?)?;
    Some(DrawCmd::Image {
        x: rect.x,
        y: rect.y,
        w: rect.w,
        h: rect.h,
        asset_id: picture.media.as_str().into(),
        crop,
        clip: Some(clip),
    })
}

/// The source fractions to discard and the rect the rest fills: a negative
/// inset shrinks the image inside its frame rather than cropping it.
fn placement(crop: PictureCrop, frame: Rect) -> Option<(ImageCrop, Rect)> {
    let fraction = |inset: i64| inset as f32 / 100_000.0;
    let (left, top) = (fraction(crop.left), fraction(crop.top));
    let (right, bottom) = (fraction(crop.right), fraction(crop.bottom));
    let (kept_x, kept_y) = (1.0 - left - right, 1.0 - top - bottom);
    let discarded = ImageCrop {
        left: left.max(0.0),
        top: top.max(0.0),
        right: right.max(0.0),
        bottom: bottom.max(0.0),
    };
    let (shown_x, shown_y) = (
        1.0 - discarded.left - discarded.right,
        1.0 - discarded.top - discarded.bottom,
    );
    if !(kept_x > 0.0 && kept_y > 0.0 && shown_x > 0.0 && shown_y > 0.0) {
        return None;
    }
    let rect = Rect {
        x: frame.x + (-left).max(0.0) * frame.w / kept_x,
        y: frame.y + (-top).max(0.0) * frame.h / kept_y,
        w: frame.w * shown_x / kept_x,
        h: frame.h * shown_y / kept_y,
    };
    [rect.x, rect.y, rect.w, rect.h]
        .iter()
        .all(|value| value.is_finite())
        .then_some((discarded, rect))
}

