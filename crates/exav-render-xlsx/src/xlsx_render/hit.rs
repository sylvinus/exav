// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! display-list hit testing: which object sits under a viewport-local point.
//! a pure function of the regions a frame publishes, so chrome never re-derives
//! geometry the renderer already owns.

use crate::xlsx_render::display_list::ChartRegion;

/// The topmost chart whose visible region contains the point. Regions are in
/// paint order, so the last match wins; the clipped region is used, and a chart
/// scrolled under a frozen pane is therefore not hit where it is hidden.
///
/// A chart that degraded to a placeholder still answers: failing to draw it
/// does not stop it being an object on the sheet that occupies that space, and
/// moving it out of the way is exactly what a reader is likely to want.
pub fn chart_at_point(charts: &[ChartRegion], x: f32, y: f32) -> Option<&ChartRegion> {
    if !x.is_finite() || !y.is_finite() {
        return None;
    }
    charts.iter().rev().find(|chart| {
        let clip = chart.clip;
        x >= clip.x && x < clip.x + clip.w && y >= clip.y && y < clip.y + clip.h
    })
}

