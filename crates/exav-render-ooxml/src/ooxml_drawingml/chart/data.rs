// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use serde::{Deserialize, Serialize};

use super::geometry::{
    PlotChart, PlotSeries, PlottedSeries, format_number, format_value, plotted_series,
};

/// The most cells (series times categories) a [`ChartData`] holds.
pub const MAX_CHART_DATA_CELLS: usize = 10_000;
/// The most text, in bytes, a [`ChartData`] holds across its labels and values.
pub const MAX_CHART_DATA_TEXT_BYTES: usize = 1024 * 1024;

/// What a chart plots, as text for assistive technology: one row per category
/// and one column per series.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChartData {
    pub categories: Vec<String>,
    pub series: Vec<ChartDataSeries>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChartDataSeries {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Each category's value in the number format its data label uses, else
    /// the format the values were cached with; `None` where the cache has no
    /// number.
    pub values: Vec<Option<String>>,
}

/// The chart's data, or `None` when it plots nothing or would exceed
/// [`MAX_CHART_DATA_CELLS`] or [`MAX_CHART_DATA_TEXT_BYTES`].
pub fn chart_data(chart: &PlotChart<'_>) -> Option<ChartData> {
    let plotted = plotted_series(chart);
    let series: Vec<&PlotSeries<'_>> = plotted.iter().map(PlottedSeries::series).collect();
    let count = series
        .iter()
        .map(|series| {
            series
                .categories
                .len()
                .max(series.values.len())
                .max(series.x_values.len())
        })
        .max()
        .unwrap_or(0);
    if series.is_empty() || count == 0 || series.len().checked_mul(count)? > MAX_CHART_DATA_CELLS {
        return None;
    }
    let mut bytes = 0usize;
    let mut charge = |text: &str| -> Option<()> {
        bytes = bytes.checked_add(text.len())?;
        (bytes <= MAX_CHART_DATA_TEXT_BYTES).then_some(())
    };
    let mut categories = Vec::with_capacity(count);
    for index in 0..count {
        let label = series
            .iter()
            .find_map(|series| series.categories.get(index).cloned())
            .or_else(|| {
                series
                    .iter()
                    .find_map(|series| series.x_values.get(index))
                    .filter(|value| value.is_finite())
                    .map(|value| format_number(*value))
            })
            .unwrap_or_else(|| (index + 1).to_string());
        charge(&label)?;
        categories.push(label);
    }
    let mut columns = Vec::with_capacity(series.len());
    for (plotted, series) in plotted.iter().zip(series) {
        if let Some(name) = series.name {
            charge(name)?;
        }
        let mut values = Vec::with_capacity(count);
        for index in 0..count {
            let value = series
                .values
                .get(index)
                .filter(|value| value.is_finite())
                .map(|value| {
                    let code = plotted.label_number_format(index).or(series.value_format);
                    format_value(*value, code)
                });
            if let Some(text) = &value {
                charge(text)?;
            }
            values.push(value);
        }
        columns.push(ChartDataSeries {
            name: series.name.map(str::to_owned),
            values,
        });
    }
    Some(ChartData {
        categories,
        series: columns,
    })
}

/// Whether `chart` caches no category, value or x value for any plotted
/// series, so it has nothing a data table could show.
pub fn chart_plots_no_points(chart: &PlotChart<'_>) -> bool {
    plotted_series(chart).iter().all(|plotted| {
        let series = plotted.series();
        series.categories.is_empty() && series.values.is_empty() && series.x_values.is_empty()
    })
}

