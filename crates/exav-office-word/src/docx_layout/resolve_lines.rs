// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Run slicing with UTF-16 code-unit offsets.

use crate::docx_layout::types::{Run, TextRun, TypesetRow};
use crate::docx_layout::utf16_index::RunTexts;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedSegment {
    pub run: Run,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedLine {
    pub segments: Vec<ResolvedSegment>,
}

/// Returns a string's UTF-16 code-unit length.
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Slices a string by UTF-16 code-unit offsets.
fn utf16_slice(s: &str, start: usize, end: usize) -> String {
    let units: Vec<u16> = s.encode_utf16().collect();
    let start = start.min(units.len());
    let end = end.clamp(start, units.len());
    String::from_utf16_lossy(&units[start..end])
}

/// [`resolve_line_segments`] with the paragraph's run offsets shared across
/// its lines.
pub(crate) fn resolve_line_segments_in<'a>(
    runs: &'a [Run],
    line: &TypesetRow,
    texts: &RunTexts<'a>,
) -> Vec<ResolvedSegment> {
    #[cfg(any(any(), any()))]
    crate::docx_layout::work_counters::resolved_line();
    let mut segments: Vec<ResolvedSegment> = Vec::new();

    for run_index in line.head_run..=line.tail_run {
        let Some(run) = runs.get(run_index) else {
            continue;
        };

        if let Run::Text(text_run) = run {
            let index = texts.get(run_index, &text_run.text);
            let text_len = index.len();
            let start_char = if run_index == line.head_run {
                line.head_char
            } else {
                0
            };
            let end_char = if run_index == line.tail_run {
                line.tail_char
            } else {
                text_len
            };

            if start_char > 0 || end_char < text_len {
                let start = start_char.min(text_len);
                let end = end_char.clamp(start, text_len);
                let text = match (index.exact_byte(start), index.exact_byte(end)) {
                    (Some(low), Some(high)) => text_run.text[low..high].to_string(),
                    _ => utf16_slice(&text_run.text, start_char, end_char),
                };
                // Both offsets are relative to the run start.
                let sliced = TextRun {
                    fmt: text_run.fmt.clone(),
                    text: text.clone(),
                    pm_start: text_run.pm_start.map(|pm| pm + start_char as f64),
                    pm_end: text_run.pm_start.map(|pm| pm + end_char as f64),
                    inline_sdt_widget: text_run.inline_sdt_widget.clone(),
                };
                segments.push(ResolvedSegment {
                    run: Run::Text(sliced),
                    text,
                });
            } else {
                segments.push(ResolvedSegment {
                    run: run.clone(),
                    text: text_run.text.clone(),
                });
            }
        } else {
            segments.push(ResolvedSegment {
                run: run.clone(),
                text: String::new(),
            });
        }
    }

    segments
}

