// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! List counters and marker templates shared by the render bridge and the structured export, so
//! both read the same marker for every list paragraph.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::docx_parse::NumberingMap;
use exav_render_ooxml::shim::yrs::Any;

use crate::docx_edit::bridge::{any_bool, any_str, value_number, value_string};
use crate::docx_edit::list_definitions::{
    CreatedListDefinition, ListIdentity, ListKind, numbered_level, resolve_list_identity,
};
use crate::docx_edit::paragraph_facts::shown_bullet;

/// The numbering levels OOXML defines, `0..=8`.
pub(crate) const LEVELS: usize = 9;

/// The largest level start honoured; larger starts are clamped.
const MAX_START: i64 = i32::MAX as i64;

/// The largest number Roman numerals write without overlines.
const MAX_ROMAN: i64 = 3_999;

/// A list number its level's format cannot write, such as a Roman numeral past 3,999.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Unrenderable {
    pub value: i64,
    pub format: String,
}

/// List numbering carried across the whole story.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ListState {
    /// The current number of every level of each list, keyed by [`List::key`].
    pub(crate) counters: BTreeMap<String, Vec<i64>>,
    /// The `{numId}:{level}` pairs already numbered, so a `listStartOverride` read without
    /// definitions applies once rather than on every paragraph at that level.
    seen_num_ids: BTreeSet<String>,
    /// The document's numbering definitions, when the session retains them.
    numbering: Option<Arc<NumberingMap>>,
    /// The list definitions the editor created, by key.
    created: Arc<BTreeMap<String, CreatedListDefinition>>,
}

impl ListState {
    pub(crate) fn new(numbering: Option<Arc<NumberingMap>>) -> Self {
        Self {
            numbering,
            ..Self::default()
        }
    }

    /// This state over the list definitions the editor created as well.
    pub(crate) fn with_created(self, created: BTreeMap<String, CreatedListDefinition>) -> Self {
        Self {
            created: Arc::new(created),
            ..self
        }
    }

    /// The marker fonts of level `level` of the list the paragraph with `values` is on, which
    /// names it by `num_id`; a list the editor created defines none.
    pub(crate) fn marker_fonts(
        &self,
        values: &BTreeMap<String, Any>,
        num_id: f64,
        level: f64,
    ) -> Option<crate::docx_parse::FontFamily> {
        if self.created_list(values).is_some() {
            return None;
        }
        self.numbering
            .as_ref()?
            .get_level(num_id, level)?
            .r_pr?
            .font_family
    }

    /// The definition of the list the editor created that the paragraph with `values` is on, and
    /// the paragraph's level, while that definition is present.
    pub(crate) fn created_list(
        &self,
        values: &BTreeMap<String, Any>,
    ) -> Option<(&CreatedListDefinition, f64)> {
        let Some(ListIdentity::Created { key, level }) = resolve_list_identity(values) else {
            return None;
        };
        Some((self.created.get(&key)?, level))
    }

    /// The left indent and the first-line indent, in twips, that the definition of the list the
    /// paragraph with `values` is on gives the paragraph's level, the first-line one with whether
    /// it hangs; `None` for what the definition leaves out. A list the editor created is indented
    /// as its saved definition is.
    pub(crate) fn level_indent(
        &self,
        values: &BTreeMap<String, Any>,
    ) -> (Option<f64>, Option<(f64, bool)>) {
        if let Some((definition, level)) = self.created_list(values) {
            let format = definition
                .kind
                .level_format(numbering_level(level).unwrap_or(0));
            let hanging = if format == "lowerRoman" { 180.0 } else { 360.0 };
            return (Some((level + 1.0) * 720.0), Some((-hanging, true)));
        }
        let properties = numbered_level(values)
            .and_then(|(num_id, level)| self.numbering.as_ref()?.get_level(num_id, level))
            .and_then(|level| level.p_pr);
        match properties {
            Some(properties) => (
                properties.indent_left,
                properties
                    .indent_first_line
                    .map(|first| (first, properties.hanging_indent.unwrap_or(false))),
            ),
            None => (None, None),
        }
    }

    pub(crate) fn first_picture_bullet(&self) -> Option<&crate::docx_parse::numbering::PictureBulletSize> {
        self.numbering
            .as_ref()?
            .definitions
            .first_picture_bullet
            .as_ref()
    }

    /// Resolve the definition's bullet glyph, including symbol-font conversion.
    pub(crate) fn defined_bullet(&self, num_id: f64, level: f64) -> Option<String> {
        let rendering = crate::docx_parse::compute_list_rendering(
            Some(num_id),
            Some(level),
            self.numbering.as_ref()?,
        )?;
        if !rendering.is_bullet {
            return None;
        }
        Some(shown_bullet(
            &rendering.marker,
            rendering.marker_font_family.as_deref(),
        ))
        .filter(|marker| !marker.is_empty())
    }
}

pub(crate) const DEFAULT_BULLET: &str = "\u{2022}";

/// The level a numbering property names, when it is one of the nine OOXML defines.
pub(crate) fn numbering_level(value: f64) -> Option<usize> {
    (value.fract() == 0.0 && (0.0..LEVELS as f64).contains(&value)).then_some(value as usize)
}

/// One list's counters as the definitions describe them.
///
/// Numbering instances (`w:num`) that reference the same abstract definition and override no
/// start share one list, so a second instance continues the first one's numbers: Word's "Restart
/// numbering" writes a new instance with a `w:startOverride` precisely because a plain second
/// instance would continue. An instance overriding a start begins a list of its own, at that
/// start. Levels begin at `w:start` (0 when absent) and restart as `w:lvlRestart` says.
struct List {
    key: String,
    /// Per level: its start and the `w:lvlRestart` value.
    levels: [(i64, Option<f64>); LEVELS],
}

impl List {
    fn resolve(numbering: &NumberingMap, num_id: f64) -> Option<Self> {
        let instance = numbering.get_instance(num_id)?;
        let overrides = instance.level_overrides.as_deref().unwrap_or_default();
        let own = overrides.iter().any(|value| value.start_override.is_some());
        let key = if own {
            format!("{}#{num_id}", instance.abstract_num_id)
        } else {
            instance.abstract_num_id.to_string()
        };
        let mut levels = [(1, None); LEVELS];
        for (level, entry) in levels.iter_mut().enumerate() {
            let Some(definition) = numbering.get_level(num_id, level as f64) else {
                continue;
            };
            let start = overrides
                .iter()
                .find(|value| value.ilvl == level as f64)
                .and_then(|value| value.start_override)
                .or(definition.start)
                .or_else(|| {
                    numbering
                        .get_abstract_level(instance.abstract_num_id, level as f64)?
                        .start
                })
                .filter(|start| start.is_finite())
                .map_or(0, |start| start.clamp(0.0, MAX_START as f64) as i64);
            *entry = (start, definition.lvl_restart);
        }
        Some(Self { key, levels })
    }

    fn initial(&self) -> Vec<i64> {
        self.levels.iter().map(|(start, _)| start - 1).collect()
    }

    /// Restarts the levels below `level` that numbering it restarts.
    fn restart_below(&self, counters: &mut [i64], level: usize) {
        for (deeper, (counter, (start, restart))) in counters
            .iter_mut()
            .zip(self.levels)
            .enumerate()
            .skip(level + 1)
        {
            let restarts = match restart {
                Some(0.0) => false,
                Some(value) if value >= 1.0 && value - 1.0 < deeper as f64 => {
                    level as f64 <= value - 1.0
                }
                _ => true,
            };
            if restarts {
                *counter = start - 1;
            }
        }
    }
}

fn format_roman(value: i64, uppercase: bool) -> String {
    if !(1..=MAX_ROMAN).contains(&value) {
        return String::new();
    }
    const ONES: [&str; 10] = ["", "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX"];
    const TENS: [&str; 10] = ["", "X", "XX", "XXX", "XL", "L", "LX", "LXX", "LXXX", "XC"];
    const HUNDREDS: [&str; 10] = ["", "C", "CC", "CCC", "CD", "D", "DC", "DCC", "DCCC", "CM"];
    let mut result = "M".repeat((value / 1000) as usize);
    result.push_str(HUNDREDS[((value / 100) % 10) as usize]);
    result.push_str(TENS[((value / 10) % 10) as usize]);
    result.push_str(ONES[(value % 10) as usize]);
    if uppercase {
        result
    } else {
        result.to_ascii_lowercase()
    }
}

fn format_alpha(mut value: i64, uppercase: bool) -> String {
    if value <= 0 {
        return String::new();
    }
    let mut chars = Vec::new();
    while value > 0 {
        chars.push((b'A' + ((value - 1) % 26) as u8) as char);
        value = (value - 1) / 26;
    }
    let result: String = chars.into_iter().rev().collect();
    if uppercase {
        result
    } else {
        result.to_ascii_lowercase()
    }
}

/// `value` written in `format`, in space bounded by the value's digits.
fn format_list_counter(value: i64, format: Option<&str>) -> Result<String, Unrenderable> {
    let zero_capable = matches!(
        format,
        None | Some("decimal" | "decimalZero" | "decimalZero3" | "decimalZero4" | "decimalZero5")
    );
    if value < 0 || (value == 0 && !zero_capable) {
        return Ok(String::new());
    }
    Ok(match format {
        Some(roman @ ("upperRoman" | "lowerRoman")) if value > MAX_ROMAN => {
            return Err(Unrenderable {
                value,
                format: roman.to_owned(),
            });
        }
        Some("upperRoman") => format_roman(value, true),
        Some("lowerRoman") => format_roman(value, false),
        Some("upperLetter") => format_alpha(value, true),
        Some("lowerLetter") => format_alpha(value, false),
        Some("decimalZero") => format!("{value:02}"),
        Some("decimalZero3") => format!("{value:03}"),
        Some("decimalZero4") => format!("{value:04}"),
        Some("decimalZero5") => format!("{value:05}"),
        Some("none") => String::new(),
        _ => value.to_string(),
    })
}

pub(crate) fn list_level_formats(values: &BTreeMap<String, Any>) -> Vec<String> {
    let Some(Any::Array(formats)) = values.get("listLevelNumFmts") else {
        return Vec::new();
    };
    formats
        .iter()
        .filter_map(any_str)
        .map(str::to_owned)
        .collect()
}

fn resolve_list_template(
    template: &str,
    counters: &[i64],
    formats: &[String],
) -> Result<String, Unrenderable> {
    let chars: Vec<char> = template.chars().collect();
    let mut result = String::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '%' && index + 1 < chars.len() {
            if let Some(digit) = chars[index + 1].to_digit(10) {
                if digit == 0 {
                    index += 2;
                    if chars
                        .get(index)
                        .is_some_and(|ch| matches!(ch, '.' | ')' | ':' | ']'))
                    {
                        index += 1;
                    }
                    continue;
                } else {
                    let counter_index = digit as usize - 1;
                    let value = counters.get(counter_index).copied().unwrap_or(0);
                    let formatted =
                        format_list_counter(value, formats.get(counter_index).map(String::as_str))?;
                    index += 2;
                    let punctuation = chars
                        .get(index)
                        .copied()
                        .filter(|ch| matches!(ch, '.' | ')' | ':' | ']'));
                    if !formatted.is_empty() {
                        result.push_str(&formatted);
                        if let Some(punctuation) = punctuation {
                            result.push(punctuation);
                        }
                    }
                    if punctuation.is_some() {
                        index += 1;
                    }
                    continue;
                }
            }
        }
        result.push(chars[index]);
        index += 1;
    }
    Ok(result)
}

/// [`list_marker`] without the reason a marker could not be written.
pub(crate) fn compute_list_marker(
    values: &BTreeMap<String, Any>,
    state: &mut ListState,
) -> Option<String> {
    list_marker(values, state).and_then(Result::ok)
}

/// The rendered list marker for one paragraph, advancing `state`. Bullets and authored literal
/// markers pass through; a marker containing `%` is a template resolved against the counter stack,
/// and a paragraph with no marker at all gets the dotted counter path (`"1.2."`). With retained
/// definitions, lists are counted as [`List`] describes; without them numbering a level resets
/// every deeper level. A list the editor created is marked and counted as its own definition
/// describes the paragraph's level. A level outside `0..=8` has no marker, and a number the
/// level's format cannot write is reported instead of written.
pub(crate) fn list_marker(
    values: &BTreeMap<String, Any>,
    state: &mut ListState,
) -> Option<Result<String, Unrenderable>> {
    if let Some((definition, level)) = state.created_list(values) {
        let definition = definition.clone();
        return created_marker(&definition, numbering_level(level)?, state);
    }
    let marker = value_string(values.get("listMarker"));
    let Some((num_id, level)) = numbered_level(values) else {
        return marker.map(Ok);
    };
    if values.get("listIsBullet").and_then(any_bool) == Some(true) {
        if numbering_level(level).is_none() {
            return Some(Ok(marker.unwrap_or_default()));
        }
        let marker = marker
            .or_else(|| state.defined_bullet(num_id, level))
            .unwrap_or_else(|| DEFAULT_BULLET.to_owned());
        return Some(Ok(marker));
    }

    let level = numbering_level(level)?;
    let mut formats = list_level_formats(values);
    formats.truncate(LEVELS);
    let level_format = formats
        .get(level)
        .cloned()
        .or_else(|| value_string(values.get("listNumFmt")));
    let list = state
        .numbering
        .as_deref()
        .and_then(|numbering| List::resolve(numbering, num_id));
    let counter_key = match &list {
        Some(list) => list.key.clone(),
        None => value_number(values.get("listAbstractNumId"))
            .unwrap_or(num_id)
            .to_string(),
    };
    if level_format.as_deref() == Some("none") {
        if formats.len() <= level {
            formats.resize(level + 1, "decimal".to_owned());
            formats[level] = "none".to_owned();
        }
        let counters = state
            .counters
            .get(&counter_key)
            .map(Vec::as_slice)
            .unwrap_or_default();
        return marker
            .map(|template| resolve_list_template(&template, counters, &formats))
            .filter(|value| !matches!(value, Ok(text) if text.is_empty()));
    }

    let counters = state
        .counters
        .entry(counter_key)
        .or_insert_with(|| list.as_ref().map_or_else(|| vec![0; LEVELS], List::initial));
    if counters.len() < LEVELS {
        counters.resize(LEVELS, 0);
    }
    match &list {
        Some(list) => {
            counters[level] = counters[level].saturating_add(1);
            list.restart_below(counters, level);
        }
        None => {
            if state.seen_num_ids.insert(format!("{num_id}:{level}"))
                && let Some(start) =
                    value_number(values.get("listStartOverride")).filter(|start| start.is_finite())
            {
                counters[level] = start.clamp(0.0, MAX_START as f64) as i64 - 1;
            }
            counters[level] = counters[level].saturating_add(1);
            for value in counters.iter_mut().skip(level + 1) {
                *value = 0;
            }
        }
    }

    if let Some(marker) = marker {
        if marker.contains('%') {
            return Some(resolve_list_template(&marker, counters, &formats));
        }
        return Some(Ok(marker));
    }
    let mut parts = Vec::new();
    for value in counters.iter().take(level + 1) {
        if *value <= 0 {
            break;
        }
        parts.push(value.to_string());
    }
    Some(Ok(if parts.is_empty() {
        "1.".to_owned()
    } else {
        format!("{}.", parts.join("."))
    }))
}

/// The marker of `level` of a list the editor created, as its definition describes the level,
/// advancing the list's own counters: every level starts at 1 and restarts below a level that is
/// numbered.
fn created_marker(
    definition: &CreatedListDefinition,
    level: usize,
    state: &mut ListState,
) -> Option<Result<String, Unrenderable>> {
    let text = definition.level_texts.get(level)?;
    if definition.kind == ListKind::Bullet {
        return Some(Ok(crate::docx_parse::convert_bullet_to_unicode(text)));
    }
    let counters = state
        .counters
        .entry(format!("created:{}", definition.key))
        .or_insert_with(|| vec![0; LEVELS]);
    counters[level] = counters[level].saturating_add(1);
    for value in counters.iter_mut().skip(level + 1) {
        *value = 0;
    }
    Some(resolve_list_template(
        text,
        counters,
        &definition.level_formats(),
    ))
}

