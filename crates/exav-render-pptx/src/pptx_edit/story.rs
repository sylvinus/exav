// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::sync::Arc;

use exav_render_ooxml::ooxml_drawingml::{Theme, resolve_color_value_to_hex_with_theme};
use crate::pptx_parse::{RunProperties, TextBody};
use exav_render_ooxml::shim::yrs::branch::{Branch, BranchPtr};
use exav_render_ooxml::shim::yrs::types::Attrs;
use exav_render_ooxml::shim::yrs::types::text::{Diff, YChange};
use exav_render_ooxml::shim::yrs::updates::{decoder::Decode, encoder::Encode};
use exav_render_ooxml::shim::yrs::{
    Any, Assoc, IndexedSequence, Map, MapPrelim, MapRef, Out, ReadTxn, StickyIndex, Text,
    TextPrelim, TextRef, Transact, TransactionMut,
};

use crate::pptx_edit::model::validate_xml_text;
use crate::pptx_edit::{
    CaretAnchor, DeckSession, EditError, EditResult, KIND, PARA_ID, PILCROW_KIND,
    ParagraphSnapshot, ParagraphSource, STORIES, StorySnapshot, TextCaps, TextReceipt,
    TextRunSnapshot, TextStyle, TextStylePatch,
};

const UNDERLINE_TYPES: [&str; 18] = [
    "none",
    "words",
    "sng",
    "dbl",
    "heavy",
    "dotted",
    "dottedHeavy",
    "dash",
    "dashHeavy",
    "dashLong",
    "dashLongHeavy",
    "dotDash",
    "dotDashHeavy",
    "dotDotDash",
    "dotDotDashHeavy",
    "wavy",
    "wavyHeavy",
    "wavyDbl",
];

const ALIGNMENTS: [&str; 7] = ["l", "ctr", "r", "just", "justLow", "dist", "thaiDist"];

/// The values land in schema-typed attributes, so junk must fail the edit
/// rather than the file.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_style_values(
    font_family: Option<&str>,
    underline: Option<&str>,
    strike: Option<&str>,
    color: Option<&str>,
    font_size_pt: Option<f64>,
    spacing_pt: Option<f64>,
    baseline_pct: Option<f64>,
    kern_pt: Option<f64>,
) -> EditResult<()> {
    if let Some(font_family) = font_family {
        validate_xml_text(font_family)?;
    }
    if let Some(underline) = underline
        && !UNDERLINE_TYPES.contains(&underline)
    {
        return Err(EditError::InvalidText(format!(
            "unrecognized underline type {underline:?}"
        )));
    }
    if let Some(strike) = strike
        && !["noStrike", "sngStrike", "dblStrike"].contains(&strike)
    {
        return Err(EditError::InvalidText(format!(
            "unrecognized strike type {strike:?}"
        )));
    }
    if let Some(color) = color {
        let rgb = color.strip_prefix('#').unwrap_or(color);
        if rgb.len() != 6 || !rgb.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(EditError::InvalidText(format!(
                "color {color:?} must be a six-digit hex value"
            )));
        }
    }
    if let Some(size) = font_size_pt
        && (!size.is_finite() || !(1.0..=4_000.0).contains(&size))
    {
        return Err(EditError::InvalidText(format!(
            "font size {size}pt is outside the 1-4000pt range"
        )));
    }
    if let Some(spacing) = spacing_pt
        && (!spacing.is_finite() || !(-4_000.0..=4_000.0).contains(&spacing))
    {
        return Err(EditError::InvalidText(format!(
            "letter spacing {spacing}pt is outside the -4000-4000pt range"
        )));
    }
    if let Some(kern) = kern_pt
        && (!kern.is_finite() || !(0.0..=4_000.0).contains(&kern))
    {
        return Err(EditError::InvalidText(format!(
            "kerning threshold {kern}pt is outside the 0-4000pt range"
        )));
    }
    if let Some(baseline) = baseline_pct
        && (!baseline.is_finite()
            || !(f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&(baseline * 1000.0)))
    {
        return Err(EditError::InvalidText(
            "baseline exceeds the signed percentage range".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_alignment(alignment: Option<&str>) -> EditResult<()> {
    if let Some(alignment) = alignment
        && !ALIGNMENTS.contains(&alignment)
    {
        return Err(EditError::InvalidText(format!(
            "unrecognized paragraph alignment {alignment:?}"
        )));
    }
    Ok(())
}

pub(crate) fn seed_story(
    stories: &MapRef,
    txn: &mut TransactionMut<'_>,
    story_id: &str,
    body: &TextBody,
    theme: Option<&Theme>,
) -> EditResult<()> {
    let story = stories.insert(txn, story_id, TextPrelim::new(""));
    if body.paragraphs.is_empty() {
        append_pilcrow(&story, txn, &format!("para:{story_id}:0"), None, 0, None);
        return Ok(());
    }
    for (paragraph_index, paragraph) in body.paragraphs.iter().enumerate() {
        for run in &paragraph.runs {
            if !run.text.is_empty() && exav_render_ooxml::shim::guard::memory(3_584) {
                let style = style_from_run_properties(&run.properties, theme);
                let index = story.len(txn);
                insert_styled_text(&story, txn, index, &run.text, &style, false, None);
            }
        }
        let bullet_json = paragraph
            .properties
            .bullet
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|error| EditError::Json(error.to_string()))?;
        append_pilcrow(
            &story,
            txn,
            &format!("para:{story_id}:{paragraph_index}"),
            paragraph.properties.alignment.as_deref(),
            paragraph.properties.level,
            bullet_json.as_deref(),
        );
    }
    Ok(())
}

pub(crate) fn seed_plain_story(
    stories: &MapRef,
    txn: &mut TransactionMut<'_>,
    story_id: &str,
    paragraph_id: &str,
    text: &str,
    style: &TextStyle,
) -> TextRef {
    let story = stories.insert(txn, story_id, TextPrelim::new(""));
    if !text.is_empty() {
        insert_styled_text(&story, txn, 0, text, style, false, None);
    }
    append_pilcrow(&story, txn, paragraph_id, None, 0, None);
    story
}

fn append_pilcrow(
    story: &TextRef,
    txn: &mut TransactionMut<'_>,
    paragraph_id: &str,
    alignment: Option<&str>,
    level: u32,
    bullet_json: Option<&str>,
) {
    let index = story.len(txn);
    let pilcrow =
        story.insert_embed_with_attributes(txn, index, MapPrelim::default(), Attrs::default());
    pilcrow.insert(txn, KIND, PILCROW_KIND);
    pilcrow.insert(txn, PARA_ID, paragraph_id);
    pilcrow.insert(txn, "level", level as f64);
    if let Some(alignment) = alignment {
        pilcrow.insert(txn, "alignment", alignment);
    }
    if let Some(bullet_json) = bullet_json {
        pilcrow.insert(txn, "bulletJson", bullet_json);
    }
}

enum TextInsertion<'a> {
    Typing,
    WithEastAsian {
        family: Option<&'a str>,
        inherit_strike: bool,
    },
}

impl DeckSession {
    pub fn story(&self, story_id: &str) -> EditResult<StorySnapshot> {
        let txn = self.doc.transact();
        let story = story_ref(&txn, story_id)?;
        snapshot_story(&story, &txn, story_id)
    }

    fn source_paragraph_xml(&self, story_id: &str) -> EditResult<Vec<String>> {
        self.source_paragraph_xml_from_snapshot(&self.snapshot()?, story_id)
    }

    fn source_paragraph_xml_from_snapshot(
        &self,
        snapshot: &crate::pptx_edit::DeckSnapshot,
        story_id: &str,
    ) -> EditResult<Vec<String>> {
        fn find_shape<'a>(
            shapes: &'a [crate::pptx_edit::ShapeSnapshot],
            story_id: &str,
        ) -> Option<&'a crate::pptx_edit::ShapeSnapshot> {
            shapes.iter().find_map(|shape| {
                if shape.text_stories.iter().any(|story| story.id == story_id) {
                    Some(shape)
                } else {
                    find_shape(&shape.children, story_id)
                }
            })
        }
        for slide in &snapshot.slides {
            let Some(shape) = find_shape(&slide.shapes, story_id) else {
                continue;
            };
            let Some(part) = &slide.source_part_path else {
                return Ok(Vec::new());
            };
            let Some((_, path)) = shape.id.rsplit_once(":shape:") else {
                return Ok(Vec::new());
            };
            let path = path
                .split('.')
                .map(str::parse)
                .collect::<Result<Vec<usize>, _>>()
                .map_err(|error| EditError::Write(error.to_string()))?;
            let target = match crate::pptx_edit::table::source_cell(shape, story_id) {
                Some([row, cell]) => crate::pptx_parse::TextTarget::TableCell { row, cell },
                None => crate::pptx_edit::save::text_target(story_id, &shape.id)?,
            };
            return crate::pptx_parse::text_paragraph_xml(&self.package, part, &path, &target)
                .map_err(|error| EditError::Write(error.to_string()));
        }
        Ok(Vec::new())
    }

    pub(crate) fn replace_text(
        &self,
        context: &crate::pptx_edit::EditCtx,
        story_id: &str,
        start: u32,
        end: u32,
        text: &str,
        style: &TextStyle,
    ) -> EditResult<()> {
        let family = if start < end && !text.is_empty() {
            let txn = self.doc.transact();
            let diffs = story_ref(&txn, story_id)?.diff(&txn, YChange::identity);
            font_at(&diffs, start)
                .filter(|(latin, _)| *latin == style.font_family.as_deref())
                .and_then(|(_, east_asian)| east_asian)
                .map(str::to_owned)
        } else {
            None
        };
        self.delete_text(context, story_id, start, end)?;
        if !text.is_empty() {
            let mode = TextInsertion::WithEastAsian {
                family: family.as_deref(),
                inherit_strike: true,
            };
            self.insert_text_with_style(context, story_id, start, text, (style, mode))?;
        }
        Ok(())
    }

    fn insert_text_with_style(
        &self,
        context: &crate::pptx_edit::EditCtx,
        story_id: &str,
        index: u32,
        text: &str,
        insertion: (&TextStyle, TextInsertion<'_>),
    ) -> EditResult<TextReceipt> {
        let (style, mode) = insertion;
        validate_xml_text(text)?;
        validate_style_values(
            style.font_family.as_deref(),
            style.underline.as_deref(),
            style.strike.as_deref(),
            style.color.as_deref(),
            style.font_size_pt,
            style.spacing_pt,
            style.baseline_pct,
            style.kern_pt,
        )?;
        let inherited_strikes = if style.strike.as_deref() == Some("noStrike") {
            self.inherited_story_strikes(story_id)?
        } else {
            Vec::new()
        };
        let mut txn = self.transact_for(context);
        let story = self.story_mut(&txn, story_id)?;
        let final_pilcrow = final_pilcrow_index(&story, &txn)?;
        if index > final_pilcrow {
            return Err(EditError::OutOfBounds {
                index,
                length: final_pilcrow,
            });
        }
        if !text.is_empty() {
            let mut style = style.clone();
            let diffs = story.diff(&txn, YChange::identity);
            let clear_strike = style.strike.as_deref() == Some("noStrike") && {
                let paragraph = markers_in(&diffs)
                    .iter()
                    .position(|(offset, _)| *offset >= index)
                    .unwrap();
                !inherited_strikes[paragraph]
                    && strike_beside(&diffs, index).as_deref() != Some("noStrike")
            };
            if clear_strike {
                style.strike = None;
            }
            let (east_asian, inherit_strike) = match mode {
                TextInsertion::Typing => (
                    inserted_east_asian_font(
                        font_at(&diffs, index.saturating_sub(1)),
                        style.font_family.as_deref(),
                        || uses_east_asian_slot(text),
                    ),
                    true,
                ),
                TextInsertion::WithEastAsian {
                    family,
                    inherit_strike,
                } => (family, inherit_strike),
            };
            insert_styled_text(
                &story,
                &mut txn,
                index,
                text,
                &style,
                inherit_strike && !clear_strike,
                east_asian,
            );
        }
        let length = text.encode_utf16().count() as u32;
        Ok(TextReceipt {
            story_id: story_id.to_owned(),
            start: index,
            end: index + length,
            text: text.to_owned(),
        })
    }

    pub fn delete_text(
        &self,
        context: &crate::pptx_edit::EditCtx,
        story_id: &str,
        start: u32,
        end: u32,
    ) -> EditResult<TextReceipt> {
        let mut txn = self.transact_for(context);
        let story = self.story_mut(&txn, story_id)?;
        check_text_range(&story, &txn, start, end)?;
        let text = text_in_range(&story, &txn, start, end);
        if end > start {
            story.remove_range(&mut txn, start, end - start);
        }
        Ok(TextReceipt {
            story_id: story_id.to_owned(),
            start,
            end,
            text,
        })
    }

    pub fn delete_text_joining_paragraphs(
        &self,
        context: &crate::pptx_edit::EditCtx,
        story_id: &str,
        start: u32,
        end: u32,
    ) -> EditResult<TextReceipt> {
        if start == end {
            return self.delete_text(context, story_id, start, end);
        }
        let fields = crate::pptx_edit::target::field_paragraphs(&self.package, &self.snapshot()?, story_id);
        let source_xml = self.source_paragraph_xml(story_id)?;
        let mut txn = self.transact_for(context);
        let story = self.story_mut(&txn, story_id)?;
        check_text_bounds(&story, &txn, start, end)?;
        let final_index = final_pilcrow_index(&story, &txn)?;
        if start <= final_index && final_index < end {
            return Err(EditError::ParagraphBoundary { start, end });
        }
        let markers = paragraph_markers(&story, &txn);
        let first = markers
            .iter()
            .position(|(index, _)| *index >= start)
            .unwrap();
        let last = markers.iter().position(|(index, _)| *index >= end).unwrap();
        let properties = paragraph_projections(&story, &txn, story_id);
        if first != last {
            if properties[first..=last].iter().any(|(_, map, _)| {
                map_string(map, &txn, PARA_ID).is_some_and(|id| fields.contains(&id))
                    || matches!(map.get(&txn, "hasFields"), Some(Out::Any(Any::Bool(true))))
            }) {
                return Err(EditError::ParagraphBoundary { start, end });
            }
            let mut sources = Vec::new();
            for (_, map, joined_sources) in &properties[first..=last] {
                let paragraph_sources = if joined_sources.is_empty() {
                    let id = map_string(map, &txn, PARA_ID).unwrap_or_default();
                    let xml = map_string(map, &txn, "preservedXml").or_else(|| {
                        let index = id
                            .strip_prefix(&format!("para:{story_id}:"))?
                            .parse::<usize>()
                            .ok()?;
                        source_xml.get(index).cloned()
                    });
                    vec![ParagraphSource { id, xml }]
                } else {
                    joined_sources.clone()
                };
                for source in paragraph_sources {
                    if !sources
                        .iter()
                        .any(|previous: &ParagraphSource| previous.id == source.id)
                    {
                        sources.push(source);
                    }
                }
            }
            let source_json = serde_json::to_string(&sources)
                .map_err(|error| EditError::Json(error.to_string()))?;
            let values: Vec<_> = properties[first]
                .1
                .iter(&txn)
                .filter_map(|(key, value)| match value {
                    Out::Any(value) if key != "joinPosition" => Some((key.to_owned(), value)),
                    _ => None,
                })
                .collect();
            let position = story
                .sticky_index(&txn, markers[first].0, Assoc::After)
                .unwrap();
            let supersedes = paragraph_join_records(&story, &txn, &markers)
                .into_iter()
                .filter_map(|(offset, key, _)| {
                    let index = markers.iter().position(|(index, _)| *index >= offset)?;
                    (first <= index && index <= last).then(|| Any::String(key.into()))
                })
                .collect();
            let record = markers.last().unwrap().1.insert(
                &mut txn,
                self.next_id("join"),
                MapPrelim::default(),
            );
            for (key, value) in values {
                record.insert(&mut txn, key, value);
            }
            record.insert(
                &mut txn,
                "joinPosition",
                Any::Buffer(position.encode_v1().into()),
            );
            record.insert(&mut txn, "joinSupersedes", Any::Array(supersedes));
            record.insert(&mut txn, "sourceParagraphs", source_json);
        }
        let text = text_in_range(&story, &txn, start, end);
        if end > start {
            story.remove_range(&mut txn, start, end - start);
        }
        Ok(TextReceipt {
            story_id: story_id.to_owned(),
            start,
            end,
            text,
        })
    }

}

pub(crate) fn validate_story<T: ReadTxn>(
    story: &TextRef,
    txn: &T,
    story_id: &str,
) -> EditResult<()> {
    let mut offset = 0;
    let mut pilcrows = Vec::new();
    for diff in story.diff(txn, YChange::identity) {
        if let Some(attrs) = diff.attributes.as_deref() {
            if let Some(kern) = attrs.get("kern")
                && !valid_kern(kern)
            {
                return Err(EditError::InvalidState(format!(
                    "story {story_id} has a kern threshold outside 0-4000pt"
                )));
            }
            if let Some(Any::String(family)) = attrs.get(EAST_ASIAN_FONT_FAMILY) {
                validate_xml_text(family)?;
            }
        }
        let length = out_len(&diff.insert);
        if let Out::YMap(map) = diff.insert {
            if map_string(&map, txn, KIND).as_deref() != Some(PILCROW_KIND) {
                return Err(EditError::InvalidState(format!(
                    "story {story_id} contains a non-pilcrow embed"
                )));
            }
            pilcrows.push(offset);
        }
        offset += length;
    }
    if pilcrows.last().copied() != story.len(txn).checked_sub(1) {
        return Err(EditError::InvalidState(format!(
            "story {story_id} has no final pilcrow"
        )));
    }
    Ok(())
}

/// A remote `kern` lands in a schema-typed attribute, so it must be a size.
fn valid_kern(value: &Any) -> bool {
    match value {
        Any::Null => true,
        Any::Number(kern) => (0.0..=4_000.0).contains(kern),
        Any::BigInt(kern) => (0..=4_000).contains(kern),
        _ => false,
    }
}

/// The snapshot `snapshot_story` reads back from a story `seed_story` wrote,
/// computed without materializing a scratch document.
pub fn baseline_story(
    story_id: &str,
    body: &TextBody,
    theme: Option<&Theme>,
) -> EditResult<StorySnapshot> {
    let mut paragraphs = Vec::with_capacity(body.paragraphs.len().max(1));
    let mut length = 1_u32;
    if body.paragraphs.is_empty() {
        paragraphs.push(ParagraphSnapshot {
            source_paragraphs: Vec::new(),
            id: format!("para:{story_id}:0"),
            preserved_xml: None,
            alignment: None,
            level: 0,
            bullet_json: None,
            runs: Vec::new(),
        });
    } else {
        length = 0;
        for (paragraph_index, paragraph) in body.paragraphs.iter().enumerate() {
            let mut runs: Vec<TextRunSnapshot> = Vec::new();
            let mut last_attrs: Option<TextStyle> = None;
            for run in &paragraph.runs {
                if run.text.is_empty() {
                    continue;
                }
                let style = style_from_run_properties(&run.properties, theme);
                // yrs' format-gap cleanup deletes every marker between two
                // identically styled runs, so their text items squash into a
                // single run in the snapshot.
                if last_attrs.as_ref() == Some(&style) {
                    if let Some(last) = runs.last_mut() {
                        last.text.push_str(&run.text);
                    }
                } else {
                    runs.push(TextRunSnapshot {
                        text: run.text.clone(),
                        style: baseline_style(style.clone()),
                    });
                }
                last_attrs = Some(style);
                length += run.text.encode_utf16().count() as u32;
            }
            length += 1;
            let bullet_json = paragraph
                .properties
                .bullet
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|error| EditError::Json(error.to_string()))?;
            paragraphs.push(ParagraphSnapshot {
                source_paragraphs: Vec::new(),
                id: format!("para:{story_id}:{paragraph_index}"),
                preserved_xml: None,
                alignment: paragraph.properties.alignment.clone(),
                level: paragraph.properties.level,
                bullet_json,
                runs,
            });
        }
    }
    Ok(StorySnapshot {
        id: story_id.to_owned(),
        length,
        paragraphs,
    })
}

/// Attribute reads drop non-finite numbers, so the snapshot applies the same
/// normalization the seeded `Any::Number` attributes go through.
fn baseline_style(style: TextStyle) -> TextStyle {
    TextStyle {
        font_size_pt: style.font_size_pt.filter(|value| value.is_finite()),
        spacing_pt: style.spacing_pt.filter(|value| value.is_finite()),
        baseline_pct: style.baseline_pct.filter(|value| value.is_finite()),
        kern_pt: style.kern_pt.filter(|value| value.is_finite()),
        ..style
    }
}

pub(crate) fn snapshot_story<T: ReadTxn>(
    story: &TextRef,
    txn: &T,
    story_id: &str,
) -> EditResult<StorySnapshot> {
    validate_story(story, txn, story_id)?;
    let mut paragraphs = Vec::new();
    let mut runs = Vec::new();
    let storage_key = crate::pptx_edit::table::storage_key(txn, story_id)?;
    let projections = paragraph_projections(story, txn, story_id);
    for diff in story.diff(txn, YChange::identity) {
        match diff.insert {
            Out::Any(Any::String(text)) => runs.push(TextRunSnapshot {
                text: text.to_string(),
                style: style_from_attrs(diff.attributes.as_deref()),
            }),
            Out::YMap(_) => {
                let (_, map, sources) = &projections[paragraphs.len()];
                if runs.is_empty()
                    && let Some(json) = map_string(map, txn, "emptyStyleJson")
                {
                    runs.push(TextRunSnapshot {
                        text: String::new(),
                        style: serde_json::from_str(&json)
                            .map_err(|error| EditError::InvalidState(error.to_string()))?,
                    });
                }
                paragraphs.push(ParagraphSnapshot {
                    source_paragraphs: sources
                        .iter()
                        .map(|source| ParagraphSource {
                            id: crate::pptx_edit::table::project_paragraph_id(
                                &source.id,
                                &storage_key,
                                story_id,
                            ),
                            xml: source.xml.clone(),
                        })
                        .collect(),
                    id: crate::pptx_edit::table::project_paragraph_id(
                        &map_string(map, txn, PARA_ID).unwrap_or_default(),
                        &storage_key,
                        story_id,
                    ),
                    preserved_xml: map_string(map, txn, "preservedXml"),
                    alignment: map_string(map, txn, "alignment"),
                    level: map_number(map, txn, "level").unwrap_or_default() as u32,
                    bullet_json: map_string(map, txn, "bulletJson"),
                    runs: std::mem::take(&mut runs),
                });
            }
            _ => {}
        }
    }
    Ok(StorySnapshot {
        id: story_id.to_owned(),
        length: story.len(txn),
        paragraphs,
    })
}

pub(crate) fn story_ref<T: ReadTxn>(txn: &T, story_id: &str) -> EditResult<TextRef> {
    if story_id.starts_with("cell:") {
        return Err(EditError::StoryNotFound(story_id.into()));
    }
    let key = crate::pptx_edit::table::storage_key(txn, story_id)?;
    txn.get_map(STORIES)
        .and_then(|stories| stories.get(txn, &key))
        .and_then(|value| value.cast::<TextRef>().ok())
        .ok_or_else(|| EditError::StoryNotFound(story_id.to_owned()))
}

impl DeckSession {
    fn story_mut<T: ReadTxn>(&self, txn: &T, story_id: &str) -> EditResult<TextRef> {
        let story = story_ref(txn, story_id)?;
        self.story_owners
            .owner(txn, story_id)?
            .ok_or_else(|| EditError::StoryNotFound(story_id.to_owned()))?;
        Ok(story)
    }
}

fn final_pilcrow_index<T: ReadTxn>(story: &TextRef, txn: &T) -> EditResult<u32> {
    validate_story(story, txn, "requested")?;
    Ok(story.len(txn) - 1)
}

fn check_text_range<T: ReadTxn>(story: &TextRef, txn: &T, start: u32, end: u32) -> EditResult<()> {
    check_text_bounds(story, txn, start, end)?;
    for (index, _) in paragraph_markers(story, txn) {
        if start <= index && index < end {
            return Err(EditError::ParagraphBoundary { start, end });
        }
    }
    Ok(())
}

fn check_text_bounds<T: ReadTxn>(story: &TextRef, txn: &T, start: u32, end: u32) -> EditResult<()> {
    let length = story.len(txn);
    if start > end || end > length {
        return Err(EditError::OutOfBounds {
            index: end.max(start),
            length,
        });
    }
    Ok(())
}

/// Whether a paragraph-level edit over `start..end` touches the paragraph spanning
/// `paragraph_start..=pilcrow`. A collapsed caret picks the paragraph it sits in; a range
/// stopping at a paragraph start does not.
pub(crate) fn selects_paragraph(start: u32, end: u32, paragraph_start: u32, pilcrow: u32) -> bool {
    start <= pilcrow && (end > paragraph_start || (start == end && start >= paragraph_start))
}

fn paragraph_markers<T: ReadTxn>(story: &TextRef, txn: &T) -> Vec<(u32, MapRef)> {
    markers_in(&story.diff(txn, YChange::identity))
}

fn markers_in(diffs: &[Diff<YChange>]) -> Vec<(u32, MapRef)> {
    let mut markers = Vec::new();
    let mut offset = 0;
    for diff in diffs {
        if let Out::YMap(map) = &diff.insert {
            markers.push((offset, map.clone()));
        }
        offset += out_len(&diff.insert);
    }
    markers
}

/// The literal strike of the run text typed at `index` joins: the text before the
/// caret in its paragraph, else the text after it.
fn strike_beside(diffs: &[Diff<YChange>], index: u32) -> Option<String> {
    let mut offset = 0;
    for diff in diffs {
        let length = out_len(&diff.insert);
        if index <= offset + length {
            if matches!(diff.insert, Out::Any(Any::String(_))) {
                return diff
                    .attributes
                    .as_deref()
                    .and_then(|attrs| any_string(attrs.get("strike")));
            }
            if index == offset {
                return None;
            }
        }
        offset += length;
    }
    None
}

fn source_paragraphs<T: ReadTxn>(map: &MapRef, txn: &T) -> Vec<ParagraphSource> {
    map_string(map, txn, "sourceParagraphs")
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default()
}

fn paragraph_projections<T: ReadTxn>(
    story: &TextRef,
    txn: &T,
    story_id: &str,
) -> Vec<(u32, MapRef, Vec<ParagraphSource>)> {
    let storage_key = crate::pptx_edit::table::storage_key(txn, story_id).unwrap_or_else(|_| story_id.into());
    let story_id = storage_key.as_str();
    let markers = paragraph_markers(story, txn);
    let mut result: Vec<_> = markers
        .iter()
        .map(|(offset, map)| {
            let sources = if map.contains_key(txn, "sourceParagraphs") {
                source_paragraphs(map, txn)
            } else {
                Vec::new()
            };
            (*offset, map.clone(), sources)
        })
        .collect();
    let mut joins = paragraph_join_records(story, txn, &markers);
    let superseded: std::collections::HashSet<_> = joins
        .iter()
        .flat_map(|(_, _, map)| match map.get(txn, "joinSupersedes") {
            Some(Out::Any(Any::Array(keys))) => keys
                .iter()
                .filter_map(|key| match key {
                    Any::String(key) => Some(key.to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect();
    joins.retain(|(_, key, _)| !superseded.contains(key));
    joins.sort_by_key(|(offset, key, map)| {
        (
            *offset,
            source_paragraphs(map, txn).first().and_then(|source| {
                source
                    .id
                    .strip_prefix(&format!("para:{story_id}:"))?
                    .parse::<usize>()
                    .ok()
            }),
            key.clone(),
        )
    });
    let mut projected = vec![false; result.len()];
    for (offset, _, map) in joins {
        let Some(index) = markers.iter().position(|(index, _)| *index >= offset) else {
            continue;
        };
        if !projected[index] {
            result[index].1 = map.clone();
            projected[index] = true;
        }
        for source in source_paragraphs(&map, txn) {
            if !result[index]
                .2
                .iter()
                .any(|previous| previous.id == source.id)
            {
                result[index].2.push(source);
            }
        }
    }
    result
}

pub(crate) fn materialize_paragraph_joins(
    target: &TextRef,
    txn: &mut TransactionMut<'_>,
    source_id: &str,
) -> EditResult<()> {
    let source = story_ref(txn, source_id)?;
    let markers = paragraph_markers(&source, txn);
    if paragraph_join_records(&source, txn, &markers).is_empty() {
        return Ok(());
    }
    let projections = paragraph_projections(&source, txn, source_id);
    for ((_, target), (_, properties, sources)) in
        paragraph_markers(target, txn).into_iter().zip(projections)
    {
        let values: Vec<_> = properties
            .iter(txn)
            .filter_map(|(key, value)| match value {
                Out::Any(value) if !matches!(key, "joinPosition" | "joinSupersedes") => {
                    Some((key.to_owned(), value))
                }
                _ => None,
            })
            .collect();
        target.clear(txn);
        for (key, value) in values {
            target.insert(txn, key, value);
        }
        if !sources.is_empty() {
            let json = serde_json::to_string(&sources)
                .map_err(|error| EditError::Json(error.to_string()))?;
            target.insert(txn, "sourceParagraphs", json);
        }
    }
    Ok(())
}

fn paragraph_join_records<T: ReadTxn>(
    story: &TextRef,
    txn: &T,
    markers: &[(u32, MapRef)],
) -> Vec<(u32, String, MapRef)> {
    let Some((_, last)) = markers.last() else {
        return Vec::new();
    };
    let branch = BranchPtr::from(<TextRef as AsRef<Branch>>::as_ref(story));
    last.iter(txn)
        .filter_map(|(key, value)| {
            if !key.starts_with("join:") {
                return None;
            }
            let Out::YMap(map) = value else { return None };
            let Some(Out::Any(Any::Buffer(bytes))) = map.get(txn, "joinPosition") else {
                return None;
            };
            let position = StickyIndex::decode_v1(&bytes).ok()?.get_offset(txn)?;
            (position.branch == branch).then(|| (position.index, key.to_owned(), map))
        })
        .collect()
}

fn text_in_range<T: ReadTxn>(story: &TextRef, txn: &T, start: u32, end: u32) -> String {
    let mut output = String::new();
    let mut offset = 0;
    for diff in story.diff(txn, YChange::identity) {
        let length = out_len(&diff.insert);
        if let Out::Any(Any::String(ref text)) = diff.insert {
            let overlap_start = start.saturating_sub(offset).min(length);
            let overlap_end = end.saturating_sub(offset).min(length);
            if overlap_end > overlap_start {
                let utf16 = text.encode_utf16().collect::<Vec<_>>();
                output.push_str(&String::from_utf16_lossy(
                    &utf16[overlap_start as usize..overlap_end as usize],
                ));
            }
        } else if matches!(diff.insert, Out::YMap(_))
            && start <= offset
            && offset < end
            && offset < story.len(txn) - 1
        {
            output.push('\n');
        }
        offset += length;
        if offset >= end {
            break;
        }
    }
    output
}

const EAST_ASIAN_FONT_FAMILY: &str = "eastAsianFontFamily";

pub(crate) fn uses_east_asian_slot(text: &str) -> bool {
    !text.is_ascii()
        && exav_render_ooxml::ooxml_text::font_slot_characters(text, false, false).any(|(_, slot)| slot == 2)
}

pub(crate) fn story_east_asian_fonts_by_id<T: ReadTxn>(
    txn: &T,
    story_id: &str,
) -> EditResult<Vec<Vec<Option<String>>>> {
    let story = story_ref(txn, story_id)?;
    Ok(story_east_asian_fonts(&story, txn))
}

pub(crate) fn story_east_asian_fonts<T: ReadTxn>(
    story: &TextRef,
    txn: &T,
) -> Vec<Vec<Option<String>>> {
    let mut paragraphs = Vec::new();
    let mut runs = Vec::new();
    for diff in story.diff(txn, YChange::identity) {
        match diff.insert {
            Out::Any(Any::String(_)) => runs.push(
                diff.attributes
                    .as_deref()
                    .and_then(|attrs| any_string(attrs.get(EAST_ASIAN_FONT_FAMILY))),
            ),
            Out::YMap(map) => {
                if runs.is_empty() && map_string(&map, txn, "emptyStyleJson").is_some() {
                    runs.push(None);
                }
                paragraphs.push(std::mem::take(&mut runs));
            }
            _ => {}
        }
    }
    paragraphs
}

fn font_at(diffs: &[Diff<YChange>], index: u32) -> Option<(Option<&str>, Option<&str>)> {
    let mut offset = 0;
    for diff in diffs {
        let length = out_len(&diff.insert);
        if index < offset + length {
            if matches!(diff.insert, Out::Any(Any::String(_))) {
                let attrs = diff.attributes.as_deref();
                let font = |key| match attrs.and_then(|attrs| attrs.get(key)) {
                    Some(Any::String(value)) => Some(value.as_ref()),
                    _ => None,
                };
                return Some((font("fontFamily"), font(EAST_ASIAN_FONT_FAMILY)));
            }
            return None;
        }
        offset += length;
    }
    None
}

fn inserted_east_asian_font<'a>(
    anchor: Option<(Option<&str>, Option<&'a str>)>,
    family: Option<&'a str>,
    uses_east_asian: impl FnOnce() -> bool,
) -> Option<&'a str> {
    let family = family?;
    let (anchor_latin, anchor_east_asian) = anchor?;
    if anchor_latin == Some(family) {
        anchor_east_asian
    } else {
        uses_east_asian().then_some(family)
    }
}

pub(crate) fn insert_styled_text(
    story: &TextRef,
    txn: &mut TransactionMut<'_>,
    index: u32,
    text: &str,
    style: &TextStyle,
    inherit_strike: bool,
    east_asian_font_family: Option<&str>,
) {
    story.insert(txn, index, text);
    let length = text.encode_utf16().count() as u32;
    for (key, value) in style_values(style) {
        if key == "strike" && inherit_strike && style.strike.is_none() {
            continue;
        }
        story.format(txn, index, length, Attrs::from([(Arc::from(key), value)]));
    }
    let east_asian = east_asian_font_family.map(Any::from).unwrap_or(Any::Null);
    story.format(
        txn,
        index,
        length,
        Attrs::from([(Arc::from(EAST_ASIAN_FONT_FAMILY), east_asian)]),
    );
}

fn style_values(style: &TextStyle) -> [(&'static str, Any); 11] {
    [
        ("bold", style.bold.map(Any::Bool).unwrap_or(Any::Null)),
        ("italic", style.italic.map(Any::Bool).unwrap_or(Any::Null)),
        (
            "fontSize",
            style.font_size_pt.map(Any::Number).unwrap_or(Any::Null),
        ),
        (
            "color",
            style.color.as_deref().map(Any::from).unwrap_or(Any::Null),
        ),
        (
            "fontFamily",
            style
                .font_family
                .as_deref()
                .map(Any::from)
                .unwrap_or(Any::Null),
        ),
        (
            "underline",
            style
                .underline
                .as_deref()
                .map(Any::from)
                .unwrap_or(Any::Null),
        ),
        (
            "strike",
            style.strike.as_deref().map(Any::from).unwrap_or(Any::Null),
        ),
        (
            "spacing",
            style.spacing_pt.map(Any::Number).unwrap_or(Any::Null),
        ),
        (
            "baseline",
            style.baseline_pct.map(Any::Number).unwrap_or(Any::Null),
        ),
        ("kern", style.kern_pt.map(Any::Number).unwrap_or(Any::Null)),
        (
            "caps",
            style
                .caps
                .map(|caps| Any::from(caps.as_attribute()))
                .unwrap_or(Any::Null),
        ),
    ]
}

pub fn style_from_run_properties(properties: &RunProperties, theme: Option<&Theme>) -> TextStyle {
    TextStyle {
        bold: properties.bold,
        italic: properties.italic,
        font_size_pt: properties.font_size_pt,
        color: resolve_color_value_to_hex_with_theme(properties.color.as_ref(), theme),
        font_family: properties.font_family.clone(),
        underline: properties.underline.clone(),
        strike: properties.strike.clone(),
        spacing_pt: properties.spacing_pt,
        baseline_pct: properties.baseline_pct,
        kern_pt: properties.kern_pt,
        caps: properties.caps,
    }
}

pub(crate) fn style_from_attrs(attrs: Option<&Attrs>) -> TextStyle {
    TextStyle {
        bold: attrs.and_then(|attrs| any_bool(attrs.get("bold"))),
        italic: attrs.and_then(|attrs| any_bool(attrs.get("italic"))),
        font_size_pt: attrs.and_then(|attrs| any_number(attrs.get("fontSize"))),
        color: attrs.and_then(|attrs| any_string(attrs.get("color"))),
        font_family: attrs.and_then(|attrs| any_string(attrs.get("fontFamily"))),
        underline: attrs.and_then(|attrs| any_string(attrs.get("underline"))),
        strike: attrs.and_then(|attrs| any_string(attrs.get("strike"))),
        spacing_pt: attrs.and_then(|attrs| any_number(attrs.get("spacing"))),
        baseline_pct: attrs.and_then(|attrs| any_number(attrs.get("baseline"))),
        kern_pt: attrs.and_then(|attrs| any_number(attrs.get("kern"))),
        caps: attrs
            .and_then(|attrs| any_string(attrs.get("caps")))
            .as_deref()
            .and_then(TextCaps::from_attribute),
    }
}

fn any_bool(value: Option<&Any>) -> Option<bool> {
    match value {
        Some(Any::Bool(value)) => Some(*value),
        _ => None,
    }
}

fn any_number(value: Option<&Any>) -> Option<f64> {
    match value {
        Some(Any::Number(value)) if value.is_finite() => Some(*value),
        Some(Any::BigInt(value)) => Some(*value as f64),
        _ => None,
    }
}

fn any_string(value: Option<&Any>) -> Option<String> {
    match value {
        Some(Any::String(value)) => Some(value.to_string()),
        _ => None,
    }
}

fn map_string<T: ReadTxn>(map: &MapRef, txn: &T, key: &str) -> Option<String> {
    match map.get(txn, key) {
        Some(Out::Any(Any::String(value))) => Some(value.to_string()),
        _ => None,
    }
}

fn map_number<T: ReadTxn>(map: &MapRef, txn: &T, key: &str) -> Option<f64> {
    match map.get(txn, key) {
        Some(Out::Any(Any::Number(value))) if value.is_finite() => Some(value),
        Some(Out::Any(Any::BigInt(value))) => Some(value as f64),
        _ => None,
    }
}

fn out_len(value: &Out) -> u32 {
    match value {
        Out::Any(Any::String(value)) => value.encode_utf16().count() as u32,
        _ => 1,
    }
}
