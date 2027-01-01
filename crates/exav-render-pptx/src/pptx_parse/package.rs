// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, HashMap, HashSet};

use exav_render_ooxml::ooxml_drawingml::{ColorMap, TableStyleList, Theme};

use crate::pptx_parse::chart::parse_chart_part;
use crate::pptx_parse::comments::{
    Comment, CommentAuthor, CommentFlavor, authors_part, parse_comment_authors, parse_comments,
    slide_comment_parts,
};
use crate::pptx_parse::drawing::{
    BasicLayout, DIAGRAM_EXTENT_EMU, classify_layout, common_slide_data,
    common_slide_data_with_vml, custom_prompt_shape_ids, layout_basic_diagram,
    normalize_text_columns, parse_diagram_drawing, parse_paragraph_properties, parse_style_levels,
    parse_text_styles,
};
use crate::pptx_parse::model::*;
use crate::pptx_parse::relationships::{Relationship, parse_relationships, relationship_types};
use crate::pptx_parse::table_style::parse_table_styles;
use crate::pptx_parse::theme::{parse_background_pictures, parse_format_scheme, parse_theme};
use crate::pptx_parse::xml::{PRESENTATIONML_NS, ParseBudget, XmlElement, parse_xml};
use crate::pptx_parse::{ParseLimits, PptxError};

fn column_master<'a>(
    masters: &'a [SlideMaster],
    layout: Option<&SlideLayout>,
) -> Option<&'a SlideMaster> {
    layout
        .and_then(|layout| layout.master_part_path.as_deref())
        .and_then(|path| masters.iter().find(|master| master.part_path == path))
        .or_else(|| {
            layout.and_then(|layout| {
                masters
                    .iter()
                    .find(|master| master.layout_part_paths.contains(&layout.part_path))
            })
        })
        .or_else(|| masters.first())
}

fn placeholder_columns(nodes: &[ShapeNode], target: &Placeholder) -> Option<u8> {
    for node in nodes {
        if !exav_render_ooxml::shim::guard::work(1) {
            return None;
        }
        match node {
            ShapeNode::Shape(shape)
                if shape
                    .base
                    .placeholder
                    .as_ref()
                    .is_some_and(|value| value.matches(target)) =>
            {
                return shape.text.as_ref().and_then(|body| body.num_col);
            }
            ShapeNode::Group(group) => {
                if let Some(columns) = placeholder_columns(&group.children, target) {
                    return Some(columns);
                }
            }
            _ => {}
        }
    }
    None
}

fn normalize_shape_columns(nodes: &mut [ShapeNode], layout: &[ShapeNode], master: &[ShapeNode]) {
    for node in nodes {
        match node {
            ShapeNode::Shape(shape) => {
                let inherited_columns = shape
                    .base
                    .placeholder
                    .as_ref()
                    .and_then(|placeholder| {
                        placeholder_columns(layout, placeholder)
                            .or_else(|| placeholder_columns(master, placeholder))
                    })
                    .unwrap_or(1);
                if let Some(body) = &mut shape.text {
                    normalize_text_columns(body, inherited_columns);
                }
            }
            ShapeNode::Group(group) => normalize_shape_columns(&mut group.children, layout, master),
            _ => {}
        }
    }
}

pub fn parse_pptx(data: &[u8]) -> Result<PptxPackage, PptxError> {
    parse_pptx_with_limits(data, &ParseLimits::default())
}

pub fn parse_pptx_with_limits(data: &[u8], limits: &ParseLimits) -> Result<PptxPackage, PptxError> {
    parse_package(data, limits, ShapeElements::WithConnectors)
}

/// Preserves pre-connector source ordinals.
pub fn parse_pptx_without_connectors(data: &[u8]) -> Result<PptxPackage, PptxError> {
    parse_package(
        data,
        &ParseLimits::default(),
        ShapeElements::WithoutConnectors,
    )
}

fn parse_package(
    data: &[u8],
    limits: &ParseLimits,
    shape_elements: ShapeElements,
) -> Result<PptxPackage, PptxError> {
    let mut source_parts = exav_render_ooxml::ooxml_opc::unzip_parts(data).map_err(PptxError::Container)?;
    let parts: HashMap<&str, &[u8]> = source_parts
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let mut budget = ParseBudget::new(limits);
    let relationships = parse_package_relationships(&source_parts, &mut budget)?;
    let presentation_path = relationships
        .get("")
        .and_then(|entries| {
            entries
                .iter()
                .find(|relationship| relationship.has_type("/officeDocument"))
        })
        .and_then(|relationship| relationship.resolved_target.clone())
        .unwrap_or_else(|| "ppt/presentation.xml".to_owned());
    let presentation_bytes =
        parts
            .get(presentation_path.as_str())
            .ok_or_else(|| PptxError::NotAPresentation {
                message: format!("main presentation part is missing: {presentation_path}"),
            })?;
    let presentation_root = parse_xml(presentation_bytes, &presentation_path, &mut budget)?;
    check_presentation_root(&presentation_root, &presentation_path)?;
    let presentation_relationships = relationships
        .get(&presentation_path)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let presentation = parse_presentation(
        &presentation_root,
        &presentation_path,
        presentation_relationships,
    )?;

    let mut has_connectors = false;
    let mut vml_budget = ParseBudget::new(limits);
    let mut slides = Vec::with_capacity(presentation.slides.len());
    let mut sources = BTreeMap::new();
    let mut notes_sources = BTreeMap::new();
    for reference in &presentation.slides {
        let root = parse_part(&parts, &reference.part_path, &mut budget)?;
        let slide_relationships = relationships
            .get(&reference.part_path)
            .map(Vec::as_slice)
            .unwrap_or_default();
        has_connectors |= !root.descendants_named("cxnSp").is_empty();
        let previews = parse_vml_previews(
            &root,
            slide_relationships,
            &parts,
            &relationships,
            &mut vml_budget,
        );
        let data = common_slide_data_with_vml(
            &root,
            slide_relationships,
            &reference.part_path,
            &mut budget,
            shape_elements,
            &previews,
        )?;
        let mut notes = String::new();
        if let Some(notes_path) = crate::pptx_parse::notes::slide_notes_part(slide_relationships)
            && let Some(bytes) = parts.get(notes_path.as_str())
        {
            let notes_root = parse_xml(bytes, &notes_path, &mut budget)?;
            notes = crate::pptx_parse::notes::notes_text(&notes_root);
            notes_sources.insert(
                reference.part_path.clone(),
                crate::pptx_parse::inventory::notes_source(&notes_root, &notes_path),
            );
        }
        slides.push(Slide {
            part_path: reference.part_path.clone(),
            name: data.name,
            layout_part_path: relationship_by_type(
                slide_relationships,
                relationship_types::SLIDE_LAYOUT,
            ),
            show_master_shapes: bool_attribute(&root, "showMasterSp", true),
            background: data.background,
            background_picture: data.background_picture,
            background_reference: data.background_reference,
            declares_background: root
                .child("cSld")
                .is_some_and(|common| common.child("bg").is_some()),
            shapes: data.shapes,
            color_map_override: parse_color_map_override(&root),
            notes,
            hidden: Some(!bool_attribute(&root, "show", true)),
        });
    }

    let master_paths = ordered_part_paths(
        presentation.master_part_paths.clone(),
        &source_parts,
        "ppt/slideMasters/",
    );
    let mut masters = Vec::with_capacity(master_paths.len());
    for part_path in &master_paths {
        let root = parse_part(&parts, part_path, &mut budget)?;
        let master_relationships = relationships
            .get(part_path)
            .map(Vec::as_slice)
            .unwrap_or_default();
        has_connectors |= !root.descendants_named("cxnSp").is_empty();
        let data = common_slide_data(
            &root,
            master_relationships,
            part_path,
            &mut budget,
            shape_elements,
        )?;
        masters.push(SlideMaster {
            header_footer: header_footer(&root),
            part_path: part_path.clone(),
            name: data.name,
            theme_part_path: relationship_by_type(master_relationships, relationship_types::THEME),
            layout_part_paths: master_relationships
                .iter()
                .filter(|relationship| relationship.has_type(relationship_types::SLIDE_LAYOUT))
                .filter_map(|relationship| relationship.resolved_target.clone())
                .collect(),
            background: data.background,
            background_picture: data.background_picture,
            background_reference: data.background_reference,
            shapes: data.shapes,
            text_styles: parse_text_styles(&root),
            color_map: parse_color_map(&root),
        });
    }

    let layout_paths = ordered_part_paths(
        masters
            .iter()
            .flat_map(|master| master.layout_part_paths.iter().cloned())
            .collect(),
        &source_parts,
        "ppt/slideLayouts/",
    );
    let mut layouts = Vec::with_capacity(layout_paths.len());
    let mut layout_custom_prompt_shapes = BTreeMap::new();
    for part_path in &layout_paths {
        let root = parse_part(&parts, part_path, &mut budget)?;
        let layout_relationships = relationships
            .get(part_path)
            .map(Vec::as_slice)
            .unwrap_or_default();
        has_connectors |= !root.descendants_named("cxnSp").is_empty();
        let data = common_slide_data(
            &root,
            layout_relationships,
            part_path,
            &mut budget,
            shape_elements,
        )?;
        let custom_prompt_shapes = custom_prompt_shape_ids(&root);
        if !custom_prompt_shapes.is_empty() {
            layout_custom_prompt_shapes.insert(part_path.clone(), custom_prompt_shapes);
        }
        layouts.push(SlideLayout {
            header_footer: header_footer(&root),
            part_path: part_path.clone(),
            name: root
                .attribute("matchingName")
                .map(str::to_owned)
                .or(data.name),
            layout_type: root.attribute("type").map(str::to_owned),
            master_part_path: relationship_by_type(
                layout_relationships,
                relationship_types::SLIDE_MASTER,
            ),
            show_master_shapes: bool_attribute(&root, "showMasterSp", true),
            background: data.background,
            background_picture: data.background_picture,
            background_reference: data.background_reference,
            shapes: data.shapes,
            color_map_override: parse_color_map_override(&root),
        });
    }

    let theme_paths = ordered_part_paths(
        masters
            .iter()
            .filter_map(|master| master.theme_part_path.clone())
            .collect(),
        &source_parts,
        "ppt/theme/",
    );
    let mut themes = Vec::with_capacity(theme_paths.len());
    for part_path in theme_paths {
        let root = parse_part(&parts, &part_path, &mut budget)?;
        let theme_relationships = relationships
            .get(&part_path)
            .map(Vec::as_slice)
            .unwrap_or_default();
        themes.push(ThemePart {
            theme: parse_theme(&root),
            format_scheme: parse_format_scheme(&root),
            background_pictures: parse_background_pictures(&root, theme_relationships),
            part_path,
        });
    }

    let table_styles = parse_table_style_part(&parts, presentation_relationships, &mut budget)?;

    let charts = parse_chart_parts(
        &parts,
        &ChartSources {
            slides: &slides,
            layouts: &layouts,
            masters: &masters,
            themes: &themes,
            relationships: &relationships,
        },
        limits,
    );

    let deck_comments = parse_package_comments(
        &parts,
        &presentation,
        presentation_relationships,
        &relationships,
        &mut budget,
    )?;

    let content_types = parse_content_types(&parts, &mut budget)?;
    let mut diagram_drawings =
        parse_diagram_drawings(&parts, &slides, &relationships, &mut budget, shape_elements);
    let media = source_parts
        .iter_mut()
        .filter(|(path, _)| path.starts_with("ppt/media/"))
        .map(|(path, bytes)| MediaPart {
            part_path: path.clone(),
            content_type: content_type_for(path, &content_types),
            bytes: std::mem::take(bytes),
        })
        .collect();
    for slide in &mut slides {
        let layout = slide
            .layout_part_path
            .as_deref()
            .and_then(|path| layouts.iter().find(|layout| layout.part_path == path))
            .or_else(|| layouts.first());
        let master = column_master(&masters, layout);
        normalize_shape_columns(
            &mut slide.shapes,
            layout.map_or(&[], |layout| layout.shapes.as_slice()),
            master.map_or(&[], |master| master.shapes.as_slice()),
        );
    }
    for layout in &mut layouts {
        let master = column_master(&masters, Some(layout));
        normalize_shape_columns(
            &mut layout.shapes,
            &[],
            master.map_or(&[], |master| master.shapes.as_slice()),
        );
    }
    for master in &mut masters {
        normalize_shape_columns(&mut master.shapes, &[], &[]);
    }
    for drawing in &mut diagram_drawings {
        normalize_shape_columns(&mut drawing.shapes, &[], &[]);
    }
    let parts = source_parts
        .into_iter()
        .map(|(path, bytes)| PackagePart { path, bytes })
        .collect();
    Ok(PptxPackage {
        presentation,
        slides,
        layouts,
        masters,
        themes,
        charts,
        diagram_drawings,
        media,
        table_styles,
        comment_authors: deck_comments.authors,
        comments: deck_comments.comments,
        comment_flavor: deck_comments.flavor,
        relationships,
        layout_custom_prompt_shapes,
        parts,
        source_container: exav_render_ooxml::ooxml_opc::SourceContainer::new(Vec::new()),
        shape_elements: if has_connectors {
            shape_elements
        } else {
            ShapeElements::WithoutConnectors
        },
        sources,
        notes_sources,
    })
}

fn parse_package_comments(
    parts: &HashMap<&str, &[u8]>,
    presentation: &Presentation,
    presentation_relationships: &[Relationship],
    relationships: &BTreeMap<String, Vec<Relationship>>,
    budget: &mut ParseBudget<'_>,
) -> Result<PackageComments, PptxError> {
    let mut found: Vec<(CommentFlavor, String, String)> = Vec::new();
    for reference in &presentation.slides {
        let slide_relationships = relationships
            .get(&reference.part_path)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let slide_parts = slide_comment_parts(slide_relationships);
        if let Some(part) = slide_parts.legacy {
            found.push((CommentFlavor::Legacy, reference.part_path.clone(), part));
        }
        if let Some(part) = slide_parts.modern {
            found.push((CommentFlavor::Modern, reference.part_path.clone(), part));
        }
    }
    let Some(flavor) = found
        .iter()
        .any(|(flavor, _, _)| *flavor == CommentFlavor::Legacy)
        .then_some(CommentFlavor::Legacy)
        .or_else(|| (!found.is_empty()).then_some(CommentFlavor::Modern))
    else {
        return Ok(PackageComments::default());
    };

    let mut comments = Vec::new();
    for (_, slide_part_path, part) in found
        .iter()
        .filter(|(candidate, _, _)| *candidate == flavor)
    {
        let Some(bytes) = parts.get(part.as_str()) else {
            continue;
        };
        comments.extend(parse_comments(
            bytes,
            part,
            slide_part_path,
            flavor,
            budget,
        )?);
    }

    let comment_authors = match authors_part(presentation_relationships, flavor)
        .and_then(|part| parts.get(part.as_str()).map(|bytes| (part, *bytes)))
    {
        Some((part, bytes)) => parse_comment_authors(bytes, &part, flavor, budget)?,
        None => Vec::new(),
    };
    Ok(PackageComments {
        authors: comment_authors,
        comments,
        flavor: Some(flavor),
    })
}

#[derive(Default)]
struct PackageComments {
    authors: Vec<CommentAuthor>,
    comments: Vec<Comment>,
    flavor: Option<CommentFlavor>,
}

pub fn write_pptx(package: &PptxPackage) -> Result<Vec<u8>, PptxError> {
    let parts = package
        .parts
        .iter()
        .map(|part| (part.path.clone(), part.bytes.clone()))
        .collect::<Vec<_>>();
    exav_render_ooxml::ooxml_opc::rezip_parts_preserving(&parts, package.source_container.as_bytes())
        .map_err(PptxError::Container)
}

fn parse_package_relationships(
    parts: &[(String, Vec<u8>)],
    budget: &mut ParseBudget<'_>,
) -> Result<BTreeMap<String, Vec<Relationship>>, PptxError> {
    let mut output = BTreeMap::new();
    for (path, bytes) in parts {
        let Some(source) = relationship_source(path) else {
            continue;
        };
        let parsed = parse_relationships(bytes, path, &source, budget)?;
        output.insert(source, parsed);
    }
    Ok(output)
}

fn relationship_source(path: &str) -> Option<String> {
    if path == "_rels/.rels" {
        return Some(String::new());
    }
    let (directory, filename) = path.rsplit_once("/_rels/")?;
    let source_filename = filename.strip_suffix(".rels")?;
    Some(format!("{directory}/{source_filename}"))
}

const STRICT_PRESENTATIONML_NS: &str = "http://purl.oclc.org/ooxml/presentationml/main";

fn check_presentation_root(root: &XmlElement, path: &str) -> Result<(), PptxError> {
    if root.local_name() != "presentation" {
        return Err(PptxError::NotAPresentation {
            message: format!("invalid main root in {path}: {}", root.name),
        });
    }
    let declaration = match root.name.split_once(':') {
        Some((prefix, _)) => format!("xmlns:{prefix}"),
        None => "xmlns".to_owned(),
    };
    let namespace = root.attribute(&declaration);
    if !matches!(
        namespace,
        Some(PRESENTATIONML_NS | STRICT_PRESENTATIONML_NS)
    ) {
        return Err(PptxError::NotAPresentation {
            message: format!(
                "unsupported main namespace in {path}: {}",
                namespace.unwrap_or("(missing)")
            ),
        });
    }
    Ok(())
}

fn parse_part(
    parts: &HashMap<&str, &[u8]>,
    path: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<XmlElement, PptxError> {
    let bytes = parts
        .get(path)
        .ok_or_else(|| PptxError::MissingPart(path.to_owned()))?;
    parse_xml(bytes, path, budget)
}

fn parse_vml_previews(
    slide: &XmlElement,
    slide_relationships: &[Relationship],
    parts: &HashMap<&str, &[u8]>,
    relationships: &BTreeMap<String, Vec<Relationship>>,
    budget: &mut ParseBudget<'_>,
) -> BTreeMap<String, PictureFill> {
    let wanted: HashSet<_> = slide
        .descendants_named("oleObj")
        .into_iter()
        .filter(|object| object.child("pic").is_none())
        .filter_map(|object| object.attribute("spid"))
        .filter(|spid| !spid.is_empty())
        .collect();
    let mut previews = BTreeMap::new();
    if wanted.is_empty() {
        return previews;
    }
    for relationship in slide_relationships
        .iter()
        .filter(|relationship| relationship.has_type("/vmlDrawing"))
    {
        let Some(path) = relationship.resolved_target.as_deref() else {
            continue;
        };
        let Some(bytes) = parts.get(path) else {
            continue;
        };
        let Ok(root) = parse_xml(bytes, path, budget) else {
            continue;
        };
        let vml_relationships = relationships
            .get(path)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for shape in root.descendants_named("shape") {
            let spids = [shape.attribute("id"), shape.attribute("o:spid")];
            if !spids.iter().flatten().any(|spid| wanted.contains(spid)) {
                continue;
            }
            let Some(image) = shape.child("imagedata") else {
                continue;
            };
            let Some(id) = image
                .attribute("o:relid")
                .or_else(|| image.attribute("r:id"))
            else {
                continue;
            };
            let Some(media_path) = vml_relationships
                .iter()
                .find(|relationship| relationship.id == id)
                .and_then(|relationship| relationship.resolved_target.as_deref())
                .filter(|path| path.starts_with("ppt/media/") && parts.contains_key(path))
            else {
                continue;
            };
            for spid in spids
                .into_iter()
                .flatten()
                .filter(|spid| wanted.contains(spid))
            {
                previews
                    .entry(spid.to_owned())
                    .or_insert_with(|| PictureFill {
                        media_part_path: Some(media_path.to_owned()),
                        ..PictureFill::default()
                    });
            }
        }
    }
    previews
}

fn parse_table_style_part(
    parts: &HashMap<&str, &[u8]>,
    presentation_relationships: &[Relationship],
    budget: &mut ParseBudget<'_>,
) -> Result<TableStyleList, PptxError> {
    let path = relationship_by_type(presentation_relationships, relationship_types::TABLE_STYLES)
        .unwrap_or_else(|| "ppt/tableStyles.xml".to_owned());
    let Some(bytes) = parts.get(path.as_str()) else {
        return Ok(TableStyleList::default());
    };
    Ok(parse_table_styles(&parse_xml(bytes, &path, budget)?))
}

fn parse_presentation(
    root: &XmlElement,
    part_path: &str,
    relationships: &[Relationship],
) -> Result<Presentation, PptxError> {
    let slide_size = root.child("sldSz");
    let width_emu = positive_integer_attribute(slide_size, "cx").unwrap_or(12_192_000);
    let height_emu = positive_integer_attribute(slide_size, "cy").unwrap_or(6_858_000);
    let first_slide_num = root
        .attribute("firstSlideNum")
        .and_then(|value| value.parse().ok())
        .unwrap_or(1);
    let mut slides = Vec::new();
    let mut listed = HashSet::new();
    if let Some(list) = root.child("sldIdLst") {
        for slide in list.children_named("sldId") {
            let relationship_id = slide
                .attribute("r:id")
                .or_else(|| slide.attribute_local("id"))
                .unwrap_or_default()
                .to_owned();
            let part_path =
                relationship_target(relationships, &relationship_id).ok_or_else(|| {
                    PptxError::MissingPart(format!("slide relationship {relationship_id}"))
                })?;
            if !listed.insert(part_path.clone()) {
                exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);
                continue;
            }
            slides.push(SlideReference {
                id: slide
                    .attribute("id")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or_default(),
                relationship_id,
                part_path,
            });
        }
    }
    let master_part_paths = root
        .child("sldMasterIdLst")
        .into_iter()
        .flat_map(|list| list.children_named("sldMasterId"))
        .filter_map(|master| {
            master
                .attribute("r:id")
                .or_else(|| master.attribute_local("id"))
                .and_then(|id| relationship_target(relationships, id))
        })
        .collect();
    Ok(Presentation {
        part_path: part_path.to_owned(),
        width_emu,
        height_emu,
        first_slide_num,
        slides,
        master_part_paths,
        default_text_style: parse_style_levels(root.child("defaultTextStyle")),
        default_text_paragraph: root
            .child("defaultTextStyle")
            .and_then(|style| style.child("defPPr"))
            .map(|properties| Box::new(parse_paragraph_properties(Some(properties)))),
    })
}

/// The parts a chart may be referenced from, plus the theme cascade that
/// decides which colours it resolves against.
struct ChartSources<'a> {
    slides: &'a [Slide],
    layouts: &'a [SlideLayout],
    masters: &'a [SlideMaster],
    themes: &'a [ThemePart],
    relationships: &'a BTreeMap<String, Vec<Relationship>>,
}

impl ChartSources<'_> {
    fn chart_target(&self, source_part: &str, relationship_id: &str) -> Option<String> {
        self.relationships
            .get(source_part)?
            .iter()
            .find(|relationship| relationship.id == relationship_id)
            .filter(|relationship| relationship.has_type(relationship_types::CHART))
            .and_then(|relationship| relationship.resolved_target.clone())
    }

    fn theme_for(&self, source_part: &str) -> Option<&ThemePart> {
        if let Some(slide) = self
            .slides
            .iter()
            .find(|slide| slide.part_path == source_part)
        {
            return self.theme_via_layout(slide.layout_part_path.as_deref());
        }
        if self
            .layouts
            .iter()
            .any(|layout| layout.part_path == source_part)
        {
            return self.theme_via_layout(Some(source_part));
        }
        if self
            .masters
            .iter()
            .any(|master| master.part_path == source_part)
        {
            return self.theme_via_master(Some(source_part));
        }
        self.themes.first()
    }

    fn theme_via_layout(&self, layout_part_path: Option<&str>) -> Option<&ThemePart> {
        let layout = layout_part_path
            .and_then(|path| self.layouts.iter().find(|layout| layout.part_path == path))
            .or_else(|| self.layouts.first());
        let master_part_path = layout
            .and_then(|layout| layout.master_part_path.as_deref())
            .or_else(|| {
                let layout = layout?;
                self.masters
                    .iter()
                    .find(|master| {
                        master
                            .layout_part_paths
                            .iter()
                            .any(|path| path == &layout.part_path)
                    })
                    .map(|master| master.part_path.as_str())
            });
        self.theme_via_master(master_part_path)
    }

    fn theme_via_master(&self, master_part_path: Option<&str>) -> Option<&ThemePart> {
        let master = master_part_path
            .and_then(|path| self.masters.iter().find(|master| master.part_path == path))
            .or_else(|| self.masters.first());
        master
            .and_then(|master| master.theme_part_path.as_deref())
            .and_then(|path| self.themes.iter().find(|theme| theme.part_path == path))
            .or_else(|| self.themes.first())
    }
}

/// Every chart the deck references, read against the theme its source part
/// resolves to.
///
/// A chart part is a decorative leaf: nothing structural is read from it and
/// nothing structural is read after it. So a part `parse_xml` refuses is
/// skipped, leaving the deck to open with that chart missing exactly as it opens
/// when the part is absent. `parse_xml` reports only `MalformedXml`, `UnsafeXml`
/// and `ResourceLimit`, each naming this part; a hostile package is refused
/// earlier, by `ooxml_opc::unzip_parts`.
///
/// What bounds the reading: each part gets its own [`ParseBudget`], so no cached
/// series can starve a slide or spend another part's depth, byte and text
/// limits; all of them draw their XML events from one pool the size of
/// `max_xml_events` ([`read_chart_root`]); and each part is read once however
/// many themes reference it, the tree being the same for all of them and only
/// the colours it resolves against differing.
fn parse_chart_parts(
    parts: &HashMap<&str, &[u8]>,
    sources: &ChartSources<'_>,
    limits: &ParseLimits,
) -> Vec<ChartPart> {
    let mut references = Vec::new();
    for slide in sources.slides {
        collect_chart_references(&slide.shapes, &slide.part_path, &mut references);
    }
    for layout in sources.layouts {
        collect_chart_references(&layout.shapes, &layout.part_path, &mut references);
    }
    for master in sources.masters {
        collect_chart_references(&master.shapes, &master.part_path, &mut references);
    }
    let default_theme = Theme::default();
    let mut reads = Vec::new();
    let mut loaded = HashSet::new();
    let mut pending_reads: HashMap<String, usize> = HashMap::new();
    for (source_part, relationship_id) in references {
        let Some(part_path) = sources.chart_target(&source_part, &relationship_id) else {
            continue;
        };
        let theme_part = sources.theme_for(&source_part);
        let theme_part_path = theme_part.map(|part| part.part_path.clone());
        if !loaded.insert((part_path.clone(), theme_part_path.clone())) {
            continue;
        }
        *pending_reads.entry(part_path.clone()).or_default() += 1;
        let theme = theme_part.map(|part| &part.theme).unwrap_or(&default_theme);
        reads.push((part_path, theme_part_path, theme));
    }

    let mut charts = Vec::new();
    let mut roots: HashMap<String, Option<XmlElement>> = HashMap::new();
    let mut remaining_events = limits.max_xml_events;
    for (part_path, theme_part_path, theme) in reads {
        if !roots.contains_key(&part_path) {
            let root = parts.get(part_path.as_str()).and_then(|bytes| {
                read_chart_root(bytes, &part_path, limits, &mut remaining_events)
            });
            roots.insert(part_path.clone(), root);
        }
        let chart = roots
            .get(&part_path)
            .and_then(Option::as_ref)
            .filter(|_| {
                let size = parts
                    .get(part_path.as_str())
                    .map_or(0, |bytes| bytes.len() as u64);
                exav_render_ooxml::shim::guard::work(1 + size / 16)
                    && exav_render_ooxml::shim::guard::memory(size)
            })
            .and_then(|root| parse_chart_part(root, theme));
        if let Some(chart) = chart {
            charts.push(ChartPart {
                part_path: part_path.clone(),
                theme_part_path,
                chart,
            });
        }
        if let Some(pending) = pending_reads.get_mut(&part_path) {
            *pending -= 1;
            if *pending == 0 {
                roots.remove(&part_path);
            }
        }
    }
    charts
}

/// Reads one chart part against its own budget, drawing its XML events from
/// `remaining_events` — a pool the size of the package's `max_xml_events` that
/// every chart part shares. A part that empties the pool is declined like a
/// malformed one, so the deck's charts together cost no more than the one budget
/// they used to be read against.
fn read_chart_root(
    bytes: &[u8],
    part_path: &str,
    limits: &ParseLimits,
    remaining_events: &mut usize,
) -> Option<XmlElement> {
    let part_limits = ParseLimits {
        max_xml_events: *remaining_events,
        ..limits.clone()
    };
    let mut budget = ParseBudget::new(&part_limits);
    let root = parse_xml(bytes, part_path, &mut budget).ok();
    *remaining_events = remaining_events.saturating_sub(budget.xml_events_spent());
    root
}

struct DiagramReference {
    part_path: String,
    slide_part_path: String,
    relationship_ids: Vec<String>,
}

/// Parses every `ppt/diagrams/drawing#.xml` a slide points at, once each,
/// against what the package budget has left, or synthesizes a basic layout
/// from `ppt/diagrams/data#.xml` when the cached drawing is missing or empty.
fn parse_diagram_drawings(
    parts: &HashMap<&str, &[u8]>,
    slides: &[Slide],
    relationships: &BTreeMap<String, Vec<Relationship>>,
    budget: &mut ParseBudget<'_>,
    elements: ShapeElements,
) -> Vec<DiagramDrawing> {
    let mut wanted: Vec<DiagramReference> = Vec::new();
    let mut diagram_counts = HashMap::new();
    for slide in slides {
        let start = wanted.len();
        collect_diagram_drawings(&slide.shapes, &slide.part_path, &mut wanted);
        diagram_counts.insert(slide.part_path.as_str(), wanted.len() - start);
    }
    wanted.sort_by(|left, right| left.part_path.cmp(&right.part_path));
    wanted.dedup_by(|left, right| left.part_path == right.part_path);
    let mut drawings = Vec::new();
    let mut layouts = HashMap::new();
    'references: for reference in wanted {
        let slide_relationships = relationships
            .get(&reference.slide_part_path)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let data_path = diagram_relationship_target(
            slide_relationships,
            &reference.relationship_ids,
            "/diagramData",
        )
        .or_else(|| sibling_diagram_part(&reference.part_path, "drawing", "data"));
        let mut data_budget = budget.scratch();
        let data_root = if let Some(path) = data_path.as_deref()
            && let Some(bytes) = parts.get(path)
        {
            parse_xml(bytes, path, &mut data_budget).ok()
        } else {
            None
        };
        if budget
            .charge_xml_from(&data_budget, data_path.as_deref().unwrap_or_default())
            .is_err()
        {
            exav_render_ooxml::shim::guard::left_out(exav_render_ooxml::shim::guard::Reason::LeftOut);
            break;
        }
        let mut drawing_relationships = slide_relationships
            .iter()
            .filter(|relationship| relationship.has_type("/diagramDrawing"));
        let related_drawing = drawing_relationships.next().and_then(|first| {
            if drawing_relationships.next().is_none()
                && diagram_counts.get(reference.slide_part_path.as_str()) == Some(&1)
            {
                return first.resolved_target.clone();
            }
            slide_relationships
                .iter()
                .find(|relationship| {
                    relationship.has_type("/diagramDrawing")
                        && relationship.resolved_target.as_deref()
                            == Some(reference.part_path.as_str())
                })
                .and_then(|relationship| relationship.resolved_target.clone())
        });
        let drawing_paths = [
            data_root
                .as_ref()
                .and_then(|root| data_model_drawing_target(root, slide_relationships)),
            related_drawing,
            if data_path.as_deref() == Some(reference.part_path.as_str()) {
                sibling_diagram_part(&reference.part_path, "data", "drawing")
            } else {
                Some(reference.part_path.clone())
            },
        ];
        let mut seen = HashSet::new();
        for path in drawing_paths.into_iter().flatten() {
            if !seen.insert(path.clone()) {
                continue;
            }
            let Some(bytes) = parts.get(path.as_str()) else {
                continue;
            };
            let Ok(root) = parse_xml(bytes, &path, budget) else {
                continue;
            };
            let part_relationships = relationships
                .get(&path)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let Ok(shapes) =
                parse_diagram_drawing(&root, part_relationships, &path, budget, elements)
            else {
                continue;
            };
            if !shapes.is_empty() {
                drawings.push(DiagramDrawing {
                    part_path: reference.part_path,
                    synthesis_extent: None,
                    shapes,
                });
                continue 'references;
            }
        }
        let (Some(data_path), Some(data_root)) = (data_path, data_root) else {
            continue;
        };
        let layout_path = diagram_relationship_target(
            slide_relationships,
            &reference.relationship_ids,
            "/diagramLayout",
        )
        .or_else(|| sibling_diagram_part(&data_path, "data", "layout"));
        let kind = if let Some(path) = layout_path.as_deref()
            && let Some(bytes) = parts.get(path)
        {
            let Some(kind) = *layouts.entry(path.to_owned()).or_insert_with(|| {
                parse_xml(bytes, path, budget)
                    .ok()
                    .map(|root| classify_layout(&root))
            }) else {
                continue;
            };
            kind
        } else {
            BasicLayout::List
        };
        if let Ok(shapes) = layout_basic_diagram(&data_root, kind, &data_path, budget) {
            drawings.push(DiagramDrawing {
                part_path: reference.part_path,
                synthesis_extent: Some([DIAGRAM_EXTENT_EMU; 2]),
                shapes,
            });
        }
    }
    drawings
}

fn collect_diagram_drawings(
    shapes: &[ShapeNode],
    slide_part_path: &str,
    output: &mut Vec<DiagramReference>,
) {
    for shape in shapes {
        match shape {
            ShapeNode::GraphicFrame(frame) => {
                if let GraphicFrameData::Diagram {
                    drawing_part_path: Some(path),
                    relationship_ids,
                } = &frame.data
                {
                    output.push(DiagramReference {
                        part_path: path.clone(),
                        slide_part_path: slide_part_path.to_owned(),
                        relationship_ids: relationship_ids.clone(),
                    });
                }
            }
            ShapeNode::Group(group) => {
                collect_diagram_drawings(&group.children, slide_part_path, output);
            }
            ShapeNode::Shape(_) | ShapeNode::Picture(_) => {}
        }
    }
}

fn diagram_relationship_target(
    relationships: &[Relationship],
    relationship_ids: &[String],
    type_suffix: &str,
) -> Option<String> {
    relationship_ids.iter().find_map(|id| {
        relationships
            .iter()
            .find(|relationship| relationship.id == *id && relationship.has_type(type_suffix))
            .and_then(|relationship| relationship.resolved_target.clone())
    })
}

fn sibling_diagram_part(path: &str, from_prefix: &str, to_prefix: &str) -> Option<String> {
    let (directory, name) = path.rsplit_once('/')?;
    let stem = name.strip_prefix(from_prefix)?;
    Some(format!("{directory}/{to_prefix}{stem}"))
}

fn data_model_drawing_target(
    data_root: &XmlElement,
    relationships: &[Relationship],
) -> Option<String> {
    let rel_id = data_root
        .descendants_named("dataModelExt")
        .first()
        .and_then(|element| {
            element
                .attribute("relId")
                .or_else(|| element.attribute_local("relId"))
        })?;
    relationships
        .iter()
        .find(|relationship| relationship.id == rel_id && relationship.has_type("/diagramDrawing"))
        .and_then(|relationship| relationship.resolved_target.clone())
}

/// `(referencing part, relationship id)` for every chart in `shapes`, groups
/// included, in document order.
fn collect_chart_references(
    shapes: &[ShapeNode],
    part_path: &str,
    output: &mut Vec<(String, String)>,
) {
    for shape in shapes {
        match shape {
            ShapeNode::GraphicFrame(frame) => {
                if let GraphicFrameData::Chart {
                    relationship_id, ..
                } = &frame.data
                {
                    output.push((part_path.to_owned(), relationship_id.clone()));
                }
            }
            ShapeNode::Group(group) => collect_chart_references(&group.children, part_path, output),
            ShapeNode::Shape(_) | ShapeNode::Picture(_) => {}
        }
    }
}

#[derive(Default)]
struct ContentTypes {
    defaults: HashMap<String, String>,
    overrides: HashMap<String, String>,
}

fn parse_content_types(
    parts: &HashMap<&str, &[u8]>,
    budget: &mut ParseBudget<'_>,
) -> Result<ContentTypes, PptxError> {
    let root = parse_part(parts, "[Content_Types].xml", budget)?;
    let mut content_types = ContentTypes::default();
    for child in root.child_elements() {
        match child.local_name() {
            "Default" => {
                if let (Some(extension), Some(content_type)) =
                    (child.attribute("Extension"), child.attribute("ContentType"))
                {
                    content_types
                        .defaults
                        .insert(extension.to_ascii_lowercase(), content_type.to_owned());
                }
            }
            "Override" => {
                if let (Some(part_name), Some(content_type)) =
                    (child.attribute("PartName"), child.attribute("ContentType"))
                {
                    content_types.overrides.insert(
                        part_name.trim_start_matches('/').to_owned(),
                        content_type.to_owned(),
                    );
                }
            }
            _ => {}
        }
    }
    Ok(content_types)
}

fn content_type_for(path: &str, content_types: &ContentTypes) -> String {
    content_types
        .overrides
        .get(path)
        .cloned()
        .or_else(|| {
            path.rsplit_once('.').and_then(|(_, extension)| {
                content_types
                    .defaults
                    .get(&extension.to_ascii_lowercase())
                    .cloned()
            })
        })
        .unwrap_or_else(|| "application/octet-stream".to_owned())
}

fn ordered_part_paths(
    preferred: Vec<String>,
    parts: &[(String, Vec<u8>)],
    prefix: &str,
) -> Vec<String> {
    let mut seen = HashSet::new();
    preferred
        .into_iter()
        .chain(
            parts
                .iter()
                .map(|(path, _)| path.clone())
                .filter(|path| path.starts_with(prefix) && path.ends_with(".xml")),
        )
        .filter(|path| seen.insert(path.clone()))
        .collect()
}

fn relationship_by_type(relationships: &[Relationship], suffix: &str) -> Option<String> {
    relationships
        .iter()
        .find(|relationship| relationship.has_type(suffix))
        .and_then(|relationship| relationship.resolved_target.clone())
}

fn relationship_target(relationships: &[Relationship], id: &str) -> Option<String> {
    relationships
        .iter()
        .find(|relationship| relationship.id == id)
        .and_then(|relationship| relationship.resolved_target.clone())
}

fn positive_integer_attribute(element: Option<&XmlElement>, name: &str) -> Option<i64> {
    let value = element?.attribute(name)?.parse::<i64>().ok()?;
    (value > 0 && value <= 1_000_000_000_000_000).then_some(value)
}

fn header_footer(element: &XmlElement) -> Option<HeaderFooterSettings> {
    let settings = element.child("hf")?;
    Some(HeaderFooterSettings {
        slide_number: bool_attribute(settings, "sldNum", true),
        footer: bool_attribute(settings, "ftr", true),
        date: bool_attribute(settings, "dt", true),
        header: bool_attribute(settings, "hdr", true),
    })
}

fn bool_attribute(element: &XmlElement, name: &str, default: bool) -> bool {
    match element.attribute(name) {
        Some("1" | "true" | "on") => true,
        Some("0" | "false" | "off") => false,
        _ => default,
    }
}

/// The `p:clrMap` in effect for a slide: its own `p:clrMapOvr`, else its
/// layout's, else the master's. Every projection resolves scheme colours
/// through this one predicate.
pub fn effective_color_map(
    slide: Option<&Slide>,
    layout: Option<&SlideLayout>,
    master: Option<&SlideMaster>,
) -> ColorMap {
    slide
        .and_then(|slide| slide.color_map_override.clone())
        .or_else(|| layout.and_then(|layout| layout.color_map_override.clone()))
        .or_else(|| master.map(|master| master.color_map.clone()))
        .unwrap_or_default()
}

/// The theme a slide's colours resolve against: its master's theme part
/// carrying [`effective_color_map`].
pub fn slide_theme(
    package: &PptxPackage,
    slide_part_path: Option<&str>,
    layout_part_path: Option<&str>,
) -> Theme {
    let slide = slide_part_path
        .and_then(|path| package.slides.iter().find(|slide| slide.part_path == path));
    let layout = layout_part_path
        .or_else(|| slide.and_then(|slide| slide.layout_part_path.as_deref()))
        .and_then(|path| {
            package
                .layouts
                .iter()
                .find(|layout| layout.part_path == path)
        })
        .or_else(|| package.layouts.first());
    let master = master_for_layout(package, layout);
    let base = master
        .and_then(|master| master.theme_part_path.as_deref())
        .and_then(|path| package.themes.iter().find(|theme| theme.part_path == path))
        .or_else(|| package.themes.first());
    Theme {
        color_map: effective_color_map(slide, layout, master),
        ..base.map(|part| part.theme.clone()).unwrap_or_default()
    }
}

/// The master a layout belongs to, by relationship then by back-reference.
pub fn master_for_layout<'a>(
    package: &'a PptxPackage,
    layout: Option<&SlideLayout>,
) -> Option<&'a SlideMaster> {
    column_master(&package.masters, layout)
}

fn parse_color_map(root: &XmlElement) -> ColorMap {
    root.child("clrMap").map(color_map).unwrap_or_default()
}

fn parse_color_map_override(root: &XmlElement) -> Option<ColorMap> {
    root.child("clrMapOvr")
        .and_then(|element| element.child("overrideClrMapping"))
        .map(color_map)
}

fn color_map(element: &XmlElement) -> ColorMap {
    let mut map = ColorMap::default();
    for (name, slot) in &element.attributes {
        map.set(name, slot);
    }
    map
}

