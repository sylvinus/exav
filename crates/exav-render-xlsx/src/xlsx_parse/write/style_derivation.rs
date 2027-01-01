// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use super::*;

#[derive(Default)]
pub(super) struct StyleOverrides {
    pub fonts: HashMap<usize, Vec<u8>>,
    pub fills: HashMap<usize, Vec<u8>>,
    pub borders: HashMap<usize, Vec<u8>>,
    pub xfs: HashMap<usize, Vec<u8>>,
}

pub(super) struct StylePlan {
    pub styles: Stylesheet,
    pub pairs: HashMap<u32, u32>,
    pub overrides: StyleOverrides,
}

impl StylePlan {
    pub fn new(
        wb: &Workbook,
        package: &PreservedPackage,
        _origins: &[Option<usize>],
        _axes: &[Option<SheetAxes>],
    ) -> Result<Self, ParseError> {
        let mut plan = Self {
            styles: wb.styles.clone(),
            pairs: HashMap::new(),
            overrides: StyleOverrides::default(),
        };
        let Some(template) = &package.stylesheet_template else {
            return Ok(plan);
        };
        let original = &package.original_workbook.styles;
        let source_fonts = pool_items(template, "fonts", "font")?;
        let source_fills = pool_items(template, "fills", "fill")?;
        let source_borders = pool_items(template, "borders", "border")?;
        let source_xfs = pool_items(template, "cellXfs", "xf")?;
        let mut fonts = pool_xml(&source_fonts, &wb.styles.fonts, &original.fonts, write_font)?;
        let mut fills = pool_xml(&source_fills, &wb.styles.fills, &original.fills, write_fill)?;
        let mut borders = pool_xml(
            &source_borders,
            &wb.styles.borders,
            &original.borders,
            write_border,
        )?;
        let mut xfs = pool_xml(
            &source_xfs,
            &wb.styles.cell_xfs,
            &original.cell_xfs,
            write_xf,
        )?;
        xfs.retain(|_, index| wb.styles.format_source(*index).1.is_none());
        for current in 0..wb.styles.cell_xfs.len() as u32 {
            let Some(old) = wb.styles.format_source(current).1 else {
                continue;
            };
            let (Some(base), Some(target)) = (original.xf(old), wb.styles.xf(current)) else {
                continue;
            };
            let Some(source_xml) = source_xfs.get(old as usize) else {
                continue;
            };
            let mut xf = target.clone();
            let before = original.cell_format(Some(old));
            let after = wb.styles.cell_format(Some(current));
            if before.number_format == after.number_format {
                xf.num_fmt_id = base.num_fmt_id;
            }
            if before.alignment == after.alignment {
                xf.alignment = base.alignment.clone();
            }
            xf.font = if before.font == after.font {
                base.font
            } else {
                let bytes = source_fonts.get(base.font.unwrap_or(0) as usize);
                let bytes = match bytes {
                    Some(bytes) => patch_font(bytes, &before.font, &after.font)?,
                    None => fragment(|writer| write_font(writer, &after.font))?,
                };
                Some(intern_xml(
                    &mut plan.styles.fonts,
                    &mut fonts,
                    &mut plan.overrides.fonts,
                    after.font.clone(),
                    bytes,
                ))
            };
            xf.fill = if before.fill == after.fill {
                base.fill
            } else {
                let bytes = source_fills.get(base.fill.unwrap_or(0) as usize);
                let bytes = match bytes {
                    Some(bytes) => patch_fill(bytes, &after.fill)?,
                    None => fragment(|writer| write_fill(writer, &after.fill))?,
                };
                Some(intern_xml(
                    &mut plan.styles.fills,
                    &mut fills,
                    &mut plan.overrides.fills,
                    after.fill.clone(),
                    bytes,
                ))
            };
            xf.border = if before.border == after.border {
                base.border
            } else {
                let bytes = source_borders.get(base.border.unwrap_or(0) as usize);
                let bytes = match bytes {
                    Some(bytes) => patch_border(bytes, &before.border, &after.border)?,
                    None => fragment(|writer| write_border(writer, &after.border))?,
                };
                Some(intern_xml(
                    &mut plan.styles.borders,
                    &mut borders,
                    &mut plan.overrides.borders,
                    after.border.clone(),
                    bytes,
                ))
            };
            let bytes = patch_xf(source_xml, base, &xf)?;
            let key = xml_key(&bytes);
            let index = *xfs.entry(key).or_insert(current);
            plan.styles.cell_xfs[current as usize] = xf;
            plan.overrides.xfs.insert(current as usize, bytes);
            plan.pairs.insert(current, index);
        }
        Ok(plan)
    }
}

fn pool_items(template: &XmlTemplate, pool: &str, item: &str) -> Result<Vec<Vec<u8>>, ParseError> {
    let Some(pool) = template.child(pool) else {
        return Ok(Vec::new());
    };
    Ok(XmlTemplate::capture(&pool.bytes)?
        .children_named(item)
        .map(|child| child.bytes.clone())
        .collect())
}

fn pool_xml<T: PartialEq>(
    sources: &[Vec<u8>],
    current: &[T],
    original: &[T],
    write: fn(&mut Writer<Vec<u8>>, &T) -> io::Result<()>,
) -> Result<HashMap<Vec<u8>, u32>, ParseError> {
    let mut keys = HashMap::new();
    for (index, value) in current.iter().enumerate() {
        let bytes = if original.get(index) == Some(value)
            && let Some(bytes) = sources.get(index)
        {
            bytes.clone()
        } else {
            fragment(|writer| write(writer, value))?
        };
        keys.entry(xml_key(&bytes)).or_insert(index as u32);
    }
    Ok(keys)
}

fn intern_xml<T>(
    values: &mut Vec<T>,
    xml: &mut HashMap<Vec<u8>, u32>,
    overrides: &mut HashMap<usize, Vec<u8>>,
    value: T,
    bytes: Vec<u8>,
) -> u32 {
    let key = xml_key(&bytes);
    if let Some(index) = xml.get(&key) {
        return *index;
    }
    let index = values.len();
    values.push(value);
    xml.insert(key, index as u32);
    overrides.insert(index, bytes);
    index as u32
}

#[cfg(any())]
thread_local! {
    static XML_KEY_BUDGET: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

fn xml_key(bytes: &[u8]) -> Vec<u8> {
    #[cfg(any())]
    XML_KEY_BUDGET.with(|budget| {
        if let Some(remaining) = budget.get() {
            assert!(
                remaining > 0,
                "XML canonicalization exceeded the linear budget"
            );
            budget.set(Some(remaining - 1));
        }
    });
    let Ok(template) = XmlTemplate::capture(bytes) else {
        return bytes.to_vec();
    };
    let mut reader = Reader::from_reader(bytes);
    let name = match reader.read_event() {
        Ok(Event::Start(element) | Event::Empty(element)) => {
            String::from_utf8_lossy(element.local_name().as_ref()).into_owned()
        }
        _ => return bytes.to_vec(),
    };
    if ![
        "font",
        "xf",
        "alignment",
        "fill",
        "patternFill",
        "border",
        "left",
        "right",
        "top",
        "bottom",
        "diagonal",
        "b",
        "i",
        "u",
        "strike",
        "sz",
        "color",
        "fgColor",
        "bgColor",
        "name",
        "family",
        "charset",
        "scheme",
        "protection",
    ]
    .contains(&name.as_str())
    {
        return bytes.to_vec();
    }
    let Ok(attributes) = attributes_from_fragment(bytes) else {
        return bytes.to_vec();
    };
    let mut attributes: Vec<_> = attributes
        .into_iter()
        .filter(|attribute| !attribute.name.starts_with("xmlns"))
        .map(|attribute| (attribute.name, attribute.value))
        .collect();
    sort_by_shared(&mut attributes, Ord::cmp);
    let mut children: Vec<_> = template
        .children
        .iter()
        .map(|child| xml_key(&child.bytes))
        .collect();
    if name == "font" {
        sort_by_shared(&mut children, Ord::cmp);
    }
    format!("{name:?}{attributes:?}{children:?}").into_bytes()
}

fn patch_font(source: &[u8], base: &Font, font: &Font) -> Result<Vec<u8>, ParseError> {
    let template = XmlTemplate::capture(source)?;
    let generated = XmlTemplate::capture(&fragment(|writer| write_font(writer, font))?)?;
    let name_changed = base.name != font.name;
    let changes = [
        ("b", base.bold != font.bold),
        ("i", base.italic != font.italic),
        ("u", base.underline != font.underline),
        ("strike", base.strike != font.strike),
        ("sz", base.size_pt != font.size_pt),
        ("color", base.color != font.color),
        ("name", name_changed),
        ("scheme", name_changed),
    ];
    template.render(
        changes
            .into_iter()
            .filter(|(_, changed)| *changed)
            .map(|(name, _)| (name, generated.child(name).map(|child| child.bytes.clone())))
            .collect(),
        |_| 0,
    )
}

fn patch_fill(source: &[u8], fill: &Fill) -> Result<Vec<u8>, ParseError> {
    let template = XmlTemplate::capture(source)?;
    let generated = XmlTemplate::capture(&fragment(|writer| write_fill(writer, fill))?)?;
    let pattern = match (template.child("patternFill"), fill) {
        (Some(source), Fill::Solid(color)) => {
            Some(XmlTemplate::capture(&source.bytes)?.render_with_attributes(
                vec![(
                    "fgColor",
                    Some(fragment(|writer| write_color(writer, "fgColor", color))?),
                )],
                |_| 0,
                &[("patternType", Some("solid".into()))],
            )?)
        }
        _ => generated
            .child("patternFill")
            .map(|child| child.bytes.clone()),
    };
    template.render(
        vec![("patternFill", pattern), ("gradientFill", None)],
        |_| 0,
    )
}

fn patch_border(source: &[u8], base: &Border, border: &Border) -> Result<Vec<u8>, ParseError> {
    let template = XmlTemplate::capture(source)?;
    let generated = XmlTemplate::capture(&fragment(|writer| write_border(writer, border))?)?;
    let mut replacements = Vec::new();
    for (name, base, edge) in [
        ("left", &base.left, &border.left),
        ("right", &base.right, &border.right),
        ("top", &base.top, &border.top),
        ("bottom", &base.bottom, &border.bottom),
    ] {
        if base == edge {
            continue;
        }
        let replacement = match (template.child(name), base, edge) {
            (Some(source), Some(base), Some(edge)) => {
                let source = XmlTemplate::capture(&source.bytes)?;
                let mut children = Vec::new();
                if base.color != edge.color {
                    children.push((
                        "color",
                        edge.color
                            .as_ref()
                            .map(|color| fragment(|writer| write_color(writer, "color", color)))
                            .transpose()?,
                    ));
                }
                let attributes = if base.style != edge.style {
                    vec![("style", Some(edge.style.as_sml().into()))]
                } else {
                    Vec::new()
                };
                Some(source.render_with_attributes(children, |_| 0, &attributes)?)
            }
            _ => generated.child(name).map(|child| child.bytes.clone()),
        };
        replacements.push((name, replacement));
    }
    template.render(replacements, |name| match name {
        "left" => 0,
        "right" => 1,
        "top" => 2,
        "bottom" => 3,
        "diagonal" => 4,
        _ => 5,
    })
}

fn patch_xf(source: &[u8], base: &Xf, xf: &Xf) -> Result<Vec<u8>, ParseError> {
    let template = XmlTemplate::capture(source)?;
    let mut attributes = Vec::new();
    for (name, flag, base, value) in [
        ("fontId", "applyFont", base.font, xf.font),
        ("fillId", "applyFill", base.fill, xf.fill),
        ("borderId", "applyBorder", base.border, xf.border),
        (
            "numFmtId",
            "applyNumberFormat",
            base.num_fmt_id.map(u32::from),
            xf.num_fmt_id.map(u32::from),
        ),
    ] {
        if base != value {
            attributes.push((name, Some(value.unwrap_or(0).to_string())));
            attributes.push((flag, Some("1".into())));
        }
    }
    let mut replacements = Vec::new();
    if base.alignment != xf.alignment {
        let alignment = xf.alignment.clone().unwrap_or_default();
        let before = base.alignment.clone().unwrap_or_default();
        let changes = [
            (
                "horizontal",
                before.h != alignment.h,
                alignment.h.map(|value| value.as_sml().into()),
            ),
            (
                "vertical",
                before.v != alignment.v,
                alignment.v.map(|value| value.as_sml().into()),
            ),
            (
                "wrapText",
                before.wrap_text != alignment.wrap_text,
                alignment.wrap_text.then(|| "1".into()),
            ),
            (
                "shrinkToFit",
                before.shrink_to_fit != alignment.shrink_to_fit,
                alignment.shrink_to_fit.then(|| "1".into()),
            ),
        ]
        .into_iter()
        .filter(|(_, changed, _)| *changed)
        .map(|(name, _, value)| (name, value))
        .collect::<Vec<_>>();
        let value = match template.child("alignment") {
            Some(source) => XmlTemplate::capture(&source.bytes)?.render_with_attributes(
                Vec::new(),
                |_| 0,
                &changes,
            )?,
            None => fragment(|writer| write_alignment(writer, &alignment))?,
        };
        replacements.push(("alignment", Some(value)));
        attributes.push(("applyAlignment", Some("1".into())));
    }
    if base.protection != xf.protection {
        let value = xf
            .protection
            .map(|protection| {
                fragment(|writer| {
                    writer
                        .create_element("protection")
                        .with_attribute(("locked", if protection.locked { "1" } else { "0" }))
                        .with_attribute(("hidden", if protection.hidden { "1" } else { "0" }))
                        .write_empty()
                        .map(|_| ())
                })
            })
            .transpose()?;
        attributes.push(("applyProtection", value.is_some().then(|| "1".into())));
        replacements.push(("protection", value));
    }
    template.render_with_attributes(replacements, xf_child_rank, &attributes)
}

/// Schema order of the `xf` children a derived format rewrites.
fn xf_child_rank(name: &str) -> usize {
    match name {
        "alignment" => 0,
        "protection" => 1,
        "extLst" => 2,
        _ => usize::MAX,
    }
}

