"""Substitutions for the first pages of a Word document (exav's docx_early.rs).

Keys are "module/src/file.rs"; old texts are matched after the import's path
rewrite, in the form of SUBSTITUTE in scripts/office-import.py. The entry
points of the cut (from_parsed, seeded_display_list, seed_preview_envelope,
cut_any_body) are already in SUBSTITUTE and are not repeated here.
"""

PAIRS = {
    # A cut's pictures as `data:` URLs, as the whole document's are, not as
    # `media:{n}` tokens that the raster does not read.
    "docx_edit/src/seed.rs": [
        (
            "    let fonts = seed_lowered(document, lowered, None, SeedMedia::AsParsed, true)?;\n"
            "    document.install_media(media);\n",
            "    let fonts = seed_lowered(\n"
            "        document,\n"
            "        lowered,\n"
            "        None,\n"
            "        SeedMedia::DataUrls {\n"
            "            table: &media,\n"
            "            layout_tokens: false,\n"
            "        },\n"
            "        true,\n"
            "    )?;\n"
            "    document.install_media(media);\n",
        ),
    ],
    # The cut's scanner was quadratic in two ways: every name and attribute was
    # recorded in each open drawing, and each drawing copied the namespace
    # bindings of all its ancestors.
    "docx_parse/src/document.rs": [
        ("use indexmap::IndexMap;\n", ""),
        (
            "    namespace_declarations: Vec<(String, String)>,\n"
            "    drawing: bool,\n",
            "    namespace_declarations: Vec<(String, String)>,\n"
            "    /// What its declarations replaced in the bindings in scope.\n"
            "    shadowed: Vec<(String, Option<String>)>,\n"
            "    drawing: bool,\n",
        ),
        (
            "struct CutDrawing {\n"
            "    bindings: IndexMap<String, String>,\n",
            "struct CutDrawing {\n",
        ),
        (
            "fn finish_cut_drawing(\n"
            "    drawings: &mut Vec<CutDrawing>,\n",
            "fn finish_cut_drawing(\n"
            "    drawings: &mut Vec<CutDrawing>,\n"
            "    in_scope: &std::collections::HashMap<String, String>,\n",
        ),
        (
            "    for (name, value) in drawing.bindings {\n"
            '        let prefix = name.strip_prefix("xmlns:").unwrap_or("");\n'
            "        if !drawing.used_prefixes.contains(prefix) || drawing.attribute_names.contains(&name) {\n"
            "            continue;\n"
            "        }\n",
            # Looked up from the smaller side. The order of the aliases does not
            # change what is added, nor whether a limit is passed.
            "    let aliases: Vec<(&String, &String)> = if drawing.used_prefixes.len() < in_scope.len() {\n"
            "        drawing\n"
            "            .used_prefixes\n"
            "            .iter()\n"
            "            .flat_map(|prefix| {\n"
            '                let bare = prefix.is_empty().then(|| in_scope.get_key_value("xmlns"));\n'
            '                [in_scope.get_key_value(&format!("xmlns:{prefix}")), bare.flatten()]\n'
            "            })\n"
            "            .flatten()\n"
            "            .collect()\n"
            "    } else {\n"
            "        in_scope\n"
            "            .iter()\n"
            "            .filter(|(name, _)| {\n"
            '                let prefix = name.strip_prefix("xmlns:").unwrap_or("");\n'
            "                drawing.used_prefixes.contains(prefix)\n"
            "            })\n"
            "            .collect()\n"
            "    };\n"
            "    for (name, value) in aliases {\n"
            "        if drawing.attribute_names.contains(name) {\n"
            "            continue;\n"
            "        }\n",
        ),
        (
            "        for ancestor in drawings.iter_mut() {\n"
            "            ancestor.use_attribute(&name, &value);\n"
            "        }\n"
            "        drawing.attribute_names.insert(name);\n"
            "    }\n",
            "        if let Some(parent) = drawings.last_mut() {\n"
            "            parent.use_attribute(name, value);\n"
            "        }\n"
            "        drawing.attribute_names.insert(name.clone());\n"
            "    }\n"
            "    // What a drawing uses, the one around it uses too.\n"
            "    if let Some(parent) = drawings.last_mut() {\n"
            "        if parent.used_prefixes.len() < drawing.used_prefixes.len() {\n"
            "            std::mem::swap(&mut parent.used_prefixes, &mut drawing.used_prefixes);\n"
            "        }\n"
            "        parent.used_prefixes.extend(drawing.used_prefixes);\n"
            "    }\n",
        ),
        (
            "    let mut drawings: Vec<CutDrawing> = Vec::new();\n",
            "    let mut drawings: Vec<CutDrawing> = Vec::new();\n"
            "    // The namespace bindings of the open elements that no standard one covers.\n"
            "    let mut in_scope = std::collections::HashMap::<String, String>::new();\n",
        ),
        (
            "                let mut bindings = IndexMap::new();\n"
            '                if matches!(local, "pict" | "object") {\n'
            "                    for ancestor in &stack {\n"
            "                        for (name, value) in &ancestor.namespace_declarations {\n"
            '                            let prefix = name.strip_prefix("xmlns:").unwrap_or("");\n'
            "                            if crate::docx_parse::xml::canonical_namespace(prefix) == Some(value.as_str()) {\n"
            "                                bindings.shift_remove(name.as_str());\n"
            "                            } else {\n"
            "                                bindings.insert(name.clone(), value.clone());\n"
            "                            }\n"
            "                        }\n"
            "                    }\n"
            "                }\n",
            "",
        ),
        (
            "                    drawing: !bindings.is_empty(),\n",
            '                    drawing: matches!(local, "pict" | "object") && !in_scope.is_empty(),\n',
        ),
        (
            "                    drawings.push(CutDrawing {\n"
            "                        bindings,\n"
            "                        ..CutDrawing::default()\n"
            "                    });\n",
            "                    drawings.push(CutDrawing::default());\n",
        ),
        (
            "                for drawing in &mut drawings {\n"
            "                    drawing\n",
            "                if let Some(drawing) = drawings.last_mut() {\n"
            "                    drawing\n",
        ),
        (
            "                    for drawing in &mut drawings {\n"
            "                        drawing.use_attribute(&key, &value);\n"
            "                    }\n",
            "                    if let Some(drawing) = drawings.last_mut() {\n"
            "                        drawing.use_attribute(&key, &value);\n"
            "                    }\n",
        ),
        (
            "                if matches!(event, Event::Start(_)) {\n"
            "                    stack.push(frame);\n"
            "                } else if frame.drawing {\n"
            "                    finish_cut_drawing(&mut drawings, part, budget)?;\n"
            "                }\n",
            "                if matches!(event, Event::Start(_)) {\n"
            "                    for (name, value) in std::mem::take(&mut frame.namespace_declarations) {\n"
            '                        let prefix = name.strip_prefix("xmlns:").unwrap_or("");\n'
            "                        let standard = crate::docx_parse::xml::canonical_namespace(prefix);\n"
            "                        let replaced = if standard == Some(value.as_str()) {\n"
            "                            in_scope.remove(&name)\n"
            "                        } else {\n"
            "                            in_scope.insert(name.clone(), value)\n"
            "                        };\n"
            "                        frame.shadowed.push((name, replaced));\n"
            "                    }\n"
            "                    stack.push(frame);\n"
            "                } else if frame.drawing {\n"
            "                    finish_cut_drawing(&mut drawings, &in_scope, part, budget)?;\n"
            "                }\n",
        ),
        (
            "                if frame.drawing {\n"
            "                    finish_cut_drawing(&mut drawings, part, budget)?;\n"
            "                }\n"
            "            }\n"
            "            Event::Text(text) => {\n",
            "                for (name, replaced) in frame.shadowed.into_iter().rev() {\n"
            "                    match replaced {\n"
            "                        Some(value) => in_scope.insert(name, value),\n"
            "                        None => in_scope.remove(&name),\n"
            "                    };\n"
            "                }\n"
            "                if frame.drawing {\n"
            "                    finish_cut_drawing(&mut drawings, &in_scope, part, budget)?;\n"
            "                }\n"
            "            }\n"
            "            Event::Text(text) => {\n",
        ),
    ],
}
