"""Paths the viewer never takes, cut so that office-prune.py finds what only they
used. A document is opened once, laid out once and drawn: nothing edits it.

PAIRS has the form of SUBSTITUTE in scripts/office-import.py. An `old` of two
strings stands for all the text from the first to the next occurrence of the
second.
"""


def body(signature, new):
    """Replaces the body of a method."""
    return ((signature, "\n    }\n"), signature + new + "\n    }\n")


# Into the display list's types without a detour through JSON text, as the body
# of a document already goes.
TRANSCODER = "crate::docx_layout::transcode::Transcoder::default()"

PAIRS = {
    "docx_layout/src/display_list.rs": [
        (
            ".map(|v| serde_json::to_string(&v).and_then(|s| serde_json::from_str(&s)))",
            f".map(|v| {TRANSCODER}.convert(&v))",
        ),
        (
            (
                "    let text = serde_json::to_string(value).ok()?;\n"
                "    let mut deserializer = serde_json::Deserializer::from_str(&text);\n",
                "    deserializer.end().ok()?;\n    Some(shape)\n",
            ),
            f"    {TRANSCODER}.convert(value).ok()\n",
        ),
        (
            "serde_json::to_string(inline_value)\n"
            "                        .ok()\n"
            "                        .and_then(|s| serde_json::from_str::<ChartBlockIn>(&s).ok())",
            f"{TRANSCODER}.convert::<_, ChartBlockIn>(inline_value).ok()",
        ),
        (
            "serde_json::to_string(&input.options)\n"
            "        .ok()\n"
            "        .and_then(|s| serde_json::from_str::<RenderOptionsIn>(&s).ok())",
            f"{TRANSCODER}.convert::<_, RenderOptionsIn>(&input.options).ok()",
        ),
    ],
    # A workbook opened to draw never builds its collaboration authority.
    "xlsx/src/workbook.rs": [
        (
            (
                "        } else {\n"
                "            let (authority, mut projected, structure) =\n"
                "                WorkbookAuthority::from_source_with_projection(\n",
                "            (AuthoritySlot::built(authority), projected, Some(structure))\n",
            ),
            "        } else {\n            return Err(missing_authority());\n",
        ),
        (
            "            if client_id.is_some() || eager_authority() {\n"
            "                AuthorityBuild::Eager\n"
            "            } else {\n"
            "                authority_build\n"
            "            },\n",
            "            authority_build,\n",
        ),
    ],
    # No relayout: a session lays its document out once, so nothing is patched,
    # resumed or reused from an earlier pass, and only the plain path is taken.
    "docx_edit/src/engine.rs": [
        body(
            "    fn uses_region_path(self) -> bool {\n",
            "        let _ = self;\n        false",
        ),
        body(
            "    fn finish_region_layout(&self, prepared: PreparedRegionLayout)"
            " -> Result<RegionPass, String> {\n",
            "        self.finish_region_layout_plain(prepared)",
        ),
        body(
            "    fn region_relayout_trigger(&self, input_json: &str)"
            " -> Result<RelayoutTrigger, String> {\n",
            "        let _ = input_json;\n        Ok(self.relayout_trigger.get())",
        ),
        (
            (
                "    trigger: RelayoutTrigger,\n"
                ") -> Result<(Vec<BlockExtent>, Vec<FontChainDependencies>), String> {\n"
                "    if !trigger.uses_region_path() {\n",
                "\n}\n",
            ),
            "    trigger: RelayoutTrigger,\n"
            ") -> Result<(Vec<BlockExtent>, Vec<FontChainDependencies>), String> {\n"
            "    let _ = trigger;\n"
            "    measure_page_prefix_plain(\n"
            "        blocks,\n"
            "        widths,\n"
            "        float_width_policy,\n"
            "        table_wrap_frames,\n"
            "        measurement,\n"
            "        geometry,\n"
            "        through,\n"
            "        pages,\n"
            "        anchored,\n"
            "    )\n"
            "}\n",
        ),
        (
            "        } else if story != \"body\"\n"
            "            || (self.patch_preview_body(epoch, env).is_none()\n"
            "                && self.patch_lowered_body(epoch, env).is_none()\n"
            "                && self.patch_lowered_table(epoch, env).is_none())\n"
            "        {\n",
            "        } else {\n",
        ),
        (
            (
                "                        match self.resident_region_measured(\n",
                "                            None => Ok(Arena::Full(blocks.to_vec(), false)),\n"
                "                        }\n",
            ),
            "                        Ok(Arena::Full(blocks.to_vec(), false))\n",
        ),
        # Fingerprints only tell a later pass which blocks changed.
        (
            (
                "fn measured_fingerprint(measured: &MeasuredBlock)"
                " -> Result<Fingerprint, String> {\n",
                "\n}\n",
            ),
            "fn measured_fingerprint(measured: &MeasuredBlock) -> Result<Fingerprint, String> {\n"
            "    let _ = measured;\n"
            "    Ok(Default::default())\n"
            "}\n",
        ),
        (
            (
                "    measure: &BlockExtent,\n"
                ") -> Result<Fingerprint, String> {\n"
                "    #[derive(Serialize)]",
                "\n}\n",
            ),
            "    measure: &BlockExtent,\n"
            ") -> Result<Fingerprint, String> {\n"
            "    let _ = (block, measure);\n"
            "    Ok(Default::default())\n"
            "}\n",
        ),
        body(
            "    fn prepare_placement_fingerprints_plain(\n",
            "        &self,\n"
            "        previous: &PaginationState,\n"
            "        input: &LayoutInput,\n"
            "        block_fingerprints: &mut [Fingerprint],\n"
            "        revision_preview: Option<(u64, &BTreeMap<String, RevisionPreview>, bool)>,\n"
            "        input_options_fingerprint: u64,\n"
            "    ) -> Result<(), String> {\n"
            "        let _ = (previous, input, block_fingerprints);\n"
            "        let _ = (revision_preview, input_options_fingerprint);\n"
            "        Ok(())",
        ),
        body(
            "    fn prepare_placement_fingerprints(\n",
            "        &self,\n"
            "        previous: &PaginationState,\n"
            "        input: &LayoutInput,\n"
            "        block_fingerprints: &mut [Fingerprint],\n"
            "        revision_preview: Option<(u64, &BTreeMap<String, RevisionPreview>, bool)>,\n"
            "        trigger: RelayoutTrigger,\n"
            "        input_options_fingerprint: Option<u64>,\n"
            "    ) -> Result<(), String> {\n"
            "        let _ = (previous, input, block_fingerprints);\n"
            "        let _ = (revision_preview, trigger, input_options_fingerprint);\n"
            "        Ok(())",
        ),
        (
            (
                "        let mut incremental = false;\n"
                "        let mut deltas = HashMap::new();\n"
                "        let run = {\n",
                "                full_pass(&mut input)?\n            }\n        };\n",
            ),
            "        let (incremental, deltas) = (false, HashMap::new());\n"
            "        let run = full_pass(&mut input)?;\n",
        ),
        # The note passes are each placed in full.
        (
            (
                "    /// Places `input`, reporting whether it resumed from a retained pass.\n"
                "    fn place(\n",
                "\n    }\n",
            ),
            "    /// Places `input`; no pass resumes from another.\n"
            "    fn place(\n"
            "        &mut self,\n"
            "        input: &mut LayoutInput,\n"
            "        retained: &PaginationState,\n"
            "    ) -> Result<(Layout, bool), crate::docx_layout::LayoutError> {\n"
            "        let _ = retained;\n"
            "        let run = crate::docx_layout::place::layout_document_checkpointed(input)?;\n"
            "        Ok((run.layout, false))\n"
            "    }\n",
        ),
        body(
            "    fn retire(&mut self, mut layout: Layout) {\n",
            "        let _ = &mut layout;",
        ),
        body(
            "    fn keep(self, pagination: &PaginationState) -> Option<RetainedNotePasses> {\n",
            "        let _ = pagination;\n        None",
        ),
    ],
}
