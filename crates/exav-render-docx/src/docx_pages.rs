//! exav's own: every page of a document from one layout, where
//! [`Document::render_png`] lays the document out again for each page. What is
//! drawn on the pages is worked out [`WINDOW`] of them at a time: for all pages
//! of a long document it takes more memory than the rest together.

use std::collections::BTreeMap;
use std::ops::{ControlFlow, Range};

use exav_render_ooxml::fonts::FontPolicy;
use exav_render_ooxml::shim::guard;

use crate::docx::font::BackstopFonts;
use crate::docx::requirements::{layout_package, render_error};
use crate::docx::{Document, Error, RenderOptions, RenderedPage, Result};
use crate::docx_edit::EngineSession;
use crate::docx_layout::display_list::DisplayList;

pub(crate) const WINDOW: usize = 32;

/// The pages worked out with `page`.
pub(crate) fn window_of(page: usize) -> Range<usize> {
    let from = page - page % WINDOW;
    from..from + WINDOW
}

/// A document laid out, whose pages can be worked out.
pub(crate) struct LaidOut {
    engine: EngineSession,
    chains: BTreeMap<String, Vec<u32>>,
    pub(crate) aliases: BackstopFonts,
}

impl Document {
    pub(crate) fn lay_out(&self, policy: FontPolicy) -> Result<LaidOut> {
        if !self.renders_from_model() {
            return Err(Error::Render(
                "the document cannot be drawn from its model".to_owned(),
            ));
        }
        let package = layout_package(self.model())?;
        let engine = EngineSession::new(1);
        crate::docx_edit::seed_from_parsed_docx(
            engine.doc(),
            self.envelope(),
            self.original_parts.clone(),
            self.source_bytes(),
            self.source_depth,
        )
        .map_err(render_error)?;
        let (chains, aliases, _) =
            self.seeded_display_list(&engine, &package, policy, |request, chains| {
                engine
                    .layout_document_with_regions_retained(request)
                    .map_err(render_error)?;
                Ok(chains.clone())
            })?;
        Ok(LaidOut {
            engine,
            chains,
            aliases,
        })
    }

    pub(crate) fn render_pages_png(
        &self,
        options: &RenderOptions,
        wanted: &dyn Fn(usize) -> bool,
        each: &mut dyn FnMut(usize, RenderedPage) -> ControlFlow<()>,
    ) -> Result<usize> {
        crate::docx_parse::nesting::with_nesting_stack(self.nesting_depth, || {
            let laid = self.lay_out(options.fonts)?;
            let mut first_failure: Option<Error> = None;
            let mut given = false;
            let (mut from, mut count) = (0, usize::MAX);
            while from < count {
                let window = window_of(from);
                from = window.end;
                // The first is worked out for the number of pages.
                if count != usize::MAX && !window.clone().any(wanted) {
                    continue;
                }
                let stopped = guard::passing(|| {
                    let build = |page| window.contains(&page) && wanted(page);
                    let list = laid.pages(self, &build)?;
                    count = list.pages.len();
                    for number in window.start..window.end.min(count) {
                        if !wanted(number) {
                            continue;
                        }
                        if guard::stopped() {
                            guard::left_out(guard::Reason::LeftOut);
                            return Ok(true);
                        }
                        let drawn = guard::page(|| {
                            self.render_display_list_scaled(
                                &list,
                                number,
                                options,
                                laid.aliases.clone(),
                                Some(Vec::new()),
                            )
                        });
                        match drawn.0 {
                            Ok(page) => {
                                given = true;
                                if each(number, page).is_break() {
                                    return Ok(true);
                                }
                            }
                            // The next is drawn; when all fail, the first
                            // failure is the result.
                            Err(why) => {
                                guard::left_out(guard::Reason::LeftOut);
                                first_failure.get_or_insert(why);
                            }
                        }
                    }
                    Ok::<_, Error>(false)
                })?;
                if stopped {
                    break;
                }
            }
            match first_failure {
                Some(why) if !given => Err(why),
                _ => Ok(count),
            }
        })
    }
}

impl LaidOut {
    /// Every page of the document, those that `build` takes with what is drawn on
    /// them.
    pub(crate) fn pages(
        &self,
        document: &Document,
        build: &dyn Fn(usize) -> bool,
    ) -> Result<DisplayList> {
        let mut fonts = document
            .fonts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // When the memory ends in here, the pages it made can still be drawn.
        let (list, unreadable) = guard::part(|| {
            crate::docx_layout::with_measure_font_store(&mut fonts.store, || {
                self.engine.retained_pages_display_list(&self.chains, build)
            })
        })
        .map_err(render_error)?;
        if !unreadable.is_empty() {
            guard::left_out(guard::Reason::LeftOut);
        }
        Ok(list)
    }
}
