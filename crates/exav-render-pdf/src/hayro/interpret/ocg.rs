use crate::hayro::interpret::budget::{Held, PageMemory};
use crate::hayro::syntax::object::dict::keys::{OCMD, OCPROPERTIES, TYPE};
use crate::hayro::syntax::object::{Dict, Name, ObjectIdentifier};
use crate::pdf_model::oc::{Event, Membership, Reading, hidden_by_default, membership_of};
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;

/// The groups that are off by default.
pub(crate) type Hidden = Rc<HashSet<ObjectIdentifier>>;

/// The groups off when the document is viewed, or printed, by default. The
/// objects that say so are held to the bytes one stream may decode to.
pub(crate) fn hidden(catalog: &Dict<'_>, print: bool) -> Hidden {
    let Some(oc_properties) = catalog.get::<Dict<'_>>(OCPROPERTIES) else {
        return Hidden::default();
    };
    let reading = Reading::new(catalog.ctx().xref().counters().max_decoded());
    let event = if print { Event::Print } else { Event::View };
    Rc::new(hidden_by_default(&oc_properties, event, &reading))
}

pub(crate) struct OcgState {
    inactive_ocgs: Hidden,
    visibility_stack: Vec<bool>,
    /// What the content is in, each once, and for each level of
    /// `visibility_stack` whether it added one.
    layers: Vec<Rc<Membership>>,
    /// The members of `layers`.
    within: HashSet<Rc<Membership>>,
    entered: Vec<bool>,
    /// The room of the levels and layers.
    held: Held,
}

/// What a level of marked content takes in the stacks, without its layer.
const LEVEL_BYTES: usize = 2 * size_of::<bool>();

/// What entering `layer` takes, in `layers` and `within`.
fn layer_bytes(layer: &Membership) -> usize {
    layer.size() * size_of::<Membership>() + 4 * size_of::<Rc<Membership>>()
}

impl OcgState {
    pub(crate) fn new(inactive_ocgs: Hidden, memory: &Arc<PageMemory>) -> Self {
        Self {
            inactive_ocgs,
            visibility_stack: vec![],
            layers: vec![],
            within: HashSet::new(),
            entered: vec![],
            held: Held::new(memory),
        }
    }

    pub(crate) fn layers(&self) -> &[Rc<Membership>] {
        &self.layers
    }

    fn push(&mut self, visible: bool, layer: Option<Membership>) {
        // Content may enter one layer any number of times and leave it none.
        let layer = layer
            .filter(|layer| !self.within.contains(layer))
            .map(Rc::new);
        let bytes = LEVEL_BYTES + layer.as_deref().map_or(0, layer_bytes);
        // Refused: the page ends here.
        if !self.held.take(bytes) {
            return;
        }
        self.visibility_stack.push(visible);
        self.entered.push(layer.is_some());
        if let Some(layer) = layer {
            self.within.insert(layer.clone());
            self.layers.push(layer);
        }
    }

    fn begin(&mut self, layer: Membership) {
        let visible = self.is_visible() && layer.visible(&self.inactive_ocgs);
        self.push(visible, Some(layer));
    }

    pub(crate) fn begin_single_oc(&mut self, ocg_id: ObjectIdentifier) {
        self.begin(Membership::Group(ocg_id));
    }

    pub(crate) fn begin_ocmd(&mut self, ocmd: &Dict<'_>) {
        let reading = Reading::new(ocmd.ctx().xref().counters().max_decoded());
        self.begin(membership_of(ocmd, &reading));
    }

    pub(crate) fn begin_ocg(&mut self, props: &Dict<'_>, ref_id: ObjectIdentifier) {
        match props.get::<Name<'_>>(TYPE).as_deref() {
            Some(OCMD) => self.begin_ocmd(props),
            _ => self.begin_single_oc(ref_id),
        }
    }

    pub(crate) fn begin_marked_content(&mut self) {
        let visible = self.is_visible();
        self.push(visible, None);
    }

    pub(crate) fn end_marked_content(&mut self) {
        let Some(entered) = self.entered.pop() else {
            return;
        };
        self.visibility_stack.pop();
        self.held.give(LEVEL_BYTES);
        if entered && let Some(layer) = self.layers.pop() {
            self.within.remove(&layer);
            self.held.give(layer_bytes(&layer));
        }
    }

    pub(crate) fn is_visible(&self) -> bool {
        self.visibility_stack.last().copied().unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hayro::syntax::Pdf;

    #[test]
    fn the_drawing_takes_usage_and_expressions() {
        // Group 2 is off by `/BaseState` and on by its usage when viewed.
        let data = b"%PDF-1.7\n\
            1 0 obj << /Type /Catalog /Pages 3 0 R /OCProperties << /OCGs [2 0 R 5 0 R] \
            /D << /BaseState /OFF /ON [5 0 R] \
            /AS [<< /Event /View /Category [/View] /OCGs [2 0 R] >>] >> >> >> endobj\n\
            2 0 obj << /Type /OCG /Usage << /View << /ViewState /ON >> >> >> endobj\n\
            3 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n\
            4 0 obj << /Type /OCMD /VE [/Not 5 0 R] >> endobj\n\
            5 0 obj << /Type /OCG >> endobj\n\
            trailer << /Root 1 0 R >>\n%%EOF\n";
        let pdf = Pdf::new(&data[..]).expect("a PDF");
        let xref = pdf.xref();
        let catalog = xref.get::<Dict<'_>>(xref.root_id()).unwrap();
        let mut state = OcgState::new(hidden(&catalog, false), &PageMemory::new(None));
        state.begin_single_oc(ObjectIdentifier::new(2, 0));
        assert!(state.is_visible());
        state.end_marked_content();

        let ocmd = xref.get::<Dict<'_>>(ObjectIdentifier::new(4, 0)).unwrap();
        state.begin_ocmd(&ocmd);
        assert!(!state.is_visible());
    }
}
