// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! PPTX packaging around the shared DrawingML chart part.

use exav_render_ooxml::ooxml_drawingml::chart::{ChartSpace, ChartXml, parse_chart_space};
use exav_render_ooxml::ooxml_drawingml::{
    Theme, get_theme_color, resolve_color_value_to_hex_with_theme, resolve_color_value_to_rgba_hex,
};

use crate::pptx_parse::drawing::parse_color_container;
use crate::pptx_parse::xml::XmlElement;

/// Deeper elements are unreachable for the shared parser, which descends at
/// most 64 levels from any node it searches.
const MAX_CHART_DEPTH: usize = 256;
/// Elements one chart part may present to the shared parser. Well past what
/// the parser itself will read, and it keeps a hostile part from turning
/// package memory into adapter memory.
const MAX_CHART_ELEMENTS: usize = 500_000;

/// A chart element paired with the deck theme, so `a:solidFill` resolves
/// through the presentation's colours instead of Office defaults.
pub(crate) struct ChartElement<'a> {
    element: &'a XmlElement,
    theme: &'a Theme,
    children: Vec<ChartElement<'a>>,
}

impl<'a> ChartElement<'a> {
    fn new(element: &'a XmlElement, theme: &'a Theme, budget: &mut usize, depth: usize) -> Self {
        let mut children = Vec::new();
        if depth < MAX_CHART_DEPTH {
            for child in element.child_elements() {
                let Some(remaining) = budget.checked_sub(1) else {
                    break;
                };
                *budget = remaining;
                children.push(Self::new(child, theme, budget, depth + 1));
            }
        }
        Self {
            element,
            theme,
            children,
        }
    }
}

impl ChartXml for ChartElement<'_> {
    fn local_name(&self) -> &str {
        self.element.local_name()
    }

    fn attribute(&self, prefix: Option<&str>, name: &str) -> Option<&str> {
        prefix
            .and_then(|prefix| self.element.attribute(&format!("{prefix}:{name}")))
            .or_else(|| self.element.attribute(name))
    }

    fn child_elements(&self) -> impl Iterator<Item = &Self> {
        self.children.iter()
    }

    fn descendant_text(&self) -> String {
        self.element.text_content()
    }

    fn solid_fill_hex(&self) -> Option<String> {
        // A series fill carries `a:alpha` as often as not — a stack of one
        // colour at falling opacities is how a deck bands its bars. An opaque
        // fill stays six digits, which is what every other consumer reads.
        let color = parse_color_container(self.element);
        let translucent = color
            .as_ref()
            .is_some_and(|color| exav_render_ooxml::ooxml_drawingml::resolve_color_value_alpha(color) < 1.0);
        if translucent {
            resolve_color_value_to_rgba_hex(color.as_ref(), Some(self.theme))
        } else {
            resolve_color_value_to_hex_with_theme(color.as_ref(), Some(self.theme))
        }
    }

    fn theme_color_hex(&self, slot: &str) -> Option<String> {
        Some(format!("#{}", get_theme_color(Some(self.theme), slot)))
    }
}

/// Parse a `c:chartSpace` root, resolving its colours through `theme`.
pub(crate) fn parse_chart_part(root: &XmlElement, theme: &Theme) -> Option<ChartSpace> {
    let mut budget = MAX_CHART_ELEMENTS;
    parse_chart_space(&ChartElement::new(root, theme, &mut budget, 0))
}

