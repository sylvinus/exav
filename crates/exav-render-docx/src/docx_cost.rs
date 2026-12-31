//! exav's own: what a document takes in memory, charged as its parts are read.
//!
//! An element is held several times over: in the tree of its part, the model,
//! the store the layout reads, the blocks laid out and what is drawn of them.
//! Each price is the share of an element in the highest memory measured over
//! all of these. What is not read for want of memory is then never made.

use exav_render_ooxml::shim::quick_xml::Prices;

pub(crate) const PRICES: Prices = Prices {
    element,
    byte: 1,
    character: 90,
};

/// Bytes for each attribute of an element.
const ATTRIBUTE: u64 = 20;

fn element(name: &str, attributes: u64) -> u64 {
    let own = match name {
        "p" => 3000,
        "r" => 4200,
        "tc" => 9500,
        "tr" => 11_000,
        "br" | "cr" | "tab" => 3900,
        "t" => 2000,
        "sectPr" => 15_000,
        _ => 600,
    };
    own + ATTRIBUTE * attributes
}
