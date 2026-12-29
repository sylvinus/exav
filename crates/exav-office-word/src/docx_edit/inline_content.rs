// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::collections::HashMap;

use exav_office_base::shim::yrs::Any;

pub(crate) fn visit(content: &Any, visitor: &mut impl FnMut(&HashMap<String, Any>)) {
    let Any::Array(children) = content else {
        return;
    };
    for child in children.iter() {
        let Any::Map(child) = child else { continue };
        visitor(child);
        if let Some(Any::Map(payload)) = child.get("payload")
            && let Some(content) = payload.get("content")
        {
            visit(content, visitor);
        }
    }
}

