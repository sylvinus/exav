// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! excel date serials: two epochs (workbookPr/@date1904) plus the deliberate
//! 1900 leap-year bug (serial 60 = phantom 1900-02-29, lotus 1-2-3 compat).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DateSystem {
    /// serial 1 = 1900-01-01; serial 60 = the phantom 1900-02-29.
    #[default]
    V1900,
    /// serial 0 = 1904-01-01. no leap bug.
    V1904,
}

impl DateSystem {
}

