// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! One-to-one alignment of body paragraphs between unchanged structural boundaries: unique texts
//! anchor it, crossing anchors are moves, and larger gaps pair only on a unique best match.

use std::collections::HashMap;
use std::ops::Range;

use unicode_segmentation::UnicodeSegmentation;

