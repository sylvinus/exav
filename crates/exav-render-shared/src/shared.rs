//! What a scene names of a PDF: the font files and characters a page asks for,
//! the optional content an operation is in, and the inks a pass holds. Here,
//! and not with the PDF engine, so that the scene and the rasterizer use
//! nothing of it.

use std::collections::HashSet;
use std::sync::Arc;

use exav_unpack::hayro::syntax::object::ObjectIdentifier;

/// The name of a font file of a [`FontSource`](crate::hayro::font::FontSource).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FaceId(pub Arc<str>);

/// The registry+ordering family of a CID character collection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CidFamily {
    /// Adobe-Japan1
    AdobeJapan1,
    /// Adobe-GB1
    AdobeGB1,
    /// Adobe-CNS1
    AdobeCNS1,
    /// Adobe-Korea1
    AdobeKorea1,
    /// Adobe-Identity
    AdobeIdentity,
    /// A non-predefined registry/ordering pair.
    Custom {
        /// The registry name.
        registry: Vec<u8>,
        /// The ordering name.
        ordering: Vec<u8>,
    },
}

/// A character and what is known of the look of its font: what a glyph drawn
/// outside is chosen by.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Character {
    /// The character.
    pub ch: char,
    /// Whether the font has serifs.
    pub serif: bool,
    /// Whether it is monospaced.
    pub fixed: bool,
    /// Whether it is bold.
    pub bold: bool,
    /// Whether it is italic.
    pub italic: bool,
    /// The Chinese, Japanese or Korean collection of the font.
    pub collection: Option<CidFamily>,
}

impl Character {
    /// The look in one number, for a caller outside Rust: 1 serif, 2 fixed,
    /// 4 bold, 8 italic, and in the bits above the collection: 1 Japan1, 2 GB1,
    /// 3 CNS1, 4 Korea1.
    pub fn flags(&self) -> u32 {
        let collection = match self.collection {
            Some(CidFamily::AdobeJapan1) => 1,
            Some(CidFamily::AdobeGB1) => 2,
            Some(CidFamily::AdobeCNS1) => 3,
            Some(CidFamily::AdobeKorea1) => 4,
            _ => 0,
        };
        u32::from(self.serif)
            | u32::from(self.fixed) << 1
            | u32::from(self.bold) << 2
            | u32::from(self.italic) << 3
            | collection << 4
    }

    /// The character of [`Self::flags`].
    pub fn from_flags(ch: char, flags: u32) -> Self {
        Self {
            ch,
            serif: flags & 1 != 0,
            fixed: flags & 2 != 0,
            bold: flags & 4 != 0,
            italic: flags & 8 != 0,
            collection: match flags >> 4 {
                1 => Some(CidFamily::AdobeJapan1),
                2 => Some(CidFamily::AdobeGB1),
                3 => Some(CidFamily::AdobeCNS1),
                4 => Some(CidFamily::AdobeKorea1),
                _ => None,
            },
        }
    }
}

/// The `/P` of a membership dictionary: which groups must be on or off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Policy {
    AllOn,
    AnyOn,
    AnyOff,
    AllOff,
}

/// The optional content something is in: one group, or what a membership
/// dictionary says of several.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Membership {
    Group(ObjectIdentifier),
    Policy(Policy, Vec<ObjectIdentifier>),
    And(Vec<Membership>),
    Or(Vec<Membership>),
    Not(Box<Membership>),
}

impl Membership {
    /// Whether it shows when the groups in `hidden` are off.
    pub fn visible(&self, hidden: &HashSet<ObjectIdentifier>) -> bool {
        self.visible_where(&|id| !hidden.contains(id))
    }

    /// Whether it shows when the groups on are those `on` says.
    pub fn visible_where(&self, on: &dyn Fn(&ObjectIdentifier) -> bool) -> bool {
        match self {
            Self::Group(id) => on(id),
            Self::Policy(_, groups) if groups.is_empty() => true,
            Self::Policy(Policy::AllOn, groups) => groups.iter().all(on),
            Self::Policy(Policy::AnyOn, groups) => groups.iter().any(on),
            Self::Policy(Policy::AnyOff, groups) => !groups.iter().all(on),
            Self::Policy(Policy::AllOff, groups) => !groups.iter().any(on),
            Self::And(parts) => parts.iter().all(|p| p.visible_where(on)),
            Self::Or(parts) => parts.iter().any(|p| p.visible_where(on)),
            Self::Not(part) => !part.visible_where(on),
        }
    }

    /// The groups and operators it is made of.
    pub fn size(&self) -> usize {
        match self {
            Self::Group(_) => 1,
            Self::Policy(_, groups) => 1 + groups.len(),
            Self::And(parts) | Self::Or(parts) => 1 + parts.iter().map(Self::size).sum::<usize>(),
            Self::Not(part) => 1 + part.size(),
        }
    }
}

/// No ink: a channel of a pass with nothing to hold.
pub const NO_INK: u8 = u8::MAX;
/// The first spot ink. Those before are cyan, magenta, yellow and black.
pub const FIRST_SPOT: u8 = 4;

/// Whether a pass has anything to say about an area that may hold the inks
/// `inks`. A process ink may be made by a blend mode; a spot ink only painted.
#[cfg(feature = "pdf")]
#[doc(hidden)]
pub fn painted_in(pass: [u8; 3], inks: u64) -> bool {
    pass.iter()
        .any(|&ink| ink != NO_INK && (ink < FIRST_SPOT || inks & (1 << ink) != 0))
}
