use crate::hayro::syntax::object::ObjectIdentifier;
use crate::hayro::syntax::object::ObjectLike;
use crate::hayro::syntax::reader::Reader;
use crate::hayro::syntax::reader::{Readable, ReaderContext, ReaderExt, Skippable};
use crate::hayro::syntax::trivia::{is_regular_character, is_white_space_character};
use core::fmt::{Debug, Display, Formatter};

/// A reference to an object.
#[derive(PartialEq, Eq, Debug, Clone, Copy, Hash)]
pub struct ObjRef {
    /// The object number.
    pub obj_number: u32,
    /// The generation number.
    pub gen_number: i32,
}

impl ObjRef {
    /// Create a new object reference.
    pub fn new(obj_number: u32, gen_number: i32) -> Self {
        Self {
            obj_number,
            gen_number,
        }
    }
}

impl Display for ObjRef {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} {} R", self.obj_number, self.gen_number)
    }
}

impl From<ObjRef> for ObjectIdentifier {
    fn from(value: ObjRef) -> Self {
        Self::new(value.obj_number, value.gen_number)
    }
}

impl From<ObjectIdentifier> for ObjRef {
    fn from(value: ObjectIdentifier) -> Self {
        Self::new(value.obj_number, value.gen_number)
    }
}

/// The generation of a reference written with no space before the `R` (`8 0R`),
/// which a number reader refuses as followed by a regular character and pdf.js
/// reads as a reference.
fn generation_glued_to_r(r: &mut Reader<'_>) -> Option<i32> {
    let start = r.offset();
    let mut generation = Some(0i32);
    let mut digits = 0;
    while let Some(b @ b'0'..=b'9') = r.peek_byte() {
        generation = generation
            .and_then(|g| g.checked_mul(10))
            .and_then(|g| g.checked_add(i32::from(b - b'0')));
        digits += 1;
        r.forward();
    }
    if digits == 0 || r.peek_byte() != Some(b'R') || generation.is_none() {
        r.jump(start);
        return None;
    }
    generation
}

/// The most bytes a damaged generation is taken to have, and of white space
/// between it and its `R`. Past them the bytes are not a reference. It says how
/// a damaged reference is told from other bytes, so it is not a setting.
const MAX_DAMAGED_GENERATION: usize = 32;

/// A generation that starts as a number does and is none for a letter in it
/// (`7 -x R`), in a reference whose `R` stands alone: it reads as 0. No viewer
/// is known to follow such a reference.
fn damaged_generation(r: &mut Reader<'_>) -> Option<i32> {
    let rest = r.tail()?;
    if !matches!(rest.first(), Some(b'0'..=b'9' | b'+' | b'-' | b'.')) {
        return None;
    }
    let token = rest
        .iter()
        .take(MAX_DAMAGED_GENERATION)
        .take_while(|&&b| is_regular_character(b))
        .count();
    if !rest[..token].iter().any(u8::is_ascii_alphabetic) {
        return None;
    }
    let after = &rest[token..];
    let blank = after
        .iter()
        .take(MAX_DAMAGED_GENERATION)
        .take_while(|&&b| is_white_space_character(b))
        .count();
    let stands_alone = after.get(blank) == Some(&b'R')
        && after
            .get(blank + 1)
            .is_none_or(|&b| !is_regular_character(b));
    if !stands_alone {
        return None;
    }
    r.read_bytes(token)?;
    Some(0)
}

impl Skippable for ObjRef {
    fn skip(r: &mut Reader<'_>, _: bool) -> Option<()> {
        r.skip::<u32>(false)?;
        r.skip_white_spaces_and_comments();
        let at = r.offset();
        if r.skip::<i32>(false).is_none() {
            r.jump(at);
            generation_glued_to_r(r).or_else(|| damaged_generation(r))?;
        }
        r.skip_white_spaces_and_comments();
        r.forward_tag(b"R")?;

        Some(())
    }
}

impl Readable<'_> for ObjRef {
    fn read(r: &mut Reader<'_>, _: &ReaderContext<'_>) -> Option<Self> {
        let obj_ref = r.read_without_context::<u32>()?;
        r.skip_white_spaces_and_comments();
        let at = r.offset();
        let gen_num = match r.read_without_context::<i32>() {
            Some(gen_num) => gen_num,
            None => {
                r.jump(at);
                generation_glued_to_r(r).or_else(|| damaged_generation(r))?
            }
        };
        r.skip_white_spaces_and_comments();
        r.forward_tag(b"R")?;

        Some(Self::new(obj_ref, gen_num))
    }
}

/// Either an object or a reference to one.
#[derive(PartialEq, Eq)]
pub enum MaybeRef<T> {
    /// A reference to an object.
    Ref(ObjRef),
    /// An object.
    NotRef(T),
}

impl<T> MaybeRef<T> {
    /// If the object is an object reference, return it.
    pub fn as_obj_ref(&self) -> Option<ObjRef> {
        match self {
            Self::Ref(r) => Some(*r),
            Self::NotRef(_) => None,
        }
    }
}

#[allow(private_bounds)]
impl<'a, T> MaybeRef<T>
where
    T: ObjectLike<'a>,
{
    pub(crate) fn resolve(self, ctx: &ReaderContext<'a>) -> Option<T> {
        match self {
            Self::Ref(r) => ctx.xref().get_with::<T>(r.into(), ctx),
            Self::NotRef(t) => Some(t),
        }
    }
}

impl<T> TryFrom<MaybeRef<T>> for ObjRef {
    type Error = ();

    fn try_from(value: MaybeRef<T>) -> Result<Self, Self::Error> {
        match value {
            MaybeRef::Ref(r) => Ok(r),
            MaybeRef::NotRef(_) => Err(()),
        }
    }
}

impl<T> Debug for MaybeRef<T>
where
    T: Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ref(r) => write!(f, "{r:?}"),
            Self::NotRef(nr) => write!(f, "{nr:?}"),
        }
    }
}

impl<T: Display> Display for MaybeRef<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ref(value) => Display::fmt(value, f),
            Self::NotRef(value) => Display::fmt(value, f),
        }
    }
}

impl<T> Skippable for MaybeRef<T>
where
    T: Skippable,
{
    fn skip(r: &mut Reader<'_>, is_content_stream: bool) -> Option<()> {
        Self::skip_with_depth(r, is_content_stream, 0)
    }

    fn skip_with_depth(r: &mut Reader<'_>, is_content_stream: bool, depth: usize) -> Option<()> {
        r.skip::<ObjRef>(is_content_stream)
            .or_else(|| r.skip_with_depth::<T>(is_content_stream, depth))
            .map(|_| {})
    }
}

impl<'a, T> Readable<'a> for MaybeRef<T>
where
    T: Readable<'a>,
{
    fn read(r: &mut Reader<'a>, ctx: &ReaderContext<'a>) -> Option<Self> {
        if let Some(obj) = r.read::<ObjRef>(ctx) {
            Some(Self::Ref(obj))
        } else {
            Some(Self::NotRef(r.read::<T>(ctx)?))
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::hayro::syntax::object::{MaybeRef, Number, ObjRef};
    use crate::hayro::syntax::reader::Reader;
    use crate::hayro::syntax::reader::ReaderExt;

    #[test]
    fn display() {
        assert_eq!(format!("{}", ObjRef::new(34, 1)), "34 1 R");
        assert_eq!(format!("{}", MaybeRef::NotRef(Number::from_i32(12))), "12");
    }

    #[test]
    fn ref_1() {
        assert_eq!(
            Reader::new("34 1 R".as_bytes())
                .read_without_context::<ObjRef>()
                .unwrap(),
            ObjRef::new(34, 1)
        );
    }

    #[test]
    fn ref_trailing() {
        assert_eq!(
            Reader::new("256 0 R (hi)".as_bytes())
                .read_without_context::<ObjRef>()
                .unwrap(),
            ObjRef::new(256, 0)
        );
    }

    #[test]
    fn a_reference_with_comments_in_it_is_read() {
        let data = b"[1 256%a\n 0 % 9 R\nR 7]";
        let array = Reader::new(data)
            .read_without_context::<crate::hayro::syntax::object::Array<'_>>()
            .unwrap();
        let refs: Vec<_> = array.raw_iter().map(|v| v.as_obj_ref()).collect();
        assert_eq!(refs, [None, Some(ObjRef::new(256, 0)), None]);
    }

    #[test]
    fn ref_invalid_1() {
        assert!(
            Reader::new("256 R".as_bytes())
                .read_without_context::<ObjRef>()
                .is_none()
        );
    }

    #[test]
    fn ref_invalid_2() {
        assert!(
            Reader::new("256 257".as_bytes())
                .read_without_context::<ObjRef>()
                .is_none()
        );
    }

    #[test]
    fn ref_above_i32_max() {
        assert_eq!(
            Reader::new("2147483648 0 R".as_bytes())
                .read_without_context::<ObjRef>()
                .unwrap(),
            ObjRef::new(2_147_483_648, 0)
        );
        assert_eq!(
            Reader::new("4294967295 0 R".as_bytes())
                .read_without_context::<ObjRef>()
                .unwrap(),
            ObjRef::new(u32::MAX, 0)
        );
    }

    #[test]
    fn ref_invalid_object_number() {
        for input in ["4294967296 0 R", "-1 0 R"] {
            assert!(
                Reader::new(input.as_bytes())
                    .read_without_context::<ObjRef>()
                    .is_none()
            );
        }
    }
}
