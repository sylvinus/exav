//! PDF content operators.

#[allow(missing_docs)]
pub mod ops;

use crate::hayro::smallvec::SmallVec;
use crate::hayro::syntax::content::ops::TypedInstruction;
use crate::hayro::syntax::object;
use crate::hayro::syntax::object::dict::InlineImageDict;
use crate::hayro::syntax::object::name::{Name, skip_name_like};
use crate::hayro::syntax::object::skip_stray_token;
use crate::hayro::syntax::object::{Array, Number, Object, Stream};
use crate::hayro::syntax::reader::Reader;
use crate::hayro::syntax::reader::{Readable, ReaderContext, ReaderExt, Skippable};
use crate::hayro::syntax::trivia::{is_regular_character, is_white_space_character};
use crate::hayro::syntax::util::find_needle;
use alloc::vec::Vec;
use core::fmt::{Debug, Display, Formatter};
use core::ops::Deref;

// `scn` with 32 DeviceN components and a pattern name.
const OPERANDS_THRESHOLD: usize = 33;
/// How many operands that do not read are passed over: finding that one does
/// not may take a pass to the end of the content.
const MAX_BAD_OPERANDS: u32 = 64;
const INLINE_COLOR_COMPONENTS: usize = 4;

impl Debug for Operator<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0.as_str())
    }
}

impl Display for Operator<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0.as_str())
    }
}

/// A content stream operator.
#[derive(Clone, PartialEq)]
pub struct Operator<'a>(Name<'a>);

impl Deref for Operator<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}

impl Skippable for Operator<'_> {
    fn skip(r: &mut Reader<'_>, _: bool) -> Option<()> {
        skip_name_like(r, false).map(|_| ())
    }
}

impl<'a> Readable<'a> for Operator<'a> {
    fn read(r: &mut Reader<'a>, _: &ReaderContext<'a>) -> Option<Self> {
        let start = r.offset();
        let mut escaped = false;
        while let Some(b) = r.peek_byte().filter(|b| is_regular_character(*b)) {
            escaped |= b == b'#';
            r.forward();
        }

        let data = r.range(start..r.offset())?;
        if data.is_empty() {
            return None;
        }

        let name = if escaped {
            Name::new_escaped(data)?
        } else {
            Name::new_unescaped(data)
        };

        Some(Self(name))
    }
}

/// An untyped iterator over the instructions of a content stream.
#[derive(Debug, Clone)]
pub struct UntypedIter<'a> {
    reader: Reader<'a>,
    stack: Stack<'a>,
    operator: Option<Operator<'a>>,
    state: ReadState,
}

impl<'a> UntypedIter<'a> {
    /// Create a new untyped iterator.
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(data),
            stack: Stack::new(),
            operator: None,
            state: ReadState::default(),
        }
    }

    #[cfg(feature = "text-pdf")]
    fn resume(data: &'a [u8], place: Place) -> Self {
        let mut iter = Self::new(data);
        iter.reader.jump(place.offset);
        iter.state = place.state;
        iter
    }

    /// Whether the reading ended ahead of the end of the content.
    pub fn is_cut(&self) -> bool {
        self.state.cut
    }

    /// Return the next instruction.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Instruction<'_, 'a>> {
        self.stack.clear();

        let operator = read_instruction(&mut self.reader, &mut self.stack, &mut self.state)?;
        self.operator = Some(operator);
        Some(Instruction {
            operands: &self.stack,
            operator: self.operator.as_ref().unwrap(),
        })
    }
}

fn read_instruction<'a>(
    r: &mut Reader<'a>,
    stack: &mut Stack<'a>,
    state: &mut ReadState,
) -> Option<Operator<'a>> {
    // Keeps the read position in a register; must be written back before calling out.
    let mut cur = r.clone();

    loop {
        cur.skip_white_spaces_and_comments();

        let Some(first) = cur.peek_byte() else {
            *r = cur;
            return None;
        };

        if matches!(first, b'.' | b'+' | b'-' | b'0'..=b'9') {
            let start = cur.offset();
            match Number::read_simple(&mut cur) {
                Some(number) => {
                    stack.push(Object::Number(number));
                    continue;
                }
                None => cur.jump(start),
            }
        }

        match first {
            b'.' | b'+' | b'-' | b'0'..=b'9' | b'/' | b'[' | b'<' | b'(' => {
                *r = cur;
                if read_operand(r, stack).is_none() {
                    // An array or a dictionary that is not closed, say: what is
                    // in it is read as content.
                    state.bad_operands += 1;
                    if state.bad_operands > MAX_BAD_OPERANDS || r.read_byte().is_none() {
                        state.cut = true;
                        r.jump_to_end();
                        return None;
                    }
                }
                cur = r.clone();
            }
            _ => {
                *r = cur;
                let Some(operator) = r.read_without_context::<Operator<'a>>() else {
                    if skip_stray_token(r).is_some() || r.forward_tag(b">>").is_some() {
                        cur = r.clone();
                        continue;
                    }

                    state.cut = true;
                    r.jump_to_end();
                    return None;
                };

                if operator.as_ref() == b"BI" && read_inline_image(r, stack, state).is_none() {
                    state.cut = true;
                    r.jump_to_end();
                    return None;
                }

                return Some(operator);
            }
        }
    }
}

fn read_operand<'a>(r: &mut Reader<'a>, stack: &mut Stack<'a>) -> Option<()> {
    // A number glued to regular characters acts as an unknown operator; skip it (issue 994).
    if let Some(object) = r.read_without_context::<Object<'a>>() {
        stack.push(object);
        Some(())
    } else if r.read_without_context::<Operator<'a>>().is_some() {
        stack.clear();
        Some(())
    } else {
        None
    }
}

fn read_inline_image<'a>(
    r: &mut Reader<'a>,
    stack: &mut Stack<'a>,
    state: &mut ReadState,
) -> Option<()> {
    let Some(dict) = r.read_without_context::<InlineImageDict<'_>>() else {
        // No image follows: what does is read as content.
        state.bad_operands += 1;
        return (state.bad_operands <= MAX_BAD_OPERANDS).then_some(());
    };
    let dict = dict.get_dict().clone();

    // One whitespace after "ID", which ASCIIHexDecode and ASCII85Decode don't need.
    let _ = r.read_white_space();

    let data = r.tail()?;
    let end = image_end(data, state)?;

    stack.push(Object::Stream(Stream::new(&data[..end], dict)));
    r.read_bytes(end + 2)?;
    r.skip_white_spaces();

    Some(())
}

/// What the reading of the content so far says of the rest.
#[derive(Debug, Clone, Default)]
struct ReadState {
    /// No later `EI` is followed by content: a file of many inline images is
    /// searched once for the end of one.
    no_end_ahead: bool,
    /// Operands that did not read.
    bad_operands: u32,
    /// Path operators without their operands, with none but path operators
    /// between them.
    bad_paths: u32,
    /// The reading ended ahead of the end of the content.
    cut: bool,
}

/// Where the reading of a content stream is.
#[cfg(feature = "text-pdf")]
#[derive(Debug, Clone, Default)]
pub(crate) struct Place {
    offset: usize,
    state: ReadState,
}

/// Where the data of an inline image ends: at the first `EI` that content
/// follows. `EI` can appear inside the data.
fn image_end(data: &[u8], state: &mut ReadState) -> Option<usize> {
    let mut first = None;
    let mut first_after_white_space = None;
    let mut pos = 0;

    while let Some(found) = find_needle(&data[pos..], b"EI") {
        let ei = pos + found;
        pos = ei + 2;

        if !is_image_end(data, ei) {
            continue;
        }

        first.get_or_insert(ei);

        if ei > 0 && is_white_space_character(data[ei - 1]) {
            first_after_white_space.get_or_insert(ei);
        }

        if state.no_end_ahead {
            break;
        }

        if follows_content(&data[ei + 2..]) {
            return Some(ei);
        }
    }

    state.no_end_ahead = true;

    first_after_white_space.or(first)
}

fn is_image_end(data: &[u8], pos: usize) -> bool {
    data.get(pos..pos + 2) == Some(b"EI")
        && data
            .get(pos + 2)
            .is_none_or(|b| is_white_space_character(*b))
}

/// Whether the start of `data` reads as content and not as image bytes.
fn follows_content(data: &[u8]) -> bool {
    const WINDOW: usize = 256;

    let truncated = data.len() > WINDOW;
    let data = &data[..data.len().min(WINDOW)];
    let mut i = 0;

    while i < data.len() {
        let b = data[i];

        match b {
            _ if is_white_space_character(b) => i += 1,
            b'%' => {
                while i < data.len() && !matches!(data[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            // No picture is inside a text object, so a string is not what
            // comes first after one.
            b'(' if data[..i].iter().all(|b| is_white_space_character(*b)) => return false,
            b'(' => {
                let mut depth = 0_usize;

                while i < data.len() {
                    match data[i] {
                        b'\\' => i += 1,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }

                    i += 1;

                    if depth == 0 {
                        break;
                    }
                }
            }
            b'<' if data.get(i + 1) == Some(&b'<') => i += 2,
            b'>' if data.get(i + 1) == Some(&b'>') => i += 2,
            // The window ends between the two of a `>>`.
            b'>' if truncated && i + 1 == data.len() => break,
            b'<' => {
                i += 1;

                while i < data.len() && data[i] != b'>' {
                    if !data[i].is_ascii_hexdigit() && !is_white_space_character(data[i]) {
                        return false;
                    }

                    i += 1;
                }

                i += 1;
            }
            b'[' | b']' => i += 1,
            b'/' => {
                i += 1;

                while i < data.len() && is_regular_character(data[i]) {
                    i += 1;
                }
            }
            b')' | b'>' | b'{' | b'}' => return false,
            _ if !b.is_ascii() => return false,
            _ => {
                let start = i;

                while i < data.len() && is_regular_character(data[i]) {
                    i += 1;
                }

                let token = &data[start..i];
                let is_number = token
                    .iter()
                    .all(|c| matches!(c, b'0'..=b'9' | b'.' | b'+' | b'-'));
                let is_operator = token.len() <= 3
                    && token
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'*' | b'\'' | b'"'));

                if truncated && i == data.len() && (is_number || is_operator || token.len() < 5) {
                    break;
                }

                match token {
                    b"BI" => return true,
                    b"ID" | b"EI" => return false,
                    b"true" | b"false" | b"null" => {}
                    _ if is_number || is_operator => {}
                    _ => return false,
                }
            }
        }
    }

    true
}

/// A typed iterator over the instructions of a content stream.
#[derive(Clone)]
pub struct TypedIter<'a> {
    untyped: UntypedIter<'a>,
}

impl<'a> TypedIter<'a> {
    /// Create a new typed iterator.
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            untyped: UntypedIter::new(data),
        }
    }

    /// The instructions of `data` from `place` on, where an iterator over the
    /// same data stopped.
    #[cfg(feature = "text-pdf")]
    pub(crate) fn resume(data: &'a [u8], place: Place) -> Self {
        Self {
            untyped: UntypedIter::resume(data, place),
        }
    }

    /// Where the next instruction starts.
    #[cfg(feature = "text-pdf")]
    pub(crate) fn place(&self) -> Place {
        Place {
            offset: self.untyped.reader.offset(),
            state: self.untyped.state.clone(),
        }
    }

    /// Whether the reading ended ahead of the end of the content.
    pub fn is_cut(&self) -> bool {
        self.untyped.is_cut()
    }

    /// Return the next typed instruction. One whose operands are missing or of
    /// another type is a `Fallback`.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<TypedInstruction<'_, 'a>> {
        let UntypedIter {
            reader,
            stack,
            operator,
            state,
        } = &mut self.untyped;
        stack.clear();
        let operator = &*operator.insert(read_instruction(reader, stack, state)?);
        let op = Instruction {
            operands: stack,
            operator,
        };
        // TODO: Explore whether dispatching can be made more efficient.
        let typed = TypedInstruction::dispatch(&op);
        if (typed.is_none() || state.bad_paths > 0) && state.bad_paths <= MAX_BAD_PATHS {
            state.bad_paths = match typed {
                None if is_path_operator(operator) => state.bad_paths + 1,
                Some(TypedInstruction::Fallback(_)) => state.bad_paths,
                Some(_) if is_path_operator(operator) => state.bad_paths,
                _ => 0,
            };
        }
        Some(typed.unwrap_or(TypedInstruction::Fallback(operator)))
    }

    /// Whether more path operators in a row than pdf.js bears have come without
    /// their operands. It gives up the content there.
    #[cfg(feature = "text-pdf")]
    pub(crate) fn paths_are_damaged(&self) -> bool {
        self.untyped.state.bad_paths > MAX_BAD_PATHS
    }
}

/// `MAX_INVALID_PATH_OPS` in pdf.js.
const MAX_BAD_PATHS: u32 = 10;

fn is_path_operator(operator: &[u8]) -> bool {
    matches!(
        operator,
        b"m" | b"l"
            | b"c"
            | b"v"
            | b"y"
            | b"h"
            | b"re"
            | b"S"
            | b"s"
            | b"f"
            | b"F"
            | b"f*"
            | b"B"
            | b"B*"
            | b"b"
            | b"b*"
            | b"n"
    )
}

/// An operator and its operands.
#[derive(Debug)]
pub struct Instruction<'b, 'a> {
    /// The stack containing the operands.
    pub operands: &'b Stack<'a>,
    /// The operator.
    pub operator: &'b Operator<'a>,
}

impl<'b, 'a> Instruction<'b, 'a> {
    /// An iterator over the operands of the instruction.
    pub fn operands(&self) -> OperandIterator<'b, 'a> {
        OperandIterator::new(self.operands)
    }
}

/// A stack holding the arguments of an operator.
#[derive(Clone, PartialEq)]
pub struct Stack<'a> {
    // TODO: Explore using an object pool to avoid repeatedly
    // allocating/deallocating objects.
    data: Vec<Object<'a>>,
}

impl<'a> Default for Stack<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> Stack<'a> {
    /// Create a new, empty stack.
    pub fn new() -> Self {
        Self { data: Vec::new() }
    }

    /// Past [`OPERANDS_THRESHOLD`] the first operands go: an operator takes the
    /// last ones.
    fn push(&mut self, operand: Object<'a>) {
        if self.data.len() >= OPERANDS_THRESHOLD {
            self.data.remove(0);
        }

        self.data.push(operand);
    }

    fn clear(&mut self) {
        self.data.clear();
    }

    fn len(&self) -> usize {
        self.data.len()
    }

    fn as_slice(&self) -> &[Object<'a>] {
        &self.data
    }

    fn get<'b, T>(&'b self, index: usize) -> Option<T>
    where
        T: Operand<'b, 'a>,
    {
        self.as_slice().get(index).and_then(T::from_object)
    }

    fn get_all<'b, T>(&'b self) -> Option<SmallVec<[T; INLINE_COLOR_COMPONENTS]>>
    where
        T: Operand<'b, 'a> + Clone + Default,
    {
        let mut operands = SmallVec::new();

        for op in self.as_slice() {
            let converted = T::from_object(op)?;
            operands.push(converted);
        }

        Some(operands)
    }
}

impl Debug for Stack<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.as_slice()).finish()
    }
}

trait Operand<'b, 'a>: Sized {
    fn from_object(object: &'b Object<'a>) -> Option<Self>;
}

impl<'b, 'a> Operand<'b, 'a> for Number {
    fn from_object(object: &'b Object<'a>) -> Option<Self> {
        match object {
            Object::Number(n) => Some(*n),
            _ => None,
        }
    }
}

impl<'b, 'a> Operand<'b, 'a> for &'b object::String<'a> {
    fn from_object(object: &'b Object<'a>) -> Option<Self> {
        match object {
            Object::String(s) => Some(s),
            _ => None,
        }
    }
}

impl<'b, 'a> Operand<'b, 'a> for &'b Name<'a> {
    fn from_object(object: &'b Object<'a>) -> Option<Self> {
        match object {
            Object::Name(n) => Some(n),
            _ => None,
        }
    }
}

impl<'b, 'a> Operand<'b, 'a> for &'b Array<'a> {
    fn from_object(object: &'b Object<'a>) -> Option<Self> {
        match object {
            Object::Array(a) => Some(a),
            _ => None,
        }
    }
}

impl<'b, 'a> Operand<'b, 'a> for &'b Stream<'a> {
    fn from_object(object: &'b Object<'a>) -> Option<Self> {
        match object {
            Object::Stream(s) => Some(s),
            _ => None,
        }
    }
}

impl<'b, 'a> Operand<'b, 'a> for &'b Object<'a> {
    fn from_object(object: &'b Object<'a>) -> Option<Self> {
        Some(object)
    }
}

/// An iterator over the operands of an operator.
pub struct OperandIterator<'b, 'a> {
    stack: &'b Stack<'a>,
    cur_index: usize,
}

impl<'b, 'a> OperandIterator<'b, 'a> {
    fn new(stack: &'b Stack<'a>) -> Self {
        Self {
            stack,
            cur_index: 0,
        }
    }
}

impl<'b, 'a> Iterator for OperandIterator<'b, 'a> {
    type Item = &'b Object<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(item) = self.stack.as_slice().get(self.cur_index) {
            self.cur_index += 1;

            Some(item)
        } else {
            None
        }
    }
}

pub(crate) trait OperatorTrait<'b, 'a>: Sized {
    fn from_stack(stack: &'b Stack<'a>) -> Option<Self>;
}

mod macros {
    macro_rules! display_op {
        ($t:ident $(<$($l:lifetime),+>)?;) => {
            impl$(<$($l),+>)? core::fmt::Display for $t$(<$($l),+>)? {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.write_str(stringify!($t))
                }
            }
        };
        ($t:ident $(<$($l:lifetime),+>)?; $first:tt $(, $field:tt)*) => {
            impl$(<$($l),+>)? core::fmt::Display for $t$(<$($l),+>)? {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.write_str(concat!(stringify!($t), "("))?;
                    core::fmt::Display::fmt(&self.$first, f)?;
                    $(
                        f.write_str(" ")?;
                        core::fmt::Display::fmt(&self.$field, f)?;
                    )*
                    f.write_str(")")
                }
            }
        };
    }

    macro_rules! display_variadic_op {
        ($t:ident $(<$($l:lifetime),+>)?) => {
            impl$(<$($l),+>)? core::fmt::Display for $t$(<$($l),+>)? {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.write_str(stringify!($t))?;
                    if let Some((first, rest)) = self.0.split_first() {
                        f.write_str("(")?;
                        core::fmt::Display::fmt(first, f)?;
                        for value in rest {
                            f.write_str(" ")?;
                            core::fmt::Display::fmt(value, f)?;
                        }
                        f.write_str(")")?;
                    }
                    Ok(())
                }
            }
        };
    }

    macro_rules! op_impl {
        ($t:ident $(<$($l:lifetime),+>)?, $e:expr, $n:expr, |$stack:ident : $stack_ty:ty| $body:block) => {
            impl<'b, 'a> OperatorTrait<'b, 'a> for $t$(<$($l),+>)? {
                #[inline(always)]
                fn from_stack($stack: $stack_ty) -> Option<Self> {
                    $body
                }
            }

            impl<'b, 'a> From<$t$(<$($l),+>)?> for TypedInstruction<'b, 'a> {
                fn from(value: $t$(<$($l),+>)?) -> Self {
                    TypedInstruction::$t(value)
                }
            }

            impl<'b, 'a> TryFrom<TypedInstruction<'b, 'a>> for $t$(<$($l),+>)? {
                type Error = ();

                fn try_from(value: TypedInstruction<'b, 'a>) -> core::result::Result<Self, Self::Error> {
                    match value {
                        TypedInstruction::$t(e) => Ok(e),
                        _ => Err(())
                    }
                }
            }
        };
    }

    // With garbage operands, prefer those closest to the operator.

    macro_rules! op0 {
        ($t:ident $(<$($l:lifetime),+>)?, $e:expr) => {
            crate::hayro::syntax::content::macros::display_op!($t$(<$($l),+>)?;);
            crate::hayro::syntax::content::macros::op_impl!($t$(<$($l),+>)?, $e, 0, |_stack: &'b Stack<'a>| {
                Some(Self)
            });
        }
    }

    macro_rules! op1 {
        ($t:ident $(<$($l:lifetime),+>)?, $e:expr) => {
            crate::hayro::syntax::content::macros::display_op!($t$(<$($l),+>)?; 0);
            crate::hayro::syntax::content::macros::op_impl!($t$(<$($l),+>)?, $e, 1, |stack: &'b Stack<'a>| {
                let shift = stack.len().saturating_sub(1);
                Some(Self(stack.get(0 + shift)?))
            });
        }
    }

    macro_rules! op_all {
        ($t:ident $(<$($l:lifetime),+>)?, $e:expr) => {
            crate::hayro::syntax::content::macros::display_variadic_op!($t$(<$($l),+>)?);
            crate::hayro::syntax::content::macros::op_impl!($t$(<$($l),+>)?, $e, u8::MAX as usize, |stack: &'b Stack<'a>| {
                Some(Self(stack.get_all()?))
            });
        }
    }

    macro_rules! op2 {
        ($t:ident $(<$($l:lifetime),+>)?, $e:expr) => {
            crate::hayro::syntax::content::macros::display_op!($t$(<$($l),+>)?; 0, 1);
            crate::hayro::syntax::content::macros::op_impl!($t$(<$($l),+>)?, $e, 2, |stack: &'b Stack<'a>| {
                let shift = stack.len().saturating_sub(2);
                Some(Self(stack.get(0 + shift)?, stack.get(1 + shift)?))
            });
        }
    }

    macro_rules! op3 {
        ($t:ident $(<$($l:lifetime),+>)?, $e:expr) => {
            crate::hayro::syntax::content::macros::display_op!($t$(<$($l),+>)?; 0, 1, 2);
            crate::hayro::syntax::content::macros::op_impl!($t$(<$($l),+>)?, $e, 3, |stack: &'b Stack<'a>| {
                let shift = stack.len().saturating_sub(3);
                Some(Self(stack.get(0 + shift)?, stack.get(1 + shift)?,
                stack.get(2 + shift)?))
            });
        }
    }

    macro_rules! op4 {
        ($t:ident $(<$($l:lifetime),+>)?, $e:expr) => {
            crate::hayro::syntax::content::macros::display_op!($t$(<$($l),+>)?; 0, 1, 2, 3);
            crate::hayro::syntax::content::macros::op_impl!($t$(<$($l),+>)?, $e, 4, |stack: &'b Stack<'a>| {
               let shift = stack.len().saturating_sub(4);
            Some(Self(stack.get(0 + shift)?, stack.get(1 + shift)?,
            stack.get(2 + shift)?, stack.get(3 + shift)?))
            });
        }
    }

    macro_rules! op6 {
        ($t:ident $(<$($l:lifetime),+>)?, $e:expr) => {
            crate::hayro::syntax::content::macros::display_op!($t$(<$($l),+>)?; 0, 1, 2, 3, 4, 5);
            crate::hayro::syntax::content::macros::op_impl!($t$(<$($l),+>)?, $e, 6, |stack: &'b Stack<'a>| {
                let shift = stack.len().saturating_sub(6);
            Some(Self(stack.get(0 + shift)?, stack.get(1 + shift)?,
            stack.get(2 + shift)?, stack.get(3 + shift)?,
            stack.get(4 + shift)?, stack.get(5 + shift)?))
            });
        }
    }

    pub(crate) use display_op;
    pub(crate) use display_variadic_op;
    pub(crate) use op_all;
    pub(crate) use op_impl;
    pub(crate) use op0;
    pub(crate) use op1;
    pub(crate) use op2;
    pub(crate) use op3;
    pub(crate) use op4;
    pub(crate) use op6;
}
