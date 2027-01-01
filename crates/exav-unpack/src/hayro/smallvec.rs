//! A vector that holds its first `N` elements inline and, once there are more,
//! all of them in a `Vec`: what the copies here need of the `smallvec` crate,
//! whose names it keeps, with no `unsafe`.

use alloc::vec::Vec;
use core::fmt::{Debug, Formatter};
use core::hash::{Hash, Hasher};
use core::ops::{Deref, DerefMut};

/// The inline storage of a [`SmallVec`]: an array `[T; N]`.
pub trait Array {
    /// The type of the elements. A slot holds the default until it is used.
    type Item: Clone + Default;
    /// Storage with no element in use.
    fn empty() -> Self;
    /// The slots.
    fn slots(&self) -> &[Self::Item];
    /// The slots, to write.
    fn slots_mut(&mut self) -> &mut [Self::Item];
}

impl<T: Clone + Default, const N: usize> Array for [T; N] {
    type Item = T;

    fn empty() -> Self {
        // The length is kept in a byte.
        const { assert!(N <= u8::MAX as usize) };
        core::array::from_fn(|_| T::default())
    }

    fn slots(&self) -> &[T] {
        self
    }

    fn slots_mut(&mut self) -> &mut [T] {
        self
    }
}

#[derive(Clone)]
enum Repr<A: Array> {
    /// The first slots of the array, as many as the byte says.
    Inline(A, u8),
    Heap(Vec<A::Item>),
}

/// A vector with inline storage `A`.
#[derive(Clone)]
pub struct SmallVec<A: Array>(Repr<A>);

impl<A: Array> SmallVec<A> {
    /// An empty vector.
    pub fn new() -> Self {
        Self(Repr::Inline(A::empty(), 0))
    }

    /// An empty vector with room for `n` elements.
    pub fn with_capacity(n: usize) -> Self {
        let inline = A::empty();
        if n > inline.slots().len() {
            Self(Repr::Heap(Vec::with_capacity(n)))
        } else {
            Self(Repr::Inline(inline, 0))
        }
    }

    /// The elements of `vec`, which is kept when they do not fit inline.
    pub fn from_vec(vec: Vec<A::Item>) -> Self {
        if vec.len() > A::empty().slots().len() {
            Self(Repr::Heap(vec))
        } else {
            vec.into_iter().collect()
        }
    }

    /// The elements of `items`.
    pub fn from_slice(items: &[A::Item]) -> Self {
        items.iter().cloned().collect()
    }

    /// Appends `item`.
    pub fn push(&mut self, item: A::Item) {
        match &mut self.0 {
            Repr::Heap(vec) => vec.push(item),
            Repr::Inline(array, len) => {
                let slots = array.slots_mut();
                if let Some(slot) = slots.get_mut(usize::from(*len)) {
                    *slot = item;
                    *len += 1;
                } else {
                    let mut vec = Vec::with_capacity(slots.len() * 2 + 1);
                    vec.extend(slots.iter_mut().map(core::mem::take));
                    vec.push(item);
                    self.0 = Repr::Heap(vec);
                }
            }
        }
    }

    /// Appends the elements of `items`.
    pub fn extend_from_slice(&mut self, items: &[A::Item]) {
        self.extend(items.iter().cloned());
    }

    /// The elements.
    pub fn as_slice(&self) -> &[A::Item] {
        self
    }
}

impl<A: Array> Deref for SmallVec<A> {
    type Target = [A::Item];

    fn deref(&self) -> &[A::Item] {
        match &self.0 {
            Repr::Inline(array, len) => &array.slots()[..usize::from(*len)],
            Repr::Heap(vec) => vec,
        }
    }
}

impl<A: Array> DerefMut for SmallVec<A> {
    fn deref_mut(&mut self) -> &mut [A::Item] {
        match &mut self.0 {
            Repr::Inline(array, len) => &mut array.slots_mut()[..usize::from(*len)],
            Repr::Heap(vec) => vec,
        }
    }
}

impl<A: Array> Default for SmallVec<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Array> Extend<A::Item> for SmallVec<A> {
    fn extend<I: IntoIterator<Item = A::Item>>(&mut self, items: I) {
        for item in items {
            self.push(item);
        }
    }
}

impl<A: Array> FromIterator<A::Item> for SmallVec<A> {
    fn from_iter<I: IntoIterator<Item = A::Item>>(items: I) -> Self {
        let mut vec = Self::new();
        vec.extend(items);
        vec
    }
}

/// The elements of a [`SmallVec`], by value.
pub struct IntoIter<A: Array> {
    vec: SmallVec<A>,
    at: usize,
}

impl<A: Array> Iterator for IntoIter<A> {
    type Item = A::Item;

    fn next(&mut self) -> Option<A::Item> {
        let item = core::mem::take(self.vec.get_mut(self.at)?);
        self.at += 1;
        Some(item)
    }
}

impl<A: Array> IntoIterator for SmallVec<A> {
    type Item = A::Item;
    type IntoIter = IntoIter<A>;

    fn into_iter(self) -> IntoIter<A> {
        IntoIter { vec: self, at: 0 }
    }
}

impl<'a, A: Array> IntoIterator for &'a SmallVec<A> {
    type Item = &'a A::Item;
    type IntoIter = core::slice::Iter<'a, A::Item>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<A: Array> Debug for SmallVec<A>
where
    A::Item: Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        self.deref().fmt(f)
    }
}

impl<A: Array> PartialEq for SmallVec<A>
where
    A::Item: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.deref() == other.deref()
    }
}

impl<A: Array> Eq for SmallVec<A> where A::Item: Eq {}

impl<A: Array> Hash for SmallVec<A>
where
    A::Item: Hash,
{
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.deref().hash(state);
    }
}

/// `smallvec![a, b]` and `smallvec![a; n]`, as `vec!`.
#[doc(hidden)]
#[macro_export]
macro_rules! smallvec {
    () => {
        $crate::hayro::smallvec::SmallVec::new()
    };
    ($item:expr; $n:expr) => {
        core::iter::repeat_n($item, $n).collect::<$crate::hayro::smallvec::SmallVec<_>>()
    };
    ($($item:expr),+ $(,)?) => {
        $crate::hayro::smallvec::SmallVec::from_iter([$($item),+])
    };
}
pub use smallvec;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elements_past_the_inline_room_move_to_the_heap() {
        let mut v: SmallVec<[u8; 2]> = SmallVec::new();
        for n in 0..5 {
            v.push(n);
            assert_eq!(*v, (0..=n).collect::<Vec<u8>>());
        }
        assert_eq!(v.clone().into_iter().collect::<Vec<_>>(), [0, 1, 2, 3, 4]);
        let two: SmallVec<[u8; 2]> = smallvec![7; 2];
        assert_eq!(*two, [7, 7]);
        assert_eq!(SmallVec::<[u8; 2]>::from_vec(vec![1, 2, 3])[2], 3);
    }
}
