// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::cmp::Ordering;

#[inline(never)]
fn sorted_indices(len: usize, compare: &mut dyn FnMut(usize, usize) -> Ordering) -> Vec<u32> {
    let len = u32::try_from(len).expect("shared sort length exceeds u32::MAX");
    let mut indices: Vec<u32> = (0..len).collect();
    indices.sort_by(|left, right| compare(*left as usize, *right as usize));
    indices
}

pub fn sort_by_shared<T>(values: &mut [T], compare: impl Fn(&T, &T) -> Ordering) {
    if values.len() < 2 || std::mem::size_of::<T>() == 0 {
        return;
    }
    let mut indices = sorted_indices(values.len(), &mut |left, right| {
        compare(&values[left], &values[right])
    });
    for start in 0..indices.len() {
        let mut current = start;
        while indices[current] as usize != start {
            let next = indices[current] as usize;
            values.swap(current, next);
            indices[current] = current as u32;
            current = next;
        }
        indices[current] = current as u32;
    }
}

