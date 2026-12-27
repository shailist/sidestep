//! Sorting that cannot panic.
//!
//! The standard library's sorts panic when they detect an inconsistent ordering,
//! so they would link the panic handler into sidestep even though a `u64` key is always consistent.

/// Sorts `items` by `key`, ascending, with heapsort: in place, without allocating, in O(n log n).
pub fn sort_by_key<T>(items: &mut [T], key: impl Fn(&T) -> u64) {
    let len = items.len();
    for start in (0..len / 2).rev() {
        sift_down(items, &key, start, len);
    }
    for end in (1..len).rev() {
        swap(items, 0, end);
        sift_down(items, &key, 0, end);
    }
}

/// Restores the max-heap order of `items[..end]` below `root`.
fn sift_down<T>(items: &mut [T], key: &impl Fn(&T) -> u64, mut root: usize, end: usize) {
    let key_at = |items: &[T], index: usize| items.get(index).map(key);
    loop {
        let Some(left) = root
            .checked_mul(2)
            .and_then(|double| double.checked_add(1))
            .filter(|&left| left < end)
        else {
            return;
        };
        let right = left.wrapping_add(1);
        let child = if right < end && key_at(items, right) > key_at(items, left) {
            right
        } else {
            left
        };
        if key_at(items, child) <= key_at(items, root) {
            return;
        }
        swap(items, root, child);
        root = child;
    }
}

/// Swaps two elements; does nothing if either index is out of bounds.
fn swap<T>(items: &mut [T], a: usize, b: usize) {
    if a < items.len() && b < items.len() && a != b {
        let base = items.as_mut_ptr();
        // SAFETY: both indexes are in bounds and differ, so the two pointers are valid and do not overlap.
        unsafe { core::ptr::swap_nonoverlapping(base.add(a), base.add(b), 1) };
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn sorts_like_the_standard_sort() {
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        for len in 0..200 {
            let mut items: Vec<u64> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state % 50
                })
                .collect();
            let mut expected = items.clone();
            expected.sort_unstable();
            sort_by_key(&mut items, |&item| item);
            assert_eq!(items, expected);
        }
    }
}
