//! Allocation that reports failure as [`ErrorKind::NoMemory`] instead of panicking.
//!
//! The standard `Vec` and `Box` constructors panic when the allocator fails,
//! and so does `Vec::push` when it has to grow.
//! sidestep allocates only through these functions.

use crate::{Error, ErrorKind, Result};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::ptr::NonNull;

fn no_memory() -> Error {
    Error::new(ErrorKind::NoMemory)
}

/// An empty vector with room for `capacity` items.
pub fn vec_with_capacity<T>(capacity: usize) -> Result<Vec<T>> {
    let mut vec = Vec::new();
    vec.try_reserve_exact(capacity).map_err(|_| no_memory())?;
    Ok(vec)
}

/// Appends `value` to `vec`, growing it first if it is full.
pub fn push<T>(vec: &mut Vec<T>, value: T) -> Result<()> {
    if vec.len() == vec.capacity() {
        vec.try_reserve(1).map_err(|_| no_memory())?;
    }
    let len = vec.len();
    let slot = vec.spare_capacity_mut().first_mut().ok_or_else(no_memory)?;
    slot.write(value);
    // SAFETY: the slot after the last item now holds a value. The length stays below the capacity, so it cannot wrap.
    unsafe { vec.set_len(len.wrapping_add(1)) };
    Ok(())
}

/// Appends a copy of every item in `items` to `vec`.
pub fn extend_from_slice<T: Copy>(vec: &mut Vec<T>, items: &[T]) -> Result<()> {
    vec.try_reserve(items.len()).map_err(|_| no_memory())?;
    for &item in items {
        push(vec, item)?;
    }
    Ok(())
}

/// Moves `value` into a new box.
pub fn boxed<T>(value: T) -> Result<Box<T>> {
    let layout = Layout::new::<T>();
    let pointer = if layout.size() == 0 {
        NonNull::<T>::dangling().as_ptr()
    } else {
        // SAFETY: the layout has a non-zero size.
        let pointer = unsafe { alloc::alloc::alloc(layout) }.cast::<T>();
        if pointer.is_null() {
            return Err(no_memory());
        }
        pointer
    };
    // SAFETY: the pointer is valid and aligned for a `T`: freshly allocated with `T`'s layout by the global allocator,
    // or dangling for a zero-sized `T`, which is what `Box` itself uses.
    unsafe {
        pointer.write(value);
        Ok(Box::from_raw(pointer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pushes_past_the_capacity() {
        let mut vec = vec_with_capacity(1).unwrap();
        for value in 0..100u32 {
            push(&mut vec, value).unwrap();
        }
        assert_eq!(vec.len(), 100);
        assert_eq!(vec[99], 99);
        extend_from_slice(&mut vec, &[7, 8]).unwrap();
        assert_eq!(&vec[100..], &[7, 8]);
    }

    #[test]
    fn boxes_sized_and_zero_sized_values() {
        assert_eq!(*boxed(42u64).unwrap(), 42);
        assert_eq!(*boxed(()).unwrap(), ());
        let shared: Box<dyn Send + Sync> = boxed([1u8; 3]).unwrap();
        drop(shared);
    }

    #[test]
    fn reports_impossible_capacity() {
        assert_eq!(vec_with_capacity::<u64>(usize::MAX).unwrap_err().kind(), ErrorKind::NoMemory);
    }
}
