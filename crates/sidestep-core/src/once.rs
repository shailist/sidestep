//! A value initialized once, by the first caller that needs it.
//!
//! `spin::Once` would do, but it checks whether an initializer panicked,
//! and that check links the panic machinery into sidestep's static library.
//! sidestep's initializers never panic, so this version has no such check.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU8, Ordering};

const EMPTY: u8 = 0;
const RUNNING: u8 = 1;
const READY: u8 = 2;

/// A value initialized once. Callers that arrive while another thread initializes it spin until it is done.
pub struct Once<T> {
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: threads share the value only after one of them wrote it and published it with a release store,
// so `Once<T>` is as shareable as `&T` and the `T` the initializing thread moves in.
unsafe impl<T: Send + Sync> Sync for Once<T> {}
// SAFETY: moving the `Once` moves the `T` it may hold.
unsafe impl<T: Send> Send for Once<T> {}

impl<T> Once<T> {
    /// A `Once` with no value yet.
    pub const fn new() -> Self {
        Once {
            state: AtomicU8::new(EMPTY),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// The value, if it is initialized.
    pub fn get(&self) -> Option<&T> {
        // SAFETY: READY is stored, with release ordering, only after the value is written, and the value never changes again.
        (self.state.load(Ordering::Acquire) == READY).then(|| unsafe { (*self.value.get()).assume_init_ref() })
    }

    /// The value, initialized by `init` if no caller has initialized it yet. `init` must not panic.
    pub fn get_or_init(&self, init: impl FnOnce() -> T) -> &T {
        match self.get_or_try_init(|| Ok::<T, core::convert::Infallible>(init())) {
            Ok(value) => value,
            Err(never) => match never {},
        }
    }

    /// The value, initialized by `init` if no caller has initialized it yet.
    ///
    /// If `init` fails, the `Once` stays empty and the error is returned; a later call tries again.
    /// `init` must not panic: a panic would leave the `Once` initializing forever, and every later caller would spin.
    pub fn get_or_try_init<E>(&self, init: impl FnOnce() -> Result<T, E>) -> Result<&T, E> {
        loop {
            match self
                .state
                .compare_exchange_weak(EMPTY, RUNNING, Ordering::Acquire, Ordering::Acquire)
            {
                Ok(_) => {
                    return match init() {
                        Ok(value) => {
                            // SAFETY: the RUNNING state gives this thread the only access to the value.
                            let value = unsafe { (*self.value.get()).write(value) };
                            self.state.store(READY, Ordering::Release);
                            Ok(value)
                        }
                        Err(error) => {
                            self.state.store(EMPTY, Ordering::Release);
                            Err(error)
                        }
                    };
                }
                Err(READY) => {
                    // SAFETY: as in `get`.
                    return Ok(unsafe { (*self.value.get()).assume_init_ref() });
                }
                Err(_) => core::hint::spin_loop(),
            }
        }
    }
}

impl<T> Default for Once<T> {
    fn default() -> Self {
        Once::new()
    }
}

impl<T> Drop for Once<T> {
    fn drop(&mut self) {
        if *self.state.get_mut() == READY {
            // SAFETY: READY means the value was written, and `&mut self` means no one else can see it.
            unsafe { self.value.get_mut().assume_init_drop() };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initializes_once() {
        let once = Once::new();
        assert!(once.get().is_none());
        assert_eq!(*once.get_or_try_init(|| Ok::<_, ()>(1)).unwrap(), 1);
        assert_eq!(*once.get_or_try_init(|| Ok::<_, ()>(2)).unwrap(), 1);
        assert_eq!(once.get(), Some(&1));
    }

    #[test]
    fn tries_again_after_a_failure() {
        let once = Once::new();
        assert_eq!(once.get_or_try_init(|| Err::<u32, _>("no")), Err("no"));
        assert!(once.get().is_none());
        assert_eq!(*once.get_or_try_init(|| Ok::<_, ()>(3)).unwrap(), 3);
    }

    #[test]
    fn threads_see_one_value() {
        extern crate std;
        use core::sync::atomic::AtomicUsize;
        static ONCE: Once<usize> = Once::new();
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let threads: std::vec::Vec<_> = (0..8)
            .map(|index| {
                std::thread::spawn(move || {
                    *ONCE
                        .get_or_try_init(|| {
                            CALLS.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, ()>(index)
                        })
                        .unwrap()
                })
            })
            .collect();
        let values: std::vec::Vec<usize> = threads.into_iter().map(|thread| thread.join().unwrap()).collect();
        assert!(values.iter().all(|value| *value == values[0]));
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    }
}
