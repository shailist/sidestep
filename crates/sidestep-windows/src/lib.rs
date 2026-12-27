//! Windows support for sidestep: finding ntdll, the system-call strategy built on it,
//! and the thread-safety protocols that need the OS.
//!
//! Everything here reads the process's own structures (the PEB, the loader's module list, export tables)
//! instead of calling kernel32, so that it keeps working when kernel32 functions are hooked.
//! The crate is empty on other targets, so the rest of the workspace still builds there.

#![no_std]
// sidestep never panics: every failure is handled or returned as an error.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

extern crate alloc;

#[cfg(all(windows, target_arch = "x86_64"))]
mod imp {
    pub mod heap;
    pub mod ntdll;
    pub mod pe;
    pub mod peb;
    pub mod protocol;
    pub mod unwind;
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub use imp::heap::PrivateHeap;
#[cfg(all(windows, target_arch = "x86_64"))]
pub use imp::ntdll::NtdllExports;
#[cfg(all(windows, target_arch = "x86_64"))]
pub use imp::unwind::ImageUnwindTables;
#[cfg(all(windows, target_arch = "x86_64"))]
pub use imp::protocol::{
    atomic::AtomicWrite,
    exception::{ExceptionGate, exception_dispatch_code},
    gate::SpinGate,
    suspend::SuspendAndRelocate,
    threads::ThreadSelection,
};
