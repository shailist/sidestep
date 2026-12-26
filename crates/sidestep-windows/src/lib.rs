//! Windows support for sidestep: finding ntdll, the system-call strategy built on it,
//! and the thread-safety protocols that need the OS.
//!
//! Everything here reads the process's own structures (the PEB, the loader's module list, export tables)
//! instead of calling kernel32, so that it keeps working when kernel32 functions are hooked.
//! The crate is empty on other targets, so the rest of the workspace still builds there.

#![no_std]

extern crate alloc;

#[cfg(all(windows, target_arch = "x86_64"))]
mod imp {
    pub mod ntdll;
    pub mod pe;
    pub mod peb;
    pub mod protocol;
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub use imp::ntdll::NtdllExports;
#[cfg(all(windows, target_arch = "x86_64"))]
pub use imp::protocol::{
    exception::ExceptionGate, gate::SpinGate, suspend::SuspendAndRelocate, threads::ThreadSelection,
};
