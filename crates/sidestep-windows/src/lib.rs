//! Windows support for sidestep: finding ntdll, and the system-call strategies built on it.
//!
//! Everything here reads the process's own structures (the PEB, the loader's module list, export tables)
//! instead of calling kernel32, so that it keeps working when kernel32 functions are hooked.
//! The crate is empty on other targets, so the rest of the workspace still builds there.

#![no_std]

#[cfg(all(windows, target_arch = "x86_64"))]
mod imp {
    pub mod ntdll;
    pub mod pe;
    pub mod peb;
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub use imp::ntdll::NtdllExports;
