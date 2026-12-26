//! sidestep: a Windows function-hooking library with explicit control over every side effect.
//!
//! This crate wires the x64 and Windows layers into the core.
//!
//! ```no_run
//! # fn main() -> sidestep::Result<()> {
//! use sidestep::{Detour, NearPool, NtdllExports, PlainWrite};
//!
//! type Add = unsafe extern "C" fn(i32, i32) -> i32;
//! static ADD: Detour<Add> = Detour::new();
//!
//! unsafe extern "C" fn add(a: i32, b: i32) -> i32 { a + b }
//! unsafe extern "C" fn add_detour(a: i32, b: i32) -> i32 {
//!     // SAFETY: the detour only runs once ADD is installed.
//!     unsafe { ADD.original()(a, b) * 10 }
//! }
//!
//! let hooks = sidestep::new(NtdllExports::resolve()?, NearPool::new());
//! let mut transaction = hooks.transaction();
//! // SAFETY: `add` is a function whose entry may be patched, and `add_detour` has its signature.
//! unsafe { transaction.install(&ADD, add as Add, add_detour as Add)? };
//! transaction.prepare()?.commit(&PlainWrite).map_err(|failure| failure.error)?;
//! # Ok(())
//! # }
//! ```

#![no_std]

pub use sidestep_core::arch::{Architecture, PatchShape};
pub use sidestep_core::memory::Memory;
pub use sidestep_core::os::SystemCalls;
pub use sidestep_core::patch::ThreadSafety;
pub use sidestep_core::{
    CommitError, Detour, Error, ErrorKind, Function, NearPool, PlainWrite, Plan, Result, Sidestep, Transaction,
};
pub use sidestep_x64::{Rel32, X64};

#[cfg(all(windows, target_arch = "x86_64"))]
pub use sidestep_windows::{ExceptionGate, NtdllExports, SpinGate, SuspendAndRelocate, ThreadSelection};

/// Creates an instance for the current architecture, with the given system-call and memory strategies.
pub fn new(system: impl SystemCalls + Send + Sync + 'static, memory: impl Memory + 'static) -> Sidestep {
    Sidestep::new(&X64, system, memory)
}
