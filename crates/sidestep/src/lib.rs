//! sidestep: a Windows function-hooking library with explicit control over every side effect.
//!
//! This crate wires the x64 and Windows layers into the core.
//! It adds [`ContextHooks`], which installs context hooks with closures.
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
//!     // A detour only runs once its hook is installed, so `original` is always there.
//!     let Some(original) = ADD.original() else { return 0 };
//!     // SAFETY: `original` runs the code `add` started with.
//!     unsafe { original(a, b).wrapping_mul(10) }
//! }
//!
//! let hooks = sidestep::new(NtdllExports::resolve()?, NearPool::new())?;
//! let mut transaction = hooks.transaction();
//! // SAFETY: `add` is a function whose entry may be patched, and `add_detour` has its signature.
//! unsafe { transaction.install(&ADD, add as Add, add_detour as Add)? };
//! transaction.prepare()?.commit(&PlainWrite).map_err(|failure| failure.error)?;
//! # Ok(())
//! # }
//! ```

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

use core::ffi::c_void;

pub use sidestep_core::arch::{Architecture, EmptyFunctionTable, FunctionTable, PatchShape};
pub use sidestep_core::memory::Memory;
pub use sidestep_core::os::SystemCalls;
pub use sidestep_core::patch::{CheckContext, ThreadSafety};
pub use sidestep_core::fallible;
pub use sidestep_core::{
    CommitError, ContextFunction, ContextHook, ContextHookOptions, Detour, Error, ErrorKind, Function, Hook,
    InstallOptions, NearPool, PlainWrite, Plan, Result, Sidestep, Transaction, resolve_target,
};
pub use sidestep_x64::{Absolute14, Context, IndirectSlot, Rel32, ShortJumpToPadding, X64};

#[cfg(all(windows, target_arch = "x86_64"))]
pub use sidestep_windows::{
    AtomicWrite, ExceptionGate, ImageUnwindTables, NtdllExports, PrivateHeap, SpinGate, SuspendAndRelocate, ThreadSelection,
    exception_dispatch_code,
};

/// Creates an instance for the current architecture, with the given system-call and memory strategies.
///
/// On Windows its function table is [`ImageUnwindTables`];
/// elsewhere it is [`EmptyFunctionTable`], so every install needs `allow_unchecked_branches`.
pub fn new(system: impl SystemCalls + Send + Sync + 'static, memory: impl Memory + 'static) -> Result<Sidestep> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    let functions: &'static dyn FunctionTable = &ImageUnwindTables;
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    let functions: &'static dyn FunctionTable = &EmptyFunctionTable;
    Sidestep::new(&X64, functions, system, memory)
}

/// Installs context hooks whose callback is a closure.
pub trait ContextHooks {
    /// Adds the install of `hook` on the instruction at `target`, calling `callback` there.
    ///
    /// The closure is kept for the rest of the process's life once the hook is committed,
    /// so a thread still inside it after the hook is removed keeps running valid code.
    /// A panic inside it ends the process, because it cannot unwind into the interrupted code.
    ///
    /// # Safety
    ///
    /// As for [`Transaction::install_context_function`]:
    /// `target` must be the start of an instruction that the patch can overwrite, together with the instructions after it,
    /// and no code outside those instructions may jump into them.
    unsafe fn install_context_hook<C>(
        &mut self,
        hook: &'static ContextHook,
        target: u64,
        callback: C,
    ) -> Result<&mut ContextHookOptions>
    where
        C: Fn(&mut Context) + Send + Sync + 'static;
}

impl ContextHooks for Transaction<'_> {
    unsafe fn install_context_hook<C>(
        &mut self,
        hook: &'static ContextHook,
        target: u64,
        callback: C,
    ) -> Result<&mut ContextHookOptions>
    where
        C: Fn(&mut Context) + Send + Sync + 'static,
    {
        unsafe extern "C" fn call<C: Fn(&mut Context)>(context: *mut c_void, user_data: *mut c_void) {
            // SAFETY: the entry code passes the context it built on the stack,
            // and `user_data` is the closure below, which the hook's record keeps alive.
            unsafe { (*user_data.cast::<C>())(&mut *context.cast::<Context>()) }
        }
        let callback = fallible::boxed(callback)?;
        let user_data = (&raw const *callback).cast_mut().cast::<c_void>();
        // SAFETY: forwarded from the caller; `call::<C>` expects exactly this context and user data.
        let options = unsafe { self.install_context_function(hook, target, call::<C>, user_data)? };
        Ok(options.keep_alive(callback))
    }
}
