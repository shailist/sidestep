//! The handle of a context hook, and the form of its callback.

use crate::Result;
use crate::detour::HookSlot;
use core::ffi::c_void;

/// The callback of a context hook.
///
/// `context` points at the architecture's context structure, such as `sidestep_x64::Context`,
/// holding the registers of the interrupted code.
/// `user_data` is the pointer given when the hook was installed.
pub type ContextFunction = unsafe extern "C" fn(context: *mut c_void, user_data: *mut c_void);

/// A context hook, usually kept in a `static`.
///
/// Install it through a [`crate::Transaction`].
/// While it is installed, each thread that reaches the target first runs the hook's callback,
/// which can read and change the registers of the interrupted code,
/// then runs the instructions the patch overwrote and continues after them.
/// [`ContextHook::pause`] and [`ContextHook::resume`] switch the callback off and on without patching anything.
pub struct ContextHook {
    slot: HookSlot,
}

impl ContextHook {
    /// A context hook that is not installed.
    pub const fn new() -> Self {
        ContextHook { slot: HookSlot::new() }
    }

    /// Makes threads that reach the target skip the callback, with one atomic write to the stub's switch.
    ///
    /// Fails with [`crate::ErrorKind::HookState`] if the hook is not installed.
    pub fn pause(&self) -> Result<()> {
        self.slot.pause()
    }

    /// Makes threads that reach the target run the callback again after [`ContextHook::pause`].
    ///
    /// Fails with [`crate::ErrorKind::HookState`] if the hook is not installed.
    pub fn resume(&self) -> Result<()> {
        self.slot.resume()
    }

    /// Returns whether the hook is installed.
    pub fn is_installed(&self) -> bool {
        self.slot.is_installed()
    }

    /// Returns whether the hook is installed and paused.
    pub fn is_paused(&self) -> bool {
        self.slot.is_paused()
    }
}

impl Default for ContextHook {
    fn default() -> Self {
        ContextHook::new()
    }
}

impl crate::transaction::sealed::Hook for ContextHook {
    fn slot(&'static self) -> &'static HookSlot {
        &self.slot
    }
}

impl crate::transaction::Hook for ContextHook {}
