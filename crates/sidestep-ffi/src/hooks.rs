//! Hook handles, which the caller owns, and the calls that need nothing but a handle.

use crate::error::{SIDESTEP_OK, report, sidestep_error, sidestep_status};
use core::ffi::c_void;
use sidestep::{ContextHook, Detour, Error, ErrorKind, Result};

/// A detour hook.
///
/// The caller owns its storage, normally a zero-initialised global: zero means "not installed",
/// so it needs no create call.
/// Once it is passed to an install, it must stay at the same address and must not be freed
/// for as long as a transaction or plan refers to it or the hook is installed.
/// Its storage must be writable: do not declare it `const`.
#[repr(C)]
pub struct sidestep_detour {
    /// Private to sidestep: use the `sidestep_detour_` functions instead.
    opaque: [u64; 8],
}

/// A context hook, with the same storage rules as `sidestep_detour`.
#[repr(C)]
pub struct sidestep_context_hook {
    /// Private to sidestep: use the `sidestep_context_hook_` functions instead.
    opaque: [u64; 8],
}

/// The function type the C interface stores in a [`Detour`]; only its address matters.
pub(crate) type RawFunction = unsafe extern "C" fn();

// The handles are zero-initialised storage for the Rust types, which are empty when zeroed.
const _: () = {
    assert!(size_of::<Detour<RawFunction>>() <= size_of::<sidestep_detour>());
    assert!(align_of::<Detour<RawFunction>>() <= align_of::<sidestep_detour>());
    assert!(size_of::<ContextHook>() <= size_of::<sidestep_context_hook>());
    assert!(align_of::<ContextHook>() <= align_of::<sidestep_context_hook>());
};

fn invalid_argument() -> Error {
    Error::new(ErrorKind::InvalidArgument)
}

/// # Safety
///
/// `handle` must be null or point to a `sidestep_detour` that follows the storage rules on its type.
pub(crate) unsafe fn detour(handle: *const sidestep_detour) -> Result<&'static Detour<RawFunction>> {
    // SAFETY: the storage holds a `Detour` (zeroed, or used only through this function), within its size and alignment.
    unsafe { handle.cast::<Detour<RawFunction>>().as_ref() }.ok_or_else(invalid_argument)
}

/// # Safety
///
/// `handle` must be null or point to a `sidestep_context_hook` that follows the storage rules on its type.
pub(crate) unsafe fn context_hook(handle: *const sidestep_context_hook) -> Result<&'static ContextHook> {
    // SAFETY: as in `detour`.
    unsafe { handle.cast::<ContextHook>().as_ref() }.ok_or_else(invalid_argument)
}

/// Turns a result into a status, filling `details` on failure.
///
/// # Safety
///
/// `details` must be null or valid for writing a `sidestep_error`.
pub(crate) unsafe fn finish(result: Result<()>, details: *mut sidestep_error) -> sidestep_status {
    match result {
        Ok(()) => SIDESTEP_OK,
        // SAFETY: forwarded from the caller.
        Err(error) => unsafe { report(details, error) },
    }
}

/// Makes calls to the target run the original code, with one atomic write.
///
/// Fails with `SIDESTEP_STATUS_HOOK_STATE` if the detour is not installed.
///
/// # Safety
///
/// `detour` must be null or a handle that follows the storage rules on `sidestep_detour`,
/// and `error` must be null or valid for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_detour_pause(detour: *mut sidestep_detour, error: *mut sidestep_error) -> sidestep_status {
    // SAFETY: forwarded from the caller.
    unsafe { finish(self::detour(detour).and_then(|detour| detour.pause()), error) }
}

/// Makes calls to the target run the detour function again after `sidestep_detour_pause`.
///
/// # Safety
///
/// As for `sidestep_detour_pause`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_detour_resume(detour: *mut sidestep_detour, error: *mut sidestep_error) -> sidestep_status {
    // SAFETY: forwarded from the caller.
    unsafe { finish(self::detour(detour).and_then(|detour| detour.resume()), error) }
}

/// Returns whether the detour is installed; false for a null handle.
///
/// # Safety
///
/// `detour` must be null or a handle that follows the storage rules on `sidestep_detour`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_detour_is_installed(detour: *const sidestep_detour) -> bool {
    // SAFETY: forwarded from the caller.
    unsafe { self::detour(detour) }.is_ok_and(|detour| detour.is_installed())
}

/// Returns whether the detour is installed and paused; false for a null handle.
///
/// # Safety
///
/// As for `sidestep_detour_is_installed`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_detour_is_paused(detour: *const sidestep_detour) -> bool {
    // SAFETY: forwarded from the caller.
    unsafe { self::detour(detour) }.is_ok_and(|detour| detour.is_paused())
}

/// Returns the original code of the hooked function, to call with the target's signature,
/// or null if the detour has never been installed.
///
/// It stays callable after the hook is removed.
///
/// # Safety
///
/// As for `sidestep_detour_is_installed`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_detour_original(detour: *const sidestep_detour) -> *mut c_void {
    // SAFETY: forwarded from the caller.
    match unsafe { self::detour(detour) }.ok().and_then(|detour| detour.original()) {
        Some(original) => original as *mut c_void,
        None => core::ptr::null_mut(),
    }
}

/// Makes threads that reach the target skip the callback, with one atomic write.
///
/// Fails with `SIDESTEP_STATUS_HOOK_STATE` if the hook is not installed.
///
/// # Safety
///
/// `hook` must be null or a handle that follows the storage rules on `sidestep_context_hook`,
/// and `error` must be null or valid for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_context_hook_pause(
    hook: *mut sidestep_context_hook,
    error: *mut sidestep_error,
) -> sidestep_status {
    // SAFETY: forwarded from the caller.
    unsafe { finish(context_hook(hook).and_then(|hook| hook.pause()), error) }
}

/// Makes threads that reach the target run the callback again after `sidestep_context_hook_pause`.
///
/// # Safety
///
/// As for `sidestep_context_hook_pause`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_context_hook_resume(
    hook: *mut sidestep_context_hook,
    error: *mut sidestep_error,
) -> sidestep_status {
    // SAFETY: forwarded from the caller.
    unsafe { finish(context_hook(hook).and_then(|hook| hook.resume()), error) }
}

/// Returns whether the context hook is installed; false for a null handle.
///
/// # Safety
///
/// `hook` must be null or a handle that follows the storage rules on `sidestep_context_hook`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_context_hook_is_installed(hook: *const sidestep_context_hook) -> bool {
    // SAFETY: forwarded from the caller.
    unsafe { context_hook(hook) }.is_ok_and(|hook| hook.is_installed())
}

/// Returns whether the context hook is installed and paused; false for a null handle.
///
/// # Safety
///
/// As for `sidestep_context_hook_is_installed`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_context_hook_is_paused(hook: *const sidestep_context_hook) -> bool {
    // SAFETY: forwarded from the caller.
    unsafe { context_hook(hook) }.is_ok_and(|hook| hook.is_paused())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SIDESTEP_STATUS_INVALID_ARGUMENT;

    #[test]
    fn zeroed_handles_are_empty_hooks() {
        static DETOUR: sidestep_detour = sidestep_detour { opaque: [0; 8] };
        static HOOK: sidestep_context_hook = sidestep_context_hook { opaque: [0; 8] };
        // SAFETY: zeroed statics that nothing else uses.
        unsafe {
            assert!(!sidestep_detour_is_installed(&DETOUR));
            assert!(sidestep_detour_original(&DETOUR).is_null());
            assert!(!sidestep_context_hook_is_installed(&HOOK));
            assert!(!sidestep_detour_is_installed(core::ptr::null()));
        }
    }

    #[test]
    fn pausing_an_empty_hook_reports_its_state() {
        let mut detour = sidestep_detour { opaque: [0; 8] };
        let mut details = core::mem::MaybeUninit::<sidestep_error>::uninit();
        // SAFETY: a zeroed handle and a writable error structure.
        let status = unsafe { sidestep_detour_pause(&mut detour, details.as_mut_ptr()) };
        assert_eq!(status, crate::error::SIDESTEP_STATUS_HOOK_STATE);
        // SAFETY: the call failed, so it filled the details.
        assert_eq!(unsafe { details.assume_init() }.status, status);
        // SAFETY: a null handle is allowed.
        let status = unsafe { sidestep_detour_pause(core::ptr::null_mut(), core::ptr::null_mut()) };
        assert_eq!(status, SIDESTEP_STATUS_INVALID_ARGUMENT);
    }
}
