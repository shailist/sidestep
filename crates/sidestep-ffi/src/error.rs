//! Status codes and the error-details structure.

use core::ffi::{CStr, c_char};
use sidestep::{Error, ErrorKind};

/// The result of a call: `SIDESTEP_OK`, or one of the `SIDESTEP_STATUS_` codes.
pub type sidestep_status = i32;

/// The call succeeded.
pub const SIDESTEP_OK: sidestep_status = 0;
/// The bytes at an address do not decode as a valid instruction.
pub const SIDESTEP_STATUS_INVALID_INSTRUCTION: sidestep_status = 1;
/// An instruction cannot be rewritten to run from another address.
pub const SIDESTEP_STATUS_UNRELOCATABLE: sidestep_status = 2;
/// The code ends (for example with `ret` or `jmp`) before the patch would end.
pub const SIDESTEP_STATUS_TARGET_TOO_SHORT: sidestep_status = 3;
/// An address that must be reached with a relative displacement is too far away.
pub const SIDESTEP_STATUS_OUT_OF_RANGE: sidestep_status = 4;
/// No memory is available where it is needed.
pub const SIDESTEP_STATUS_NO_MEMORY: sidestep_status = 5;
/// The bytes at a target changed between planning and committing.
pub const SIDESTEP_STATUS_TARGET_CHANGED: sidestep_status = 6;
/// Changing the protection of memory failed.
pub const SIDESTEP_STATUS_MEMORY_PROTECTION: sidestep_status = 7;
/// A thread could not be suspended, resumed, read or changed.
pub const SIDESTEP_STATUS_THREAD_OPERATION: sidestep_status = 8;
/// A bounded wait ran out of time.
pub const SIDESTEP_STATUS_TIMEOUT: sidestep_status = 9;
/// The request is valid, but this strategy, architecture or OS does not support it.
pub const SIDESTEP_STATUS_UNSUPPORTED: sidestep_status = 10;
/// An argument is invalid, for example a null pointer or an unknown flag.
pub const SIDESTEP_STATUS_INVALID_ARGUMENT: sidestep_status = 11;
/// The hook is not in the state the operation needs, for example pausing a hook that is not installed.
pub const SIDESTEP_STATUS_HOOK_STATE: sidestep_status = 12;
/// A commit failed after writing some patches, and restoring the bytes it had written also failed.
pub const SIDESTEP_STATUS_PARTIALLY_APPLIED: sidestep_status = 13;
/// A call inside the bytes the patch overwrites, other than the last instruction, would return into the patch.
pub const SIDESTEP_STATUS_INNER_CALL: sidestep_status = 14;
/// A patch shape that jumps through padding found no padding it could use near the target.
pub const SIDESTEP_STATUS_NO_PADDING: sidestep_status = 15;
/// A failure this version of the header has no code for.
/// New codes are added after it, so its value never changes.
pub const SIDESTEP_STATUS_UNKNOWN: sidestep_status = 16;
/// A branch in the target's function lands inside the bytes the patch overwrites.
pub const SIDESTEP_STATUS_BRANCH_INTO_PATCH: sidestep_status = 17;
/// The branches of the target's function could not all be followed, so a branch might land inside the patch.
/// `SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES` accepts such a target.
pub const SIDESTEP_STATUS_UNCHECKED_BRANCHES: sidestep_status = 18;
/// The system runs the target while it dispatches an exception, so an exception gate there would fault again.
pub const SIDESTEP_STATUS_EXCEPTION_DISPATCH: sidestep_status = 19;
/// The commit itself runs the target while the protocol has it gated.
pub const SIDESTEP_STATUS_USED_BY_COMMIT: sidestep_status = 20;

/// The details of a failure.
///
/// A call that takes a `sidestep_error *` fills it when it fails, if the pointer is not null,
/// and leaves it unchanged when it succeeds.
#[repr(C)]
pub struct sidestep_error {
    /// The status the call returned.
    pub status: sidestep_status,
    /// The NT status of the system call that failed, if `has_os_status` is set.
    pub os_status: i32,
    /// The address the failure is about, if `has_address` is set.
    pub address: u64,
    /// Whether `address` holds a value.
    pub has_address: bool,
    /// Whether `os_status` holds a value.
    pub has_os_status: bool,
    /// How many bytes of `instruction` hold the instruction the failure is about; 0 if there is none.
    pub instruction_length: u8,
    /// The bytes of the instruction the failure is about.
    pub instruction: [u8; 15],
    /// The name of the strategy that failed, NUL-terminated; empty if no strategy was involved.
    pub strategy: [c_char; 32],
}

pub(crate) fn status_of(kind: ErrorKind) -> sidestep_status {
    match kind {
        ErrorKind::InvalidInstruction => SIDESTEP_STATUS_INVALID_INSTRUCTION,
        ErrorKind::Unrelocatable => SIDESTEP_STATUS_UNRELOCATABLE,
        ErrorKind::TargetTooShort => SIDESTEP_STATUS_TARGET_TOO_SHORT,
        ErrorKind::OutOfRange => SIDESTEP_STATUS_OUT_OF_RANGE,
        ErrorKind::NoMemory => SIDESTEP_STATUS_NO_MEMORY,
        ErrorKind::TargetChanged => SIDESTEP_STATUS_TARGET_CHANGED,
        ErrorKind::MemoryProtection => SIDESTEP_STATUS_MEMORY_PROTECTION,
        ErrorKind::ThreadOperation => SIDESTEP_STATUS_THREAD_OPERATION,
        ErrorKind::Timeout => SIDESTEP_STATUS_TIMEOUT,
        ErrorKind::Unsupported => SIDESTEP_STATUS_UNSUPPORTED,
        ErrorKind::InvalidArgument => SIDESTEP_STATUS_INVALID_ARGUMENT,
        ErrorKind::HookState => SIDESTEP_STATUS_HOOK_STATE,
        ErrorKind::PartiallyApplied => SIDESTEP_STATUS_PARTIALLY_APPLIED,
        ErrorKind::InnerCall => SIDESTEP_STATUS_INNER_CALL,
        ErrorKind::NoPadding => SIDESTEP_STATUS_NO_PADDING,
        ErrorKind::BranchIntoPatch => SIDESTEP_STATUS_BRANCH_INTO_PATCH,
        ErrorKind::UncheckedBranches => SIDESTEP_STATUS_UNCHECKED_BRANCHES,
        ErrorKind::ExceptionDispatch => SIDESTEP_STATUS_EXCEPTION_DISPATCH,
        ErrorKind::UsedByCommit => SIDESTEP_STATUS_USED_BY_COMMIT,
        _ => SIDESTEP_STATUS_UNKNOWN,
    }
}

/// Fills `details` from `error`, if it is not null, and returns the error's status.
///
/// # Safety
///
/// `details` must be null or valid for writing a `sidestep_error`.
pub(crate) unsafe fn report(details: *mut sidestep_error, error: Error) -> sidestep_status {
    let status = status_of(error.kind());
    if details.is_null() {
        return status;
    }
    let mut filled = sidestep_error {
        status,
        os_status: error.os_status().unwrap_or(0),
        address: error.address().unwrap_or(0),
        has_address: error.address().is_some(),
        has_os_status: error.os_status().is_some(),
        instruction_length: 0,
        instruction: [0; 15],
        strategy: [0; 32],
    };
    if let Some(instruction) = error.instruction() {
        for (slot, &byte) in filled.instruction.iter_mut().zip(instruction.as_slice()) {
            *slot = byte;
            filled.instruction_length = filled.instruction_length.saturating_add(1);
        }
    }
    if let Some(strategy) = error.strategy() {
        // The last element stays 0, so a long name is cut short but still terminated.
        let room = filled.strategy.len().saturating_sub(1);
        for (slot, &byte) in filled.strategy.iter_mut().take(room).zip(strategy.as_bytes()) {
            *slot = byte as c_char;
        }
    }
    // SAFETY: the caller guarantees `details` is valid for writing; it may be uninitialised, so it is not read.
    unsafe { details.write(filled) };
    status
}

/// Returns a short English description of `status`, as a static NUL-terminated string.
#[unsafe(no_mangle)]
pub extern "C" fn sidestep_status_description(status: sidestep_status) -> *const c_char {
    let description: &CStr = match status {
        SIDESTEP_OK => c"success",
        SIDESTEP_STATUS_INVALID_INSTRUCTION => c"invalid instruction",
        SIDESTEP_STATUS_UNRELOCATABLE => c"instruction cannot be relocated",
        SIDESTEP_STATUS_TARGET_TOO_SHORT => c"code ends before the patch would",
        SIDESTEP_STATUS_OUT_OF_RANGE => c"address out of range",
        SIDESTEP_STATUS_NO_MEMORY => c"no memory available where needed",
        SIDESTEP_STATUS_TARGET_CHANGED => c"target bytes changed since planning",
        SIDESTEP_STATUS_MEMORY_PROTECTION => c"changing memory protection failed",
        SIDESTEP_STATUS_THREAD_OPERATION => c"thread operation failed",
        SIDESTEP_STATUS_TIMEOUT => c"timed out",
        SIDESTEP_STATUS_UNSUPPORTED => c"unsupported",
        SIDESTEP_STATUS_INVALID_ARGUMENT => c"invalid argument",
        SIDESTEP_STATUS_HOOK_STATE => c"hook is in the wrong state for this operation",
        SIDESTEP_STATUS_PARTIALLY_APPLIED => c"commit failed and could not restore what it wrote",
        SIDESTEP_STATUS_INNER_CALL => c"a call inside the overwritten bytes would return into the patch",
        SIDESTEP_STATUS_NO_PADDING => c"no usable padding near the target",
        SIDESTEP_STATUS_BRANCH_INTO_PATCH => c"a branch in the function lands inside the overwritten bytes",
        SIDESTEP_STATUS_UNCHECKED_BRANCHES => c"the function's branches could not all be followed",
        SIDESTEP_STATUS_EXCEPTION_DISPATCH => c"the system runs the target while dispatching exceptions",
        SIDESTEP_STATUS_USED_BY_COMMIT => c"the commit runs the target while it is gated",
        _ => c"unknown status",
    };
    description.as_ptr()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every kind, in the order of its status; 16, `SIDESTEP_STATUS_UNKNOWN`, has no kind.
    const KINDS: [(ErrorKind, sidestep_status); 19] = [
        (ErrorKind::InvalidInstruction, 1),
        (ErrorKind::Unrelocatable, 2),
        (ErrorKind::TargetTooShort, 3),
        (ErrorKind::OutOfRange, 4),
        (ErrorKind::NoMemory, 5),
        (ErrorKind::TargetChanged, 6),
        (ErrorKind::MemoryProtection, 7),
        (ErrorKind::ThreadOperation, 8),
        (ErrorKind::Timeout, 9),
        (ErrorKind::Unsupported, 10),
        (ErrorKind::InvalidArgument, 11),
        (ErrorKind::HookState, 12),
        (ErrorKind::PartiallyApplied, 13),
        (ErrorKind::InnerCall, 14),
        (ErrorKind::NoPadding, 15),
        (ErrorKind::BranchIntoPatch, 17),
        (ErrorKind::UncheckedBranches, 18),
        (ErrorKind::ExceptionDispatch, 19),
        (ErrorKind::UsedByCommit, 20),
    ];

    #[test]
    fn each_kind_has_its_own_status_and_the_core_description() {
        for (kind, expected) in KINDS {
            let status = status_of(kind);
            assert_eq!(status, expected);
            // SAFETY: the function returns a static NUL-terminated string.
            let description = unsafe { CStr::from_ptr(sidestep_status_description(status)) };
            assert_eq!(description.to_str().unwrap(), kind.description());
        }
    }

    #[test]
    fn report_fills_every_detail_and_terminates_the_strategy_name() {
        let error = Error::new(ErrorKind::Unrelocatable)
            .at(0x1234)
            .with_instruction(&[0x48, 0x8B, 0x05])
            .in_strategy("AStrategyNameLongerThanThirtyOneBytes")
            .with_os_status(-5);
        let mut details = core::mem::MaybeUninit::<sidestep_error>::uninit();
        // SAFETY: `details` is valid for writing.
        let status = unsafe { report(details.as_mut_ptr(), error) };
        // SAFETY: `report` filled it.
        let details = unsafe { details.assume_init() };
        assert_eq!(status, SIDESTEP_STATUS_UNRELOCATABLE);
        assert_eq!(details.status, status);
        assert!(details.has_address && details.has_os_status);
        assert_eq!((details.address, details.os_status), (0x1234, -5));
        assert_eq!(&details.instruction[..usize::from(details.instruction_length)], &[0x48, 0x8B, 0x05]);
        // SAFETY: `report` always terminates the name.
        let strategy = unsafe { CStr::from_ptr(details.strategy.as_ptr()) };
        assert_eq!(strategy.to_bytes(), b"AStrategyNameLongerThanThirtyOn");
    }
}
