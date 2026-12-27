//! Option structures.
//!
//! Each starts with its own size, which the caller sets to `sizeof` the structure, so later versions can add fields.
//! A null pointer, or a structure whose other fields are zero, means the defaults.
//! A field whose zero is also a meaningful value counts only when its bit is set in `flags`.

use core::ffi::c_void;
use sidestep::{Error, ErrorKind, Result};

/// Options for `sidestep_instance_create`. There are none yet.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct sidestep_instance_options {
    /// `sizeof(sidestep_instance_options)`.
    pub size: u32,
}

/// A built-in patch shape: one of the `SIDESTEP_PATCH_SHAPE_` values.
pub type sidestep_patch_shape = u32;
/// The architecture's default shape.
pub const SIDESTEP_PATCH_SHAPE_DEFAULT: sidestep_patch_shape = 0;
/// A 5-byte `jmp rel32` to a stub within 2 GB of the target.
pub const SIDESTEP_PATCH_SHAPE_REL32: sidestep_patch_shape = 1;
/// A 2-byte `jmp rel8` to a 5-byte `jmp rel32` in padding near the target,
/// for targets whose first instruction is short.
/// The padding is at `patch_shape_address` if it is set.
/// Otherwise it is the last 5 bytes of the gap between the target and the end of the nearest function before it,
/// found in the image's unwind table; the gap must hold only `int3` and `nop` instructions.
/// Removal restores the padding.
pub const SIDESTEP_PATCH_SHAPE_SHORT_JUMP_TO_PADDING: sidestep_patch_shape = 2;
/// A 14-byte `jmp [rip+0]` followed by the stub's address: the stub may be anywhere, but the patch is the longest.
pub const SIDESTEP_PATCH_SHAPE_ABSOLUTE14: sidestep_patch_shape = 3;
/// A 6-byte `jmp [rip+rel32]` through an 8-byte pointer slot within 2 GB of the target.
/// The slot is at `patch_shape_address` if it is set; the commit stores the stub's address there,
/// and removal restores it. Otherwise the slot is the hook's own switch.
pub const SIDESTEP_PATCH_SHAPE_INDIRECT_SLOT: sidestep_patch_shape = 4;

/// Accept a target whose overwritten bytes contain a call that is not their last instruction.
/// Use it only when no thread can be inside the callee during the commit.
pub const SIDESTEP_INSTALL_ALLOW_INNER_CALLS: u32 = 1;
/// Use `max_jumps_followed` instead of the default.
pub const SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED: u32 = 2;
/// Context hooks only: leave the vector registers out of the saved state.
/// Use it only if the callback, and everything it calls, leaves every vector register unchanged.
pub const SIDESTEP_INSTALL_WITHOUT_VECTOR_REGISTERS: u32 = 4;
/// Accept a target whose function's branches could not all be followed, such as JIT code.
/// Use it only when you know that no code jumps into the overwritten bytes.
pub const SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES: u32 = 8;

/// Options for `sidestep_install_detour`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct sidestep_install_options {
    /// `sizeof(sidestep_install_options)`.
    pub size: u32,
    /// `SIDESTEP_INSTALL_ALLOW_INNER_CALLS`, `SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED`
    /// and `SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES`.
    pub flags: u32,
    /// The shape of the patch.
    pub patch_shape: sidestep_patch_shape,
    /// How many jumps to follow from the given target before hooking; 0 hooks the given address itself.
    /// Counts only with `SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED`; the default is 16.
    pub max_jumps_followed: u32,
    /// An address for the patch shape: where `SIDESTEP_PATCH_SHAPE_SHORT_JUMP_TO_PADDING` puts its padding jump,
    /// or where `SIDESTEP_PATCH_SHAPE_INDIRECT_SLOT` puts its pointer slot. Null for none.
    /// Other shapes refuse an address.
    /// The memory must stay mapped while the hook is installed, and only the patch may use it meanwhile.
    pub patch_shape_address: *mut c_void,
}

/// Options for `sidestep_install_context_hook`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct sidestep_context_hook_options {
    /// `sizeof(sidestep_context_hook_options)`.
    pub size: u32,
    /// `SIDESTEP_INSTALL_ALLOW_INNER_CALLS`, `SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED`,
    /// `SIDESTEP_INSTALL_WITHOUT_VECTOR_REGISTERS` and `SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES`.
    pub flags: u32,
    /// The shape of the patch.
    pub patch_shape: sidestep_patch_shape,
    /// How many jumps to follow from the given target before hooking.
    /// Counts only with `SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED`; the default is 0,
    /// because a context hook's target is an instruction, not a function.
    pub max_jumps_followed: u32,
    /// Called with the user data exactly once if the hook is never committed,
    /// including when the install call itself fails; never called once the hook is committed.
    /// May be null.
    pub destroy_user_data: Option<unsafe extern "C" fn(user_data: *mut c_void)>,
    /// An address for the patch shape, as in `sidestep_install_options`.
    pub patch_shape_address: *mut c_void,
}

/// A thread-safety protocol: one of the `SIDESTEP_PROTOCOL_` values.
pub type sidestep_protocol = u32;
/// Suspend other threads, move any thread inside the overwritten bytes to its copy in the trampoline,
/// write, and resume. Works on every target; the default.
pub const SIDESTEP_PROTOCOL_SUSPEND_AND_RELOCATE: sidestep_protocol = 0;
/// Make threads that reach a target spin on a 2-byte gate while the patch is written.
/// Suspends nothing; each target's first instruction must be at least 2 bytes long.
pub const SIDESTEP_PROTOCOL_SPIN_GATE: sidestep_protocol = 1;
/// Make threads that reach a target fault on `hlt` and redirect them in a vectored exception handler.
/// Suspends nothing; the handler is registered on first use and never removed.
pub const SIDESTEP_PROTOCOL_EXCEPTION_GATE: sidestep_protocol = 2;
/// Write the patches with no coordination. Safe only when no other thread can run the targets.
pub const SIDESTEP_PROTOCOL_PLAIN_WRITE: sidestep_protocol = 3;
/// Write each patch in one store, with no gate and no suspended thread.
/// The patch may replace only the target's first instruction, and must be at most 8 bytes within one cache line.
pub const SIDESTEP_PROTOCOL_ATOMIC_WRITE: sidestep_protocol = 4;

/// Which threads `SIDESTEP_PROTOCOL_SUSPEND_AND_RELOCATE` suspends: one of the `SIDESTEP_THREADS_` values.
pub type sidestep_thread_selection = u32;
/// Every thread except the calling one; the default.
pub const SIDESTEP_THREADS_ALL: sidestep_thread_selection = 0;
/// Only the threads in `thread_ids`. The caller guarantees no other thread runs the targets during the commit.
pub const SIDESTEP_THREADS_ONLY: sidestep_thread_selection = 1;
/// Every thread except the calling one and those in `thread_ids`.
/// The caller guarantees the ignored threads do not run the targets during the commit.
pub const SIDESTEP_THREADS_IGNORING: sidestep_thread_selection = 2;

/// Options for `sidestep_commit`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sidestep_commit_options {
    /// `sizeof(sidestep_commit_options)`.
    pub size: u32,
    /// The thread-safety protocol.
    pub protocol: sidestep_protocol,
    /// The gate protocols only: how long to wait for threads to leave the overwritten bytes,
    /// in milliseconds; 0 means the default, 1 second.
    /// `SIDESTEP_PROTOCOL_ATOMIC_WRITE` uses it for a padding jump or slot that a removal restores.
    pub timeout_milliseconds: u32,
    /// `SIDESTEP_PROTOCOL_SUSPEND_AND_RELOCATE` only: which threads to suspend.
    pub thread_selection: sidestep_thread_selection,
    /// The thread IDs for `SIDESTEP_THREADS_ONLY` and `SIDESTEP_THREADS_IGNORING`; may be null if the count is 0.
    pub thread_ids: *const u32,
    /// How many IDs `thread_ids` holds.
    pub thread_id_count: usize,
}

impl Default for sidestep_commit_options {
    fn default() -> Self {
        sidestep_commit_options {
            size: 0,
            protocol: SIDESTEP_PROTOCOL_SUSPEND_AND_RELOCATE,
            timeout_milliseconds: 0,
            thread_selection: SIDESTEP_THREADS_ALL,
            thread_ids: core::ptr::null(),
            thread_id_count: 0,
        }
    }
}

/// Option structures that may be read from C: every field is an integer, a raw pointer or a nullable function pointer,
/// so any bit pattern C leaves in them is a valid value.
///
/// # Safety
///
/// Implementors must be `#[repr(C)]`, start with a `u32` size, and accept any bit pattern in every field.
pub(crate) unsafe trait Options: Copy + Default {}

// SAFETY: each is `#[repr(C)]`, starts with `size: u32`, and holds only integers, raw pointers
// and nullable function pointers.
unsafe impl Options for sidestep_instance_options {}
// SAFETY: as above.
unsafe impl Options for sidestep_install_options {}
// SAFETY: as above.
unsafe impl Options for sidestep_context_hook_options {}
// SAFETY: as above.
unsafe impl Options for sidestep_commit_options {}

/// Reads an option structure: the defaults for null, otherwise the fields that fit in its `size`, on top of the defaults.
///
/// Fails with `InvalidArgument` if `size` is larger than this version's structure, whose extra fields it would ignore.
///
/// # Safety
///
/// `options` must be null or point to at least `size` readable bytes, where `size` is its first field.
pub(crate) unsafe fn read<T: Options>(options: *const T) -> Result<T> {
    let mut value = T::default();
    if options.is_null() {
        return Ok(value);
    }
    // SAFETY: the caller guarantees the structure, which starts with its `u32` size, is readable.
    let size = unsafe { options.cast::<u32>().read_unaligned() } as usize;
    if size > size_of::<T>() {
        return Err(Error::new(ErrorKind::InvalidArgument));
    }
    // SAFETY: the caller guarantees `size` readable bytes, and `size` fits in `value`.
    // `Options` guarantees that any bytes in any field form a valid value.
    unsafe { core::ptr::copy_nonoverlapping(options.cast::<u8>(), (&raw mut value).cast::<u8>(), size) };
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_and_short_structures_read_as_the_defaults() {
        // SAFETY: null is allowed.
        let options = unsafe { read::<sidestep_install_options>(core::ptr::null()) }.unwrap();
        assert_eq!((options.flags, options.max_jumps_followed), (0, 0));

        // A caller built against an older, shorter structure: only `size` and `flags` count.
        let given = sidestep_install_options {
            size: 8,
            flags: SIDESTEP_INSTALL_ALLOW_INNER_CALLS,
            patch_shape: 99,
            max_jumps_followed: 99,
            patch_shape_address: core::ptr::dangling_mut(),
        };
        // SAFETY: the structure is readable for its full size.
        let options = unsafe { read(&given) }.unwrap();
        assert_eq!(options.flags, SIDESTEP_INSTALL_ALLOW_INNER_CALLS);
        assert_eq!((options.patch_shape, options.max_jumps_followed), (0, 0));
        assert!(options.patch_shape_address.is_null());
    }

    #[test]
    fn a_larger_structure_is_rejected() {
        let given = sidestep_instance_options { size: 8 };
        // SAFETY: `read` checks the size before reading past the first field.
        let result = unsafe { read(&given) };
        assert_eq!(result.err().map(|error| error.kind()), Some(ErrorKind::InvalidArgument));
    }
}
