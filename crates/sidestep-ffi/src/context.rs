//! The registers a context hook's callback sees.

use crate::error::sidestep_status;
use crate::hooks::finish;
use core::ffi::c_void;
use core::mem::offset_of;
use sidestep::{Context, Error, ErrorKind};

/// The registers of the interrupted code, which a context hook's callback can read and change.
///
/// The callback may change the general registers, `rflags` and the saved vector registers.
/// It must leave `rsp` and `rip` unchanged: if either differs when the callback returns,
/// the process ends with `__fastfail(FAST_FAIL_INVALID_ARG)`.
#[repr(C)]
pub struct sidestep_context {
    /// `rax`.
    pub rax: u64,
    /// `rcx`.
    pub rcx: u64,
    /// `rdx`.
    pub rdx: u64,
    /// `rbx`.
    pub rbx: u64,
    /// The interrupted code's stack pointer. Read-only.
    pub rsp: u64,
    /// `rbp`.
    pub rbp: u64,
    /// `rsi`.
    pub rsi: u64,
    /// `rdi`.
    pub rdi: u64,
    /// `r8`.
    pub r8: u64,
    /// `r9`.
    pub r9: u64,
    /// `r10`.
    pub r10: u64,
    /// `r11`.
    pub r11: u64,
    /// `r12`.
    pub r12: u64,
    /// `r13`.
    pub r13: u64,
    /// `r14`.
    pub r14: u64,
    /// `r15`.
    pub r15: u64,
    /// The flags register.
    pub rflags: u64,
    /// The address of the hooked instruction, which runs next. Read-only.
    pub rip: u64,
    /// The saved vector state, or null if the hook does not save vector registers. Do not change the pointer.
    ///
    /// It is in the standard (uncompacted) `xsave` format, or in the `fxsave` format on processors without `xsave`.
    /// Both start with the same 512-byte legacy area, which holds `xmm0` to `xmm15`;
    /// `sidestep_context_get_xmm` and `sidestep_context_set_xmm` read and write them.
    pub vector_state: *mut c_void,
}

/// A context hook's callback, called on the thread that reached the target.
pub type sidestep_context_function = Option<unsafe extern "C" fn(context: *mut sidestep_context, user_data: *mut c_void)>;

// `sidestep_context` is the C name of `Context`.
const _: () = {
    assert!(size_of::<sidestep_context>() == size_of::<Context>());
    assert!(align_of::<sidestep_context>() == align_of::<Context>());
    assert!(offset_of!(sidestep_context, rax) == offset_of!(Context, rax));
    assert!(offset_of!(sidestep_context, rsp) == offset_of!(Context, rsp));
    assert!(offset_of!(sidestep_context, r15) == offset_of!(Context, r15));
    assert!(offset_of!(sidestep_context, rip) == offset_of!(Context, rip));
};

/// Copies the low 128 bits of vector register `index` to the 16 bytes at `value`.
///
/// Fails with `SIDESTEP_STATUS_INVALID_ARGUMENT` if `index` is 16 or more,
/// or if the hook does not save vector registers.
///
/// # Safety
///
/// `context` must be the context the callback received, during the callback,
/// and `value` must be valid for writing 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_context_get_xmm(
    context: *const sidestep_context,
    index: u32,
    value: *mut c_void,
) -> sidestep_status {
    // SAFETY: the caller passes the callback's context, which is a `Context`.
    let context = unsafe { context.cast::<Context>().as_ref() };
    let register = context.zip(usize::try_from(index).ok()).and_then(|(context, index)| context.xmm(index));
    let result = match (register, value.is_null()) {
        (Some(register), false) => {
            // SAFETY: the caller guarantees 16 writable bytes; they need not be aligned.
            unsafe { value.cast::<u128>().write_unaligned(register) };
            Ok(())
        }
        _ => Err(Error::new(ErrorKind::InvalidArgument)),
    };
    // SAFETY: no error structure is passed.
    unsafe { finish(result, core::ptr::null_mut()) }
}

/// Sets the low 128 bits of vector register `index` from the 16 bytes at `value`.
///
/// Fails as `sidestep_context_get_xmm` does.
///
/// # Safety
///
/// `context` must be the context the callback received, during the callback,
/// and `value` must be valid for reading 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_context_set_xmm(
    context: *mut sidestep_context,
    index: u32,
    value: *const c_void,
) -> sidestep_status {
    // SAFETY: the caller passes the callback's context, which is a `Context`, and holds it exclusively.
    let context = unsafe { context.cast::<Context>().as_mut() };
    let register = context.zip(usize::try_from(index).ok()).and_then(|(context, index)| context.xmm_mut(index));
    let result = match (register, value.is_null()) {
        (Some(register), false) => {
            // SAFETY: the caller guarantees 16 readable bytes; they need not be aligned.
            *register = unsafe { value.cast::<u128>().read_unaligned() };
            Ok(())
        }
        _ => Err(Error::new(ErrorKind::InvalidArgument)),
    };
    // SAFETY: no error structure is passed.
    unsafe { finish(result, core::ptr::null_mut()) }
}
