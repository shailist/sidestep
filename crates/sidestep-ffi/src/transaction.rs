//! Instances, transactions and plans, which the library allocates.

use crate::context::sidestep_context_function;
use crate::error::{SIDESTEP_OK, report, sidestep_error, sidestep_status};
use crate::hooks::{RawFunction, context_hook, detour, finish, sidestep_context_hook, sidestep_detour};
use crate::options::{self, *};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::time::Duration;
use sidestep::{
    Absolute14, AtomicWrite, ContextFunction, Error, ErrorKind, ExceptionGate, IndirectSlot, NearPool, NtdllExports, PatchShape,
    Plan, PlainWrite, Rel32, ShortJumpToPadding,
    Result, Sidestep, SpinGate, SuspendAndRelocate, ThreadSafety, Transaction, fallible,
};

/// The shared state of every transaction: the strategies, and the memory pool for stubs and trampolines.
///
/// Create one with `sidestep_instance_create` and keep it for as long as hooks are installed.
pub struct sidestep_instance {
    sidestep: Sidestep,
}

/// A set of operations that are planned together and committed together.
pub struct sidestep_transaction {
    transaction: Option<Transaction<'static>>,
}

/// A prepared transaction: every decision made and every resource allocated, with nothing yet written.
pub struct sidestep_plan {
    plan: Option<Plan<'static>>,
}

fn invalid_argument() -> Error {
    Error::new(ErrorKind::InvalidArgument)
}

/// Stores a new object at `out` and returns `SIDESTEP_OK`, or reports the error.
///
/// # Safety
///
/// `out` must be valid for writing a pointer, and `details` null or valid for writing.
unsafe fn give<T>(object: Result<T>, out: *mut *mut T, details: *mut sidestep_error) -> sidestep_status {
    match object.and_then(fallible::boxed) {
        Ok(object) => {
            // SAFETY: forwarded from the caller.
            unsafe { out.write(Box::into_raw(object)) };
            SIDESTEP_OK
        }
        // SAFETY: forwarded from the caller.
        Err(error) => unsafe { report(details, error) },
    }
}

/// Creates an instance with the built-in strategies: ntdll's exported functions for system calls,
/// and a pool of memory blocks near each target.
///
/// Call it while no other thread is loading or unloading modules, for example during initialisation:
/// it finds ntdll through the loader's module list.
///
/// # Safety
///
/// `options` must be null or a valid `sidestep_instance_options`, `instance` must be valid for writing,
/// and `error` must be null or valid for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_instance_create(
    options: *const sidestep_instance_options,
    instance: *mut *mut sidestep_instance,
    error: *mut sidestep_error,
) -> sidestep_status {
    if instance.is_null() {
        // SAFETY: forwarded from the caller.
        return unsafe { report(error, invalid_argument()) };
    }
    // SAFETY: forwarded from the caller.
    let created = unsafe { options::read(options) }
        .and_then(|_| NtdllExports::resolve())
        .and_then(|system| sidestep::new(system, NearPool::new()))
        .map(|sidestep| sidestep_instance { sidestep });
    // SAFETY: forwarded from the caller.
    unsafe { give(created, instance, error) }
}

/// Frees an instance. Null is allowed.
///
/// No transaction or plan of the instance may still exist.
/// Installed hooks keep working, and their memory stays allocated, but they can no longer be removed.
///
/// # Safety
///
/// `instance` must be null or an instance from `sidestep_instance_create` that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_instance_destroy(instance: *mut sidestep_instance) {
    if !instance.is_null() {
        // SAFETY: the caller passes an instance this library allocated, once.
        drop(unsafe { Box::from_raw(instance) });
    }
}

/// Starts an empty transaction on `instance`, which must outlive it.
///
/// # Safety
///
/// `instance` must be null or a live instance, `transaction` valid for writing, and `error` null or valid for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_transaction_create(
    instance: *mut sidestep_instance,
    transaction: *mut *mut sidestep_transaction,
    error: *mut sidestep_error,
) -> sidestep_status {
    // SAFETY: the caller passes a live instance and keeps it alive while the transaction or its plan exists.
    let Some(instance) = (unsafe { instance.cast_const().as_ref::<'static>() }) else {
        // SAFETY: forwarded from the caller.
        return unsafe { report(error, invalid_argument()) };
    };
    if transaction.is_null() {
        // SAFETY: forwarded from the caller.
        return unsafe { report(error, invalid_argument()) };
    }
    let created = sidestep_transaction {
        transaction: Some(instance.sidestep.transaction()),
    };
    // SAFETY: forwarded from the caller.
    unsafe { give(Ok(created), transaction, error) }
}

/// Frees a transaction without preparing it. Null is allowed.
///
/// # Safety
///
/// `transaction` must be null or a transaction this library allocated that has not been freed or prepared.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_transaction_destroy(transaction: *mut sidestep_transaction) {
    if !transaction.is_null() {
        // SAFETY: the caller passes a transaction this library allocated, once.
        drop(unsafe { Box::from_raw(transaction) });
    }
}

/// # Safety
///
/// `transaction` must be null or a live transaction.
unsafe fn open<'t>(transaction: *mut sidestep_transaction) -> Result<&'t mut Transaction<'static>> {
    // SAFETY: forwarded from the caller.
    let transaction = unsafe { transaction.as_mut() }.ok_or_else(invalid_argument)?;
    transaction.transaction.as_mut().ok_or_else(invalid_argument)
}

fn patch_shape(shape: sidestep_patch_shape) -> Result<Option<&'static dyn PatchShape>> {
    static REL32: Rel32 = Rel32;
    static ABSOLUTE14: Absolute14 = Absolute14;
    static INDIRECT_SLOT: IndirectSlot = IndirectSlot;
    match shape {
        SIDESTEP_PATCH_SHAPE_DEFAULT => Ok(None),
        SIDESTEP_PATCH_SHAPE_REL32 => Ok(Some(&REL32)),
        SIDESTEP_PATCH_SHAPE_SHORT_JUMP_TO_PADDING => Ok(Some(&ShortJumpToPadding)),
        SIDESTEP_PATCH_SHAPE_ABSOLUTE14 => Ok(Some(&ABSOLUTE14)),
        SIDESTEP_PATCH_SHAPE_INDIRECT_SLOT => Ok(Some(&INDIRECT_SLOT)),
        _ => Err(invalid_argument()),
    }
}

/// Adds the install of `detour` on the function at `target`, calling `function` in its place.
///
/// When the commit claims the hook, before it writes any patch, it stores the address of the original code
/// in `*original` (if `original` is not null), so `function` can call it as soon as the target is patched.
/// `sidestep_detour_original` returns the same address.
///
/// # Safety
///
/// `transaction` must be null or a live transaction,
/// and `detour` null or a handle that follows the storage rules on `sidestep_detour`.
/// `target` must be the entry of a function that the patch can overwrite while the hook is installed,
/// and `function` must have the target's signature and calling convention.
/// `original` must be null or a pointer variable, aligned as pointers are,
/// that stays valid until the plan is committed or freed, and that no other code writes to meanwhile.
/// `options` must be null or a valid `sidestep_install_options`, and `error` null or valid for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_install_detour(
    transaction: *mut sidestep_transaction,
    detour: *mut sidestep_detour,
    target: *mut c_void,
    function: *mut c_void,
    original: *mut *mut c_void,
    options: *const sidestep_install_options,
    error: *mut sidestep_error,
) -> sidestep_status {
    // SAFETY: forwarded from the caller.
    let result = unsafe { install_detour(transaction, detour, target, function, original, options) };
    // SAFETY: forwarded from the caller.
    unsafe { finish(result, error) }
}

/// # Safety
///
/// As for `sidestep_install_detour`.
unsafe fn install_detour(
    transaction: *mut sidestep_transaction,
    detour: *mut sidestep_detour,
    target: *mut c_void,
    function: *mut c_void,
    original: *mut *mut c_void,
    options: *const sidestep_install_options,
) -> Result<()> {
    // Everything is checked before the install is added, so a rejected call leaves the transaction unchanged.
    // SAFETY: forwarded from the caller.
    let options = unsafe { options::read(options) }?;
    let known = SIDESTEP_INSTALL_ALLOW_INNER_CALLS
        | SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED
        | SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES;
    if options.flags & !known != 0 || !original.is_aligned() || function.is_null() {
        return Err(invalid_argument());
    }
    let shape = patch_shape(options.patch_shape)?;
    // SAFETY: forwarded from the caller.
    let (transaction, detour) = unsafe { (open(transaction)?, self::detour(detour)?) };
    // SAFETY: `function` is not null, and only its address is ever used.
    let function = unsafe { core::mem::transmute::<*mut c_void, RawFunction>(function) };
    // SAFETY: forwarded from the caller; the target's signature does not matter to sidestep.
    let installed = unsafe { transaction.install_at(detour, target as u64, function)? };
    if let Some(shape) = shape {
        installed.patch_shape(shape);
    }
    if !options.patch_shape_address.is_null() {
        // SAFETY: the caller guarantees the memory stays mapped and is used only by the patch,
        // as the field's documentation requires.
        unsafe { installed.patch_shape_address(options.patch_shape_address as u64) };
    }
    if options.flags & SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED != 0 {
        installed.max_jumps_followed(options.max_jumps_followed as usize);
    }
    if options.flags & SIDESTEP_INSTALL_ALLOW_INNER_CALLS != 0 {
        installed.allow_inner_calls();
    }
    if options.flags & SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES != 0 {
        installed.allow_unchecked_branches();
    }
    // SAFETY: the caller guarantees `original` is null or valid, aligned and unshared until the plan is done.
    unsafe { installed.also_store_original_at(original) };
    Ok(())
}

/// Calls the caller's destroy function when dropped, which happens only if the hook is never committed.
struct UserData {
    destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    user_data: *mut c_void,
}

impl Drop for UserData {
    fn drop(&mut self) {
        if let Some(destroy) = self.destroy {
            // SAFETY: `sidestep_install_context_hook` documents that the destroy function is called with the user data.
            unsafe { destroy(self.user_data) };
        }
    }
}

// SAFETY: `sidestep_install_context_hook` requires the user data and its destroy function to work from any thread.
unsafe impl Send for UserData {}
// SAFETY: as above; sidestep itself never reads through the pointer.
unsafe impl Sync for UserData {}

/// Adds the install of `hook` on the instruction at `target`, calling `function` with `user_data` there.
///
/// The callback runs on every thread that reaches `target` while the hook is installed and not paused.
/// Then the instructions the patch overwrote run, and the code continues after them.
/// If the options name a destroy function, it is called with `user_data` exactly once if the hook is never committed,
/// including when this call fails.
///
/// # Safety
///
/// `transaction` must be null or a live transaction,
/// and `hook` null or a handle that follows the storage rules on `sidestep_context_hook`.
/// `target` must be the start of an instruction that the patch can overwrite while the hook is installed,
/// together with the instructions after it, and no code outside those instructions may jump into them.
/// `function` must be safe to call with the context and `user_data` from any thread that reaches `target`,
/// for the rest of the process's life once the hook is committed.
/// `options` must be null or a valid `sidestep_context_hook_options`, and `error` null or valid for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_install_context_hook(
    transaction: *mut sidestep_transaction,
    hook: *mut sidestep_context_hook,
    target: *mut c_void,
    function: sidestep_context_function,
    user_data: *mut c_void,
    options: *const sidestep_context_hook_options,
    error: *mut sidestep_error,
) -> sidestep_status {
    // SAFETY: forwarded from the caller.
    let result = unsafe { install_context_hook(transaction, hook, target, function, user_data, options) };
    // SAFETY: forwarded from the caller.
    unsafe { finish(result, error) }
}

/// # Safety
///
/// As for `sidestep_install_context_hook`.
unsafe fn install_context_hook(
    transaction: *mut sidestep_transaction,
    hook: *mut sidestep_context_hook,
    target: *mut c_void,
    function: sidestep_context_function,
    user_data: *mut c_void,
    options: *const sidestep_context_hook_options,
) -> Result<()> {
    // SAFETY: forwarded from the caller. A failed read leaves no destroy function to call.
    let options = unsafe { options::read(options) }?;
    // From here on, every early return drops `guard`, which calls the destroy function.
    let guard = UserData {
        destroy: options.destroy_user_data,
        user_data,
    };
    let known = SIDESTEP_INSTALL_ALLOW_INNER_CALLS
        | SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED
        | SIDESTEP_INSTALL_WITHOUT_VECTOR_REGISTERS
        | SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES;
    if options.flags & !known != 0 {
        return Err(invalid_argument());
    }
    let function = function.ok_or_else(invalid_argument)?;
    let shape = patch_shape(options.patch_shape)?;
    // SAFETY: forwarded from the caller.
    let (transaction, hook) = unsafe { (open(transaction)?, context_hook(hook)?) };
    let guard = match guard.destroy {
        Some(_) => Some(fallible::boxed(guard)?),
        None => None,
    };
    // SAFETY: `sidestep_context` is the C name of the context structure, so the two function types share an ABI.
    let function = unsafe {
        core::mem::transmute::<unsafe extern "C" fn(*mut crate::context::sidestep_context, *mut c_void), ContextFunction>(
            function,
        )
    };
    // SAFETY: forwarded from the caller.
    let installed = unsafe { transaction.install_context_function(hook, target as u64, function, user_data)? };
    if let Some(shape) = shape {
        installed.patch_shape(shape);
    }
    if !options.patch_shape_address.is_null() {
        // SAFETY: as in `install_detour`.
        unsafe { installed.patch_shape_address(options.patch_shape_address as u64) };
    }
    if options.flags & SIDESTEP_INSTALL_MAX_JUMPS_FOLLOWED != 0 {
        installed.max_jumps_followed(options.max_jumps_followed as usize);
    }
    if options.flags & SIDESTEP_INSTALL_ALLOW_INNER_CALLS != 0 {
        installed.allow_inner_calls();
    }
    if options.flags & SIDESTEP_INSTALL_ALLOW_UNCHECKED_BRANCHES != 0 {
        installed.allow_unchecked_branches();
    }
    if options.flags & SIDESTEP_INSTALL_WITHOUT_VECTOR_REGISTERS != 0 {
        installed.without_vector_registers();
    }
    if let Some(guard) = guard {
        installed.keep_alive(guard);
    }
    Ok(())
}

/// Adds the removal of an installed detour.
///
/// Removal restores the target's bytes; the stub and the trampoline stay allocated,
/// so a thread still inside them keeps running valid code, and `sidestep_detour_original` stays callable.
///
/// # Safety
///
/// `transaction` must be null or a live transaction,
/// `detour` null or a handle that follows the storage rules on `sidestep_detour`,
/// and `error` null or valid for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_remove_detour(
    transaction: *mut sidestep_transaction,
    detour: *mut sidestep_detour,
    error: *mut sidestep_error,
) -> sidestep_status {
    // SAFETY: forwarded from the caller.
    let result = unsafe { open(transaction).and_then(|transaction| Ok((transaction, self::detour(detour)?))) }
        .and_then(|(transaction, detour)| transaction.remove(detour));
    // SAFETY: forwarded from the caller.
    unsafe { finish(result, error) }
}

/// Adds the removal of an installed context hook. Its callback and user data stay alive, like a detour's stub.
///
/// # Safety
///
/// `transaction` must be null or a live transaction,
/// `hook` null or a handle that follows the storage rules on `sidestep_context_hook`,
/// and `error` null or valid for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_remove_context_hook(
    transaction: *mut sidestep_transaction,
    hook: *mut sidestep_context_hook,
    error: *mut sidestep_error,
) -> sidestep_status {
    // SAFETY: forwarded from the caller.
    let result = unsafe { open(transaction).and_then(|transaction| Ok((transaction, context_hook(hook)?))) }
        .and_then(|(transaction, hook)| transaction.remove(hook));
    // SAFETY: forwarded from the caller.
    unsafe { finish(result, error) }
}

/// Plans every operation in `*transaction` and allocates everything the commit needs.
///
/// Nothing that other threads can observe changes until the plan is committed.
/// With valid arguments the call always frees the transaction and sets `*transaction` to null,
/// whether it succeeds or not.
/// On success `*plan` receives the plan; on failure it is set to null.
///
/// # Safety
///
/// `transaction` and `plan` must be valid for reading and writing a pointer,
/// `*transaction` must be null or a live transaction, and `error` null or valid for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_prepare(
    transaction: *mut *mut sidestep_transaction,
    plan: *mut *mut sidestep_plan,
    error: *mut sidestep_error,
) -> sidestep_status {
    // SAFETY: the caller guarantees `transaction` is readable if it is not null.
    if plan.is_null() || transaction.is_null() || unsafe { transaction.read() }.is_null() {
        // SAFETY: forwarded from the caller.
        return unsafe { report(error, invalid_argument()) };
    }
    // SAFETY: the caller passes a live transaction this library allocated; the caller's pointer is cleared at once.
    let taken = unsafe { Box::from_raw(transaction.read()) }.transaction;
    // SAFETY: the caller guarantees both pointers are writable.
    unsafe {
        transaction.write(core::ptr::null_mut());
        plan.write(core::ptr::null_mut());
    }
    let Some(taken) = taken else {
        // SAFETY: forwarded from the caller.
        return unsafe { report(error, invalid_argument()) };
    };
    // The plan's box is allocated first, so a prepared plan is never dropped for want of memory.
    let prepared = fallible::boxed(sidestep_plan { plan: None }).and_then(|mut boxed| {
        boxed.plan = Some(taken.prepare()?);
        Ok(boxed)
    });
    match prepared {
        Ok(prepared) => {
            // SAFETY: the caller guarantees `plan` is writable.
            unsafe { plan.write(Box::into_raw(prepared)) };
            SIDESTEP_OK
        }
        // SAFETY: forwarded from the caller.
        Err(failure) => unsafe { report(error, failure) },
    }
}

/// The protocol a commit runs, built from its options.
enum Protocol {
    SuspendAndRelocate(SuspendAndRelocate),
    SpinGate(SpinGate),
    ExceptionGate(ExceptionGate),
    PlainWrite(PlainWrite),
    AtomicWrite(AtomicWrite),
}

impl Protocol {
    fn as_dyn(&self) -> &dyn ThreadSafety {
        match self {
            Protocol::SuspendAndRelocate(protocol) => protocol,
            Protocol::SpinGate(protocol) => protocol,
            Protocol::ExceptionGate(protocol) => protocol,
            Protocol::PlainWrite(protocol) => protocol,
            Protocol::AtomicWrite(protocol) => protocol,
        }
    }

    /// # Safety
    ///
    /// `options.thread_ids` must be null or valid for reading `options.thread_id_count` IDs.
    unsafe fn from_options(options: &sidestep_commit_options) -> Result<Self> {
        let ids: &[u32] = match (options.thread_ids.is_null(), options.thread_id_count) {
            (_, 0) => &[],
            (true, _) => return Err(invalid_argument()),
            // SAFETY: the caller guarantees the IDs are readable, and they are not null.
            (false, count) => unsafe { core::slice::from_raw_parts(options.thread_ids, count) },
        };
        let selection_given = options.thread_selection != SIDESTEP_THREADS_ALL || !ids.is_empty();
        let timeout_given = options.timeout_milliseconds != 0;
        let timeout = Duration::from_millis(u64::from(options.timeout_milliseconds));
        match options.protocol {
            SIDESTEP_PROTOCOL_SUSPEND_AND_RELOCATE if !timeout_given => {
                let mut owned = Vec::new();
                fallible::extend_from_slice(&mut owned, ids)?;
                Ok(Protocol::SuspendAndRelocate(match options.thread_selection {
                    SIDESTEP_THREADS_ALL if ids.is_empty() => SuspendAndRelocate::all_threads(),
                    SIDESTEP_THREADS_ONLY => SuspendAndRelocate::only(owned),
                    SIDESTEP_THREADS_IGNORING => SuspendAndRelocate::ignoring(owned),
                    _ => return Err(invalid_argument()),
                }))
            }
            SIDESTEP_PROTOCOL_SPIN_GATE if !selection_given => Ok(Protocol::SpinGate(match timeout_given {
                true => SpinGate::new().timeout(timeout),
                false => SpinGate::new(),
            })),
            SIDESTEP_PROTOCOL_EXCEPTION_GATE if !selection_given => Ok(Protocol::ExceptionGate(match timeout_given {
                true => ExceptionGate::new().timeout(timeout),
                false => ExceptionGate::new(),
            })),
            SIDESTEP_PROTOCOL_PLAIN_WRITE if !selection_given && !timeout_given => Ok(Protocol::PlainWrite(PlainWrite)),
            SIDESTEP_PROTOCOL_ATOMIC_WRITE if !selection_given => Ok(Protocol::AtomicWrite(match timeout_given {
                true => AtomicWrite::new().timeout(timeout),
                false => AtomicWrite::new(),
            })),
            _ => Err(invalid_argument()),
        }
    }
}

/// Writes every patch in `*plan` under the protocol the options name, all or nothing.
///
/// Null options, or options whose other fields are zero, mean `SIDESTEP_PROTOCOL_SUSPEND_AND_RELOCATE` on every thread.
/// On success the plan is freed and `*plan` set to null.
/// On failure `*plan` keeps the plan if it is still valid,
/// so it can be committed again, for example under another protocol;
/// otherwise the plan is freed and `*plan` set to null.
/// Options the protocol does not use, such as a timeout for `SIDESTEP_PROTOCOL_PLAIN_WRITE`,
/// make the call fail with `SIDESTEP_STATUS_INVALID_ARGUMENT` and leave the plan as it is.
///
/// # Safety
///
/// `plan` must be valid for reading and writing a pointer, `*plan` must be null or a live plan,
/// `options` must be null or a valid `sidestep_commit_options`, and `error` null or valid for writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_commit(
    plan: *mut *mut sidestep_plan,
    options: *const sidestep_commit_options,
    error: *mut sidestep_error,
) -> sidestep_status {
    // SAFETY: the caller guarantees `plan` is readable if it is not null, and `*plan` is null or a live plan.
    let Some(holder) = (unsafe { plan.as_ref().and_then(|plan| plan.as_mut()) }) else {
        // SAFETY: forwarded from the caller.
        return unsafe { report(error, invalid_argument()) };
    };
    // SAFETY: forwarded from the caller.
    let protocol = unsafe { options::read(options).and_then(|options| Protocol::from_options(&options)) };
    let protocol = match protocol {
        Ok(protocol) => protocol,
        // SAFETY: forwarded from the caller.
        Err(failure) => return unsafe { report(error, failure) },
    };
    let Some(taken) = holder.plan.take() else {
        // SAFETY: forwarded from the caller.
        return unsafe { report(error, invalid_argument()) };
    };
    let (status, returned) = match taken.commit(protocol.as_dyn()) {
        Ok(()) => (SIDESTEP_OK, None),
        // SAFETY: forwarded from the caller.
        Err(failure) => (unsafe { report(error, failure.error) }, failure.plan),
    };
    if returned.is_some() {
        holder.plan = returned;
    } else {
        // SAFETY: the caller's plan is a box this library allocated; the caller's pointer is cleared at once.
        unsafe {
            drop(Box::from_raw(plan.read()));
            plan.write(core::ptr::null_mut());
        }
    }
    status
}

/// Frees a plan without committing it. Null is allowed.
///
/// Context hooks in the plan release their user data, calling the destroy functions their options named.
///
/// # Safety
///
/// `plan` must be null or a plan this library allocated that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sidestep_plan_destroy(plan: *mut sidestep_plan) {
    if !plan.is_null() {
        // SAFETY: the caller passes a plan this library allocated, once.
        drop(unsafe { Box::from_raw(plan) });
    }
}
