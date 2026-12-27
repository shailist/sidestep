//! Suspending and resuming the process's other threads without allocating.

use alloc::vec::Vec;
use sidestep_core::os::{SystemCalls, ThreadHandle};
use sidestep_core::{Error, ErrorKind, Result, fallible};

/// The status `NtSuspendThread` returns for a thread that is exiting; such a thread runs no more user code.
const STATUS_THREAD_IS_TERMINATING: i32 = 0xC000_004B_u32 as i32;

/// Which threads a protocol suspends.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ThreadSelection {
    /// Every thread except the calling one.
    #[default]
    All,
    /// Only the threads with these IDs.
    Only(Vec<u32>),
    /// Every thread except the calling one and the threads with these IDs.
    Ignoring(Vec<u32>),
}

impl ThreadSelection {
    fn includes(&self, id: u32) -> bool {
        match self {
            ThreadSelection::All => true,
            ThreadSelection::Only(ids) => ids.contains(&id),
            ThreadSelection::Ignoring(ids) => !ids.contains(&id),
        }
    }
}

/// A suspended thread.
#[derive(Clone, Copy, Debug)]
pub struct Suspended {
    pub handle: ThreadHandle,
    pub id: u32,
}

/// Why suspending stopped early.
pub enum SuspendFailure {
    /// More threads exist than the buffer has room for; resume them, grow the buffer, and start again.
    BufferFull,
    /// The OS refused an operation.
    Failed(Error),
}

/// Suspends every selected thread that is not in `suspended` yet, adding each to it,
/// and repeats until a full pass over the process's threads finds none to add.
///
/// It pushes into `suspended` only within its existing capacity, so it never allocates.
/// On failure, the threads it already suspended stay in `suspended`, suspended; the caller resumes them.
pub fn suspend_selected(
    system: &dyn SystemCalls,
    selection: &ThreadSelection,
    suspended: &mut Vec<Suspended>,
) -> core::result::Result<(), SuspendFailure> {
    let me = system.current_thread_id();
    loop {
        let mut added = false;
        let mut current = system.next_thread(None).map_err(SuspendFailure::Failed)?;
        while let Some(handle) = current {
            let kept = match consider(system, selection, suspended, me, handle) {
                Ok(kept) => kept,
                Err(failure) => {
                    system.close(handle);
                    return Err(failure);
                }
            };
            added |= kept;
            let next = system.next_thread(Some(handle));
            if !kept {
                system.close(handle);
            }
            current = next.map_err(SuspendFailure::Failed)?;
        }
        if !added {
            return Ok(());
        }
    }
}

/// Suspends `handle` if the selection wants it and it is not suspended yet; returns whether it was kept.
fn consider(
    system: &dyn SystemCalls,
    selection: &ThreadSelection,
    suspended: &mut Vec<Suspended>,
    me: u32,
    handle: ThreadHandle,
) -> core::result::Result<bool, SuspendFailure> {
    let id = system.thread_id(handle).map_err(SuspendFailure::Failed)?;
    if id == me || !selection.includes(id) || suspended.iter().any(|thread| thread.id == id) {
        return Ok(false);
    }
    if suspended.len() == suspended.capacity() {
        return Err(SuspendFailure::BufferFull);
    }
    match system.suspend(handle) {
        Ok(()) => {
            // The capacity check above guarantees room, so this does not allocate while threads are suspended.
            match fallible::push(suspended, Suspended { handle, id }) {
                Ok(()) => Ok(true),
                Err(error) => {
                    let _ = system.resume(handle);
                    Err(SuspendFailure::Failed(error))
                }
            }
        }
        Err(error) if error.os_status() == Some(STATUS_THREAD_IS_TERMINATING) => Ok(false),
        Err(error) => Err(SuspendFailure::Failed(error)),
    }
}

/// Resumes and closes every thread in `suspended`, and empties it.
pub fn resume_all(system: &dyn SystemCalls, suspended: &mut Vec<Suspended>) {
    for thread in suspended.drain(..) {
        // A thread that cannot be resumed has exited; there is nothing else to do for it.
        let _ = system.resume(thread.handle);
        system.close(thread.handle);
    }
}

/// Suspends the selected threads, growing the buffer and starting again when it is too small.
///
/// The buffer is allocated here, while no thread is suspended.
pub fn suspend_with_retries(system: &dyn SystemCalls, selection: &ThreadSelection) -> Result<Vec<Suspended>> {
    const ATTEMPTS: usize = 8;
    let mut capacity = 64;
    for _ in 0..ATTEMPTS {
        let mut suspended = fallible::vec_with_capacity(capacity)?;
        match suspend_selected(system, selection, &mut suspended) {
            Ok(()) => return Ok(suspended),
            Err(SuspendFailure::BufferFull) => {
                capacity = suspended.len().saturating_mul(2);
                resume_all(system, &mut suspended);
            }
            Err(SuspendFailure::Failed(error)) => {
                resume_all(system, &mut suspended);
                return Err(error);
            }
        }
    }
    Err(Error::new(ErrorKind::ThreadOperation))
}
