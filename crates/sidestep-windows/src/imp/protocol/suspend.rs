//! The suspend-and-relocate protocol.

use super::threads::{Suspended, ThreadSelection, resume_all, suspend_selected, suspend_with_retries};
use alloc::vec::Vec;
use sidestep_core::os::SystemCalls;
use sidestep_core::patch::{PatchWrite, ThreadMove, ThreadSafety, write_patches};
use sidestep_core::{Error, ErrorKind, Result};

/// Suspends other threads, moves any thread stopped inside the overwritten bytes to the same instruction
/// in the trampoline, writes the patches, and resumes the threads.
///
/// The model in `verification/tla/SuspendAndRelocate.tla` checks this protocol.
/// It assumes that no thread is created between the last enumeration pass and the end of the write;
/// to narrow that gap, the protocol makes one more pass after writing
/// and moves any thread it finds inside the overwritten bytes.
#[derive(Clone, Debug, Default)]
pub struct SuspendAndRelocate {
    selection: ThreadSelection,
}

impl SuspendAndRelocate {
    /// Suspends every thread except the calling one.
    pub fn all_threads() -> Self {
        SuspendAndRelocate {
            selection: ThreadSelection::All,
        }
    }

    /// Suspends only the threads with these IDs.
    /// The caller guarantees that no other thread runs the targets during the commit.
    pub fn only(ids: impl Into<Vec<u32>>) -> Self {
        SuspendAndRelocate {
            selection: ThreadSelection::Only(ids.into()),
        }
    }

    /// Suspends every thread except the calling one and the threads with these IDs.
    /// The caller guarantees that the ignored threads do not run the targets during the commit.
    pub fn ignoring(ids: impl Into<Vec<u32>>) -> Self {
        SuspendAndRelocate {
            selection: ThreadSelection::Ignoring(ids.into()),
        }
    }

    const NAME: &'static str = "SuspendAndRelocate";
}

impl ThreadSafety for SuspendAndRelocate {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    unsafe fn apply(&self, system: &dyn SystemCalls, writes: &[PatchWrite], moves: &[ThreadMove]) -> Result<()> {
        let mut suspended =
            suspend_with_retries(system, &self.selection).map_err(|error| error.in_strategy(Self::NAME))?;
        // Nothing below allocates: a suspended thread may hold the heap lock.
        // SAFETY: forwarded from the caller, with the selected threads suspended.
        let result = unsafe { relocate_and_write(system, &self.selection, writes, moves, &mut suspended) };
        resume_all(system, &mut suspended);
        result.map_err(|error| error.in_strategy(Self::NAME))
    }
}

/// # Safety
///
/// As for [`ThreadSafety::apply`], with every thread that may run the targets in `suspended`.
unsafe fn relocate_and_write(
    system: &dyn SystemCalls,
    selection: &ThreadSelection,
    writes: &[PatchWrite],
    moves: &[ThreadMove],
    suspended: &mut Vec<Suspended>,
) -> Result<()> {
    // Reading the registers also waits for each suspension to take effect, which NtSuspendThread does not.
    for thread in suspended.iter() {
        move_out_of_writes(system, *thread, writes, moves)?;
    }
    // SAFETY: forwarded; no thread that may run the targets is running or inside the overwritten bytes.
    unsafe { write_patches(system, writes) }?;

    // A thread created after the last pass may have arrived meanwhile.
    // Within the buffer's spare capacity, suspend any such thread and move it out too.
    // The patches are written, so the commit has succeeded: failures here are ignored rather than reported.
    let before = suspended.len();
    let _ = suspend_selected(system, selection, suspended);
    for thread in suspended.get(before..).unwrap_or_default() {
        let _ = move_out_of_writes(system, *thread, writes, moves);
    }
    Ok(())
}

/// Moves a suspended thread stopped inside one of the writes' overwritten bytes to where `moves` says that code runs:
/// the same instruction in the trampoline, or the stub a padding jump leads to.
///
/// A thread exactly at the address of a write it entered directly needs no move:
/// the old and new bytes both start an instruction there.
fn move_out_of_writes(
    system: &dyn SystemCalls,
    thread: Suspended,
    writes: &[PatchWrite],
    moves: &[ThreadMove],
) -> Result<()> {
    let rip = match system.registers(thread.handle) {
        Ok(registers) => registers.instruction_pointer,
        // A thread that has started exiting runs no more user code, so it can stay where it is.
        Err(_) if system.has_exited(thread.handle)? => return Ok(()),
        Err(error) => return Err(error),
    };
    let inside = writes.iter().any(|write| {
        let at_start = rip == write.address && write.is_entered_directly();
        rip >= write.address && rip < write.address.saturating_add(write.new.len() as u64) && !at_start
    });
    if !inside {
        return Ok(());
    }
    let destination = moves
        .iter()
        .find(|relocation| relocation.from == rip)
        .ok_or(Error::new(ErrorKind::ThreadOperation).at(rip))?;
    system.set_instruction_pointer(thread.handle, destination.to)
}
