//! Writing patches: the thread-safety strategy, the built-in `PlainWrite`, and the shared write routine.

use crate::arch::{Architecture, FunctionTable, PatchBytes};
use crate::os::{Protection, RegionState, SystemCalls};
use crate::{AddressRange, Error, ErrorKind, Result};

/// One write a commit makes: the bytes at `address` change from `expected` to `new`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchWrite {
    /// Where the bytes are written.
    pub address: u64,
    /// The bytes the plan was made from; the write fails if memory holds anything else.
    pub expected: PatchBytes,
    /// The bytes written, as long as `expected`.
    pub new: PatchBytes,
    /// The length of the first instruction in `expected`.
    /// Gating protocols gate this instruction and wait for threads to leave the bytes after it.
    /// It is 0 for bytes that threads reach only through another write in the same commit, such as a padding jump;
    /// see [`PatchWrite::is_entered_directly`].
    pub first_instruction_len: usize,
    /// An address that runs the same code as `address` does both before and after the write.
    /// A thread that arrives at `address` while the write is in progress can continue here instead;
    /// for a detour, this is the trampoline, which runs the original code.
    pub equivalent_code: u64,
}

impl PatchWrite {
    /// Whether threads can arrive at `address` directly, as they arrive at a hooked function.
    ///
    /// When they can, `expected` and `new` both start an instruction there,
    /// so a thread stopped exactly at `address` may stay.
    /// When they cannot, the bytes are reached only through another write in the same commit;
    /// protocols then treat every byte, `address` included, as one that no thread may be on during the write.
    pub const fn is_entered_directly(&self) -> bool {
        self.first_instruction_len != 0
    }
}

/// An instruction whose code moves when the patches are written.
///
/// A thread stopped at `from` can continue at `to` and run the same instructions.
/// For a removal, `from` can also be a padding jump that is about to be restored, and `to` the stub it jumps to.
/// Protocols that move threads, such as suspend-and-relocate, use these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadMove {
    /// The address of an instruction the patches overwrite.
    pub from: u64,
    /// The address of the same instruction in the trampoline.
    pub to: u64,
}

/// What [`ThreadSafety::check`] can use: the instance's strategies.
#[derive(Clone, Copy)]
pub struct CheckContext<'a> {
    /// The architecture, for decoding code.
    pub architecture: &'a dyn Architecture,
    /// The system-call strategy.
    pub system: &'a dyn SystemCalls,
    /// The function table, for finding where functions are.
    pub functions: &'a dyn FunctionTable,
}

/// The thread-safety strategy: how patches are written while other threads may be running the targets.
pub trait ThreadSafety: Send + Sync {
    /// The name of the protocol, for error messages.
    fn name(&self) -> &'static str;

    /// Fails if this protocol cannot make `writes` safely, for example because it would gate code the commit runs.
    ///
    /// A commit calls it before it writes anything or stops any thread, and gives the plan back if it fails.
    /// The default accepts every write.
    fn check(&self, context: &CheckContext<'_>, writes: &[PatchWrite]) -> Result<()> {
        let _ = (context, writes);
        Ok(())
    }

    /// Makes every write in `writes`, in order, or none of them.
    ///
    /// Implementations allocate whatever they need before stopping or gating any thread,
    /// and call [`write_patches`] (or do its checks themselves) once other threads are out of the way.
    /// A failure that leaves the writes undone must not have the kind [`ErrorKind::PartiallyApplied`].
    ///
    /// # Safety
    ///
    /// Every write must replace whole instructions in code with bytes that are valid to run there,
    /// and `moves` must describe where each overwritten instruction runs after the writes.
    unsafe fn apply(&self, system: &dyn SystemCalls, writes: &[PatchWrite], moves: &[ThreadMove]) -> Result<()>;
}

/// The simplest protocol: writes the patches and does nothing about other threads.
///
/// Use it only when no other thread can be running the targets,
/// for example before the process starts any other thread.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlainWrite;

impl ThreadSafety for PlainWrite {
    fn name(&self) -> &'static str {
        "PlainWrite"
    }

    unsafe fn apply(&self, system: &dyn SystemCalls, writes: &[PatchWrite], _moves: &[ThreadMove]) -> Result<()> {
        // SAFETY: forwarded from the caller.
        unsafe { write_patches(system, writes) }.map_err(|error| error.in_strategy(self.name()))
    }
}

/// Checks that every write's target still holds its expected bytes, then makes every write, in order.
///
/// If a write fails, the writes already made are undone in reverse order.
/// It neither allocates nor takes locks, so it can run while other threads are suspended.
///
/// # Safety
///
/// As for [`ThreadSafety::apply`]; additionally, no other thread may be running the bytes being written.
pub unsafe fn write_patches(system: &dyn SystemCalls, writes: &[PatchWrite]) -> Result<()> {
    verify_expected(system, writes)?;

    for (index, write) in writes.iter().enumerate() {
        // SAFETY: forwarded from the caller; the expected bytes were checked above.
        if let Err(error) = unsafe { write_bytes(system, write.address, write.new.as_slice()) } {
            for done in writes.iter().take(index).rev() {
                // SAFETY: restores bytes this function wrote a moment ago.
                if unsafe { write_bytes(system, done.address, done.expected.as_slice()) }.is_err() {
                    return Err(Error::new(ErrorKind::PartiallyApplied).at(done.address));
                }
            }
            return Err(error);
        }
    }
    Ok(())
}

/// Fails with [`ErrorKind::TargetChanged`] unless every write's target is readable and holds its expected bytes.
///
/// It neither allocates nor takes locks.
pub fn verify_expected(system: &dyn SystemCalls, writes: &[PatchWrite]) -> Result<()> {
    for write in writes {
        let range = range_of(write)?;
        let region = system.query(write.address)?;
        let readable = region.state == RegionState::Committed
            && region.protection.is_readable()
            && region.range.contains_range(&range);
        if !readable {
            return Err(Error::new(ErrorKind::TargetChanged).at(write.address));
        }
        // SAFETY: the range was just reported committed and readable.
        if !unsafe { memory_equals(write.address, write.expected.as_slice()) } {
            return Err(Error::new(ErrorKind::TargetChanged).at(write.address));
        }
    }
    Ok(())
}

fn range_of(write: &PatchWrite) -> Result<AddressRange> {
    if write.expected.len() != write.new.len() {
        return Err(Error::new(ErrorKind::InvalidArgument).at(write.address));
    }
    AddressRange::with_len(write.address, write.new.len() as u64)
        .ok_or(Error::new(ErrorKind::InvalidArgument).at(write.address))
}

/// # Safety
///
/// `address..address + bytes.len()` must be readable.
unsafe fn memory_equals(address: u64, bytes: &[u8]) -> bool {
    bytes.iter().enumerate().all(|(offset, &byte)| {
        // SAFETY: the caller guarantees the range is readable.
        unsafe { core::ptr::read_volatile((address as *const u8).add(offset)) == byte }
    })
}

/// Makes the range writable, writes `bytes`, restores the protection, and flushes the instruction cache.
/// Fails only before writing anything.
///
/// # Safety
///
/// The range must be code that no thread is running, and `bytes` must be valid to run there.
unsafe fn write_bytes(system: &dyn SystemCalls, address: u64, bytes: &[u8]) -> Result<()> {
    let range = AddressRange::with_len(address, bytes.len() as u64).ok_or(Error::new(ErrorKind::InvalidArgument))?;
    let old = system.protect(range, Protection::ReadWriteExecute)?;
    for (offset, &byte) in bytes.iter().enumerate() {
        // SAFETY: the range is writable now, and the caller guarantees no thread runs it.
        unsafe { core::ptr::write_volatile((address as *mut u8).add(offset), byte) };
    }
    // The bytes are in place, so the write counts as done even if what follows fails:
    // a failed restore leaves the page writable with correct code,
    // and x64 keeps instruction fetch coherent with stores, so a failed flush changes nothing there.
    // Returning an error here would make the caller skip undoing this write.
    let _ = system.protect(range, old);
    let _ = system.flush_instruction_cache(range);
    Ok(())
}
