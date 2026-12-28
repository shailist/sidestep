//! The operations sidestep needs from the operating system, as a strategy.
//!
//! The core never calls the OS directly.
//! Every OS operation goes through a [`SystemCalls`] implementation the caller chooses,
//! so the caller decides how sidestep reaches the kernel
//! (for example, through ntdll's exports or through indirect system calls).
//! Implementations must not allocate or take locks another thread can hold:
//! these methods run inside commit windows, while other threads are suspended.

use crate::{AddressRange, Error, ErrorKind, Result, fallible};
use alloc::vec::Vec;

/// Access rights of a range of memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// No access.
    NoAccess,
    /// Read only.
    Read,
    /// Read and write.
    ReadWrite,
    /// Read and execute.
    ReadExecute,
    /// Read, write and execute.
    ReadWriteExecute,
    /// Read, and copy on write.
    WriteCopy,
    /// Read, execute, and copy on write.
    ExecuteWriteCopy,
    /// A protection sidestep does not model, carried as the OS's own value.
    Other(u32),
}

impl Protection {
    /// Returns whether memory with this protection can be read without faulting.
    pub const fn is_readable(self) -> bool {
        matches!(
            self,
            Protection::Read
                | Protection::ReadWrite
                | Protection::ReadExecute
                | Protection::ReadWriteExecute
                | Protection::WriteCopy
                | Protection::ExecuteWriteCopy
        )
    }
}

/// Whether a region of the address space is in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionState {
    /// Nothing is reserved or committed there.
    Free,
    /// Reserved, but not backed by memory.
    Reserved,
    /// Backed by memory.
    Committed,
}

/// A run of pages with the same state, as the OS reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    /// The pages from the queried page to the end of the run of pages with the same state and protection.
    /// Like Windows, it starts at the queried page, not at the start of the run.
    pub range: AddressRange,
    /// The start of the allocation that holds the region; for free memory, the start of `range`.
    pub allocation_start: u64,
    /// Whether the region is in use.
    pub state: RegionState,
    /// The region's protection; meaningful only when it is committed.
    pub protection: Protection,
}

/// The registers of a suspended thread that sidestep reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadRegisters {
    /// The address of the next instruction the thread runs.
    pub instruction_pointer: u64,
    /// The thread's stack pointer.
    pub stack_pointer: u64,
}

/// An open handle to a thread, owned by the [`SystemCalls`] implementation that returned it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadHandle(pub usize);

/// The OS operations sidestep uses.
pub trait SystemCalls {
    /// The page size.
    fn page_size(&self) -> u64;

    /// The alignment of addresses that [`SystemCalls::allocate`] accepts.
    fn allocation_granularity(&self) -> u64;

    /// Describes the region that contains `address`.
    fn query(&self, address: u64) -> Result<Region>;

    /// Reserves and commits `size` bytes at exactly `address`, which must be aligned to the allocation granularity.
    fn allocate(&self, address: u64, size: u64, protection: Protection) -> Result<()>;

    /// Releases an allocation made by [`SystemCalls::allocate`], given its address.
    fn free(&self, address: u64) -> Result<()>;

    /// Changes the protection of `range` and returns the protection its first page had before.
    fn protect(&self, range: AddressRange, protection: Protection) -> Result<Protection>;

    /// Makes the CPU see code written to `range`.
    fn flush_instruction_cache(&self, range: AddressRange) -> Result<()>;

    /// Makes every processor that runs a thread of this process execute a serializing instruction,
    /// so that it fetches afterwards any code written before the call.
    /// Protocols that change code other threads run call it between their steps,
    /// as Intel's procedure for code modified by another processor asks.
    /// Like kernel32's `FlushProcessWriteBuffers`, it reports no failure.
    fn serialize_processors(&self);

    /// Opens the thread after `previous` in the current process, or the first thread when `previous` is `None`.
    /// Returns `None` after the last thread.
    /// The caller closes every handle it receives, including `previous` once it has moved on.
    fn next_thread(&self, previous: Option<ThreadHandle>) -> Result<Option<ThreadHandle>>;

    /// Returns the ID of the thread.
    fn thread_id(&self, thread: ThreadHandle) -> Result<u32>;

    /// Returns whether the thread has started exiting, after which it runs no more user code.
    fn has_exited(&self, thread: ThreadHandle) -> Result<bool>;

    /// Returns the ID of the calling thread.
    fn current_thread_id(&self) -> u32;

    /// Suspends the thread.
    fn suspend(&self, thread: ThreadHandle) -> Result<()>;

    /// Resumes a thread suspended by [`SystemCalls::suspend`].
    fn resume(&self, thread: ThreadHandle) -> Result<()>;

    /// Reads the registers of a thread.
    ///
    /// For a running thread, the result must be a state the thread was really in,
    /// such as an instruction start it was at; gating protocols poll running threads this way.
    fn registers(&self, thread: ThreadHandle) -> Result<ThreadRegisters>;

    /// Moves a suspended thread to another instruction.
    fn set_instruction_pointer(&self, thread: ThreadHandle, address: u64) -> Result<()>;

    /// Closes a thread handle.
    fn close(&self, thread: ThreadHandle);

    /// A monotonic clock, in units of 100 nanoseconds, for bounding waits.
    /// It must not make a system call that can block, because protocols call it while other threads are stopped.
    fn now(&self) -> u64;

    /// Gives the rest of the calling thread's time slice to other threads.
    fn yield_now(&self);

    /// Whether any method of this strategy may run code in `range`, such as the system-call stubs it calls.
    ///
    /// Spin gates refuse to gate such code: the committing thread would spin on its own gate and never remove it.
    /// When unsure, answer `true`.
    fn runs_code_in(&self, range: AddressRange) -> bool;
}

/// Reads up to `len` bytes at `address`, stopping at the first byte that is not committed and readable.
///
/// Fails with [`ErrorKind::InvalidArgument`] if not even the first byte is readable.
/// It allocates, so it is for planning, never for a commit window.
pub fn read_memory(system: &dyn SystemCalls, address: u64, len: usize) -> Result<Vec<u8>> {
    let mut code = fallible::vec_with_capacity(len)?;
    let mut next = address;
    while code.len() < len {
        let region = system.query(next)?;
        if region.state != RegionState::Committed || !region.protection.is_readable() || region.range.end <= next {
            break;
        }
        let wanted = len.saturating_sub(code.len()) as u64;
        let available = region.range.end.saturating_sub(next).min(wanted);
        for offset in 0..available {
            // SAFETY: the byte is in a committed, readable region; `next + offset` is below the region's end.
            let byte = unsafe { core::ptr::read_volatile(next.wrapping_add(offset) as *const u8) };
            fallible::push(&mut code, byte)?;
        }
        next = next.saturating_add(available);
    }
    if code.is_empty() {
        return Err(Error::new(ErrorKind::InvalidArgument).at(address));
    }
    Ok(code)
}
