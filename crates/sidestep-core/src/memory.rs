//! The memory strategy, which provides memory for stubs, trampolines and switches, and its built-in `NearPool`.

use crate::fallible;
use crate::near::find_free_block;
use crate::os::{Protection, SystemCalls};
use crate::{AddressRange, Error, ErrorKind, Result};
use alloc::vec::Vec;

/// What a hook needs from the memory strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryRequest {
    /// Every byte of the memory must lie inside this range.
    pub window: AddressRange,
    /// The memory should be as close to this address as possible.
    pub near: u64,
    /// Bytes of executable memory, for the stub and the trampoline.
    pub code_len: usize,
    /// Bytes of writable data memory, for switches; at least 8-byte aligned.
    pub data_len: usize,
}

/// Memory the strategy provided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allocation {
    /// The start of the executable memory, aligned to 16 bytes.
    pub code: u64,
    /// The start of the data memory, aligned to 8 bytes.
    pub data: u64,
}

/// The memory strategy.
///
/// Its methods run while preparing, never inside a commit window, so they may allocate and take locks.
pub trait Memory: Send + Sync {
    /// The name of the strategy, for error messages.
    fn name(&self) -> &'static str;

    /// Provides memory that satisfies `request`.
    fn allocate(&self, system: &dyn SystemCalls, request: &MemoryRequest) -> Result<Allocation>;

    /// Copies `bytes` into executable memory this strategy provided.
    ///
    /// Other threads may be running other code in the same pages,
    /// so the pages must stay executable throughout.
    ///
    /// # Safety
    ///
    /// `address..address + bytes.len()` must lie inside one allocation from this strategy,
    /// and no thread may be running the bytes being replaced.
    unsafe fn write_code(&self, system: &dyn SystemCalls, address: u64, bytes: &[u8]) -> Result<()>;
}

/// The built-in memory strategy: blocks of the allocation granularity near targets, shared by many hooks.
///
/// Each block is one allocation (64 KB on Windows).
/// Its last page holds data and stays writable; the other pages hold code and stay executable.
/// Hooks take memory from a block in order and never give it back,
/// which matches the default reclamation strategy: stubs and trampolines stay allocated.
pub struct NearPool {
    blocks: spin::Mutex<Vec<Block>>,
}

#[derive(Clone, Copy, Debug)]
struct Block {
    range: AddressRange,
    code_end: u64,
    next_code: u64,
    next_data: u64,
}

impl Block {
    fn take(&mut self, request: &MemoryRequest) -> Option<Allocation> {
        if !request.window.contains_range(&self.range) {
            return None;
        }
        let code = align_up(self.next_code, 16)?;
        let data = align_up(self.next_data, 8)?;
        let code_end = code.checked_add(request.code_len as u64)?;
        let data_end = data.checked_add(request.data_len as u64)?;
        if code_end > self.code_end || data_end > self.range.end {
            return None;
        }
        self.next_code = code_end;
        self.next_data = data_end;
        Some(Allocation { code, data })
    }
}

impl NearPool {
    const NAME: &'static str = "NearPool";

    /// An empty pool; it allocates blocks as hooks need them.
    pub const fn new() -> Self {
        NearPool {
            blocks: spin::Mutex::new(Vec::new()),
        }
    }
}

impl Default for NearPool {
    fn default() -> Self {
        NearPool::new()
    }
}

impl Memory for NearPool {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn allocate(&self, system: &dyn SystemCalls, request: &MemoryRequest) -> Result<Allocation> {
        let granularity = system.allocation_granularity();
        let page = system.page_size();
        let invalid = || Error::new(ErrorKind::InvalidArgument).in_strategy(Self::NAME);
        let code_capacity = granularity.checked_sub(page).ok_or_else(invalid)?;
        if request.code_len as u64 > code_capacity || request.data_len as u64 > page {
            return Err(invalid());
        }

        let mut blocks = self.blocks.lock();
        if let Some(allocation) = blocks.iter_mut().find_map(|block| block.take(request)) {
            return Ok(allocation);
        }

        // Another thread can allocate the free block between the search and the allocation,
        // so a failed allocation searches again; a block that cannot be allocated for another reason fails every time.
        const ATTEMPTS: usize = 4;
        let mut attempt: usize = 0;
        let base = loop {
            let base = find_free_block(system, request.window, request.near, granularity)
                .map_err(|error| error.in_strategy(Self::NAME))?;
            match system.allocate(base, granularity, Protection::ReadWrite) {
                Ok(()) => break base,
                Err(_) if attempt.saturating_add(1) < ATTEMPTS => attempt = attempt.saturating_add(1),
                Err(error) => return Err(error.in_strategy(Self::NAME)),
            }
        };
        let result = (|| {
            let range = AddressRange::with_len(base, granularity).ok_or_else(invalid)?;
            let code_end = base.checked_add(code_capacity).ok_or_else(invalid)?;
            let code = AddressRange {
                start: base,
                end: code_end,
            };
            system.protect(code, Protection::ReadExecute)?;
            let mut block = Block {
                range,
                code_end,
                next_code: base,
                next_data: code_end,
            };
            let allocation = block.take(request).ok_or(Error::new(ErrorKind::NoMemory))?;
            fallible::push(&mut blocks, block)?;
            Ok(allocation)
        })();
        if result.is_err() {
            let _ = system.free(base);
        }
        result.map_err(|error: Error| error.in_strategy(Self::NAME))
    }

    unsafe fn write_code(&self, system: &dyn SystemCalls, address: u64, bytes: &[u8]) -> Result<()> {
        let range = AddressRange::with_len(address, bytes.len() as u64).ok_or(
            Error::new(ErrorKind::InvalidArgument)
                .at(address)
                .in_strategy(Self::NAME),
        )?;
        // The lock keeps two writers from interleaving their protection changes on a shared page.
        let _blocks = self.blocks.lock();
        system
            .protect(range, Protection::ReadWriteExecute)
            .map_err(|error| error.in_strategy(Self::NAME))?;
        // SAFETY: the caller guarantees the range is inside one of this pool's blocks, which is now writable,
        // and that no thread runs the bytes being replaced.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()) };
        system
            .protect(range, Protection::ReadExecute)
            .map_err(|error| error.in_strategy(Self::NAME))?;
        system
            .flush_instruction_cache(range)
            .map_err(|error| error.in_strategy(Self::NAME))
    }
}

fn align_up(value: u64, alignment: u64) -> Option<u64> {
    value.checked_next_multiple_of(alignment)
}
