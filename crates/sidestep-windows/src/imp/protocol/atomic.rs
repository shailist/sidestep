//! `AtomicWrite`: each patch in one store, with no gate and no suspended thread.

use super::gate::{DEFAULT_TIMEOUT, finish, range, restore_protections, wait_until_clear};
use alloc::vec::Vec;
use core::arch::asm;
use core::time::Duration;
use sidestep_core::os::{Protection, SystemCalls};
use sidestep_core::patch::{CheckContext, PatchWrite, ThreadMove, ThreadSafety, verify_expected};
use sidestep_core::{Error, ErrorKind, Result, fallible};

/// Writes each patch in one store, as `verification/tla/AtomicWrite.tla` models,
/// so a thread runs either the whole old first instruction or the whole patch.
///
/// The store may change only the target's first instruction:
/// every byte of the old bytes after it must be `int3`, which nothing runs.
/// On an install, that means the patch replaces exactly the first instruction;
/// on a removal, the bytes after the patch's jump are the `int3` fill the install wrote.
/// The patch must also be at most 8 bytes long and lie within one 64-byte cache line,
/// so `Absolute14` is always refused, and so is `Rel32` on a first instruction shorter than 5 bytes.
/// `ShortJumpToPadding` needs only a first instruction of 2 bytes or more.
///
/// It relies on the same premise as [`SpinGate`](super::gate::SpinGate)'s gate:
/// one store within a cache line is atomic, and a thread that starts an instruction sees all of its old bytes or all of its new ones.
/// Intel's manual asks for a serializing instruction on the running thread for code another thread modifies.
/// Every processor of the process is made to serialize before each wait and at the end of the commit.
/// The one moment left unsynchronized is the instant after a store,
/// when a processor that has not serialized since may still run the bytes it replaced.
///
/// A padding jump or slot written before the first target is written plainly, since nothing leads there yet.
/// One written after a target, as a removal restores the padding, may have a thread on it,
/// so it is written once every other thread has been seen outside it.
/// That wait reads the threads' registers and changes nothing about them.
/// If a thread stays past the timeout, the targets get their old bytes back in one store each and the commit fails.
#[derive(Clone, Copy, Debug)]
pub struct AtomicWrite {
    timeout: Duration,
}

impl AtomicWrite {
    /// An atomic write that waits up to 1 second for threads to leave a padding jump or slot it restores.
    pub const fn new() -> Self {
        AtomicWrite {
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Sets how long to wait for threads to leave a padding jump or slot before giving up.
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl Default for AtomicWrite {
    fn default() -> Self {
        AtomicWrite::new()
    }
}

/// The longest patch one store can write.
const MAX_LEN: usize = 8;
const CACHE_LINE: u64 = 64;
/// How often a store is retried while other writers change the bytes around the patch.
const ATTEMPTS: usize = 64;

impl ThreadSafety for AtomicWrite {
    fn name(&self) -> &'static str {
        "AtomicWrite"
    }

    fn check(&self, _context: &CheckContext<'_>, writes: &[PatchWrite]) -> Result<()> {
        check_stores(writes).map_err(|error| error.in_strategy(self.name()))
    }

    unsafe fn apply(&self, system: &dyn SystemCalls, writes: &[PatchWrite], _moves: &[ThreadMove]) -> Result<()> {
        check_stores(writes)
            .and_then(|()| verify_expected(system, writes))
            // SAFETY: forwarded from the caller; the checks above passed.
            .and_then(|()| unsafe { self.write_all(system, writes) })
            .map_err(|error| error.in_strategy(self.name()))
    }
}

impl AtomicWrite {
    /// # Safety
    ///
    /// As for [`ThreadSafety::apply`], and `writes` must have passed [`check_stores`] and `verify_expected`.
    unsafe fn write_all(&self, system: &dyn SystemCalls, writes: &[PatchWrite]) -> Result<()> {
        let mut old_protections: Vec<Protection> = fallible::vec_with_capacity(writes.len())?;
        for write in writes {
            match system.protect(range(write), Protection::ReadWriteExecute) {
                // Within the capacity reserved above, so this does not allocate.
                Ok(old) => fallible::push(&mut old_protections, old)?,
                Err(error) => {
                    restore_protections(system, writes, &old_protections);
                    return Err(error);
                }
            }
        }
        // SAFETY: forwarded from the caller; every range is writable now.
        let result = unsafe { self.write_in_order(system, writes) };
        system.serialize_processors();
        finish(system, writes, &old_protections);
        result
    }

    /// # Safety
    ///
    /// As for `write_all`, and every range must be writable.
    unsafe fn write_in_order(&self, system: &dyn SystemCalls, writes: &[PatchWrite]) -> Result<()> {
        let mut entered = false;
        for (index, write) in writes.iter().enumerate() {
            let result = if write.is_entered_directly() {
                entered = true;
                // SAFETY: the write passed `check_stores`, and its range is writable.
                unsafe { store_in_one_write(write.address, write.expected.as_slice(), write.new.as_slice()) }
            } else {
                // Threads reach these bytes only through a target written earlier in this commit,
                // whose old bytes may have led here; its new bytes do not, so a thread seen outside stays outside.
                let clear = if entered {
                    system.serialize_processors();
                    wait_until_clear(system, core::slice::from_ref(write), self.timeout)
                } else {
                    Ok(())
                };
                // SAFETY: no thread is on these bytes or can reach them, and the range is writable.
                clear.map(|()| unsafe { write_plainly(write.address, write.new.as_slice()) })
            };
            if let Err(error) = result {
                // SAFETY: undoes writes this function made a moment ago.
                return match unsafe { self.undo(system, writes.get(..index).unwrap_or_default()) } {
                    Ok(()) => Err(error),
                    Err(undo_error) => Err(undo_error),
                };
            }
        }
        Ok(())
    }

    /// Gives every write in `done` its old bytes back: the targets first, in one store each,
    /// then, once every other thread has been seen outside them, the padding jumps and slots.
    ///
    /// # Safety
    ///
    /// Every write in `done` must have been made, and its range must still be writable.
    unsafe fn undo(&self, system: &dyn SystemCalls, done: &[PatchWrite]) -> Result<()> {
        let any_target = done.iter().any(PatchWrite::is_entered_directly);
        for write in done.iter().rev().filter(|write| write.is_entered_directly()) {
            // SAFETY: the write was made, so its new bytes are there to swap back.
            unsafe { store_in_one_write(write.address, write.new.as_slice(), write.expected.as_slice()) }
                .map_err(|_| Error::new(ErrorKind::PartiallyApplied).at(write.address))?;
        }
        if any_target {
            system.serialize_processors();
        }
        for write in done.iter().rev().filter(|write| !write.is_entered_directly()) {
            if any_target {
                wait_until_clear(system, core::slice::from_ref(write), self.timeout)
                    .map_err(|_| Error::new(ErrorKind::PartiallyApplied).at(write.address))?;
            }
            // SAFETY: no target leads here any more, and no thread was seen on the bytes.
            unsafe { write_plainly(write.address, write.expected.as_slice()) };
        }
        Ok(())
    }
}

/// Fails with [`ErrorKind::Unsupported`] unless every write that threads enter directly changes only its first instruction
/// and fits in one store.
fn check_stores(writes: &[PatchWrite]) -> Result<()> {
    for write in writes.iter().filter(|write| write.is_entered_directly()) {
        let len = write.new.len();
        let after_first = write.expected.as_slice().get(write.first_instruction_len..);
        let only_first = after_first.is_some_and(|bytes| bytes.iter().all(|&byte| byte == 0xCC));
        let in_one_line = (write.address % CACHE_LINE).saturating_add(len as u64) <= CACHE_LINE;
        if len == 0 || len > MAX_LEN || !only_first || !in_one_line {
            return Err(Error::new(ErrorKind::Unsupported).at(write.address));
        }
    }
    Ok(())
}

/// The start and width of the smallest store, of 1, 2, 4 or 8 bytes,
/// that covers `address..address + len` within its cache line.
/// `len` is 1 to 8, and the bytes lie within one cache line.
fn covering_store(address: u64, len: usize) -> (u64, usize) {
    let width = len.next_power_of_two();
    let line_end = (address & !(CACHE_LINE - 1)).saturating_add(CACHE_LINE);
    (address.min(line_end.saturating_sub(width as u64)), width)
}

/// Replaces `old` with `new` at `address` in one locked compare-and-exchange.
/// The other bytes the store covers are written with the values they hold at that moment;
/// if another writer changes them in between, the store is tried again.
/// Fails with [`ErrorKind::TargetChanged`] if the bytes at `address` are not `old`.
///
/// # Safety
///
/// `old` and `new` must have the same length, 1 to 8, the bytes must lie within one cache line,
/// and the cache line must be writable.
unsafe fn store_in_one_write(address: u64, old: &[u8], new: &[u8]) -> Result<()> {
    let (start, width) = covering_store(address, new.len());
    let offset = address.saturating_sub(start) as usize;
    for _ in 0..ATTEMPTS {
        let mut bytes = [0u8; MAX_LEN];
        for (index, byte) in bytes.iter_mut().enumerate().take(width) {
            // SAFETY: the store's bytes lie within the cache line, which the caller guarantees is writable.
            *byte = unsafe { core::ptr::read_volatile((start as *const u8).add(index)) };
        }
        let current = u64::from_le_bytes(bytes);
        if !bytes.iter().skip(offset).zip(old).all(|(byte, old)| byte == old) {
            return Err(Error::new(ErrorKind::TargetChanged).at(address));
        }
        for (byte, &new) in bytes.iter_mut().skip(offset).zip(new) {
            *byte = new;
        }
        // SAFETY: as above.
        if unsafe { compare_exchange(start, width, current, u64::from_le_bytes(bytes)) } {
            return Ok(());
        }
    }
    Err(Error::new(ErrorKind::TargetChanged).at(address))
}

/// Writes the low `width` bytes of `new` at `address` if they still hold the low `width` bytes of `current`,
/// with one `lock cmpxchg`, and reports whether it did.
/// An unaligned locked access within one cache line is atomic on x64.
///
/// # Safety
///
/// `width` must be 1, 2, 4 or 8, and the bytes must be writable and lie within one cache line.
unsafe fn compare_exchange(address: u64, width: usize, current: u64, new: u64) -> bool {
    let mut seen = current;
    // SAFETY: the caller guarantees the bytes are writable and within one cache line.
    unsafe {
        match width {
            1 => {
                asm!("lock cmpxchg byte ptr [{}], {}", in(reg) address, in(reg_byte) new as u8, inout("rax") seen, options(nostack))
            }
            2 => {
                asm!("lock cmpxchg word ptr [{}], {:x}", in(reg) address, in(reg) new, inout("rax") seen, options(nostack))
            }
            4 => {
                asm!("lock cmpxchg dword ptr [{}], {:e}", in(reg) address, in(reg) new, inout("rax") seen, options(nostack))
            }
            8 => {
                asm!("lock cmpxchg qword ptr [{}], {}", in(reg) address, in(reg) new, inout("rax") seen, options(nostack))
            }
            _ => return false,
        }
    }
    // A failed exchange loads the bytes it found into the low `width` bytes of rax; a successful one leaves them.
    let mask = match width {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    };
    seen & mask == current & mask
}

/// # Safety
///
/// The bytes must be writable, and no thread may be on them or able to reach them.
unsafe fn write_plainly(address: u64, bytes: &[u8]) {
    for (offset, &byte) in bytes.iter().enumerate() {
        // SAFETY: the caller guarantees the bytes are writable.
        unsafe { core::ptr::write_volatile(address.wrapping_add(offset as u64) as *mut u8, byte) };
    }
}
