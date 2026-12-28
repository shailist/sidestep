//! The gated write shared by `SpinGate` and `ExceptionGate`, and `SpinGate` itself.

use alloc::vec::Vec;
use core::arch::asm;
use core::time::Duration;
use sidestep_core::os::{Protection, SystemCalls, ThreadHandle};
use sidestep_core::patch::{CheckContext, PatchWrite, ThreadMove, ThreadSafety, verify_expected};
use sidestep_core::arch::PatchBytes;
use sidestep_core::{AddressRange, Error, ErrorKind, Result, fallible};

/// How long a gate waits by default for threads to leave the overwritten bytes.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(1);

/// What a gate kind does around the gated write.
pub trait GateEvents {
    /// Runs before any gate is written; may allocate.
    fn before_gating(&self, system: &dyn SystemCalls, writes: &[PatchWrite]) -> Result<()>;
    /// Runs once every gate is gone, whether the write succeeded or not.
    fn finished(&self, writes: &[PatchWrite]);
}

/// Writes `writes` behind gates, as `verification/tla/Gate.tla` models:
/// gate each write's first instruction with `gate`,
/// wait until every other thread has been seen outside the bytes after the first instruction,
/// write those bytes, then replace each gate with the first bytes of its patch in one atomic write.
/// A write whose `first_instruction_len` is 0, such as a padding jump, gets no gate:
/// threads reach it only through another write's gated instruction,
/// so the wait covers all of its bytes, and they are written with the bytes after the gates.
/// If a thread stays inside past `timeout`, the gates are removed and the bytes left as they were.
///
/// Every processor of the process is made to serialize after the gates are placed, before they are swapped and at the end,
/// as Linux does between the steps of its own code patching.
/// The one moment left unsynchronized is the instant after a gate or a swap is stored,
/// when a processor that has not serialized since may still run the bytes it replaced.
///
/// Nothing after the first gate is written allocates or takes a lock:
/// a thread held at a gate may hold any lock.
///
/// # Safety
///
/// As for [`ThreadSafety::apply`].
pub unsafe fn gated_write(
    system: &dyn SystemCalls,
    writes: &[PatchWrite],
    gate: &[u8],
    timeout: Duration,
    events: &dyn GateEvents,
) -> Result<()> {
    check_gates(writes, gate.len())?;
    let mut old_protections: Vec<Protection> = fallible::vec_with_capacity(writes.len())?;
    verify_expected(system, writes)?;
    events.before_gating(system, writes)?;

    for write in writes {
        match system.protect(range(write), Protection::ReadWriteExecute) {
            // Within the capacity reserved above, so this does not allocate.
            Ok(old) => fallible::push(&mut old_protections, old)?,
            Err(error) => {
                restore_protections(system, writes, &old_protections);
                events.finished(writes);
                return Err(error);
            }
        }
    }

    for write in writes.iter().filter(|write| write.is_entered_directly()) {
        // SAFETY: the range is writable, and replacing the start of the first instruction with the gate is what the protocol does.
        unsafe { store_atomically(write.address, gate) };
    }
    system.serialize_processors();

    if let Err(error) = wait_until_clear(system, writes, timeout) {
        for write in writes.iter().filter(|write| write.is_entered_directly()) {
            // SAFETY: puts back the bytes the gate replaced; nothing else has been written.
            unsafe { store_atomically(write.address, prefix(&write.expected, gate.len())) };
        }
        system.serialize_processors();
        finish(system, writes, &old_protections);
        events.finished(writes);
        return Err(error);
    }

    for write in writes {
        let gated_len = if write.is_entered_directly() { gate.len() } else { 0 };
        for (offset, &byte) in write.new.as_slice().iter().enumerate().skip(gated_len) {
            // SAFETY: no thread is inside these bytes or can reach them past the gates.
            unsafe { core::ptr::write_volatile(write.address.wrapping_add(offset as u64) as *mut u8, byte) };
        }
    }
    // A thread that runs the swapped-in first bytes goes on into the bytes just written.
    system.serialize_processors();
    for write in writes.iter().filter(|write| write.is_entered_directly()) {
        // SAFETY: the rest of the patch is in place, so the patch becomes whole in this one write.
        unsafe { store_atomically(write.address, prefix(&write.new, gate.len())) };
    }
    system.serialize_processors();
    finish(system, writes, &old_protections);
    events.finished(writes);
    Ok(())
}

/// Fails unless a gate of `gate_len` bytes can be written atomically
/// at the start of every write that threads enter directly:
/// the first instruction and the patch must each be at least as long as the gate,
/// and a 2-byte gate must not cross a cache line.
pub fn check_gates(writes: &[PatchWrite], gate_len: usize) -> Result<()> {
    if !matches!(gate_len, 1 | 2) {
        return Err(Error::new(ErrorKind::InvalidArgument));
    }
    for write in writes.iter().filter(|write| write.is_entered_directly()) {
        if write.first_instruction_len < gate_len || write.new.len() < gate_len {
            return Err(Error::new(ErrorKind::Unsupported).at(write.address));
        }
        // An unaligned 2-byte write is atomic only if it does not cross a cache line.
        if gate_len == 2 && write.address % 64 == 63 {
            return Err(Error::new(ErrorKind::Unsupported).at(write.address));
        }
    }
    Ok(())
}

/// The first `len` bytes of `bytes`; the checks before gating ensure every patch has at least the gate's length.
fn prefix(bytes: &PatchBytes, len: usize) -> &[u8] {
    bytes.as_slice().get(..len).unwrap_or_default()
}

/// The bytes a write covers; `verify_expected` has checked that they do not wrap the address space.
pub(super) fn range(write: &PatchWrite) -> AddressRange {
    AddressRange {
        start: write.address,
        end: write.address.wrapping_add(write.new.len() as u64),
    }
}

pub(super) fn restore_protections(system: &dyn SystemCalls, writes: &[PatchWrite], old: &[Protection]) {
    for (write, &protection) in writes.iter().zip(old) {
        // The code is correct either way; a failure only leaves the page writable.
        let _ = system.protect(range(write), protection);
    }
}

pub(super) fn finish(system: &dyn SystemCalls, writes: &[PatchWrite], old: &[Protection]) {
    restore_protections(system, writes, old);
    for write in writes {
        let _ = system.flush_instruction_cache(range(write));
    }
}

/// Writes 1 or 2 bytes with a single store.
///
/// # Safety
///
/// The bytes at `address` must be writable, and a 2-byte store must not cross a cache line.
unsafe fn store_atomically(address: u64, bytes: &[u8]) {
    match *bytes {
        // SAFETY: the caller guarantees the byte is writable.
        [byte] => unsafe { core::ptr::write_volatile(address as *mut u8, byte) },
        [low, high] => {
            let value = u16::from_le_bytes([low, high]);
            // A Rust u16 store would require alignment; one `mov` within a cache line is atomic on x64 regardless.
            // SAFETY: the caller guarantees the two bytes are writable and within one cache line.
            unsafe {
                asm!("mov word ptr [{}], {:x}", in(reg) address, in(reg) value, options(nostack, preserves_flags))
            };
        }
        // `gated_write` accepts only 1- and 2-byte gates.
        _ => {}
    }
}

/// Waits until every thread other than the caller has been seen outside the bytes after each write's first instruction.
///
/// A thread seen outside cannot go back in: the only way in is through a gated first instruction.
pub(super) fn wait_until_clear(system: &dyn SystemCalls, writes: &[PatchWrite], timeout: Duration) -> Result<()> {
    let deadline = system.now().saturating_add((timeout.as_nanos() / 100) as u64);
    let me = system.current_thread_id();
    let mut current = system.next_thread(None)?;
    while let Some(handle) = current {
        let result = wait_for_thread(system, handle, me, writes, deadline);
        let next = system.next_thread(Some(handle));
        system.close(handle);
        result?;
        current = next?;
    }
    Ok(())
}

fn wait_for_thread(
    system: &dyn SystemCalls,
    handle: ThreadHandle,
    me: u32,
    writes: &[PatchWrite],
    deadline: u64,
) -> Result<()> {
    if system.thread_id(handle)? == me {
        return Ok(());
    }
    loop {
        let rip = match system.registers(handle) {
            Ok(registers) => registers.instruction_pointer,
            Err(_) if system.has_exited(handle)? => return Ok(()),
            Err(error) => return Err(error),
        };
        let inside = writes.iter().any(|write| {
            rip >= write.address.saturating_add(write.first_instruction_len as u64)
                && rip < write.address.saturating_add(write.new.len() as u64)
        });
        if !inside {
            return Ok(());
        }
        if system.now() >= deadline {
            return Err(Error::new(ErrorKind::Timeout).at(rip));
        }
        system.yield_now();
    }
}

struct NoEvents;

impl GateEvents for NoEvents {
    fn before_gating(&self, _: &dyn SystemCalls, _: &[PatchWrite]) -> Result<()> {
        Ok(())
    }
    fn finished(&self, _: &[PatchWrite]) {}
}

/// Gates each target with a 2-byte jump to itself (`EB FE`), so arriving threads loop there until the patch is whole.
///
/// It suspends nothing and raises no exceptions.
/// Each target's first instruction must be at least 2 bytes long,
/// and its first 2 bytes must lie within one cache line.
#[derive(Clone, Copy, Debug)]
pub struct SpinGate {
    timeout: Duration,
}

impl SpinGate {
    /// A spin gate that waits up to 1 second for threads to leave the overwritten bytes.
    pub const fn new() -> Self {
        SpinGate {
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Sets how long to wait for threads to leave the overwritten bytes before giving up.
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl Default for SpinGate {
    fn default() -> Self {
        SpinGate::new()
    }
}

impl SpinGate {
    const GATE: [u8; 2] = [0xEB, 0xFE];
}

impl ThreadSafety for SpinGate {
    fn name(&self) -> &'static str {
        "SpinGate"
    }

    /// Also refuses to gate code that the system-call strategy runs:
    /// the committing thread calls it while the gates are in place, and would spin on its own gate.
    fn check(&self, context: &CheckContext<'_>, writes: &[PatchWrite]) -> Result<()> {
        check_gates(writes, Self::GATE.len()).map_err(|error| error.in_strategy(self.name()))?;
        for write in writes.iter().filter(|write| write.is_entered_directly()) {
            if context.system.runs_code_in(range(write)) {
                return Err(Error::new(ErrorKind::UsedByCommit)
                    .at(write.address)
                    .in_strategy(self.name()));
            }
        }
        Ok(())
    }

    unsafe fn apply(&self, system: &dyn SystemCalls, writes: &[PatchWrite], _moves: &[ThreadMove]) -> Result<()> {
        // SAFETY: forwarded from the caller.
        unsafe { gated_write(system, writes, &Self::GATE, self.timeout, &NoEvents) }
            .map_err(|error| error.in_strategy(self.name()))
    }
}
