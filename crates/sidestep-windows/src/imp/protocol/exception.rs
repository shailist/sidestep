//! The exception-gate protocol and its vectored exception handler.
//!
//! The handler is registered on first use and never unregistered.
//! The pointer registered with Windows is a stub in memory sidestep never frees: `jmp [rip + slot]`.
//! While this module is loaded, the slot points at `handle_exception`;
//! when the module unloads, a TLS callback points it at a fallback that returns `EXCEPTION_CONTINUE_SEARCH`.
//! A thread can therefore reach the handler at any time, even after the commit that gated it,
//! and even after this module is gone.

use super::gate::{DEFAULT_TIMEOUT, GateEvents, check_gates, gated_write, range};
use crate::imp::{pe::find_export, peb::find_module};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;
use sidestep_core::near::find_free_block;
use sidestep_core::once::Once;
use sidestep_core::arch::WalkRequest;
use sidestep_core::branches::function_code;
use sidestep_core::os::{Protection, SystemCalls, read_memory};
use sidestep_core::patch::{CheckContext, PatchWrite, ThreadMove, ThreadSafety};
use sidestep_core::{AddressRange, Displacement, Error, ErrorKind, Result, fallible, sort};

/// `hlt`: privileged, so it faults in user mode, and debuggers do not stop on it by default.
const GATE_BYTE: u8 = 0xF4;

const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC000_0096;
const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
const DLL_PROCESS_DETACH: u32 = 0;

const EXCEPTION_RECORD_ADDRESS: usize = 0x10;
const EXCEPTION_RECORD_PARAMETER_COUNT: usize = 0x18;
const EXCEPTION_RECORD_PARAMETERS: usize = 0x20;
const CONTEXT_RIP: usize = 0xF8;

/// Gates each target with `hlt` and sends threads that hit it to code that runs the same instructions
/// (for a detour, the trampoline), until the patch is whole.
///
/// It works on targets whose first instruction is a single byte, and gated threads do not spin.
/// It needs a vectored exception handler, which it registers on first use and never removes.
#[derive(Clone, Copy, Debug)]
pub struct ExceptionGate {
    timeout: Duration,
}

impl ExceptionGate {
    /// An exception gate that waits up to 1 second for threads to leave the overwritten bytes.
    pub const fn new() -> Self {
        ExceptionGate {
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Sets how long to wait for threads to leave the overwritten bytes before giving up.
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Checks `writes` as [`ThreadSafety::check`] does, against the given dispatch code
    /// instead of the code of the loaded ntdll.
    ///
    /// A tool that maps another build of ntdll, to plan hooks on it,
    /// passes the [`exception_dispatch_code`] of that build.
    pub fn check_with(&self, writes: &[PatchWrite], dispatch_code: &[AddressRange]) -> Result<()> {
        check_gates(writes, 1).map_err(|error| error.in_strategy(self.name()))?;
        for write in writes.iter().filter(|write| write.is_entered_directly()) {
            let written = range(write);
            if dispatch_code.iter().any(|dispatch| dispatch.overlaps(&written)) {
                return Err(Error::new(ErrorKind::ExceptionDispatch)
                    .in_strategy(self.name())
                    .at(write.address));
            }
        }
        Ok(())
    }
}

impl Default for ExceptionGate {
    fn default() -> Self {
        ExceptionGate::new()
    }
}

impl ThreadSafety for ExceptionGate {
    fn name(&self) -> &'static str {
        "ExceptionGate"
    }

    /// Also refuses to gate code that ntdll runs while it dispatches an exception (see [`exception_dispatch_code`]):
    /// a thread sent there by a gate would hit a gate again before it reached the handler,
    /// and again, until its stack ran out.
    fn check(&self, context: &CheckContext<'_>, writes: &[PatchWrite]) -> Result<()> {
        let code = DISPATCH_CODE.get_or_try_init(|| {
            // SAFETY: ntdll is never unloaded; commits run after initialisation, when the module list is stable.
            let ntdll = unsafe { find_module("ntdll.dll") }
                .ok_or(Error::new(ErrorKind::Unsupported).in_strategy(self.name()))?;
            exception_dispatch_code(context, ntdll)
        })?;
        self.check_with(writes, code)
    }

    unsafe fn apply(&self, system: &dyn SystemCalls, writes: &[PatchWrite], _moves: &[ThreadMove]) -> Result<()> {
        // SAFETY: forwarded from the caller.
        unsafe { gated_write(system, writes, &[GATE_BYTE], self.timeout, &GateTable) }
            .map_err(|error| error.in_strategy(self.name()))
    }
}

/// The code ntdll runs while it dispatches an exception,
/// found on the first check and kept, because ntdll is never unloaded.
static DISPATCH_CODE: Once<Vec<AddressRange>> = Once::new();

/// The most functions [`exception_dispatch_code`] walks before it gives up.
const MAX_DISPATCH_FUNCTIONS: usize = 4096;

/// The ranges of every function that may run while the ntdll at `ntdll` dispatches an exception and resumes the thread.
///
/// They are the functions reachable from `KiUserExceptionDispatcher`, the entry point the kernel sends exceptions to,
/// through direct calls and jumps, and through the pointers that `[rip+x]` operands read, as those pointers stand now.
/// That includes the function Control Flow Guard checks indirect calls with.
/// It is more than the code that runs before the vectored handlers,
/// because it includes the structured exception handling that runs only when they all decline.
/// Calls through registers are not followed, so the functions other vectored handlers call are not included.
/// A function the function table cannot bound counts as its first byte.
pub fn exception_dispatch_code(context: &CheckContext<'_>, ntdll: u64) -> Result<Vec<AddressRange>> {
    // SAFETY: the caller passes the base of a loaded ntdll image, which stays loaded.
    let dispatcher = unsafe { find_export(ntdll, "KiUserExceptionDispatcher") }
        .ok_or(Error::new(ErrorKind::Unsupported).in_strategy("ExceptionGate"))?;
    let mut ranges: Vec<AddressRange> = Vec::new();
    let mut walked: Vec<u64> = Vec::new();
    let mut worklist: Vec<u64> = Vec::new();
    fallible::push(&mut worklist, dispatcher)?;
    while let Some(function) = worklist.pop() {
        if function == 0 || walked.contains(&function) || ranges.iter().any(|range| range.contains(function)) {
            continue;
        }
        if walked.len() >= MAX_DISPATCH_FUNCTIONS {
            return Err(Error::new(ErrorKind::Unsupported).in_strategy("ExceptionGate"));
        }
        fallible::push(&mut walked, function)?;
        let Some(code) = function_code(context.architecture, context.system, context.functions, function)? else {
            if let Some(first_byte) = AddressRange::with_len(function, 1) {
                fallible::push(&mut ranges, first_byte)?;
            }
            continue;
        };
        let walk = context.architecture.walk(
            context.system,
            &WalkRequest {
                ranges: &code.ranges,
                entries: &code.entries,
            },
        )?;
        for range in code.ranges {
            fallible::push(&mut ranges, range)?;
        }
        for callee in walk.callees {
            fallible::push(&mut worklist, callee)?;
        }
        for pointer in walk.callee_pointers {
            let Ok(bytes) = read_memory(context.system, pointer, 8) else {
                continue;
            };
            if let Ok(bytes) = <[u8; 8]>::try_from(bytes.as_slice()) {
                fallible::push(&mut worklist, u64::from_le_bytes(bytes))?;
            }
        }
    }
    sort::sort_by_key(&mut ranges, |range| range.start);
    Ok(ranges)
}

/// One gate the handler knows about.
struct Gate {
    address: AtomicU64,
    /// Where a thread that hits an active gate continues.
    redirect: AtomicU64,
    state: AtomicU8,
}

impl Gate {
    const FREE: u8 = 0;
    const ACTIVE: u8 = 1;
    /// The gate is gone; a fault the handler still receives for this address is late, and re-runs the instruction now there.
    const RETIRED: u8 = 2;

    const fn new() -> Self {
        Gate {
            address: AtomicU64::new(0),
            redirect: AtomicU64::new(0),
            state: AtomicU8::new(Self::FREE),
        }
    }
}

/// Retired gates stay in the table until it wraps around, long after any late fault could arrive.
const GATE_COUNT: usize = 256;
static GATES: [Gate; GATE_COUNT] = [const { Gate::new() }; GATE_COUNT];
static NEXT_GATE: AtomicUsize = AtomicUsize::new(0);

/// Registers gates with the handler. Commits are serialized, so only one commit changes the table at a time.
struct GateTable;

impl GateEvents for GateTable {
    fn before_gating(&self, system: &dyn SystemCalls, writes: &[PatchWrite]) -> Result<()> {
        if writes.len() > GATE_COUNT / 2 {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        ensure_handler(system)?;
        for write in writes.iter().filter(|write| write.is_entered_directly()) {
            let gate = take_gate();
            gate.address.store(write.address, Ordering::Relaxed);
            gate.redirect.store(write.equivalent_code, Ordering::Relaxed);
            gate.state.store(Gate::ACTIVE, Ordering::Release);
        }
        Ok(())
    }

    fn finished(&self, writes: &[PatchWrite]) {
        for gate in &GATES {
            let address = gate.address.load(Ordering::Relaxed);
            if gate.state.load(Ordering::Acquire) == Gate::ACTIVE && writes.iter().any(|write| write.address == address)
            {
                gate.state.store(Gate::RETIRED, Ordering::Release);
            }
        }
    }
}

/// The next table entry that is not active, in round-robin order, so retired entries are reused oldest first.
/// At most half the table is active at a time, so the search ends.
fn take_gate() -> &'static Gate {
    loop {
        let index = NEXT_GATE.fetch_add(1, Ordering::Relaxed) % GATE_COUNT;
        if let Some(gate) = GATES.get(index)
            && gate.state.load(Ordering::Acquire) != Gate::ACTIVE
        {
            return gate;
        }
    }
}

#[repr(C)]
struct ExceptionPointers {
    record: *const u8,
    context: *mut u8,
}

/// The vectored exception handler, reached through the stub.
///
/// It neither allocates nor takes locks: the faulting thread may hold any lock.
unsafe extern "system" fn handle_exception(pointers: *mut ExceptionPointers) -> i32 {
    // SAFETY: Windows passes valid exception pointers to vectored handlers,
    // and the code at a gate's address is never unmapped while sidestep's hooks exist.
    unsafe {
        let pointers = &*pointers;
        let record = pointers.record;
        let code = *(record as *const u32);
        let address = *(record.add(EXCEPTION_RECORD_ADDRESS) as *const u64);
        let may_be_a_gate = match code {
            STATUS_PRIVILEGED_INSTRUCTION => true,
            STATUS_ACCESS_VIOLATION => is_general_protection(record),
            _ => false,
        };
        if !may_be_a_gate {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        for gate in &GATES {
            if gate.address.load(Ordering::Relaxed) != address {
                continue;
            }
            let state = gate.state.load(Ordering::Acquire);
            let byte = core::ptr::read_volatile(address as *const u8);
            // Either fault form counts here: a thread can hit one commit's gate,
            // have the kernel decode after that gate is replaced, and reach the handler after the next commit gated the address again.
            // The thread has executed nothing at the address, so the equivalent code is still where it continues.
            if state == Gate::ACTIVE && byte == GATE_BYTE {
                let redirect = gate.redirect.load(Ordering::Relaxed);
                *(pointers.context.add(CONTEXT_RIP) as *mut u64) = redirect;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            if state != Gate::FREE && byte != GATE_BYTE {
                // A late fault: the thread hit the gate, but the gate was replaced before the handler (or the kernel) saw it.
                // Running the instruction now at the address is what the thread would have done had it arrived a moment later.
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        EXCEPTION_CONTINUE_SEARCH
    }
}

/// Returns whether an access violation came from a general-protection fault rather than from a memory access.
///
/// `hlt` raises a general-protection fault, and the kernel decodes the faulting instruction to name it.
/// If the gate was replaced before the kernel decoded it, the kernel sees an ordinary instruction
/// and reports an access violation instead, with `u64::MAX` as the faulting data address.
///
/// # Safety
///
/// `record` must point at a valid `EXCEPTION_RECORD`.
unsafe fn is_general_protection(record: *const u8) -> bool {
    // SAFETY: the caller guarantees a valid record; access violations carry two parameters.
    unsafe {
        let count = *(record.add(EXCEPTION_RECORD_PARAMETER_COUNT) as *const u32);
        count >= 2 && *(record.add(EXCEPTION_RECORD_PARAMETERS + 8) as *const u64) == u64::MAX
    }
}

/// The registered stub's memory.
struct HandlerStub {
    /// The 8-byte slot the stub jumps through.
    slot: u64,
    /// Code that returns `EXCEPTION_CONTINUE_SEARCH`.
    fallback: u64,
}

static HANDLER: Once<HandlerStub> = Once::new();

fn ensure_handler(system: &dyn SystemCalls) -> Result<()> {
    HANDLER.get_or_try_init(|| install_handler(system)).map(|_| ())
}

fn install_handler(system: &dyn SystemCalls) -> Result<HandlerStub> {
    const NAME: &str = "ExceptionGate";
    let granularity = system.allocation_granularity();
    let page = system.page_size();
    let handler = handle_exception as unsafe extern "system" fn(*mut ExceptionPointers) -> i32 as usize as u64;

    // Any address works, since the stub jumps through a slot; searching near the handler keeps the search short.
    let block = find_free_block(system, Displacement::Rel32.window(handler), handler, granularity)?;
    // The block holds at least two pages: the stub and the fallback in the first, the slot at the start of the second.
    let code = AddressRange::with_len(block, page)
        .filter(|_| page.checked_mul(2).is_some_and(|two_pages| two_pages <= granularity))
        .ok_or(Error::new(ErrorKind::Unsupported).in_strategy(NAME))?;
    system.allocate(block, granularity, Protection::ReadWrite)?;
    let slot = code.end;
    let fallback = block.wrapping_add(16);
    // SAFETY: the block was just committed read-write, and nothing runs it yet.
    unsafe {
        // jmp [rip + (slot - (block + 6))]
        let displacement = page.wrapping_sub(6) as i32;
        let jump = [0xFF, 0x25];
        core::ptr::copy_nonoverlapping(jump.as_ptr(), block as *mut u8, 2);
        core::ptr::write_unaligned(block.wrapping_add(2) as *mut i32, displacement);
        // xor eax, eax; ret
        core::ptr::copy_nonoverlapping([0x31, 0xC0, 0xC3].as_ptr(), fallback as *mut u8, 3);
        core::ptr::write_volatile(slot as *mut u64, handler);
    }
    system.protect(code, Protection::ReadExecute)?;
    let _ = system.flush_instruction_cache(code);

    type AddHandler = unsafe extern "system" fn(u32, *const c_void) -> *mut c_void;
    // SAFETY: ntdll is never unloaded; the module list is stable enough here because commits run after initialisation.
    let ntdll = unsafe { find_module("ntdll.dll") }.ok_or(Error::new(ErrorKind::Unsupported).in_strategy(NAME))?;
    // SAFETY: ntdll is a loaded 64-bit image.
    let add = unsafe { find_export(ntdll, "RtlAddVectoredExceptionHandler") }
        .ok_or(Error::new(ErrorKind::Unsupported).in_strategy(NAME))?;
    // SAFETY: RtlAddVectoredExceptionHandler has this signature.
    let add = unsafe { core::mem::transmute::<u64, AddHandler>(add) };
    // SAFETY: the stub is executable and stays allocated for the life of the process.
    let registration = unsafe { add(1, block as *const c_void) };
    if registration.is_null() {
        return Err(Error::new(ErrorKind::NoMemory).in_strategy(NAME));
    }
    // Referencing `_tls_used` makes the linker emit the TLS directory that runs `on_module_event`.
    // SAFETY: `_tls_used` is the CRT's TLS directory, which the linker provides.
    let _ = unsafe { core::ptr::read_volatile(&raw const _tls_used) };
    Ok(HandlerStub { slot, fallback })
}

unsafe extern "C" {
    static _tls_used: u8;
}

/// Points the stub at the fallback when this module unloads, so the registered handler never runs unloaded code.
unsafe extern "system" fn on_module_event(_module: *mut c_void, reason: u32, _reserved: *mut c_void) {
    if reason == DLL_PROCESS_DETACH
        && let Some(stub) = HANDLER.get()
    {
        // SAFETY: the slot is an aligned 8-byte cell in memory that is never freed.
        unsafe { AtomicU64::from_ptr(stub.slot as *mut u64) }.store(stub.fallback, Ordering::Release);
    }
}

#[used]
#[unsafe(link_section = ".CRT$XLB")]
static ON_MODULE_EVENT: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = on_module_event;

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::NtdllExports;

    /// Calls the handler as Windows would, for a fault at `address`, and returns its verdict and the context's new RIP.
    fn deliver(code: u32, address: u64) -> (i32, u64) {
        deliver_with_data_address(code, address, 0)
    }

    fn deliver_with_data_address(code: u32, address: u64, data_address: u64) -> (i32, u64) {
        let mut record = [0u8; 0x98];
        record[..4].copy_from_slice(&code.to_le_bytes());
        record[EXCEPTION_RECORD_PARAMETER_COUNT..EXCEPTION_RECORD_PARAMETER_COUNT + 4]
            .copy_from_slice(&2u32.to_le_bytes());
        let data = EXCEPTION_RECORD_PARAMETERS + 8;
        record[data..data + 8].copy_from_slice(&data_address.to_le_bytes());
        record[EXCEPTION_RECORD_ADDRESS..EXCEPTION_RECORD_ADDRESS + 8].copy_from_slice(&address.to_le_bytes());
        let mut context = std::vec![0u8; 0x4D0];
        context[CONTEXT_RIP..CONTEXT_RIP + 8].copy_from_slice(&address.to_le_bytes());
        let mut pointers = ExceptionPointers {
            record: record.as_ptr(),
            context: context.as_mut_ptr(),
        };
        // SAFETY: the pointers describe a well-formed record and context.
        let verdict = unsafe { handle_exception(&mut pointers) };
        (
            verdict,
            u64::from_le_bytes(context[CONTEXT_RIP..CONTEXT_RIP + 8].try_into().unwrap()),
        )
    }

    /// Only this test touches the gate table and the stub in this test binary, so its steps cannot interleave with others.
    #[test]
    fn handler_redirects_reruns_and_passes_on() {
        let system = NtdllExports::resolve().unwrap();
        ensure_handler(&system).unwrap();

        let gated = [GATE_BYTE];
        let gated_address = gated.as_ptr() as u64;
        let patched = [0xE9u8];
        let patched_address = patched.as_ptr() as u64;
        let active = take_gate();
        active.address.store(gated_address, Ordering::Relaxed);
        active.redirect.store(0x1234_5678, Ordering::Relaxed);
        active.state.store(Gate::ACTIVE, Ordering::Release);
        let retired = take_gate();
        retired.address.store(patched_address, Ordering::Relaxed);
        retired.state.store(Gate::RETIRED, Ordering::Release);

        assert_eq!(
            deliver(STATUS_PRIVILEGED_INSTRUCTION, gated_address),
            (EXCEPTION_CONTINUE_EXECUTION, 0x1234_5678)
        );
        assert_eq!(
            deliver(STATUS_PRIVILEGED_INSTRUCTION, patched_address),
            (EXCEPTION_CONTINUE_EXECUTION, patched_address),
            "a late fault at a former gate re-runs the byte now there"
        );
        assert_eq!(
            deliver_with_data_address(STATUS_ACCESS_VIOLATION, patched_address, u64::MAX),
            (EXCEPTION_CONTINUE_EXECUTION, patched_address),
            "a late fault the kernel decoded after the gate was replaced"
        );
        assert_eq!(
            deliver_with_data_address(STATUS_ACCESS_VIOLATION, patched_address, 0x1000).0,
            EXCEPTION_CONTINUE_SEARCH
        );
        assert_eq!(
            deliver(STATUS_PRIVILEGED_INSTRUCTION, 0x10),
            (EXCEPTION_CONTINUE_SEARCH, 0x10)
        );
        assert_eq!(
            deliver(STATUS_ACCESS_VIOLATION, gated_address).0,
            EXCEPTION_CONTINUE_SEARCH
        );

        active.state.store(Gate::FREE, Ordering::Release);
        retired.state.store(Gate::FREE, Ordering::Release);

        // Unloading points the registered stub at the fallback.
        let stub = HANDLER.get().unwrap();
        // SAFETY: the slot is an aligned cell in memory that is never freed.
        let slot = unsafe { AtomicU64::from_ptr(stub.slot as *mut u64) };
        let handler = slot.load(Ordering::Acquire);
        // SAFETY: the callback takes no pointers it dereferences.
        unsafe { on_module_event(core::ptr::null_mut(), DLL_PROCESS_DETACH, core::ptr::null_mut()) };
        assert_eq!(slot.load(Ordering::Acquire), stub.fallback);
        type Fallback = unsafe extern "system" fn(*mut ExceptionPointers) -> i32;
        // SAFETY: the fallback ignores its argument and returns EXCEPTION_CONTINUE_SEARCH.
        let fallback = unsafe { core::mem::transmute::<u64, Fallback>(stub.fallback) };
        // SAFETY: as above.
        assert_eq!(unsafe { fallback(core::ptr::null_mut()) }, EXCEPTION_CONTINUE_SEARCH);
        slot.store(handler, Ordering::Release);
    }
}
