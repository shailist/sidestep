//! The default system-call strategy: ntdll's exports, found without `GetProcAddress`.

use super::{pe::find_export, peb};
use alloc::vec::Vec;
use core::ffi::c_void;
use sidestep_core::os::{Protection, Region, RegionState, SystemCalls, ThreadHandle, ThreadRegisters};
use sidestep_core::{AddressRange, Error, ErrorKind, Result, fallible};

type NtStatus = i32;
type Handle = *mut c_void;

const CURRENT_PROCESS: Handle = -1isize as Handle;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_FREE: u32 = 0x10000;

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_WRITECOPY: u32 = 0x08;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

const THREAD_SUSPEND_RESUME: u32 = 0x0002;
const THREAD_GET_CONTEXT: u32 = 0x0008;
const THREAD_SET_CONTEXT: u32 = 0x0010;
const THREAD_QUERY_INFORMATION: u32 = 0x0040;
const THREAD_ACCESS: u32 = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION;

const STATUS_NO_MORE_ENTRIES: NtStatus = 0x8000_001A_u32 as NtStatus;
/// The exit status of a thread that is still running.
const STATUS_PENDING: NtStatus = 0x103;

const SYSTEM_BASIC_INFORMATION: u32 = 0;
const MEMORY_BASIC_INFORMATION: u32 = 0;
const THREAD_BASIC_INFORMATION: u32 = 0;

const CONTEXT_CONTROL: u32 = 0x0010_0001;
const CONTEXT_FLAGS: usize = 0x30;
const CONTEXT_RSP: usize = 0x98;
const CONTEXT_RIP: usize = 0xF8;

/// The x64 `CONTEXT` structure, kept as bytes on the stack so that reading a thread allocates nothing.
#[repr(C, align(16))]
struct Context([u8; 0x4D0]);

impl Context {
    fn new(flags: u32) -> Self {
        let mut context = Context([0; 0x4D0]);
        if let Some(field) = context.0.get_mut(CONTEXT_FLAGS..).and_then(|rest| rest.first_chunk_mut::<4>()) {
            *field = flags.to_le_bytes();
        }
        context
    }

    /// Reads the 8-byte field at `offset`; every offset used is a constant inside the structure.
    fn read_u64(&self, offset: usize) -> u64 {
        let field = self.0.get(offset..).and_then(|rest| rest.first_chunk::<8>());
        field.map_or(0, |field| u64::from_le_bytes(*field))
    }

    fn write_u64(&mut self, offset: usize, value: u64) {
        if let Some(field) = self.0.get_mut(offset..).and_then(|rest| rest.first_chunk_mut::<8>()) {
            *field = value.to_le_bytes();
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct MemoryBasicInformation {
    base_address: usize,
    allocation_base: usize,
    allocation_protect: u32,
    partition_id: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

#[repr(C)]
#[derive(Default)]
struct SystemBasicInformation {
    reserved: u32,
    timer_resolution: u32,
    page_size: u32,
    number_of_physical_pages: u32,
    lowest_physical_page_number: u32,
    highest_physical_page_number: u32,
    allocation_granularity: u32,
    minimum_user_mode_address: usize,
    maximum_user_mode_address: usize,
    active_processors_affinity_mask: usize,
    number_of_processors: i8,
}

#[repr(C)]
#[derive(Default)]
struct ThreadBasicInformation {
    exit_status: NtStatus,
    teb_base_address: usize,
    unique_process: usize,
    unique_thread: usize,
    affinity_mask: usize,
    priority: i32,
    base_priority: i32,
}

macro_rules! ntdll_functions {
    ($($field:ident = $name:literal: fn($($argument:ty),*);)*) => {
        /// The ntdll functions sidestep calls, resolved once.
        #[derive(Clone, Copy)]
        struct Functions {
            $($field: unsafe extern "system" fn($($argument),*) -> NtStatus,)*
        }

        impl Functions {
            /// The names of the functions, as ntdll exports them.
            const NAMES: &[&str] = &[$($name),*];

            /// # Safety
            ///
            /// `ntdll` must be the base of the loaded ntdll image.
            unsafe fn resolve(ntdll: u64) -> Result<Self> {
                Ok(Functions {
                    $($field: {
                        // SAFETY: the caller guarantees `ntdll` is the loaded ntdll image.
                        let address = unsafe { find_export(ntdll, $name) }
                            .ok_or(Error::new(ErrorKind::Unsupported).in_strategy("NtdllExports"))?;
                        // SAFETY: ntdll exports this name with this signature on every supported Windows version.
                        unsafe { core::mem::transmute::<u64, unsafe extern "system" fn($($argument),*) -> NtStatus>(address) }
                    },)*
                })
            }

            /// Whether calling any of the functions may run code in `range`.
            fn run_code_in(&self, range: AddressRange) -> bool {
                false $(|| stub_range(self.$field as usize as u64).is_none_or(|stub| stub.overlaps(&range)))*
            }
        }
    };
}

/// The code a call to an ntdll system-call stub at `address` runs.
///
/// Every stub sidestep calls is a system-call stub, which runs only its own 32-byte slot:
/// on Windows 11 the slot holds `mov r10, rcx`, `mov eax, number`, a test for the `int 2e` path,
/// `syscall`, `ret`, `int 2e`, `ret` and a `nop` up to the next stub.
fn stub_range(address: u64) -> Option<AddressRange> {
    const STUB_LEN: u64 = 32;
    AddressRange::with_len(address, STUB_LEN)
}

ntdll_functions! {
    allocate_virtual_memory = "NtAllocateVirtualMemory": fn(Handle, *mut usize, usize, *mut usize, u32, u32);
    free_virtual_memory = "NtFreeVirtualMemory": fn(Handle, *mut usize, *mut usize, u32);
    protect_virtual_memory = "NtProtectVirtualMemory": fn(Handle, *mut usize, *mut usize, u32, *mut u32);
    query_virtual_memory = "NtQueryVirtualMemory": fn(Handle, usize, u32, *mut c_void, usize, *mut usize);
    flush_instruction_cache = "NtFlushInstructionCache": fn(Handle, usize, usize);
    flush_process_write_buffers = "NtFlushProcessWriteBuffers": fn();
    query_system_information = "NtQuerySystemInformation": fn(u32, *mut c_void, u32, *mut u32);
    get_next_thread = "NtGetNextThread": fn(Handle, Handle, u32, u32, u32, *mut Handle);
    query_information_thread = "NtQueryInformationThread": fn(Handle, u32, *mut c_void, u32, *mut u32);
    suspend_thread = "NtSuspendThread": fn(Handle, *mut u32);
    resume_thread = "NtResumeThread": fn(Handle, *mut u32);
    get_context_thread = "NtGetContextThread": fn(Handle, *mut c_void);
    set_context_thread = "NtSetContextThread": fn(Handle, *mut c_void);
    yield_execution = "NtYieldExecution": fn();
    close = "NtClose": fn(Handle);
}

/// The default [`SystemCalls`] strategy: calls ntdll's exported functions.
///
/// It finds ntdll through the PEB and parses its export table itself, so it works when kernel32 is hooked.
/// It calls through any hook placed on the ntdll functions themselves.
#[derive(Clone, Copy)]
pub struct NtdllExports {
    functions: Functions,
    page_size: u64,
    allocation_granularity: u64,
}

impl NtdllExports {
    const NAME: &'static str = "NtdllExports";

    /// Finds ntdll and resolves the functions sidestep uses.
    ///
    /// Call it while no other thread is loading or unloading modules, for example during initialisation.
    pub fn resolve() -> Result<Self> {
        // SAFETY: the documented precondition matches `find_module`'s; ntdll is never unloaded.
        let ntdll = unsafe { peb::find_module("ntdll.dll") }
            .ok_or(Error::new(ErrorKind::Unsupported).in_strategy(Self::NAME))?;
        // SAFETY: `ntdll` is the base of the loaded ntdll image.
        let functions = unsafe { Functions::resolve(ntdll) }?;
        let mut info = SystemBasicInformation::default();
        // SAFETY: the buffer is a SYSTEM_BASIC_INFORMATION of the size passed.
        let status = unsafe {
            (functions.query_system_information)(
                SYSTEM_BASIC_INFORMATION,
                (&raw mut info).cast(),
                size_of::<SystemBasicInformation>() as u32,
                core::ptr::null_mut(),
            )
        };
        check(status, ErrorKind::Unsupported)?;
        Ok(NtdllExports {
            functions,
            page_size: info.page_size as u64,
            allocation_granularity: info.allocation_granularity as u64,
        })
    }
}

impl NtdllExports {
    /// The code that calls into the ntdll image at `ntdll` would run:
    /// the system-call stub of each function this strategy calls, resolved in that image.
    ///
    /// [`SystemCalls::runs_code_in`] answers from the same stubs in the loaded ntdll.
    /// A tool that maps another build of ntdll, to plan hooks on it, uses this to answer for that build.
    ///
    /// # Safety
    ///
    /// `ntdll` must be the base of a whole ntdll image in memory, mapped as the loader maps it.
    pub unsafe fn code_in_image(ntdll: u64) -> Result<Vec<AddressRange>> {
        let mut ranges = fallible::vec_with_capacity(Functions::NAMES.len())?;
        for name in Functions::NAMES {
            // SAFETY: forwarded from the caller.
            let address = unsafe { find_export(ntdll, name) }
                .ok_or(Error::new(ErrorKind::Unsupported).in_strategy(Self::NAME))?;
            let stub = stub_range(address).ok_or(Error::new(ErrorKind::InvalidArgument).at(address))?;
            fallible::push(&mut ranges, stub)?;
        }
        Ok(ranges)
    }

    fn basic_information(&self, thread: ThreadHandle) -> Result<ThreadBasicInformation> {
        let mut info = ThreadBasicInformation::default();
        // SAFETY: the buffer is a THREAD_BASIC_INFORMATION of the size passed.
        let status = unsafe {
            (self.functions.query_information_thread)(
                thread.0 as Handle,
                THREAD_BASIC_INFORMATION,
                (&raw mut info).cast(),
                size_of::<ThreadBasicInformation>() as u32,
                core::ptr::null_mut(),
            )
        };
        check(status, ErrorKind::ThreadOperation)?;
        Ok(info)
    }
}

/// The interrupt time, in units of 100 ns since boot, read from the shared user data page without a system call.
fn interrupt_time() -> u64 {
    const INTERRUPT_TIME_LOW: usize = 0x7FFE_0008;
    const INTERRUPT_TIME_HIGH_1: usize = 0x7FFE_000C;
    const INTERRUPT_TIME_HIGH_2: usize = 0x7FFE_0010;
    loop {
        // SAFETY: the kernel maps KUSER_SHARED_DATA read-only at 0x7FFE0000 in every process.
        // It writes the high part twice, around the low part, so equal high parts mean a consistent read.
        let (high_1, low, high_2) = unsafe {
            (
                core::ptr::read_volatile(INTERRUPT_TIME_HIGH_1 as *const u32),
                core::ptr::read_volatile(INTERRUPT_TIME_LOW as *const u32),
                core::ptr::read_volatile(INTERRUPT_TIME_HIGH_2 as *const u32),
            )
        };
        if high_1 == high_2 {
            return ((high_1 as u64) << 32) | low as u64;
        }
    }
}

fn check(status: NtStatus, kind: ErrorKind) -> Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        Err(Error::new(kind).with_os_status(status).in_strategy(NtdllExports::NAME))
    }
}

fn to_windows(protection: Protection) -> u32 {
    match protection {
        Protection::NoAccess => PAGE_NOACCESS,
        Protection::Read => PAGE_READONLY,
        Protection::ReadWrite => PAGE_READWRITE,
        Protection::ReadExecute => PAGE_EXECUTE_READ,
        Protection::ReadWriteExecute => PAGE_EXECUTE_READWRITE,
        Protection::WriteCopy => PAGE_WRITECOPY,
        Protection::ExecuteWriteCopy => PAGE_EXECUTE_WRITECOPY,
        Protection::Other(value) => value,
    }
}

fn from_windows(protection: u32) -> Protection {
    match protection {
        PAGE_NOACCESS => Protection::NoAccess,
        PAGE_READONLY => Protection::Read,
        PAGE_READWRITE => Protection::ReadWrite,
        PAGE_EXECUTE_READ => Protection::ReadExecute,
        PAGE_EXECUTE_READWRITE => Protection::ReadWriteExecute,
        PAGE_WRITECOPY => Protection::WriteCopy,
        PAGE_EXECUTE_WRITECOPY => Protection::ExecuteWriteCopy,
        // Guard pages and execute-only pages stay `Other`, so they never count as readable.
        other => Protection::Other(other),
    }
}

impl SystemCalls for NtdllExports {
    fn page_size(&self) -> u64 {
        self.page_size
    }

    fn allocation_granularity(&self) -> u64 {
        self.allocation_granularity
    }

    fn query(&self, address: u64) -> Result<Region> {
        let mut info = MemoryBasicInformation::default();
        // SAFETY: the buffer is a MEMORY_BASIC_INFORMATION of the size passed.
        let status = unsafe {
            (self.functions.query_virtual_memory)(
                CURRENT_PROCESS,
                address as usize,
                MEMORY_BASIC_INFORMATION,
                (&raw mut info).cast(),
                size_of::<MemoryBasicInformation>(),
                core::ptr::null_mut(),
            )
        };
        check(status, ErrorKind::InvalidArgument).map_err(|error| error.at(address))?;
        let state = match info.state {
            MEM_FREE => RegionState::Free,
            MEM_RESERVE => RegionState::Reserved,
            _ => RegionState::Committed,
        };
        let start = info.base_address as u64;
        let range = AddressRange::with_len(start, info.region_size as u64)
            .ok_or(Error::new(ErrorKind::InvalidArgument).at(address))?;
        let allocation_start = if state == RegionState::Free {
            start
        } else {
            info.allocation_base as u64
        };
        Ok(Region {
            range,
            allocation_start,
            state,
            protection: from_windows(info.protect),
        })
    }

    fn allocate(&self, address: u64, size: u64, protection: Protection) -> Result<()> {
        let mut base = address as usize;
        let mut region_size = size as usize;
        // SAFETY: both pointers refer to locals; the kernel validates the address range.
        let status = unsafe {
            (self.functions.allocate_virtual_memory)(
                CURRENT_PROCESS,
                &mut base,
                0,
                &mut region_size,
                MEM_COMMIT | MEM_RESERVE,
                to_windows(protection),
            )
        };
        check(status, ErrorKind::NoMemory).map_err(|error| error.at(address))?;
        if base as u64 != address {
            // The kernel rounds the base down to the allocation granularity; the caller asked for an aligned one.
            let _ = self.free(base as u64);
            return Err(Error::new(ErrorKind::InvalidArgument)
                .at(address)
                .in_strategy(Self::NAME));
        }
        Ok(())
    }

    fn free(&self, address: u64) -> Result<()> {
        let mut base = address as usize;
        let mut size = 0usize;
        // SAFETY: both pointers refer to locals; MEM_RELEASE with size 0 releases the whole allocation.
        let status =
            unsafe { (self.functions.free_virtual_memory)(CURRENT_PROCESS, &mut base, &mut size, MEM_RELEASE) };
        check(status, ErrorKind::InvalidArgument).map_err(|error| error.at(address))
    }

    fn protect(&self, range: AddressRange, protection: Protection) -> Result<Protection> {
        let mut base = range.start as usize;
        let mut size = range.len() as usize;
        let mut old = 0u32;
        // SAFETY: all pointers refer to locals; the kernel validates the range.
        let status = unsafe {
            (self.functions.protect_virtual_memory)(
                CURRENT_PROCESS,
                &mut base,
                &mut size,
                to_windows(protection),
                &mut old,
            )
        };
        check(status, ErrorKind::MemoryProtection).map_err(|error| error.at(range.start))?;
        Ok(from_windows(old))
    }

    fn flush_instruction_cache(&self, range: AddressRange) -> Result<()> {
        // SAFETY: flushing takes no pointers the kernel writes through.
        let status = unsafe {
            (self.functions.flush_instruction_cache)(CURRENT_PROCESS, range.start as usize, range.len() as usize)
        };
        check(status, ErrorKind::MemoryProtection).map_err(|error| error.at(range.start))
    }

    /// Microsoft documents that `NtFlushProcessWriteBuffers`' kernel32 wrapper interrupts every processor
    /// in the process's affinity; each returns from the interrupt with `iret`, which Intel lists as serializing.
    fn serialize_processors(&self) {
        // SAFETY: the call takes no arguments.
        let _ = unsafe { (self.functions.flush_process_write_buffers)() };
    }

    fn next_thread(&self, previous: Option<ThreadHandle>) -> Result<Option<ThreadHandle>> {
        let previous = previous.map_or(core::ptr::null_mut(), |handle| handle.0 as Handle);
        let mut next: Handle = core::ptr::null_mut();
        // SAFETY: `next` is a local; `previous` is a handle this strategy returned, or null.
        let status =
            unsafe { (self.functions.get_next_thread)(CURRENT_PROCESS, previous, THREAD_ACCESS, 0, 0, &mut next) };
        if status == STATUS_NO_MORE_ENTRIES {
            return Ok(None);
        }
        check(status, ErrorKind::ThreadOperation)?;
        Ok(Some(ThreadHandle(next as usize)))
    }

    fn thread_id(&self, thread: ThreadHandle) -> Result<u32> {
        Ok(self.basic_information(thread)?.unique_thread as u32)
    }

    fn has_exited(&self, thread: ThreadHandle) -> Result<bool> {
        Ok(self.basic_information(thread)?.exit_status != STATUS_PENDING)
    }

    fn current_thread_id(&self) -> u32 {
        peb::current_thread_id()
    }

    fn suspend(&self, thread: ThreadHandle) -> Result<()> {
        // SAFETY: the previous-count pointer may be null.
        let status = unsafe { (self.functions.suspend_thread)(thread.0 as Handle, core::ptr::null_mut()) };
        check(status, ErrorKind::ThreadOperation)
    }

    fn resume(&self, thread: ThreadHandle) -> Result<()> {
        // SAFETY: the previous-count pointer may be null.
        let status = unsafe { (self.functions.resume_thread)(thread.0 as Handle, core::ptr::null_mut()) };
        check(status, ErrorKind::ThreadOperation)
    }

    fn registers(&self, thread: ThreadHandle) -> Result<ThreadRegisters> {
        let mut context = Context::new(CONTEXT_CONTROL);
        // SAFETY: `context` is an aligned CONTEXT whose flags ask only for the control registers.
        let status = unsafe { (self.functions.get_context_thread)(thread.0 as Handle, (&raw mut context).cast()) };
        check(status, ErrorKind::ThreadOperation)?;
        Ok(ThreadRegisters {
            instruction_pointer: context.read_u64(CONTEXT_RIP),
            stack_pointer: context.read_u64(CONTEXT_RSP),
        })
    }

    fn set_instruction_pointer(&self, thread: ThreadHandle, address: u64) -> Result<()> {
        let mut context = Context::new(CONTEXT_CONTROL);
        // SAFETY: as in `registers`.
        let status = unsafe { (self.functions.get_context_thread)(thread.0 as Handle, (&raw mut context).cast()) };
        check(status, ErrorKind::ThreadOperation)?;
        context.write_u64(CONTEXT_RIP, address);
        // SAFETY: `context` holds the thread's own control registers with only RIP changed.
        let status = unsafe { (self.functions.set_context_thread)(thread.0 as Handle, (&raw mut context).cast()) };
        check(status, ErrorKind::ThreadOperation)
    }

    fn close(&self, thread: ThreadHandle) {
        // SAFETY: `thread` is a handle this strategy returned; closing an invalid handle only fails.
        unsafe { (self.functions.close)(thread.0 as Handle) };
    }

    fn now(&self) -> u64 {
        interrupt_time()
    }

    fn yield_now(&self) {
        // SAFETY: NtYieldExecution takes no arguments.
        unsafe { (self.functions.yield_execution)() };
    }

    fn runs_code_in(&self, range: AddressRange) -> bool {
        self.functions.run_code_in(range)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use sidestep_core::Displacement;
    use sidestep_core::near::find_free_block;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    fn code_address() -> u64 {
        code_address as fn() -> u64 as usize as u64
    }

    #[test]
    fn resolves_and_reports_page_sizes() {
        let system = NtdllExports::resolve().unwrap();
        assert_eq!(system.page_size(), 0x1000);
        assert_eq!(system.allocation_granularity(), 0x10000);
    }

    #[test]
    fn queries_its_own_code() {
        let system = NtdllExports::resolve().unwrap();
        let region = system.query(code_address()).unwrap();
        assert_eq!(region.state, RegionState::Committed);
        assert_eq!(region.protection, Protection::ReadExecute);
        assert!(region.range.contains(code_address()));
    }

    #[test]
    fn allocates_near_code_writes_and_frees() {
        let system = NtdllExports::resolve().unwrap();
        let near = code_address();
        let window = Displacement::Rel32.window(near);
        let block = find_free_block(&system, window, near, 0x10000).unwrap();
        assert!(Displacement::Rel32.reaches(near, block));
        system.allocate(block, 0x10000, Protection::ReadWrite).unwrap();
        // SAFETY: the block was just committed read-write.
        unsafe { (block as *mut u8).write_volatile(0xC3) };
        let range = AddressRange::with_len(block, 0x1000).unwrap();
        assert_eq!(
            system.protect(range, Protection::ReadExecute).unwrap(),
            Protection::ReadWrite
        );
        system.flush_instruction_cache(range).unwrap();
        system.serialize_processors();
        assert_eq!(system.query(block).unwrap().protection, Protection::ReadExecute);
        system.free(block).unwrap();
        assert_eq!(system.query(block).unwrap().state, RegionState::Free);
    }

    #[test]
    fn finds_suspends_and_reads_another_thread() {
        let system = NtdllExports::resolve().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let id = Arc::new(AtomicU32::new(0));
        let worker = {
            let (stop, id) = (stop.clone(), id.clone());
            std::thread::spawn(move || {
                id.store(peb::current_thread_id(), Ordering::SeqCst);
                while !stop.load(Ordering::Relaxed) {
                    core::hint::spin_loop();
                }
            })
        };
        while id.load(Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }
        let wanted = id.load(Ordering::SeqCst);

        let mut found = None;
        let mut current = system.next_thread(None).unwrap();
        while let Some(handle) = current {
            if system.thread_id(handle).unwrap() == wanted {
                found = Some(handle);
                break;
            }
            current = system.next_thread(Some(handle)).unwrap();
            system.close(handle);
        }
        let handle = found.expect("the worker thread is enumerated");

        system.suspend(handle).unwrap();
        let first = system.registers(handle).unwrap();
        let second = system.registers(handle).unwrap();
        assert_eq!(first, second, "a suspended thread does not move");
        assert_ne!(first.instruction_pointer, 0);
        system.resume(handle).unwrap();
        system.close(handle);

        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
    }

    #[test]
    fn current_thread_id_matches_the_enumerated_id() {
        let system = NtdllExports::resolve().unwrap();
        let me = system.current_thread_id();
        let mut seen = false;
        let mut current = system.next_thread(None).unwrap();
        while let Some(handle) = current {
            seen |= system.thread_id(handle).unwrap() == me;
            current = system.next_thread(Some(handle)).unwrap();
            system.close(handle);
        }
        assert!(seen);
    }

    core::arch::global_asm!(
        ".text",
        ".globl sidestep_test_spin",
        "sidestep_test_spin:",
        // Spins until the byte at rcx is non-zero. The loop is the only code between the two labels.
        "2:  pause",
        "    cmp byte ptr [rcx], 0",
        "    je 2b",
        ".globl sidestep_test_spin_end",
        "sidestep_test_spin_end:",
        "    ret",
    );

    unsafe extern "C" {
        fn sidestep_test_spin(stop: *const AtomicBool);
        fn sidestep_test_spin_end();
    }

    fn find_thread(system: &NtdllExports, wanted: u32) -> ThreadHandle {
        let mut current = system.next_thread(None).unwrap();
        while let Some(handle) = current {
            if system.thread_id(handle).unwrap() == wanted {
                return handle;
            }
            current = system.next_thread(Some(handle)).unwrap();
            system.close(handle);
        }
        panic!("thread {wanted} not found");
    }

    /// Open question 2 of the design: the spin gate reads where running threads are without suspending them.
    /// A thread spinning in a three-instruction loop must always be seen inside the loop, never at a stale or torn address.
    #[test]
    fn reads_a_running_thread_consistently() {
        let system = NtdllExports::resolve().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let id = Arc::new(AtomicU32::new(0));
        let worker = {
            let (stop, id) = (stop.clone(), id.clone());
            std::thread::spawn(move || {
                id.store(peb::current_thread_id(), Ordering::SeqCst);
                // SAFETY: the loop reads the flag, which outlives the thread.
                unsafe { sidestep_test_spin(&*stop) };
            })
        };
        while id.load(Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }
        let handle = find_thread(&system, id.load(Ordering::SeqCst));
        let loop_range = AddressRange::new(
            sidestep_test_spin as unsafe extern "C" fn(*const AtomicBool) as usize as u64,
            sidestep_test_spin_end as unsafe extern "C" fn() as usize as u64,
        )
        .unwrap();

        // Wait until the worker has entered the loop.
        while !loop_range.contains(system.registers(handle).unwrap().instruction_pointer) {
            std::thread::yield_now();
        }
        let mut addresses = std::collections::BTreeSet::new();
        for _ in 0..20_000 {
            let rip = system.registers(handle).unwrap().instruction_pointer;
            assert!(
                loop_range.contains(rip),
                "read {rip:#X}, outside the loop {loop_range:X?}"
            );
            addresses.insert(rip);
        }
        stop.store(true, Ordering::SeqCst);
        worker.join().unwrap();
        system.close(handle);
        std::eprintln!("distinct instruction pointers seen in the loop: {addresses:X?}");
        assert!(
            addresses.len() > 1,
            "the thread was running, so more than one instruction should be seen"
        );
    }
}
