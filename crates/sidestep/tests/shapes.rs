//! End-to-end tests of the patch shapes: each hooks a function in this test process, calls it,
//! and checks the bytes the shape wrote and what removal restored.

#![cfg(all(windows, target_arch = "x86_64"))]

use core::hint::black_box;
use sidestep::{
    Absolute14, Detour, ErrorKind, IndirectSlot, InstallOptions, NearPool, NtdllExports, PlainWrite, Rel32,
    SHORT_JUMP_TO_PADDING, Sidestep, SuspendAndRelocate,
};

core::arch::global_asm!(
    ".text",
    // Eight int3 bytes of padding before the target, which starts with a 2-byte instruction.
    ".balign 16",
    "    .space 8, 0xCC",
    ".globl sidestep_shape_padded",
    "sidestep_shape_padded:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    ret",
    // Follows the previous function's code directly, so the gap before it holds code, not padding.
    ".globl sidestep_shape_after_code",
    "sidestep_shape_after_code:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    ret",
    // 15 bytes of stores before anything that depends on its address, for Absolute14.
    ".globl sidestep_shape_long",
    "sidestep_shape_long:",
    "    mov [rsp + 8], rbx",
    "    mov [rsp + 16], rsi",
    "    mov [rsp + 24], rdi",
    "    lea eax, [rcx + rdx]",
    "    ret",
    // Targets for IndirectSlot, with and without a given slot.
    ".globl sidestep_shape_switch",
    "sidestep_shape_switch:",
    "    mov [rsp + 8], rbx",
    "    lea eax, [rcx + rdx]",
    "    ret",
    ".globl sidestep_shape_slot",
    "sidestep_shape_slot:",
    "    mov [rsp + 8], rbx",
    "    lea eax, [rcx + rdx]",
    "    ret",
    ".data",
    ".balign 8",
    ".globl sidestep_shape_slot_memory",
    "sidestep_shape_slot_memory:",
    "    .quad 0x1122334455667788",
);

type Binary = unsafe extern "C" fn(i32, i32) -> i32;

unsafe extern "C" {
    fn sidestep_shape_padded(a: i32, b: i32) -> i32;
    fn sidestep_shape_after_code(a: i32, b: i32) -> i32;
    fn sidestep_shape_long(a: i32, b: i32) -> i32;
    fn sidestep_shape_switch(a: i32, b: i32) -> i32;
    fn sidestep_shape_slot(a: i32, b: i32) -> i32;
    static mut sidestep_shape_slot_memory: u64;
}

fn hooks() -> &'static Sidestep {
    static HOOKS: spin::Once<Sidestep> = spin::Once::new();
    HOOKS.call_once(|| {
        sidestep::new(NtdllExports::resolve().expect("ntdll resolves"), NearPool::new())
            .expect("the instance is created")
    })
}

fn call(function: Binary, a: i32, b: i32) -> i32 {
    // SAFETY: every target is a two-argument function returning an i32.
    unsafe { black_box(function)(a, b) }
}

fn bytes(address: u64, len: usize) -> Vec<u8> {
    // SAFETY: the tests read only code and data of this process that stay mapped.
    unsafe { core::slice::from_raw_parts(address as *const u8, len) }.to_vec()
}

/// Installs `detour` with `configure`, returns the addresses and lengths the commit wrote, and commits.
fn install(
    detour: &'static Detour<Binary>,
    target: Binary,
    function: Binary,
    configure: impl FnOnce(&mut InstallOptions),
) -> Vec<(u64, usize)> {
    let mut transaction = hooks().transaction();
    // SAFETY: the targets are this file's assembly functions, which nothing else calls, and the detours match them.
    configure(unsafe { transaction.install(detour, target, function) }.unwrap());
    let plan = transaction.prepare().unwrap();
    let writes = plan
        .writes()
        .iter()
        .map(|write| (write.address, write.new.len()))
        .collect();
    plan.commit(&PlainWrite).unwrap();
    writes
}

fn remove(detour: &'static Detour<Binary>) {
    let mut transaction = hooks().transaction();
    transaction.remove(detour).unwrap();
    transaction.prepare().unwrap().commit(&PlainWrite).unwrap();
}

/// Checks that the hook works, pauses and resumes, and that removal restores the target.
fn exercise(detour: &'static Detour<Binary>, target: Binary) {
    assert_eq!(call(target, 2, 3), 50);
    assert_eq!(call(detour.original().unwrap(), 2, 3), 5);
    detour.pause().unwrap();
    assert_eq!(call(target, 2, 3), 5);
    detour.resume().unwrap();
    assert_eq!(call(target, 2, 3), 50);
}

macro_rules! detour_times_ten {
    ($detour:ident, $function:ident) => {
        static $detour: Detour<Binary> = Detour::new();
        unsafe extern "C" fn $function(a: i32, b: i32) -> i32 {
            // SAFETY: the detour runs only once its hook is installed.
            unsafe { $detour.original().unwrap()(a, b) * 10 }
        }
    };
}

detour_times_ten!(PADDED, padded_detour);

#[test]
fn short_jump_to_given_padding_restores_the_padding_on_removal() {
    let target = sidestep_shape_padded as Binary;
    let padding = target as usize as u64 - 5;
    let before = bytes(padding, 7);
    assert_eq!(before, [0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0x89, 0xC8]);

    for _ in 0..2 {
        let writes = install(&PADDED, target, padded_detour, |options| {
            options.patch_shape(&SHORT_JUMP_TO_PADDING);
            // SAFETY: the five bytes are int3 padding that no code runs.
            unsafe { options.patch_shape_address(padding) };
        });
        assert_eq!(writes, [(padding, 5), (target as usize as u64, 2)]);
        // jmp -7 from the target's end lands on the padding, which holds a jmp rel32.
        assert_eq!(bytes(target as usize as u64, 2), [0xEB, 0xF9]);
        assert_eq!(bytes(padding, 1), [0xE9]);
        exercise(&PADDED, target);
        remove(&PADDED);
        assert_eq!(call(target, 2, 3), 5);
        assert_eq!(bytes(padding, 7), before, "removal restores the padding and the target");
    }
}

detour_times_ten!(AFTER_CODE, after_code_detour);

#[test]
fn short_jump_finds_no_padding_after_code() {
    let mut transaction = hooks().transaction();
    // SAFETY: as in `install`.
    unsafe { transaction.install(&AFTER_CODE, sidestep_shape_after_code as Binary, after_code_detour) }
        .unwrap()
        .patch_shape(&SHORT_JUMP_TO_PADDING);
    let error = transaction.prepare().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::NoPadding);
}

detour_times_ten!(LONG, long_detour);

#[test]
fn absolute14_jumps_through_the_address_after_it() {
    let target = sidestep_shape_long as Binary;
    let original = bytes(target as usize as u64, 15);
    let writes = install(&LONG, target, long_detour, |options| {
        options.patch_shape(&Absolute14);
    });
    // The patch covers the three 5-byte stores; the last byte is int3.
    assert_eq!(writes, [(target as usize as u64, 15)]);
    let patched = bytes(target as usize as u64, 15);
    assert_eq!(patched[..6], [0xFF, 0x25, 0, 0, 0, 0]);
    assert_eq!(patched[14], 0xCC);
    exercise(&LONG, target);
    remove(&LONG);
    assert_eq!(bytes(target as usize as u64, 15), original);
    assert_eq!(call(target, 2, 3), 5);
}

detour_times_ten!(SWITCH, switch_detour);

#[test]
fn indirect_slot_without_an_address_jumps_through_the_switch() {
    let target = sidestep_shape_switch as Binary;
    let writes = install(&SWITCH, target, switch_detour, |options| {
        options.patch_shape(&IndirectSlot);
    });
    assert_eq!(writes, [(target as usize as u64, 8)]);
    let patched = bytes(target as usize as u64, 6);
    assert_eq!(patched[..2], [0xFF, 0x25]);
    // The slot the jump reads holds the detour itself, so calls skip the stub.
    let displacement = i32::from_le_bytes(patched[2..6].try_into().unwrap());
    let slot = (target as usize as u64 + 6).wrapping_add(displacement as i64 as u64);
    assert_eq!(bytes(slot, 8), (switch_detour as Binary as usize as u64).to_le_bytes());
    exercise(&SWITCH, target);
    remove(&SWITCH);
    assert_eq!(call(target, 2, 3), 5);
}

detour_times_ten!(SLOT, slot_detour);

#[test]
fn indirect_slot_with_an_address_stores_the_stub_there_and_restores_it() {
    let target = sidestep_shape_slot as Binary;
    let slot = (&raw mut sidestep_shape_slot_memory) as u64;
    let writes = install(&SLOT, target, slot_detour, |options| {
        options.patch_shape(&IndirectSlot);
        // SAFETY: nothing else uses the slot.
        unsafe { options.patch_shape_address(slot) };
    });
    assert_eq!(writes, [(slot, 8), (target as usize as u64, 8)]);
    let stub = u64::from_le_bytes(bytes(slot, 8).try_into().unwrap());
    assert_ne!(stub, 0x1122_3344_5566_7788);
    // The stub is `jmp [rip+switch]`.
    assert_eq!(bytes(stub, 2), [0xFF, 0x25]);
    exercise(&SLOT, target);
    remove(&SLOT);
    assert_eq!(bytes(slot, 8), 0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(call(target, 2, 3), 5);
}

detour_times_ten!(REFUSED, refused_detour);

#[test]
fn shapes_that_take_no_address_refuse_one() {
    for shape in [&Rel32 as &dyn sidestep::PatchShape, &Absolute14] {
        let mut transaction = hooks().transaction();
        // SAFETY: as in `install`; the plan is never committed.
        let options = unsafe { transaction.install(&REFUSED, sidestep_shape_after_code as Binary, refused_detour) };
        let options = options.unwrap().patch_shape(shape);
        // SAFETY: the address is never written: planning refuses it.
        unsafe { options.patch_shape_address(0x1000) };
        assert_eq!(transaction.prepare().err().unwrap().kind(), ErrorKind::InvalidArgument);
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
    fn GetProcAddress(module: *mut core::ffi::c_void, name: *const u8) -> *mut core::ffi::c_void;
}

type QueryTimerResolution = unsafe extern "system" fn(*mut u32, *mut u32, *mut u32) -> i32;
static QUERY_TIMER_RESOLUTION: Detour<QueryTimerResolution> = Detour::new();

unsafe extern "system" fn query_timer_resolution_detour(
    minimum: *mut u32,
    maximum: *mut u32,
    current: *mut u32,
) -> i32 {
    // SAFETY: the detour runs only once its hook is installed, and forwards the caller's pointers.
    let status = unsafe { QUERY_TIMER_RESOLUTION.original().unwrap()(minimum, maximum, current) };
    // SAFETY: the original wrote `current` on success, and the caller passed a valid pointer.
    unsafe { *current = 7 };
    status
}

#[test]
fn short_jump_finds_padding_before_a_system_call_stub() {
    let name: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    // SAFETY: ntdll is loaded in every process; the names are NUL-terminated.
    let target = unsafe {
        GetProcAddress(
            GetModuleHandleW(name.as_ptr()),
            c"NtQueryTimerResolution".as_ptr().cast(),
        )
    };
    assert!(!target.is_null());
    // SAFETY: the export has this signature.
    let target = unsafe { core::mem::transmute::<*mut core::ffi::c_void, QueryTimerResolution>(target) };
    let query = || {
        let (mut minimum, mut maximum, mut current) = (0, 0, 0);
        // SAFETY: the three pointers are valid for writing.
        let status = unsafe { black_box(target)(&mut minimum, &mut maximum, &mut current) };
        assert_eq!(status, 0);
        current
    };
    let stub = target as usize as u64;
    // The stub before this one ends with an 8-byte `nop`, the last 5 bytes of which become the padding jump.
    let before = bytes(stub - 5, 8);
    assert_ne!(query(), 7);

    let mut transaction = hooks().transaction();
    // SAFETY: the detour has the export's signature and calls the original.
    unsafe { transaction.install(&QUERY_TIMER_RESOLUTION, target, query_timer_resolution_detour) }
        .unwrap()
        .patch_shape(&SHORT_JUMP_TO_PADDING);
    let plan = transaction.prepare().unwrap();
    let writes: Vec<_> = plan
        .writes()
        .iter()
        .map(|write| (write.address, write.new.len()))
        .collect();
    // `mov r10, rcx` is 3 bytes: the short jump and one int3.
    assert_eq!(writes, [(stub - 5, 5), (stub, 3)]);
    // Other test threads may call into ntdll meanwhile.
    plan.commit(&SuspendAndRelocate::all_threads()).unwrap();
    assert_eq!(query(), 7);

    let mut transaction = hooks().transaction();
    transaction.remove(&QUERY_TIMER_RESOLUTION).unwrap();
    transaction
        .prepare()
        .unwrap()
        .commit(&SuspendAndRelocate::all_threads())
        .unwrap();
    assert_ne!(query(), 7);
    assert_eq!(bytes(stub - 5, 8), before);
}
