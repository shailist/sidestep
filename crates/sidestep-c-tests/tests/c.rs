//! Runs the C tests in `tests/c/api.c` against functions written here in assembly.
//!
//! Each C test returns 0 when it passes, or the line of the first check that failed.

#![cfg(all(windows, target_arch = "x86_64"))]

use core::ffi::c_void;
use std::sync::Mutex;

// The build script links the C test functions into this crate's library.
use sidestep_c_tests as _;

core::arch::global_asm!(
    ".text",
    ".p2align 4",
    // Returns rcx + rdx, behind a 5-byte first instruction with no relative operands.
    ".globl sidestep_c_add",
    "sidestep_c_add:",
    "    mov [rsp + 8], rbx",
    "    lea eax, [rcx + rdx]",
    "    ret",
    // The same, for the test of rejected arguments.
    ".globl sidestep_c_add_unhooked",
    "sidestep_c_add_unhooked:",
    "    mov [rsp + 8], rbx",
    "    lea eax, [rcx + rdx]",
    "    ret",
    // Returns rcx + rdx + 16; the site adds rdx.
    ".globl sidestep_c_context",
    "sidestep_c_context:",
    "    mov rax, rcx",
    ".globl sidestep_c_context_site",
    "sidestep_c_context_site:",
    "    add rax, rdx",
    "    add rax, 0x10",
    "    ret",
    // Returns rcx, kept in xmm1 across the site, which is the 5-byte nop.
    ".globl sidestep_c_xmm",
    "sidestep_c_xmm:",
    "    movq xmm1, rcx",
    ".globl sidestep_c_xmm_site",
    "sidestep_c_xmm_site:",
    "    .byte 0x0F, 0x1F, 0x44, 0x00, 0x00",
    "    movq rax, xmm1",
    "    ret",
    // Returns rcx + rdx, with eight int3 bytes of padding before it.
    ".p2align 4",
    "    .space 8, 0xCC",
    ".globl sidestep_c_padded",
    "sidestep_c_padded:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    ret",
    // Returns rcx + rdx, behind 8 bytes of instructions with no relative operands.
    ".globl sidestep_c_through_switch",
    "sidestep_c_through_switch:",
    "    mov [rsp + 8], rbx",
    "    lea eax, [rcx + rdx]",
    "    ret",
);

type Binary = unsafe extern "C" fn(i32, i32) -> i32;
type Unary = unsafe extern "C" fn(u64) -> u64;

unsafe extern "C" {
    fn sidestep_c_add(a: i32, b: i32) -> i32;
    fn sidestep_c_add_unhooked(a: i32, b: i32) -> i32;
    fn sidestep_c_context(a: i32, b: i32) -> i32;
    static sidestep_c_context_site: u8;
    fn sidestep_c_xmm(value: u64) -> u64;
    static sidestep_c_xmm_site: u8;
    fn sidestep_c_padded(a: i32, b: i32) -> i32;
    fn sidestep_c_through_switch(a: i32, b: i32) -> i32;

    fn sidestep_c_test_detour(target: Binary) -> i32;
    fn sidestep_c_test_rejected_arguments(target: Binary) -> i32;
    fn sidestep_c_test_context_hook(target: Binary, site: *const c_void) -> i32;
    fn sidestep_c_test_vector_registers(target: Unary, site: *const c_void) -> i32;
    fn sidestep_c_test_context_accessors() -> i32;
    fn sidestep_c_test_patch_shapes(padded: Binary, through_switch: Binary) -> i32;
    fn sidestep_c_test_checks(target: Binary, committed_by_spin_gate: *const c_void) -> i32;
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *const c_void;
}

/// The C tests share one instance, which the first test to run creates.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn run(test: impl FnOnce() -> i32) {
    let _serialized = ONE_AT_A_TIME.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    assert_eq!(test(), 0, "the check at this line of tests/c/api.c failed");
}

#[test]
fn detour() {
    // SAFETY: the target is this file's assembly function, which only this test hooks.
    run(|| unsafe { sidestep_c_test_detour(sidestep_c_add) });
}

#[test]
fn rejected_arguments() {
    // SAFETY: as above.
    run(|| unsafe { sidestep_c_test_rejected_arguments(sidestep_c_add_unhooked) });
}

#[test]
fn context_hook() {
    // SAFETY: as above.
    run(|| unsafe { sidestep_c_test_context_hook(sidestep_c_context, (&raw const sidestep_c_context_site).cast()) });
}

#[test]
fn vector_registers() {
    // SAFETY: as above.
    run(|| unsafe { sidestep_c_test_vector_registers(sidestep_c_xmm, (&raw const sidestep_c_xmm_site).cast()) });
}

#[test]
fn context_accessors() {
    // SAFETY: the test only calls the accessors on a context of its own.
    run(|| unsafe { sidestep_c_test_context_accessors() });
}

#[test]
fn patch_shapes() {
    // SAFETY: the targets are this file's assembly functions, which only this test hooks,
    // and the 5 bytes before `sidestep_c_padded` are int3 padding.
    run(|| unsafe { sidestep_c_test_patch_shapes(sidestep_c_padded, sidestep_c_through_switch) });
}

#[test]
fn checks() {
    // SAFETY: both names are NUL-terminated, and ntdll is loaded in every process.
    let get_context = unsafe {
        GetProcAddress(
            GetModuleHandleA(c"ntdll.dll".as_ptr().cast()),
            c"NtGetContextThread".as_ptr().cast(),
        )
    };
    assert!(!get_context.is_null());
    // SAFETY: the test plans hooks but commits none, so neither target is patched.
    run(|| unsafe { sidestep_c_test_checks(sidestep_c_add_unhooked, get_context) });
}
