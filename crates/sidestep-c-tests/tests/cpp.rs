//! Runs the C++ tests in `tests/cpp/wrapper.cpp` against functions written here in assembly.
//!
//! Each C++ test returns 0 when it passes, or the line of the first check that failed.

#![cfg(all(windows, target_arch = "x86_64"))]

use core::ffi::c_void;
use std::sync::Mutex;

// The build script links the C++ test functions into this crate's library.
use sidestep_c_tests as _;

core::arch::global_asm!(
    ".text",
    // Aligned, so the spin gate's 2 bytes never cross a cache line.
    ".p2align 4",
    // Returns rcx + rdx, behind a 5-byte first instruction with no relative operands.
    ".globl sidestep_cpp_add",
    "sidestep_cpp_add:",
    "    mov [rsp + 8], rbx",
    "    lea eax, [rcx + rdx]",
    "    ret",
    // Returns rcx + rdx + 16; the site adds rdx.
    ".globl sidestep_cpp_context",
    "sidestep_cpp_context:",
    "    mov rax, rcx",
    ".globl sidestep_cpp_context_site",
    "sidestep_cpp_context_site:",
    "    add rax, rdx",
    "    add rax, 0x10",
    "    ret",
    // Returns rcx + rdx, with eight int3 bytes of padding before it.
    ".p2align 4",
    "    .space 8, 0xCC",
    ".globl sidestep_cpp_padded",
    "sidestep_cpp_padded:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    ret",
);

type Binary = unsafe extern "C" fn(i32, i32) -> i32;

unsafe extern "C" {
    fn sidestep_cpp_add(a: i32, b: i32) -> i32;
    fn sidestep_cpp_context(a: i32, b: i32) -> i32;
    static sidestep_cpp_context_site: u8;
    fn sidestep_cpp_padded(a: i32, b: i32) -> i32;

    fn sidestep_cpp_test_detour(target: Binary) -> i32;
    fn sidestep_cpp_test_lambda(target: Binary, site: *const c_void) -> i32;
    fn sidestep_cpp_test_results() -> i32;
    fn sidestep_cpp_test_padding(padded: Binary) -> i32;
}

/// The C++ tests share one instance, which the first test to run creates.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn run(test: impl FnOnce() -> i32) {
    let _serialized = ONE_AT_A_TIME.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    assert_eq!(test(), 0, "the check at this line of tests/cpp/wrapper.cpp failed");
}

#[test]
fn detour() {
    // SAFETY: the target is this file's assembly function, which only this test hooks.
    run(|| unsafe { sidestep_cpp_test_detour(sidestep_cpp_add) });
}

#[test]
fn lambda_context_hook() {
    // SAFETY: as above.
    run(|| unsafe { sidestep_cpp_test_lambda(sidestep_cpp_context, (&raw const sidestep_cpp_context_site).cast()) });
}

#[test]
fn results() {
    // SAFETY: the test hooks nothing.
    run(|| unsafe { sidestep_cpp_test_results() });
}

#[test]
fn padding_shape() {
    // SAFETY: the target is this file's assembly function, which only this test hooks,
    // and the 5 bytes before it are int3 padding.
    run(|| unsafe { sidestep_cpp_test_padding(sidestep_cpp_padded) });
}
