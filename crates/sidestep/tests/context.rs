//! End-to-end context-hook tests: each hooks an instruction in the middle of an assembly function and calls it.
//!
//! Each target keeps a value in a register across the hooked instruction,
//! so the result shows whether the entry code preserved it, or applied the callback's change to it.

#![cfg(all(windows, target_arch = "x86_64"))]

use core::hint::black_box;
use core::sync::atomic::{AtomicU64, Ordering};
use sidestep::{Context, ContextHook, ContextHooks, NearPool, NtdllExports, PlainWrite, Sidestep};
use std::sync::Arc;

core::arch::global_asm!(
    ".text",
    // The sites that need padding use the 5-byte nop, nop dword ptr [rax + rax + 0], written as bytes.
    // Returns rcx + rdx + 0x10, with 0x55 on top of the stack at the site.
    ".globl sidestep_context_add",
    "sidestep_context_add:",
    "    push 0x55",
    "    mov rax, rcx",
    ".globl sidestep_context_add_site",
    "sidestep_context_add_site:",
    "    add rax, rdx",
    "    add rax, 0x10",
    "    add rsp, 8",
    "    ret",
    // Returns rcx, kept in xmm1 across the site.
    ".globl sidestep_context_xmm",
    "sidestep_context_xmm:",
    "    movq xmm1, rcx",
    ".globl sidestep_context_xmm_site",
    "sidestep_context_xmm_site:",
    "    .byte 0x0F, 0x1F, 0x44, 0x00, 0x00",
    "    movq rax, xmm1",
    "    ret",
    // The same, for the hook that does not save vector registers.
    ".globl sidestep_context_xmm_unsaved",
    "sidestep_context_xmm_unsaved:",
    "    movq xmm1, rcx",
    ".globl sidestep_context_xmm_unsaved_site",
    "sidestep_context_xmm_unsaved_site:",
    "    .byte 0x0F, 0x1F, 0x44, 0x00, 0x00",
    "    movq rax, xmm1",
    "    ret",
    // Returns rcx, kept in the upper half of ymm1 across the site. Needs AVX.
    ".globl sidestep_context_ymm",
    "sidestep_context_ymm:",
    "    movq xmm2, rcx",
    "    vinsertf128 ymm1, ymm1, xmm2, 1",
    ".globl sidestep_context_ymm_site",
    "sidestep_context_ymm_site:",
    "    .byte 0x0F, 0x1F, 0x44, 0x00, 0x00",
    "    vextractf128 xmm0, ymm1, 1",
    "    movq rax, xmm0",
    "    vzeroupper",
    "    ret",
    // Returns whether rcx < rdx, unsigned, kept in the carry flag across the site.
    ".globl sidestep_context_below",
    "sidestep_context_below:",
    "    xor eax, eax",
    "    cmp rcx, rdx",
    ".globl sidestep_context_below_site",
    "sidestep_context_below_site:",
    "    .byte 0x0F, 0x1F, 0x44, 0x00, 0x00",
    "    setb al",
    "    ret",
    // Returns rcx; the site is hooked and removed repeatedly.
    ".globl sidestep_context_count",
    "sidestep_context_count:",
    ".globl sidestep_context_count_site",
    "sidestep_context_count_site:",
    "    mov rax, rcx",
    "    .byte 0x0F, 0x1F, 0x44, 0x00, 0x00",
    "    ret",
);

type Binary = unsafe extern "C" fn(u64, u64) -> u64;

unsafe extern "C" {
    fn sidestep_context_add(a: u64, b: u64) -> u64;
    fn sidestep_context_add_site();
    fn sidestep_context_xmm(a: u64, b: u64) -> u64;
    fn sidestep_context_xmm_site();
    fn sidestep_context_xmm_unsaved(a: u64, b: u64) -> u64;
    fn sidestep_context_xmm_unsaved_site();
    fn sidestep_context_ymm(a: u64, b: u64) -> u64;
    fn sidestep_context_ymm_site();
    fn sidestep_context_below(a: u64, b: u64) -> u64;
    fn sidestep_context_below_site();
    fn sidestep_context_count(a: u64, b: u64) -> u64;
    fn sidestep_context_count_site();
}

fn hooks() -> &'static Sidestep {
    static HOOKS: spin::Once<Sidestep> = spin::Once::new();
    HOOKS.call_once(|| sidestep::new(NtdllExports::resolve().expect("ntdll resolves"), NearPool::new()).expect("the instance is created"))
}

fn call(function: Binary, a: u64, b: u64) -> u64 {
    // SAFETY: every target is a two-argument function returning a u64.
    unsafe { black_box(function)(a, b) }
}

fn install(
    hook: &'static ContextHook,
    site: unsafe extern "C" fn(),
    save_vector_registers: bool,
    callback: impl Fn(&mut Context) + Send + Sync + 'static,
) {
    let mut transaction = hooks().transaction();
    // SAFETY: each site starts whole instructions that no branch in its function targets, and nothing else calls them.
    let options = unsafe { transaction.install_context_hook(hook, site as usize as u64, callback) }.unwrap();
    if !save_vector_registers {
        options.without_vector_registers();
    }
    transaction.prepare().unwrap().commit(&PlainWrite).unwrap();
}

fn remove(hook: &'static ContextHook) {
    let mut transaction = hooks().transaction();
    transaction.remove(hook).unwrap();
    transaction.prepare().unwrap().commit(&PlainWrite).unwrap();
}

/// Reads the stack pointer where the compiler guarantees it is aligned for a call.
fn stack_pointer() -> u64 {
    let rsp: u64;
    // SAFETY: reads a register; without `nostack`, Rust aligns the stack pointer for the block.
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp) };
    rsp
}

static ADD: ContextHook = ContextHook::new();

#[test]
fn reads_and_changes_registers_in_the_middle_of_a_function() {
    let target = sidestep_context_add as Binary;
    assert_eq!(call(target, 1, 2), 0x13);
    let site = sidestep_context_add_site as unsafe extern "C" fn() as usize as u64;
    let misaligned = Arc::new(AtomicU64::new(0));
    let seen = misaligned.clone();
    install(&ADD, sidestep_context_add_site, false, move |context| {
        assert_eq!(context.rip, site);
        assert_eq!(context.rax, context.rcx);
        // SAFETY: rsp is the interrupted code's stack pointer, and the target pushed 0x55 there.
        assert_eq!(unsafe { *(context.rsp as *const u64) }, 0x55);
        assert!(context.vector_state().is_null());
        seen.fetch_add(stack_pointer() % 16, Ordering::Relaxed);
        context.rdx *= 100;
    });
    assert_eq!(call(target, 1, 2), 1 + 200 + 0x10);
    assert_eq!(misaligned.load(Ordering::Relaxed), 0);
    remove(&ADD);
    assert_eq!(call(target, 1, 2), 0x13);
}

static XMM: ContextHook = ContextHook::new();

#[test]
fn preserves_and_changes_xmm_registers() {
    let target = sidestep_context_xmm as Binary;
    install(&XMM, sidestep_context_xmm_site, true, |context| {
        let value = context.xmm(1).unwrap() as u64;
        // SAFETY: zeroes a register that the ABI lets a callee change.
        unsafe { core::arch::asm!("xorps xmm1, xmm1", out("xmm1") _) };
        if value == 7 {
            *context.xmm_mut(1).unwrap() = 8;
        }
    });
    assert_eq!(call(target, 0x1234_5678_9ABC, 0), 0x1234_5678_9ABC);
    assert_eq!(call(target, 7, 0), 8);
    remove(&XMM);
}

static XMM_UNSAVED: ContextHook = ContextHook::new();

#[test]
fn leaves_vector_registers_to_the_callback_when_told_to() {
    let target = sidestep_context_xmm_unsaved as Binary;
    install(&XMM_UNSAVED, sidestep_context_xmm_unsaved_site, false, |context| {
        assert!(context.xmm(1).is_none());
        // SAFETY: as in `preserves_and_changes_xmm_registers`.
        unsafe { core::arch::asm!("xorps xmm1, xmm1", out("xmm1") _) };
    });
    assert_eq!(call(target, 3, 0), 0);
    remove(&XMM_UNSAVED);
}

static YMM: ContextHook = ContextHook::new();

#[test]
fn preserves_the_upper_halves_of_ymm_registers() {
    if !std::arch::is_x86_feature_detected!("avx") {
        return;
    }
    let target = sidestep_context_ymm as Binary;
    install(&YMM, sidestep_context_ymm_site, true, |_| {
        // SAFETY: clears the upper halves of every ymm register, which the ABI lets a callee do; the CPU has AVX.
        unsafe { core::arch::asm!("vzeroupper", out("xmm1") _) };
    });
    assert_eq!(call(target, 0xFEED_F00D, 0), 0xFEED_F00D);
    remove(&YMM);
}

static BELOW: ContextHook = ContextHook::new();

#[test]
fn preserves_and_changes_flags() {
    const CARRY: u64 = 1;
    let target = sidestep_context_below as Binary;
    install(&BELOW, sidestep_context_below_site, false, |context| {
        // SAFETY: compares a register with itself, which clears the carry flag; inline assembly may change flags.
        unsafe { core::arch::asm!("cmp {0}, {0}", in(reg) 0u64) };
        if context.rcx == 99 {
            context.rflags |= CARRY;
        }
    });
    assert_eq!(call(target, 1, 2), 1);
    assert_eq!(call(target, 2, 1), 0);
    assert_eq!(call(target, 99, 1), 1);
    remove(&BELOW);
}

static COUNT: ContextHook = ContextHook::new();

#[test]
fn pause_resume_remove_and_reinstall() {
    let target = sidestep_context_count as Binary;
    let calls = Arc::new(AtomicU64::new(0));
    for _ in 0..3 {
        let counter = calls.clone();
        calls.store(0, Ordering::Relaxed);
        install(&COUNT, sidestep_context_count_site, true, move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(call(target, 5, 0), 5);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        COUNT.pause().unwrap();
        assert!(COUNT.is_paused());
        assert_eq!(call(target, 5, 0), 5);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        COUNT.resume().unwrap();
        assert_eq!(call(target, 5, 0), 5);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        remove(&COUNT);
        assert!(!COUNT.is_installed());
        assert_eq!(call(target, 5, 0), 5);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }
    // Each committed install keeps its closure, and with it a reference to the counter.
    assert_eq!(Arc::strong_count(&calls), 4);
}

static MOVE_RIP: ContextHook = ContextHook::new();

/// Set in the child process that `changing_rip_ends_the_process` starts.
const CHILD_VARIABLE: &str = "SIDESTEP_CONTEXT_TEST_CHILD";

#[test]
fn changing_rip_ends_the_process() {
    /// `STATUS_STACK_BUFFER_OVERRUN`, the exit code of a process that called `__fastfail`.
    const FAST_FAIL_EXIT_CODE: u32 = 0xC000_0409;
    if std::env::var_os(CHILD_VARIABLE).is_some() {
        install(&MOVE_RIP, sidestep_context_count_site, false, |context| {
            context.rip += 3
        });
        call(sidestep_context_count as Binary, 1, 0);
        unreachable!("the entry code ends the process when rip changes");
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "changing_rip_ends_the_process", "--test-threads=1"])
        .env(CHILD_VARIABLE, "1")
        .output()
        .unwrap()
        .status;
    assert_eq!(status.code().map(|code| code as u32), Some(FAST_FAIL_EXIT_CODE));
}
