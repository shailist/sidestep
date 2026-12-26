//! Stress tests of the thread-safety protocols: threads call a target in a tight loop
//! while the main thread installs, pauses, resumes and removes a detour on it.
//!
//! Every call must return either the original result or the detour's, and the process must not crash.
//! The targets' first instructions are short, so the callers are often inside the overwritten bytes during a commit.

#![cfg(all(windows, target_arch = "x86_64"))]

use core::hint::black_box;
use sidestep::{
    Detour, ErrorKind, ExceptionGate, NearPool, NtdllExports, Sidestep, SpinGate, SuspendAndRelocate, ThreadSafety,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

core::arch::global_asm!(
    ".text",
    // Three instructions in the first 5 bytes; the first is 2 bytes long, as SpinGate needs.
    ".globl sidestep_stress_suspend",
    "sidestep_stress_suspend:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    ret",
    ".globl sidestep_stress_spin",
    "sidestep_stress_spin:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    ret",
    // A 1-byte first instruction, which only ExceptionGate and SuspendAndRelocate can handle.
    ".globl sidestep_stress_exception",
    "sidestep_stress_exception:",
    "    push rbx",
    "    mov eax, ecx",
    "    add eax, edx",
    "    pop rbx",
    "    ret",
    // The same shape as the spin target, for the exception gate.
    ".globl sidestep_stress_exception_2",
    "sidestep_stress_exception_2:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    ret",
    // Another 1-byte first instruction, for the test that SpinGate refuses it.
    ".globl sidestep_one_byte_first",
    "sidestep_one_byte_first:",
    "    push rbx",
    "    mov eax, ecx",
    "    add eax, edx",
    "    pop rbx",
    "    ret",
    // A call that is not the last overwritten instruction: call r8 (3 bytes), then lea (3 bytes).
    // r8 is the third argument, a function that only returns.
    ".globl sidestep_inner_call",
    "sidestep_inner_call:",
    "    call r8",
    "    lea eax, [rcx + rdx]",
    "    ret",
    ".globl sidestep_return",
    "sidestep_return:",
    "    ret",
);

type Binary = unsafe extern "C" fn(i32, i32) -> i32;

unsafe extern "C" {
    fn sidestep_stress_suspend(a: i32, b: i32) -> i32;
    fn sidestep_stress_spin(a: i32, b: i32) -> i32;
    fn sidestep_stress_exception(a: i32, b: i32) -> i32;
    fn sidestep_inner_call(a: i32, b: i32, callee: unsafe extern "C" fn()) -> i32;
    fn sidestep_return();
    fn sidestep_stress_exception_2(a: i32, b: i32) -> i32;
    fn sidestep_one_byte_first(a: i32, b: i32) -> i32;
}

fn hooks() -> &'static Sidestep {
    static HOOKS: spin::Once<Sidestep> = spin::Once::new();
    HOOKS.call_once(|| sidestep::new(NtdllExports::resolve().expect("ntdll resolves"), NearPool::new()))
}

const CALLERS: usize = 4;
const CYCLES: usize = 300;

/// Counts of calls that returned the original result and the detour's.
struct Outcome {
    original: u64,
    detoured: u64,
}

fn stress(target: Binary, detour: &'static Detour<Binary>, function: Binary, protocol: &dyn ThreadSafety) -> Outcome {
    let stop = Arc::new(AtomicBool::new(false));
    let original = Arc::new(AtomicU64::new(0));
    let detoured = Arc::new(AtomicU64::new(0));
    let callers: Vec<_> = (0..CALLERS)
        .map(|index| {
            let (stop, original, detoured) = (stop.clone(), original.clone(), detoured.clone());
            std::thread::spawn(move || {
                let (a, b) = (index as i32 + 1, 100);
                while !stop.load(Ordering::Relaxed) {
                    // SAFETY: the target takes two i32 arguments and returns an i32.
                    let result = unsafe { black_box(target)(a, b) };
                    if result == a + b {
                        original.fetch_add(1, Ordering::Relaxed);
                    } else if result == (a + b) * 10 {
                        detoured.fetch_add(1, Ordering::Relaxed);
                    } else {
                        panic!("call returned {result}, neither {} nor {}", a + b, (a + b) * 10);
                    }
                }
            })
        })
        .collect();

    for cycle in 0..CYCLES {
        let mut transaction = hooks().transaction();
        // SAFETY: the targets are this file's assembly functions, and the detours match their signature.
        unsafe { transaction.install(detour, target, function) }.unwrap();
        transaction
            .prepare()
            .unwrap()
            .commit(protocol)
            .unwrap_or_else(|failure| panic!("install {cycle} failed: {}", failure.error));
        if cycle % 3 == 0 {
            detour.pause().unwrap();
            detour.resume().unwrap();
        }
        std::thread::yield_now();
        let mut transaction = hooks().transaction();
        transaction.remove(detour);
        transaction
            .prepare()
            .unwrap()
            .commit(protocol)
            .unwrap_or_else(|failure| panic!("remove {cycle} failed: {}", failure.error));
    }

    stop.store(true, Ordering::Relaxed);
    for caller in callers {
        caller.join().expect("a caller saw a wrong result");
    }
    Outcome {
        original: original.load(Ordering::Relaxed),
        detoured: detoured.load(Ordering::Relaxed),
    }
}

macro_rules! detour_times_ten {
    ($detour:ident, $function:ident) => {
        static $detour: Detour<Binary> = Detour::new();
        unsafe extern "C" fn $function(a: i32, b: i32) -> i32 {
            // SAFETY: the detour runs only once its hook is installed.
            unsafe { $detour.original()(a, b) * 10 }
        }
    };
}

detour_times_ten!(SUSPEND, suspend_detour);
detour_times_ten!(SPIN, spin_detour);
detour_times_ten!(EXCEPTION, exception_detour);
detour_times_ten!(EXCEPTION_ON_SPIN_TARGET, exception_on_spin_target_detour);

#[test]
fn suspend_and_relocate_under_load() {
    let outcome = stress(
        sidestep_stress_suspend as Binary,
        &SUSPEND,
        suspend_detour,
        &SuspendAndRelocate::all_threads(),
    );
    assert!(
        outcome.original > 0 && outcome.detoured > 0,
        "both the original and the detour ran"
    );
}

#[test]
fn spin_gate_under_load() {
    let outcome = stress(sidestep_stress_spin as Binary, &SPIN, spin_detour, &SpinGate::new());
    assert!(
        outcome.original > 0 && outcome.detoured > 0,
        "both the original and the detour ran"
    );
}

#[test]
fn exception_gate_under_load() {
    let outcome = stress(
        sidestep_stress_exception as Binary,
        &EXCEPTION,
        exception_detour,
        &ExceptionGate::new(),
    );
    assert!(
        outcome.original > 0 && outcome.detoured > 0,
        "both the original and the detour ran"
    );
}

detour_times_ten!(SPIN_ON_SHORT, spin_on_short_detour);

#[test]
fn spin_gate_refuses_a_one_byte_first_instruction() {
    let mut transaction = hooks().transaction();
    // SAFETY: as in `stress`.
    unsafe { transaction.install(&SPIN_ON_SHORT, sidestep_one_byte_first as Binary, spin_on_short_detour) }.unwrap();
    let failure = transaction
        .prepare()
        .unwrap()
        .commit(&SpinGate::new())
        .expect_err("SpinGate needs 2 bytes");
    assert_eq!(failure.error.kind(), ErrorKind::Unsupported);
    let plan = failure.plan.expect("the plan is still valid");
    // The returned plan commits under another protocol without planning again.
    plan.commit(&ExceptionGate::new()).unwrap();
    assert!(SPIN_ON_SHORT.is_installed());
    let mut transaction = hooks().transaction();
    transaction.remove(&SPIN_ON_SHORT);
    transaction.prepare().unwrap().commit(&ExceptionGate::new()).unwrap();
}

type WithCallee = unsafe extern "C" fn(i32, i32, unsafe extern "C" fn()) -> i32;

static INNER_CALL: Detour<WithCallee> = Detour::new();
unsafe extern "C" fn inner_call_detour(a: i32, b: i32, callee: unsafe extern "C" fn()) -> i32 {
    // SAFETY: as in `detour_times_ten`.
    unsafe { INNER_CALL.original()(a, b, callee) + 1 }
}

#[test]
fn refuses_an_inner_call_unless_allowed() {
    let target = sidestep_inner_call as WithCallee;
    let callee = sidestep_return as unsafe extern "C" fn();
    let mut transaction = hooks().transaction();
    // SAFETY: as in `stress`.
    unsafe { transaction.install(&INNER_CALL, target, inner_call_detour as WithCallee) }.unwrap();
    let error = transaction.prepare().err().expect("an inner call is refused");
    assert_eq!(error.kind(), ErrorKind::InnerCall);
    assert_eq!(error.address(), Some(target as usize as u64));

    let mut transaction = hooks().transaction();
    // SAFETY: as above; no thread is inside the callee, because nothing else calls this target.
    unsafe { transaction.install(&INNER_CALL, target, inner_call_detour as WithCallee) }
        .unwrap()
        .allow_inner_calls();
    transaction
        .prepare()
        .unwrap()
        .commit(&SuspendAndRelocate::all_threads())
        .unwrap();
    // SAFETY: as above.
    assert_eq!(unsafe { black_box(target)(2, 3, callee) }, 6);
    let mut transaction = hooks().transaction();
    transaction.remove(&INNER_CALL);
    transaction
        .prepare()
        .unwrap()
        .commit(&SuspendAndRelocate::all_threads())
        .unwrap();
}

#[test]
fn exception_gate_on_a_two_byte_first_instruction_under_load() {
    let outcome = stress(
        sidestep_stress_exception_2 as Binary,
        &EXCEPTION_ON_SPIN_TARGET,
        exception_on_spin_target_detour,
        &ExceptionGate::new(),
    );
    assert!(outcome.original > 0 && outcome.detoured > 0);
}
