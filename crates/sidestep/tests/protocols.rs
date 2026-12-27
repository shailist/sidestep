//! Stress tests of the thread-safety protocols: threads call a target in a tight loop
//! while the main thread installs, pauses, resumes and removes a detour or a context hook on it.
//!
//! Every call must return either the original result or the hooked one, and the process must not crash.
//! The targets' first instructions are short, so the callers are often inside the overwritten bytes during a commit.

#![cfg(all(windows, target_arch = "x86_64"))]

use core::hint::black_box;
use sidestep::{
    Absolute14, AtomicWrite, ContextHook, ContextHooks, Detour, ErrorKind, ExceptionGate, IndirectSlot, InstallOptions, NearPool,
    NtdllExports, ShortJumpToPadding, Sidestep, SpinGate, SuspendAndRelocate, SystemCalls, ThreadSafety, Transaction,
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
    // Targets for the context hooks, the same shape as the spin target.
    ".globl sidestep_stress_context_exception",
    "sidestep_stress_context_exception:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    ret",
    ".globl sidestep_stress_context_suspend",
    "sidestep_stress_context_suspend:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    ret",
    ".globl sidestep_return",
    "sidestep_return:",
    "    ret",
    // Targets for ShortJumpToPadding: eight int3 bytes before each, and the spin target's shape,
    // so a 2-byte first instruction that the short jump replaces whole.
    ".balign 16",
    "    .space 8, 0xCC",
    ".globl sidestep_stress_padding_suspend",
    "sidestep_stress_padding_suspend:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    ret",
    ".balign 16",
    "    .space 8, 0xCC",
    ".globl sidestep_stress_padding_spin",
    "sidestep_stress_padding_spin:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    ret",
    // A 1-byte first instruction, so the short jump overwrites two instructions.
    ".balign 16",
    "    .space 8, 0xCC",
    ".globl sidestep_stress_padding_exception",
    "sidestep_stress_padding_exception:",
    "    push rbx",
    "    mov eax, ecx",
    "    add eax, edx",
    "    pop rbx",
    "    ret",
    // Six instructions in the first 14 bytes, for Absolute14.
    ".globl sidestep_stress_absolute",
    "sidestep_stress_absolute:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    mov r8, r9",
    "    mov r10, r11",
    "    mov r9, r8",
    "    ret",
    ".globl sidestep_stress_indirect",
    "sidestep_stress_indirect:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    ret",
    // Targets for AtomicWrite: a 7-byte first instruction, `lea eax, [rcx + rdx + 0]` with a 32-bit displacement,
    // which a 5-byte or 6-byte patch replaces whole, at the start of a cache line.
    ".balign 64",
    ".globl sidestep_atomic_rel32",
    "sidestep_atomic_rel32:",
    "    .byte 0x8D, 0x84, 0x11, 0x00, 0x00, 0x00, 0x00",
    "    ret",
    ".balign 64",
    ".globl sidestep_atomic_slot",
    "sidestep_atomic_slot:",
    "    .byte 0x8D, 0x84, 0x11, 0x00, 0x00, 0x00, 0x00",
    "    ret",
    ".balign 16",
    "    .space 8, 0xCC",
    ".globl sidestep_atomic_padding",
    "sidestep_atomic_padding:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    ret",
    ".balign 16",
    "    .space 8, 0xCC",
    ".globl sidestep_atomic_parked",
    "sidestep_atomic_parked:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    nop",
    "    nop",
    "    ret",
    // Two of them, for Absolute14's 14 bytes.
    ".balign 64",
    ".globl sidestep_atomic_long",
    "sidestep_atomic_long:",
    "    .byte 0x8D, 0x84, 0x11, 0x00, 0x00, 0x00, 0x00",
    "    .byte 0x8D, 0x84, 0x11, 0x00, 0x00, 0x00, 0x00",
    "    ret",
    // The same instruction 4 bytes before the end of a cache line, so a 5-byte patch would cross it.
    ".balign 64",
    "    .space 60, 0xCC",
    ".globl sidestep_atomic_split",
    "sidestep_atomic_split:",
    "    .byte 0x8D, 0x84, 0x11, 0x00, 0x00, 0x00, 0x00",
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
    fn sidestep_stress_context_exception(a: i32, b: i32) -> i32;
    fn sidestep_stress_context_suspend(a: i32, b: i32) -> i32;
    fn sidestep_stress_padding_suspend(a: i32, b: i32) -> i32;
    fn sidestep_stress_padding_spin(a: i32, b: i32) -> i32;
    fn sidestep_stress_padding_exception(a: i32, b: i32) -> i32;
    fn sidestep_stress_absolute(a: i32, b: i32) -> i32;
    fn sidestep_stress_indirect(a: i32, b: i32) -> i32;
    fn sidestep_atomic_rel32(a: i32, b: i32) -> i32;
    fn sidestep_atomic_slot(a: i32, b: i32) -> i32;
    fn sidestep_atomic_padding(a: i32, b: i32) -> i32;
    fn sidestep_atomic_parked(a: i32, b: i32) -> i32;
    fn sidestep_atomic_long(a: i32, b: i32) -> i32;
    fn sidestep_atomic_split(a: i32, b: i32) -> i32;
}

fn hooks() -> &'static Sidestep {
    static HOOKS: spin::Once<Sidestep> = spin::Once::new();
    HOOKS.call_once(|| sidestep::new(NtdllExports::resolve().expect("ntdll resolves"), NearPool::new()).expect("the instance is created"))
}

const CALLERS: usize = 4;
const CYCLES: usize = 300;

/// Counts of calls that returned the original result and the hooked one.
struct Outcome {
    original: u64,
    detoured: u64,
}

fn stress(target: Binary, detour: &'static Detour<Binary>, function: Binary, protocol: &dyn ThreadSafety) -> Outcome {
    stress_shaped(target, detour, function, protocol, |_| {})
}

/// Like `stress`, with the install's options set by `configure`, such as its patch shape.
fn stress_shaped(
    target: Binary,
    detour: &'static Detour<Binary>,
    function: Binary,
    protocol: &dyn ThreadSafety,
    configure: impl Fn(&mut InstallOptions),
) -> Outcome {
    let install = |transaction: &mut Transaction| {
        // SAFETY: the targets are this file's assembly functions, and the detours match their signature.
        configure(unsafe { transaction.install(detour, target, function) }.unwrap());
    };
    let pause_and_resume = || {
        detour.pause().unwrap();
        detour.resume().unwrap();
    };
    stress_hook(target, install, detour, pause_and_resume, protocol)
}

/// Hooks `target` so that it returns ten times its result, until `context.rcx` and `context.rdx` are scaled at its entry.
fn stress_context(target: Binary, hook: &'static ContextHook, protocol: &dyn ThreadSafety) -> Outcome {
    let install = |transaction: &mut Transaction| {
        let callback = |context: &mut sidestep::Context| {
            context.rcx *= 10;
            context.rdx *= 10;
        };
        // SAFETY: the target is the entry of this file's assembly function, and nothing jumps into its first bytes.
        unsafe { transaction.install_context_hook(hook, target as usize as u64, callback) }.unwrap();
    };
    let pause_and_resume = || {
        hook.pause().unwrap();
        hook.resume().unwrap();
    };
    stress_hook(target, install, hook, pause_and_resume, protocol)
}

/// Calls `target` from several threads while installing and removing a hook on it under `protocol`.
fn stress_hook(
    target: Binary,
    install: impl Fn(&mut Transaction),
    hook: &'static impl sidestep::Hook,
    pause_and_resume: impl Fn(),
    protocol: &dyn ThreadSafety,
) -> Outcome {
    // Run one stress test at a time.
    // Every commit reads the registers of each thread, which waits until a preempted thread runs again,
    // so commits slow down sharply once busy threads outnumber processors.
    // On a 20-processor machine, all 8 stress tests at once (40 busy threads) took 156 s instead of 2.5 s.
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one_at_a_time = ONE_AT_A_TIME.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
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
        install(&mut transaction);
        transaction
            .prepare()
            .unwrap()
            .commit(protocol)
            .unwrap_or_else(|failure| panic!("install {cycle} failed: {}", failure.error));
        if cycle % 3 == 0 {
            pause_and_resume();
        }
        std::thread::yield_now();
        let mut transaction = hooks().transaction();
        transaction.remove(hook).unwrap();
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
            unsafe { $detour.original().unwrap()(a, b) * 10 }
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

static CONTEXT_EXCEPTION: ContextHook = ContextHook::new();
static CONTEXT_SUSPEND: ContextHook = ContextHook::new();

#[test]
fn context_hook_under_exception_gate() {
    let outcome = stress_context(
        sidestep_stress_context_exception as Binary,
        &CONTEXT_EXCEPTION,
        &ExceptionGate::new(),
    );
    assert!(
        outcome.original > 0 && outcome.detoured > 0,
        "both the original and the hook ran"
    );
}

#[test]
fn context_hook_under_suspend_and_relocate() {
    let outcome = stress_context(
        sidestep_stress_context_suspend as Binary,
        &CONTEXT_SUSPEND,
        &SuspendAndRelocate::all_threads(),
    );
    assert!(
        outcome.original > 0 && outcome.detoured > 0,
        "both the original and the hook ran"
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
    transaction.remove(&SPIN_ON_SHORT).unwrap();
    transaction.prepare().unwrap().commit(&ExceptionGate::new()).unwrap();
}

type WithCallee = unsafe extern "C" fn(i32, i32, unsafe extern "C" fn()) -> i32;

static INNER_CALL: Detour<WithCallee> = Detour::new();
unsafe extern "C" fn inner_call_detour(a: i32, b: i32, callee: unsafe extern "C" fn()) -> i32 {
    // SAFETY: as in `detour_times_ten`.
    unsafe { INNER_CALL.original().unwrap()(a, b, callee) + 1 }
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
    transaction.remove(&INNER_CALL).unwrap();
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

/// Uses `ShortJumpToPadding` with the int3 bytes just before `target`.
fn padding_before(target: Binary) -> impl Fn(&mut InstallOptions) {
    move |options: &mut InstallOptions| {
        options.patch_shape(&ShortJumpToPadding);
        // SAFETY: the targets with padding have eight int3 bytes before them, which no code runs.
        unsafe { options.patch_shape_address(target as usize as u64 - 5) };
    }
}

fn assert_both_ran(outcome: Outcome) {
    assert!(
        outcome.original > 0 && outcome.detoured > 0,
        "both the original and the detour ran"
    );
}

detour_times_ten!(PADDING_SUSPEND, padding_suspend_detour);
detour_times_ten!(PADDING_SPIN, padding_spin_detour);
detour_times_ten!(PADDING_EXCEPTION, padding_exception_detour);
detour_times_ten!(ABSOLUTE, absolute_detour);
detour_times_ten!(INDIRECT, indirect_detour);

// Removal restores the padding while callers may be on the padding jump:
// the protocols must move them off it or wait for them to leave.

#[test]
fn short_jump_to_padding_under_suspend_and_relocate() {
    let target = sidestep_stress_padding_suspend as Binary;
    let protocol = SuspendAndRelocate::all_threads();
    assert_both_ran(stress_shaped(target, &PADDING_SUSPEND, padding_suspend_detour, &protocol, padding_before(target)));
}

#[test]
fn short_jump_to_padding_under_spin_gate() {
    let target = sidestep_stress_padding_spin as Binary;
    let protocol = SpinGate::new();
    assert_both_ran(stress_shaped(target, &PADDING_SPIN, padding_spin_detour, &protocol, padding_before(target)));
}

#[test]
fn short_jump_to_padding_under_exception_gate() {
    let target = sidestep_stress_padding_exception as Binary;
    let protocol = ExceptionGate::new();
    let detour = padding_exception_detour;
    assert_both_ran(stress_shaped(target, &PADDING_EXCEPTION, detour, &protocol, padding_before(target)));
}

#[test]
fn absolute14_under_spin_gate() {
    let target = sidestep_stress_absolute as Binary;
    assert_both_ran(stress_shaped(target, &ABSOLUTE, absolute_detour, &SpinGate::new(), |options| {
        options.patch_shape(&Absolute14);
    }));
}

#[test]
fn indirect_slot_under_suspend_and_relocate() {
    let target = sidestep_stress_indirect as Binary;
    let protocol = SuspendAndRelocate::all_threads();
    assert_both_ran(stress_shaped(target, &INDIRECT, indirect_detour, &protocol, |options| {
        options.patch_shape(&IndirectSlot);
    }));
}

detour_times_ten!(ATOMIC_REL32, atomic_rel32_detour);
detour_times_ten!(ATOMIC_SLOT, atomic_slot_detour);
detour_times_ten!(ATOMIC_PADDING, atomic_padding_detour);
detour_times_ten!(ATOMIC_REFUSED, atomic_refused_detour);

#[test]
fn atomic_write_under_load() {
    let target = sidestep_atomic_rel32 as Binary;
    assert_both_ran(stress(target, &ATOMIC_REL32, atomic_rel32_detour, &AtomicWrite::new()));
}

#[test]
fn indirect_slot_under_atomic_write() {
    let target = sidestep_atomic_slot as Binary;
    assert_both_ran(stress_shaped(target, &ATOMIC_SLOT, atomic_slot_detour, &AtomicWrite::new(), |options| {
        options.patch_shape(&IndirectSlot);
    }));
}

// Removal restores the padding after the short jump is gone, while callers may still be on the padding jump.
#[test]
fn short_jump_to_padding_under_atomic_write() {
    let target = sidestep_atomic_padding as Binary;
    let protocol = AtomicWrite::new();
    assert_both_ran(stress_shaped(target, &ATOMIC_PADDING, atomic_padding_detour, &protocol, padding_before(target)));
}

/// Plans a detour on `target` with the options `configure` sets, and checks that `AtomicWrite` refuses to commit it.
fn assert_atomic_write_refuses(target: Binary, configure: impl Fn(&mut InstallOptions)) {
    let mut transaction = hooks().transaction();
    // SAFETY: as in `stress`.
    configure(unsafe { transaction.install(&ATOMIC_REFUSED, target, atomic_refused_detour) }.unwrap());
    let failure = transaction
        .prepare()
        .unwrap()
        .commit(&AtomicWrite::new())
        .expect_err("AtomicWrite refuses the patch");
    assert_eq!(failure.error.kind(), ErrorKind::Unsupported);
    assert_eq!(failure.error.address(), Some(target as usize as u64));
    assert!(failure.plan.is_some(), "the plan is still valid");
    assert!(!ATOMIC_REFUSED.is_installed());
}

#[test]
fn atomic_write_refuses_a_patch_beyond_the_first_instruction() {
    // A 1-byte first instruction under a 5-byte jump.
    assert_atomic_write_refuses(sidestep_one_byte_first as Binary, |_| {});
    // 14 bytes over two instructions, and more than one store writes.
    assert_atomic_write_refuses(sidestep_atomic_long as Binary, |options| {
        options.patch_shape(&Absolute14);
    });
    // A patch that crosses a cache line.
    assert_atomic_write_refuses(sidestep_atomic_split as Binary, |_| {});
}

detour_times_ten!(ATOMIC_PARKED, atomic_parked_detour);

/// Removes a padding hook under `AtomicWrite` while a thread stays on the padding jump:
/// the removal must time out and leave the hook installed.
#[test]
fn atomic_write_keeps_a_hook_whose_padding_jump_a_thread_stays_on() {
    let target = sidestep_atomic_parked as Binary;
    let mut transaction = hooks().transaction();
    // SAFETY: as in `stress`.
    padding_before(target)(unsafe { transaction.install(&ATOMIC_PARKED, target, atomic_parked_detour) }.unwrap());
    transaction.prepare().unwrap().commit(&AtomicWrite::new()).unwrap();

    // A thread that spins until told to stop; while suspended, it is moved onto the padding jump and back.
    let system = NtdllExports::resolve().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let id = Arc::new(AtomicU64::new(0));
    let parked = {
        let (stop, id) = (stop.clone(), id.clone());
        std::thread::spawn(move || {
            id.store(u64::from(NtdllExports::resolve().unwrap().current_thread_id()), Ordering::Release);
            while !stop.load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
        })
    };
    while id.load(Ordering::Acquire) == 0 {
        std::thread::yield_now();
    }
    let mut handle = system.next_thread(None).unwrap();
    while let Some(current) = handle {
        if u64::from(system.thread_id(current).unwrap()) == id.load(Ordering::Acquire) {
            break;
        }
        handle = system.next_thread(Some(current)).unwrap();
        system.close(current);
    }
    let handle = handle.expect("the parked thread is found");
    system.suspend(handle).unwrap();
    let spinning_at = system.registers(handle).unwrap().instruction_pointer;
    let padding_jump = target as usize as u64 - 5;
    system.set_instruction_pointer(handle, padding_jump).unwrap();

    let mut transaction = hooks().transaction();
    transaction.remove(&ATOMIC_PARKED).unwrap();
    let protocol = AtomicWrite::new().timeout(std::time::Duration::from_millis(50));
    let failure = transaction.prepare().unwrap().commit(&protocol).expect_err("a thread stays on the padding jump");
    assert_eq!(failure.error.kind(), ErrorKind::Timeout);
    assert!(ATOMIC_PARKED.is_installed());
    // SAFETY: the target takes two i32 arguments and returns an i32.
    assert_eq!(unsafe { black_box(target)(2, 3) }, 50, "the hook still runs");

    // Only the instruction pointer changed, so the thread can go on where it was.
    system.set_instruction_pointer(handle, spinning_at).unwrap();
    system.resume(handle).unwrap();
    system.close(handle);
    stop.store(true, Ordering::Release);
    parked.join().unwrap();

    let mut transaction = hooks().transaction();
    transaction.remove(&ATOMIC_PARKED).unwrap();
    transaction.prepare().unwrap().commit(&AtomicWrite::new()).unwrap();
    // SAFETY: as above.
    assert_eq!(unsafe { black_box(target)(2, 3) }, 5);
}
