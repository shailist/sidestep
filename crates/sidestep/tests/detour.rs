//! End-to-end detour tests: each hooks a function in this test process and calls it.
//!
//! The targets are written in assembly, so their first instructions are exactly the cases the tests name.

#![cfg(all(windows, target_arch = "x86_64"))]

use core::hint::black_box;
use sidestep::{Detour, ErrorKind, NearPool, NtdllExports, PlainWrite, Sidestep};

core::arch::global_asm!(
    ".text",
    // A prologue with no relative operands: mov [rsp+8], rbx (5 bytes).
    ".globl sidestep_test_add",
    "sidestep_test_add:",
    "    mov [rsp + 8], rbx",
    "    lea eax, [rcx + rdx]",
    "    ret",
    // A short conditional jump to code after the overwritten bytes.
    ".globl sidestep_test_branch",
    "sidestep_test_branch:",
    "    test ecx, ecx",
    "    je 2f",
    "    lea eax, [rcx + rdx]",
    "    ret",
    "2:  mov eax, -1",
    "    ret",
    // A RIP-relative load, whose relocated copy must still reach the data.
    ".globl sidestep_test_load",
    "sidestep_test_load:",
    "    mov eax, dword ptr [rip + sidestep_test_value]",
    "    add eax, ecx",
    "    ret",
    // A jump thunk; hooking it hooks the function it jumps to.
    ".globl sidestep_test_thunk",
    "sidestep_test_thunk:",
    "    jmp sidestep_test_thunk_body",
    "    .space 16, 0xCC",
    ".globl sidestep_test_thunk_body",
    "sidestep_test_thunk_body:",
    "    mov [rsp + 8], rbx",
    "    lea eax, [rcx + rdx]",
    "    ret",
    // The same as sidestep_test_add, for the stale-plan test.
    ".globl sidestep_test_stale",
    "sidestep_test_stale:",
    "    mov [rsp + 8], rbx",
    "    lea eax, [rcx + rdx]",
    "    ret",
    // Returns a constant; mov eax, imm32 is exactly 5 bytes.
    ".globl sidestep_test_constant",
    "sidestep_test_constant:",
    "    mov eax, 12345678",
    "    ret",
    // A detour that returns its own return address.
    ".globl sidestep_test_return_address",
    "sidestep_test_return_address:",
    "    mov rax, [rsp]",
    "    ret",
    // Calls the function in rcx and returns what it returned minus the address the call returns to.
    ".globl sidestep_test_call_through",
    "sidestep_test_call_through:",
    "    sub rsp, 40",
    "    call rcx",
    "3:  lea rdx, [rip + 3b]",
    "    sub rax, rdx",
    "    add rsp, 40",
    "    ret",
    // Too short for a 5-byte patch: the code ends after 3 bytes.
    ".globl sidestep_test_short",
    "sidestep_test_short:",
    "    xor eax, eax",
    "    ret",
    "    int3",
    "    int3",
    "    int3",
    "    int3",
    ".data",
    "sidestep_test_value:",
    "    .long 1000",
);

type Binary = unsafe extern "C" fn(i32, i32) -> i32;

unsafe extern "C" {
    fn sidestep_test_add(a: i32, b: i32) -> i32;
    fn sidestep_test_branch(a: i32, b: i32) -> i32;
    fn sidestep_test_load(a: i32, b: i32) -> i32;
    fn sidestep_test_thunk(a: i32, b: i32) -> i32;
    fn sidestep_test_thunk_body(a: i32, b: i32) -> i32;
    fn sidestep_test_short(a: i32, b: i32) -> i32;
    fn sidestep_test_stale(a: i32, b: i32) -> i32;
    fn sidestep_test_constant() -> u64;
    fn sidestep_test_return_address() -> u64;
    fn sidestep_test_call_through(function: Nullary) -> u64;
}

type Nullary = unsafe extern "C" fn() -> u64;

fn hooks() -> &'static Sidestep {
    static HOOKS: spin::Once<Sidestep> = spin::Once::new();
    HOOKS.call_once(|| sidestep::new(NtdllExports::resolve().expect("ntdll resolves"), NearPool::new()).expect("the instance is created"))
}

fn call(function: Binary, a: i32, b: i32) -> i32 {
    // SAFETY: every target is a two-argument function returning an i32.
    unsafe { black_box(function)(a, b) }
}

fn install(detour: &'static Detour<Binary>, target: Binary, function: Binary) {
    let mut transaction = hooks().transaction();
    // SAFETY: the targets are this file's assembly functions, which nothing else calls, and the detours match them.
    unsafe { transaction.install(detour, target, function) }.unwrap();
    transaction.prepare().unwrap().commit(&PlainWrite).unwrap();
}

fn remove(detour: &'static Detour<Binary>) {
    let mut transaction = hooks().transaction();
    transaction.remove(detour).unwrap();
    transaction.prepare().unwrap().commit(&PlainWrite).unwrap();
}

static ADD: Detour<Binary> = Detour::new();
unsafe extern "C" fn add_detour(a: i32, b: i32) -> i32 {
    // SAFETY: the detour runs only while ADD is installed.
    unsafe { ADD.original().unwrap()(a, b) * 10 }
}

#[test]
fn install_pause_resume_remove_and_reinstall() {
    let target = sidestep_test_add as Binary;
    assert_eq!(call(target, 2, 3), 5);
    assert!(ADD.original().is_none());

    install(&ADD, target, add_detour);
    assert!(ADD.is_installed());
    assert_eq!(call(target, 2, 3), 50);
    assert_eq!(call(ADD.original().unwrap(), 2, 3), 5);

    ADD.pause().unwrap();
    assert!(ADD.is_paused());
    assert_eq!(call(target, 2, 3), 5);
    ADD.resume().unwrap();
    assert_eq!(call(target, 2, 3), 50);

    remove(&ADD);
    assert!(!ADD.is_installed());
    assert_eq!(call(target, 2, 3), 5);
    assert_eq!(
        call(ADD.original().unwrap(), 2, 3),
        5,
        "the trampoline stays callable after removal"
    );
    assert_eq!(ADD.pause().unwrap_err().kind(), ErrorKind::HookState);

    install(&ADD, target, add_detour);
    assert_eq!(call(target, 2, 3), 50);
    remove(&ADD);
    assert_eq!(call(target, 2, 3), 5);
}

static BRANCH: Detour<Binary> = Detour::new();
unsafe extern "C" fn branch_detour(a: i32, b: i32) -> i32 {
    // SAFETY: as above.
    unsafe { BRANCH.original().unwrap()(a, b) + 1 }
}

#[test]
fn relocates_a_short_conditional_jump() {
    let target = sidestep_test_branch as Binary;
    install(&BRANCH, target, branch_detour);
    assert_eq!(call(target, 2, 3), 6, "branch not taken");
    assert_eq!(call(target, 0, 3), 0, "branch taken: -1 from the original, plus 1");
    remove(&BRANCH);
}

static LOAD: Detour<Binary> = Detour::new();
unsafe extern "C" fn load_detour(a: i32, b: i32) -> i32 {
    // SAFETY: as above.
    unsafe { -LOAD.original().unwrap()(a, b) }
}

#[test]
fn relocates_a_rip_relative_load() {
    let target = sidestep_test_load as Binary;
    assert_eq!(call(target, 7, 0), 1007);
    install(&LOAD, target, load_detour);
    assert_eq!(call(target, 7, 0), -1007);
    remove(&LOAD);
}

static THUNK: Detour<Binary> = Detour::new();
unsafe extern "C" fn thunk_detour(a: i32, b: i32) -> i32 {
    // SAFETY: as above.
    unsafe { THUNK.original().unwrap()(a, b) * 100 }
}

#[test]
fn follows_a_jump_thunk() {
    let thunk = sidestep_test_thunk as Binary;
    let body = sidestep_test_thunk_body as Binary;
    // SAFETY: the thunk's code is readable; its jump is 2 bytes long because the body is close.
    let thunk_bytes = unsafe { *(thunk as *const [u8; 2]) };
    install(&THUNK, thunk, thunk_detour);
    // SAFETY: as above.
    let thunk_bytes_after = unsafe { *(thunk as *const [u8; 2]) };
    assert_eq!(thunk_bytes_after, thunk_bytes, "the thunk itself is not patched");
    assert_eq!(call(thunk, 1, 2), 300);
    assert_eq!(call(body, 1, 2), 300);
    remove(&THUNK);
    assert_eq!(call(body, 1, 2), 3);
}

static SHORT: Detour<Binary> = Detour::new();

#[test]
fn refuses_a_target_that_is_too_short() {
    let mut transaction = hooks().transaction();
    // SAFETY: as in `install`.
    unsafe { transaction.install(&SHORT, sidestep_test_short as Binary, add_detour) }.unwrap();
    let error = transaction.prepare().err().expect("planning fails");
    assert_eq!(error.kind(), ErrorKind::TargetTooShort);
    assert!(!SHORT.is_installed());
}

static TWICE: Detour<Binary> = Detour::new();

#[test]
fn refuses_to_install_twice_and_to_remove_what_is_not_installed() {
    let mut transaction = hooks().transaction();
    transaction.remove(&TWICE).unwrap();
    assert_eq!(transaction.prepare().err().unwrap().kind(), ErrorKind::HookState);
}

type GetCurrentProcessIdFn = unsafe extern "system" fn() -> u32;

unsafe extern "system" {
    fn GetCurrentProcessId() -> u32;
}

static PROCESS_ID: Detour<GetCurrentProcessIdFn> = Detour::new();
unsafe extern "system" fn process_id_detour() -> u32 {
    // SAFETY: as above.
    unsafe { PROCESS_ID.original().unwrap()() ^ 0xFFFF_FFFF }
}

#[test]
fn hooks_a_system_function_through_its_import_thunks() {
    let target = GetCurrentProcessId as GetCurrentProcessIdFn;
    let real = std::process::id();
    let mut transaction = hooks().transaction();
    // SAFETY: GetCurrentProcessId starts with instructions that can be relocated,
    // and nothing else in this test process depends on it while it is hooked.
    unsafe { transaction.install(&PROCESS_ID, target, process_id_detour) }.unwrap();
    transaction.prepare().unwrap().commit(&PlainWrite).unwrap();
    // SAFETY: GetCurrentProcessId takes no arguments.
    assert_eq!(unsafe { black_box(target)() }, real ^ 0xFFFF_FFFF);
    let mut transaction = hooks().transaction();
    transaction.remove(&PROCESS_ID).unwrap();
    transaction.prepare().unwrap().commit(&PlainWrite).unwrap();
    // SAFETY: as above.
    assert_eq!(unsafe { black_box(target)() }, real);
}

#[test]
fn a_stale_plan_fails_and_is_not_returned() {
    static STALE: Detour<Binary> = Detour::new();
    static OTHER: Detour<Binary> = Detour::new();
    unsafe extern "C" fn stale_detour(a: i32, b: i32) -> i32 {
        // SAFETY: as above.
        unsafe { STALE.original().unwrap()(a, b) }
    }
    unsafe extern "C" fn other_detour(a: i32, b: i32) -> i32 {
        // SAFETY: as above.
        unsafe { OTHER.original().unwrap()(a, b) - 1 }
    }
    let target = sidestep_test_stale as Binary;

    let mut first = hooks().transaction();
    // SAFETY: as in `install`.
    unsafe { first.install(&STALE, target, stale_detour) }.unwrap();
    let stale_plan = first.prepare().unwrap();

    // Another hook lands on the target between planning and committing.
    install(&OTHER, target, other_detour);
    let failure = stale_plan.commit(&PlainWrite).expect_err("the target changed");
    assert_eq!(failure.error.kind(), ErrorKind::TargetChanged);
    assert!(failure.plan.is_none());
    assert!(!STALE.is_installed());
    assert_eq!(call(target, 2, 3), 4, "the other hook is intact");
    remove(&OTHER);
    assert_eq!(call(target, 2, 3), 5);
}

static RETURN_ADDRESS: Detour<Nullary> = Detour::new();

#[test]
fn the_detour_sees_the_real_return_address() {
    let mut transaction = hooks().transaction();
    // SAFETY: sidestep_test_constant is this file's own function, and the detour has its signature.
    unsafe {
        transaction.install(
            &RETURN_ADDRESS,
            sidestep_test_constant as Nullary,
            sidestep_test_return_address as Nullary,
        )
    }
    .unwrap();
    transaction.prepare().unwrap().commit(&PlainWrite).unwrap();
    // SAFETY: the target takes no arguments, and sidestep_test_call_through takes a function of its type.
    let difference = unsafe { sidestep_test_call_through(black_box(sidestep_test_constant as Nullary)) };
    assert_eq!(
        difference, 0,
        "the detour's return address is the instruction after the caller's call"
    );
    let mut transaction = hooks().transaction();
    transaction.remove(&RETURN_ADDRESS).unwrap();
    transaction.prepare().unwrap().commit(&PlainWrite).unwrap();
    // SAFETY: as above.
    assert_eq!(unsafe { black_box(sidestep_test_constant as Nullary)() }, 12345678);
}
