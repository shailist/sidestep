//! Tests of the checks that refuse unsafe targets: the branch check while planning,
//! and the protocols' checks before a commit.

#![cfg(all(windows, target_arch = "x86_64"))]

use core::ffi::CStr;
use sidestep::{
    Architecture, Detour, EmptyFunctionTable, ErrorKind, ExceptionGate, FunctionTable, ImageUnwindTables, NearPool,
    NtdllExports, PlainWrite, Sidestep, SpinGate, SuspendAndRelocate, ThreadSafety, X64, exception_dispatch_code,
    resolve_target,
};
use sidestep_core::branches::check_branches;
use sidestep_core::os::SystemCalls;

core::arch::global_asm!(
    ".text",
    ".balign 16",
    "    .space 8, 0xCC",
    // A loop whose branch lands 2 bytes into the function, inside the 5 bytes Rel32 overwrites.
    ".globl sidestep_check_loop",
    "sidestep_check_loop:",
    "    xor eax, eax",
    "2:",
    "    add eax, ecx",
    "    dec edx",
    "    jnz 2b",
    "    ret",
    ".balign 16",
    "    .space 8, 0xCC",
    // The same sum without a loop into the first bytes.
    ".globl sidestep_check_straight",
    "sidestep_check_straight:",
    "    mov eax, ecx",
    "    add eax, edx",
    "    ret",
    "    .space 8, 0xCC",
    ".globl sidestep_check_jump",
    "sidestep_check_jump:",
    "    jmp sidestep_check_straight",
    "    .space 8, 0xCC",
);

type Binary = unsafe extern "C" fn(i32, i32) -> i32;

unsafe extern "C" {
    fn sidestep_check_loop(a: i32, b: i32) -> i32;
    fn sidestep_check_straight(a: i32, b: i32) -> i32;
    fn sidestep_check_jump(a: i32, b: i32) -> i32;
}

fn system() -> NtdllExports {
    NtdllExports::resolve().expect("ntdll resolves")
}

fn instance(functions: &'static dyn FunctionTable) -> Sidestep {
    Sidestep::new(&X64, functions, system(), NearPool::new()).expect("the instance is created")
}

unsafe extern "C" fn never_called(_: i32, _: i32) -> i32 {
    unreachable!("no test commits a hook on its target")
}

unsafe extern "system" {
    fn GetModuleHandleA(name: *const u8) -> *mut core::ffi::c_void;
    fn GetProcAddress(module: *mut core::ffi::c_void, name: *const u8) -> *mut core::ffi::c_void;
}

/// The base of a loaded module.
fn module_base(module: &CStr) -> u64 {
    // SAFETY: the name is NUL-terminated.
    let base = unsafe { GetModuleHandleA(module.as_ptr().cast()) } as u64;
    assert_ne!(base, 0, "{module:?} is loaded");
    base
}

/// The address of `name` in the loaded `module`, through `GetProcAddress`.
fn export(module: &CStr, name: &CStr) -> u64 {
    // SAFETY: both strings are NUL-terminated, and the module is loaded.
    let address = unsafe { GetProcAddress(module_base(module) as *mut core::ffi::c_void, name.as_ptr().cast()) };
    assert!(!address.is_null(), "{name:?} is exported");
    address as u64
}

/// Plans a hook on `target`, which no test commits except under `protocol`'s check.
fn prepare_error(sidestep: &Sidestep, target: u64, allow_unchecked: bool) -> Option<ErrorKind> {
    static DETOUR: Detour<Binary> = Detour::new();
    let mut transaction = sidestep.transaction();
    // SAFETY: the plan is dropped without being committed, so nothing is patched.
    let options = unsafe { transaction.install_at(&DETOUR, target, never_called as Binary) }.unwrap();
    if allow_unchecked {
        options.allow_unchecked_branches();
    }
    transaction.prepare().err().map(|error| error.kind())
}

#[test]
fn a_loop_into_the_overwritten_bytes_refuses_the_hook() {
    let sidestep = instance(&ImageUnwindTables);
    let looping = sidestep_check_loop as Binary as usize as u64;
    assert_eq!(
        prepare_error(&sidestep, looping, false),
        Some(ErrorKind::BranchIntoPatch)
    );
    // A branch found there refuses the hook even with unchecked branches allowed.
    assert_eq!(
        prepare_error(&sidestep, looping, true),
        Some(ErrorKind::BranchIntoPatch)
    );
    let straight = sidestep_check_straight as Binary as usize as u64;
    assert_eq!(prepare_error(&sidestep, straight, false), None);
}

#[test]
fn code_the_function_table_cannot_bound_needs_unchecked_branches() {
    static EMPTY: EmptyFunctionTable = EmptyFunctionTable;
    let sidestep = instance(&EMPTY);
    let straight = sidestep_check_straight as Binary as usize as u64;
    assert_eq!(
        prepare_error(&sidestep, straight, false),
        Some(ErrorKind::UncheckedBranches)
    );
    assert_eq!(prepare_error(&sidestep, straight, true), None);
}

/// Prepares a hook on `target` and commits it under `protocol`, expecting the protocol's check to refuse it
/// and give the plan back.
fn refused_by_check(protocol: &dyn ThreadSafety, target: u64) -> ErrorKind {
    static DETOUR: Detour<Binary> = Detour::new();
    let sidestep = instance(&ImageUnwindTables);
    let mut transaction = sidestep.transaction();
    // SAFETY: the checks refuse the commit before anything is written; the returned plan is dropped.
    unsafe { transaction.install_at(&DETOUR, target, never_called as Binary) }.unwrap();
    let plan = transaction.prepare().expect("the target can be planned");
    let error = plan
        .commit(protocol)
        .expect_err("the protocol's check refuses the target");
    assert!(error.plan.is_some(), "a refused check gives the plan back");
    error.error.kind()
}

#[test]
fn exception_gates_refuse_code_that_dispatches_exceptions() {
    let target = export(c"ntdll.dll", c"NtContinue");
    assert_eq!(
        refused_by_check(&ExceptionGate::new(), target),
        ErrorKind::ExceptionDispatch
    );
}

#[test]
fn the_exception_dispatch_code_includes_unwinding_but_not_file_functions() {
    let system = system();
    let context = sidestep::CheckContext {
        architecture: &X64,
        system: &system,
        functions: &ImageUnwindTables,
    };
    let ntdll = module_base(c"ntdll.dll");
    let code = sidestep::exception_dispatch_code(&context, ntdll).unwrap();
    let covered = |address: u64| code.iter().any(|range| range.contains(address));
    for name in [c"KiUserExceptionDispatcher", c"NtContinue", c"RtlLookupFunctionEntry"] {
        assert!(
            covered(export(c"ntdll.dll", name)),
            "{name:?} is part of exception dispatch"
        );
    }
    assert!(!covered(export(c"ntdll.dll", c"NtCreateFile")));
    println!(
        "{} ranges of ntdll code may run while it dispatches an exception",
        code.len()
    );
}

#[test]
fn spin_gates_refuse_code_the_commit_calls() {
    let target = export(c"ntdll.dll", c"NtGetContextThread");
    assert_eq!(refused_by_check(&SpinGate::new(), target), ErrorKind::UsedByCommit);
    let system = system();
    let stub = sidestep_core::AddressRange::with_len(target, 1).unwrap();
    assert!(system.runs_code_in(stub));
    let unrelated = export(c"ntdll.dll", c"NtCreateFile");
    assert!(!system.runs_code_in(sidestep_core::AddressRange::with_len(unrelated, 1).unwrap()));
}

#[test]
fn other_protocols_accept_the_targets_the_gates_refuse() {
    // PlainWrite and SuspendAndRelocate have no checks of their own; only plan them, never commit.
    for protocol in [&PlainWrite as &dyn ThreadSafety, &SuspendAndRelocate::all_threads()] {
        let sidestep = instance(&ImageUnwindTables);
        let writes = {
            static DETOUR: Detour<Binary> = Detour::new();
            let mut transaction = sidestep.transaction();
            let target = export(c"ntdll.dll", c"NtContinue");
            // SAFETY: the plan is only checked, never committed.
            unsafe { transaction.install_at(&DETOUR, target, never_called as Binary) }.unwrap();
            transaction.prepare().unwrap()
        };
        assert!(protocol.check(&sidestep.check_context(), writes.writes()).is_ok());
    }
}

#[test]
fn the_code_in_an_ntdll_image_is_the_code_the_strategy_runs() {
    // SAFETY: the loaded ntdll is a whole image.
    let ranges = unsafe { NtdllExports::code_in_image(module_base(c"ntdll.dll")) }.unwrap();
    let system = system();
    assert!(ranges.iter().all(|range| system.runs_code_in(*range)));
    let close = export(c"ntdll.dll", c"NtClose");
    assert!(ranges.iter().any(|range| range.contains(close)));
}

#[test]
fn exception_gates_check_against_the_dispatch_code_they_are_given() {
    static DETOUR: Detour<Binary> = Detour::new();
    let sidestep = instance(&ImageUnwindTables);
    let mut transaction = sidestep.transaction();
    // SAFETY: the plan is only checked, never committed.
    unsafe { transaction.install_at(&DETOUR, export(c"ntdll.dll", c"NtContinue"), never_called as Binary) }.unwrap();
    let plan = transaction.prepare().unwrap();
    let gate = ExceptionGate::new();
    assert!(gate.check_with(plan.writes(), &[]).is_ok());
    let dispatch = exception_dispatch_code(&sidestep.check_context(), module_base(c"ntdll.dll")).unwrap();
    let error = gate.check_with(plan.writes(), &dispatch).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ExceptionDispatch);
}

#[test]
fn resolve_target_follows_jumps_up_to_the_limit() {
    let system = system();
    let jump = sidestep_check_jump as Binary as usize as u64;
    let straight = sidestep_check_straight as Binary as usize as u64;
    assert_eq!(resolve_target(&X64, &system, jump, 0).unwrap(), jump);
    assert_eq!(resolve_target(&X64, &system, jump, 16).unwrap(), straight);
}

/// Measures the branch check on every exported function of three system DLLs.
/// Run it with `cargo test --release -p sidestep --test checks -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a test"]
fn measure_the_branch_check_on_system_dlls() {
    unsafe extern "system" {
        fn LoadLibraryA(name: *const u8) -> *mut core::ffi::c_void;
    }
    // SAFETY: the name is NUL-terminated; user32 stays loaded for the rest of the test.
    assert!(!unsafe { LoadLibraryA(c"user32.dll".as_ptr().cast()) }.is_null());
    let system = system();
    let context = sidestep::CheckContext {
        architecture: &X64,
        system: &system,
        functions: &ImageUnwindTables,
    };
    let dispatch = sidestep::exception_dispatch_code(&context, module_base(c"ntdll.dll")).unwrap();
    for module in [c"ntdll.dll", c"kernelbase.dll", c"user32.dll"] {
        let exports = exports_of(module);
        let mut counts = std::collections::BTreeMap::<String, usize>::new();
        let started = std::time::Instant::now();
        let in_dispatch = exports
            .iter()
            .filter(|&&(_, address)| dispatch.iter().any(|range| range.contains(address)))
            .count();
        let split = exports
            .iter()
            .filter(|&&(_, address)| {
                let around = ImageUnwindTables.around(&system, address).unwrap();
                around
                    .containing
                    .is_some_and(|function| ImageUnwindTables.parts(&system, function).unwrap().len() > 1)
            })
            .count();
        for (name, address) in &exports {
            let address = *address;
            let code = sidestep_core::os::read_memory(&system, address, 64).unwrap_or_default();
            let outcome = match X64.analyze(&code, address, 5) {
                Err(error) => format!("analysis: {:?}", error.kind()),
                Ok(analysis) => match check_branches(&X64, &system, &ImageUnwindTables, address, analysis.len, false) {
                    Ok(()) => "ok".to_string(),
                    Err(error) => {
                        if std::env::var_os("SIDESTEP_LIST_REFUSED").is_some() {
                            println!(
                                "  {name}: {:?} at +{:#x}",
                                error.kind(),
                                error.address().unwrap_or(0).wrapping_sub(address)
                            );
                        }
                        format!("{:?}", error.kind())
                    }
                },
            };
            *counts.entry(outcome).or_default() += 1;
        }
        println!(
            "{module:?}: {} exports in {:?}: {counts:?}; {split} split into several ranges; \
             {in_dispatch} in ntdll's exception dispatch code",
            exports.len(),
            started.elapsed()
        );
    }
}

/// The code exports of a loaded module: every export that is not forwarded and lies in executable memory.
fn exports_of(module: &CStr) -> Vec<(String, u64)> {
    let base = module_base(module);
    let read_u32 = |offset: u64| {
        // SAFETY: the offsets come from the module's own headers and stay inside the mapped image.
        unsafe { core::ptr::read_unaligned((base + offset) as *const u32) as u64 }
    };
    let nt = read_u32(0x3C);
    let (directory, directory_size) = (read_u32(nt + 0x18 + 0x70), read_u32(nt + 0x18 + 0x74));
    let (names, functions, ordinals, count) = (
        read_u32(directory + 0x20),
        read_u32(directory + 0x1C),
        read_u32(directory + 0x24),
        read_u32(directory + 0x18),
    );
    let system = system();
    let mut exports = Vec::new();
    for index in 0..count {
        let name_rva = read_u32(names + index * 4);
        // SAFETY: export names are NUL-terminated strings inside the image.
        let name = unsafe { CStr::from_ptr((base + name_rva) as *const core::ffi::c_char) };
        // SAFETY: the ordinal table holds one u16 per name.
        let ordinal = unsafe { core::ptr::read_unaligned((base + ordinals + index * 2) as *const u16) } as u64;
        let rva = read_u32(functions + ordinal * 4);
        let forwarded = rva >= directory && rva < directory + directory_size;
        let executable = system
            .query(base + rva)
            .is_ok_and(|region| region.protection == sidestep_core::os::Protection::ReadExecute);
        if !forwarded && executable {
            exports.push((name.to_string_lossy().into_owned(), base + rva));
        }
    }
    exports
}
