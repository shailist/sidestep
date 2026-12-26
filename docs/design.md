# sidestep: Design

Status: draft for review, 2026-12-26.
Nothing in this document is implemented yet.

This document is for whoever builds, reviews or extends sidestep.
It assumes you know x64 machine code, Windows processes and threads, and what a function hook is.
You do not need to know madCodeHook, MinHook or Detours: where the document compares with them, it says what they do.

## Purpose

sidestep is a function-hooking library for Windows.
Its core is written in Rust, it exposes a C ABI, and it ships a header-only C++17 wrapper over that ABI.
It is an open-source project under MIT OR Apache-2.0.

It exists because the libraries we know each fall short in one way:

- **madCodeHook** is a proprietary library with many features.
  Much of its behaviour is set through process-wide options (`SetMadCHookOption`),
  so a choice made for one hook applies to every hook installed after it.
- **MinHook** is small and clean, but it does only basic inline hooks and offers little control.
- **Detours** has the most features, but it decides for the caller:
  for example, it rewrites the contexts of other threads when it commits, and the caller cannot opt out.

sidestep's answer is to make every decision with side effects an explicit choice of the caller,
with safe defaults, and to keep each such decision in its own replaceable module.

## Goals

1. **Control.** Every step that changes the process is a strategy the caller picks per hook or per transaction.
   That covers where memory goes, which patch is written, how other threads are handled, and when memory is freed.
2. **Safety.** Changes are planned without side effects, applied all at once or not at all, and checked again at the moment they are applied.
   Critical paths (defined below) never allocate and never call functions that may be hooked.
3. **Easy to extend and to navigate.** Layers are separate crates, so the compiler enforces the dependency direction.
   A new patch shape, thread-safety protocol, hook type or architecture is a new module, never a new branch inside an existing function.
4. **Neutral towards other code.** sidestep knows nothing about any other hooking library and never adapts its behaviour to one.
   Generic mechanisms, such as following a chain of jumps before placing a hook, serve every case alike.

## Scope of the First Version

In scope:

- Windows, user mode, x64 processes.
- Two hook types: **detours** (replace a function, call the original through a trampoline) and **context hooks** (run a callback with the registers of the interrupted code at any instruction).
- Four patch shapes and four thread-safety protocols, listed under Strategies.

Designed for, but not built in the first version:

- 32-bit x86 and ARM64 processes, as further architecture crates.
- Further hook types, such as import-table (IAT), export-table (EAT) and virtual-table (VMT) hooks.
- Kernel mode, which the `no_std` core keeps possible.

Out of scope: DLL injection, inter-process communication, and drivers.
madCodeHook bundles these; sidestep is only about hooks.

## Terms

These terms keep one meaning throughout this document and the code.

| Term | Meaning |
|---|---|
| target | The address being hooked. For a detour, a function's entry; for a context hook, any instruction. |
| patch | The bytes sidestep writes at the target, which jump away from it. |
| patch shape | The form of the patch: which instruction, how many bytes, and where it jumps. |
| stub | sidestep-owned code that the patch jumps to. It holds the pause switch. |
| switch | An 8-byte pointer inside the stub, read by an indirect jump, that selects where the stub goes. |
| trampoline | sidestep-owned code holding the target's overwritten instructions, relocated, followed by a jump back to the rest of the target. Calling it runs the original code. |
| detour | The caller's replacement function. Also the name of the hook type that uses one. |
| context hook | A hook type whose callback receives the interrupted code's registers. |
| transaction | A set of operations (install, remove, pause, resume) applied together. |
| plan | The result of preparing a transaction: every decision made and every resource allocated, with nothing yet visible to other threads. |
| commit | Applying a plan, under one thread-safety protocol. |
| strategy | A replaceable implementation of one decision, behind a trait. |
| critical path | Code that runs while other threads are stopped or gated, or on every call to a hooked target. |

## How a Hook Is Installed and Removed

A hook goes through six steps.
Steps 1 to 3 happen in `prepare()` and leave the process unchanged as far as other threads can tell.
Step 4 happens in `commit()`.

1. **Resolve.** Starting at the given address, follow any chain of `jmp` instructions (`E9 rel32`, `EB rel8`, `FF 25` through a pointer) to the address where the hook is actually placed.
   The caller can turn this off or bound the number of jumps followed, and the plan records the chain it followed.
   Following a chain is a generic step: it handles code that another hook already redirected and import thunks that are plain jumps, in the same way.
2. **Plan.** Decode the instructions at the target, ask the patch-shape strategy for a patch, and work out how the instructions the patch overwrites are rewritten to run from the trampoline.
   Optionally, check the function's bounds from its unwind data (`.pdata`) and refuse the plan if any branch in the function lands inside the overwritten bytes.
3. **Prepare.** Ask the memory strategy for memory near the target, build the stub and the trampoline in it, and allocate everything the commit window will need (see Critical Paths).
   The result is a plan the caller can inspect: the patch shape and bytes, the relocated instructions, the jump chain, and what the commit will do.
4. **Commit.** Check that every target still holds the bytes the plan was made from, then write every patch under the transaction's thread-safety protocol.
   Either every patch is written or none is; on failure, the protocol rolls back what it wrote.
5. **Pause and resume.** Point the stub's switch at the trampoline (paused) or at the detour or context stub (active), with one atomic 8-byte write.
   No code is patched and no other thread is touched.
6. **Remove.** Restore the original bytes under a thread-safety protocol.
   By default the stub and trampoline stay allocated, so a detour still running can keep calling the original; reinstalling a hook on the same target reuses them.

The check in step 4 also covers a race between two committers on the same target, whoever they are:
the second one finds bytes that differ from its plan, fails cleanly, and can plan again (its resolve step then follows the first one's jump).

### What a Detour Looks Like in Memory

```
target:      jmp stub                ; the patch (shape chosen by the patch-shape strategy)
             <rest of the function>

stub:        jmp [rip + switch]      ; 6 bytes
switch:      dq detour               ; or dq trampoline while paused

trampoline:  <overwritten instructions, relocated>
             jmp target + patch length
```

The stub only jumps.
It never calls, never pushes, and never touches the flags, so the detour starts with the caller's exact stack:
`_ReturnAddress()` in the detour is the real caller, and stack arguments sit where the ABI puts them.
Some libraries swap the return address in their stubs to track hooks in use; sidestep never does, which also keeps it compatible with CET shadow stacks.

### What a Context Hook Looks Like in Memory

```
target:      jmp stub
stub:        jmp [rip + switch]      ; switch = context_entry, or trampoline while paused
context_entry:
             save rflags, rax..r15, original rsp and rip into a Context on the stack
             save xmm0..xmm15 and AVX state, if the hook asked for them
             align the stack, reserve shadow space, call callback(&mut Context)
             restore everything from the Context, including any changes the callback made
             jmp trampoline
trampoline:  <overwritten instructions, relocated>
             jmp target + patch length
```

The context entry pushes below the interrupted code's stack pointer, which is safe on Windows x64 because it has no red zone.
A callback may change registers in the Context, and those changes take effect when execution continues.

## Strategies

Each decision with side effects is a trait.
The library ships built-in implementations, and callers can write their own.
Rust callers pass trait objects; C and C++ callers pass a built-in by identifier, or their own implementation as a table of function pointers with a user-data pointer.
Dispatch is dynamic, but it happens only while preparing and committing, never on the per-call path.

The patch shape and the memory strategy are chosen per hook.
A commit uses one thread-safety protocol for all its patches, because they are written together;
a caller who wants different protocols uses separate transactions.

### Patch Shape

| Built-in | Bytes overwritten | Jumps to | Notes |
|---|---|---|---|
| `Rel32` | 5 (`E9 rel32`) | stub within ±2 GB | The default. |
| `ShortJumpToPadding` | 2 (`EB rel8`) | a 5-byte `E9 rel32` placed in padding within ±127 bytes | For targets whose first instruction is short. The caller may give the padding address; otherwise the strategy searches for a run of `int3` (`CC`) or `nop` bytes before or after the target. |
| `Absolute14` | 14 (`FF 25 00000000` and an 8-byte address) | stub anywhere | Needs no memory near the target, but overwrites the most bytes. |
| `IndirectSlot` | 6 (`FF 25 rel32`) | an 8-byte pointer slot within ±2 GB | The caller may give the slot's address. |

A patch shape may refuse a target, for example when no padding is in range.
The plan then reports why, and the caller can try another shape.

### Thread Safety

A thread-safety protocol decides how patches are written while other threads may be running the target.
Removal uses the same protocols in reverse.

| Built-in | How it works | Cost and limits |
|---|---|---|
| `PlainWrite` | Writes the patches and does nothing about other threads. | The caller guarantees that no other thread runs the targets, for example before the process's other threads start. |
| `SuspendAndRelocate` | Suspends other threads until a full pass finds none left, moves any thread whose instruction pointer is inside overwritten bytes to the matching instruction in the trampoline, writes the patches, then resumes the threads. On removal, threads in the trampoline stay there, because it stays allocated. | Suspends every other thread by default; the caller may name threads to suspend or to ignore. Touches every suspended thread's context. |
| `SpinGate` | Atomically writes a 2-byte jump to itself (`EB FE`) at the target, so arriving threads loop there. Waits until it has seen every thread outside the rest of the overwritten bytes, writes those bytes, then atomically replaces the gate with the start of the patch. | Suspends nothing and raises no exceptions. Needs a first instruction of at least 2 bytes, whose first 2 bytes lie in one cache line. Gives up after a timeout (1 second by default) and removes the gates. |
| `ExceptionGate` | The same steps as `SpinGate`, with a 1-byte `hlt` as the gate; a vectored exception handler sends threads that hit it to the trampoline. | Works on 1-byte first instructions, and gated threads do not spin. Needs a process-wide exception handler and a lock-free table of gates. Anti-cheat products may watch exceptions. |

The models in `verification/tla` check the three coordinated protocols, and list what they assume.
Two findings shaped the code, one from writing the models and one from the stress tests:

- `SuspendAndRelocate` assumes no thread is created between its last enumeration pass and the end of the write.
  One more pass after writing narrows that gap: it moves any new thread it finds inside the overwritten bytes.
- A thread can hit the exception gate just before the gate is replaced and reach the handler afterwards.
  The kernel names a general-protection fault by decoding the faulting instruction,
  so if it decodes after the replacement, it reports an access violation with data address `0xFFFFFFFFFFFFFFFF` instead of a privileged instruction.
  For either report at a current or former gate address whose byte is no longer `hlt`, the handler re-runs the instruction now there.
  Before the handler recognised the access-violation form, the stress tests crashed this way.

### Memory

The memory strategy provides executable memory for stubs and trampolines, and data memory for switches and pointer slots.
Its built-in implementation, `NearPool`, allocates whole pages within ±2 GB of each target and divides them among hooks, so most hooks cost tens of bytes, never 64 KB each.

### Memory Reclamation

The reclamation strategy decides when a removed hook's stub and trampoline can be freed.

- `Retain`, the default, never frees them.
  A removed hook keeps tens of bytes in a pooled page, and its `original` stays callable.
- `ScanThenFree` suspends threads, checks their instruction pointers and scans their stacks for addresses inside the stub or trampoline, and frees the memory once none is found.
  It gives up after a bounded number of attempts and retains the memory instead.

Whether the caller's own detour is still running is the caller's concern.
sidestep offers an opt-in guard that the detour holds while it runs, and a bounded wait on the number of guards held.

### System Calls

The system-call strategy is how the core reaches the kernel: memory protection and allocation, thread enumeration, suspension and contexts, and flushing the instruction cache.

- `NtdllExports`, the default, finds ntdll through the process environment block and parses its export table without calling `GetProcAddress`.
  To anti-cheat products, its calls look like ordinary API use.
- `IndirectSyscalls` reads system-call numbers from a clean copy of ntdll and executes them through ntdll's own `syscall` instruction, which bypasses any hook placed on those ntdll functions.

sidestep does not ship direct system calls (a `syscall` instruction in its own code), because anti-cheat and EDR products commonly treat that pattern as a detection signal.

## Critical Paths

There are two kinds of critical path.

**The commit and remove windows** run while other threads are suspended or gated.
A suspended thread may hold the heap lock, the loader lock, or a lock inside any API.
Inside the window, the library therefore does not allocate, does not take any lock another thread can hold, and does not call any function that may be hooked;
it reads and writes memory and makes the system calls it cannot avoid, through the system-call strategy.
`prepare()` allocates everything the window needs in advance: trampolines, stubs, buffers for thread handles and saved contexts.
If the process has more threads than the prepared buffer holds, the protocol resumes them all, grows the buffer outside the window, and starts again.

**The per-call path** runs on every call to a hooked target: the patch, the stub, the context entry and the trampoline.
It never allocates and never calls an API.

Any code that must break one of these rules carries a comment that explains why it is safe, and a test that exercises it.

Commits are serialized by a lock inside the library, taken before a protocol stops or gates any thread.
Without it, two commits patching targets in one page could interleave their protection changes:
one would restore the page to read-only while the other is still writing to it.
The end-to-end tests crashed this way before the lock existed.
Two separate copies of the library in one process do not share the lock.

## Relocating Instructions on x64

The relocator copies the instructions the patch overwrites into the trampoline and rewrites any whose meaning depends on their address.
It decodes and encodes with iced-x86.

| Original instruction | Rewritten as |
|---|---|
| `jmp` or `call` with `rel8`/`rel32` | The same instruction with a new displacement if it reaches; otherwise an absolute jump or call through a pointer stored next to it. |
| `jcc rel8` | `jcc rel32`, or an inverted `jcc` over an absolute jump when the target is out of range. |
| `loop`, `loope`, `loopne`, `jrcxz` | An equivalent sequence. Only `rel8` forms of these exist, so they cannot simply be widened. |
| RIP-relative memory operand | The same instruction with a new displacement if it reaches; otherwise refused, unless the instruction is `lea`. |
| RIP-relative `lea reg, [rip + d]` | `mov reg, imm64` with the absolute address. `vcruntime140!memset`, for example, starts with such an instruction. |

An instruction the relocator cannot rewrite makes the plan fail with an error that names it.
The relocator never guesses.

## Errors

Every Rust call returns a `Result` whose error never allocates.
It says what failed, at which address, with which instruction bytes, and in which strategy.
In C, functions return a status code, and an optional out-parameter structure carries the same details; there is no thread-local "last error".
The C++ wrapper returns `sidestep::result<T>`, a small type modelled on `std::expected`, marked `[[nodiscard]]`, and never throws.

## Runtime

All core crates are `no_std` and use only `core` and `alloc`.
They call Windows only through the system-call strategy, never through `std` or kernel32.
The static library for C and C++ comes from the `ffi` crate.
That crate supplies a global allocator over a private heap, and a panic handler that never unwinds across the C ABI.
Rust callers who use the crates directly keep their own allocator and panic settings.

## Interfaces

These sketches show shape only; names will change during implementation.

Rust:

```rust
static CREATE_FILE: Detour<CreateFileWFn> = Detour::new();

unsafe extern "system" fn my_create_file(name: PCWSTR, access: u32, /* ... */) -> HANDLE {
    CREATE_FILE.original()(name, access, /* ... */)
}

let mut tx = Transaction::new();
tx.install(&CREATE_FILE, create_file_w, my_create_file)?
    .patch_shape(ShortJumpToPadding::search());
tx.install_context_hook(tap_site, |ctx: &mut Context| {
    let text = ctx.reg(Reg::Rbx) as *const u8;
})?;
let plan = tx.prepare()?;             // nothing visible has changed yet
plan.commit(&SuspendAndRelocate::all_threads())?;

CREATE_FILE.pause()?;                 // one atomic write in the stub
```

C:

```c
sidestep_detour *detour;
void *original;
sidestep_transaction *tx = sidestep_transaction_create();
sidestep_status status = sidestep_install_detour(tx, target, my_function, &original, NULL, &detour);
sidestep_plan *plan;
status = sidestep_prepare(tx, &plan, &error_details);
status = sidestep_commit(plan, sidestep_thread_safety_spin_gate(), &error_details);
```

C++:

```cpp
static sidestep::detour<decltype(&CreateFileW)> g_create_file;

HANDLE WINAPI my_create_file(LPCWSTR name, DWORD access, /* ... */) {
    return g_create_file.original()(name, access, /* ... */);
}

sidestep::transaction tx;
tx.install(g_create_file, &CreateFileW, &my_create_file);
auto plan = tx.prepare();
if (!plan) { /* plan.error() says what failed and where */ }
plan->commit(sidestep::spin_gate{});
```

The C++ wrapper targets C++17, which the v142 toolset supports.
It moves to C++20 only if C++20 turns out to give a clear advantage, such as concepts producing much clearer errors for mismatched detour signatures.

## Crates

| Crate | Contents | Depends on |
|---|---|---|
| `sidestep-core` | Transactions, plans, strategy traits, the hook model and errors, plus the two built-in strategies that need nothing but the system-call strategy: `NearPool` and `PlainWrite`. No architecture or OS code. | `spin`, for locks that work without `std` |
| `sidestep-x64` | Decoding, relocation, and stub and patch generation for x64. | core, iced-x86 |
| `sidestep-windows` | Memory, threads, system calls and the thread-safety protocols. | core |
| `sidestep` | The public Rust crate: wires in the defaults for the current target. | all three above |
| `sidestep-ffi` | The C ABI, the static library, the global allocator and the panic handler; generates the C header with cbindgen. | sidestep |
| `cpp/` | The header-only C++17 wrapper. | the generated C header |

ARM64 and 32-bit x86 will arrive as `sidestep-arm64` and `sidestep-x86`, next to `sidestep-x64`, with no change to the core.

## Verification and Testing

Formal verification targets the parts where a proof is cheap and a bug is costly:

- **Kani** proofs for:
  address and displacement arithmetic (reachability, overflow, overlapping ranges);
  patch-layout rules;
  relocation planning on sidestep's own instruction model, with iced-x86's decoder trusted;
  and the absence of panics at the C ABI.
  Kani runs on Linux and macOS, so these proofs run in a Linux CI job and locally under WSL.
  For that to work, the pure crates (`sidestep-core`, and the planning parts of `sidestep-x64`) are kept free of OS code.
- **TLA+** models of the three coordinated thread-safety protocols and of the pause switch, written before their code.
  The CPU's behaviour when one thread modifies code another thread runs is an assumption of these models, stated explicitly, never a result.
- **loom** for sidestep's own atomics, and **Miri** on the pure crates.

Testing covers what proofs cannot:

- Differential testing of the relocator in the Unicorn CPU emulator: run each original instruction block and its relocated copy from many random register and memory states, and compare the results.
- A corpus of real prologues (ntdll, kernel32, vcruntime, and large third-party programs) run through the planner.
- In-process stress tests that install, pause, resume and remove hooks while other threads call the targets in tight loops.
- Builds of the C++ wrapper with the v142 and v143 toolsets.

## Open Questions

1. **Control Flow Guard.** Calling `original()` is an indirect call, which CFG checks in processes built with `/guard:cf`.
   Executable memory allocated without `PAGE_TARGETS_INVALID` is a valid call target by default; this needs a test in a CFG-enforced process.
2. **Function-bounds check.** Should the `.pdata` check for branches into overwritten bytes be on by default?
   It refuses more targets, but it catches a class of corruption that otherwise goes unnoticed.
3. **Workspace details.** Rust edition (2024) and the minimum supported Rust version.

## Decision Log

| # | Decision |
|---|---|
| Q1 | Operations are grouped in transactions: prepare a plan, then commit it. |
| Q2 | Strategies are trait objects, chosen at run time; C and C++ pass built-in identifiers or function-pointer tables. |
| Q3 | The core is `no_std` + `alloc`. Critical paths do not allocate or call APIs, as far as safety allows. |
| Q4 | Licence: MIT OR Apache-2.0. |
| Q5 | x64 decoding and encoding: iced-x86. |
| Q6 | System calls default to ntdll exports resolved by sidestep itself; indirect system calls are a built-in option; no direct system calls. |
| Q7 | The C++ wrapper targets C++17, moving to C++20 only for a clear advantage. |
| Q8 | Hosting: GitHub. |
| Q9 | Name: sidestep. |
| Q10 | A workspace of layered crates. |
| Q11 | Thread-safety protocols in the first version: plain write, suspend and relocate (thread selection optional, all threads by default), spin gate, exception gate. |
| Q12 | Patch shapes in the first version: `rel32`, short jump to padding (padding address optional), absolute 14-byte jump, indirect jump through a slot (slot address optional). |
| Q13 | Removal restores the bytes and retains the stub and trampoline by default; scan-then-free is a built-in option; no in-use counting inside stubs. |
| Q14 | Pause and resume are an atomic switch in the stub. |
| Q15 | Context hooks are in the first version. |
| Q16 | The C++ wrapper reports errors through a result type, never exceptions. |
| Q17 | Detours call the original through a typed handle in Rust and C++, and an out-pointer in C. |
| Q18 | Context hooks always save general-purpose registers and flags, and vector registers only on request. |
| Q19 | The relocator is tested differentially in an emulator, on real prologues, and under stress. |
| Q20 | This document comes before any code. |
| Q21 | Targeted formal verification from the start: Kani, TLA+, loom and Miri. |
| Q22 | Shared state (the system-call strategy and the memory pool) lives in an explicit instance the caller creates; there is no process-wide default. |
| Q23 | A failed commit gives the plan back when it is still valid, so the caller can retry with another protocol without planning again. |
| Q24 | The exception gate's handler is registered on first use and never unregistered. The registered pointer is a stub in never-freed memory: while the library is loaded it forwards to the real handler, and at unload it is switched to return `EXCEPTION_CONTINUE_SEARCH`. The real handler redirects threads at active gates, and re-runs a late fault at a former gate whose byte is no longer `hlt`. |
| Q25 | A `call` inside the overwritten bytes, other than the last instruction, makes the plan fail unless the hook opts in: a thread inside the callee would return into the middle of the patch. |
| Q26 | The exception gate writes `hlt` (`F4`), which debuggers do not stop on by default. |
| Open question | Reading a running thread's registers with `NtGetContextThread` gives consistent instruction starts: 20,000 reads of a thread in a three-instruction loop all landed on one of its three instructions (Windows 11 build 26300). `SpinGate` and `ExceptionGate` depend on this. |
