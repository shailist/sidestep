# sidestep: Design

Status: in progress, 2026-12-27.
The README lists what is implemented so far.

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
- Four patch shapes and five thread-safety protocols, listed under Strategies.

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
   Then walk the code of the target's function, and refuse the plan if a branch in it lands inside the overwritten bytes (see Checking a Target's Branches).
3. **Prepare.** Ask the memory strategy for memory near the target, build the stub and the trampoline in it, and allocate everything the commit window will need (see Critical Paths).
   The result is a plan the caller can inspect: the patch shape and bytes, the relocated instructions, the jump chain, and what the commit will do.
4. **Commit.** Check that every target still holds the bytes the plan was made from, then write every patch under the transaction's thread-safety protocol.
   Either every patch is written or none is; on failure, the protocol rolls back what it wrote.
5. **Pause and resume.** Point the stub's switch at the trampoline (paused) or at the detour or context stub (active), with one atomic 8-byte write.
   No code is patched and no other thread is touched.
6. **Remove.** Restore the original bytes, and the padding or pointer slot the patch shape wrote, if any, under a thread-safety protocol.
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
fail:        __fastfail(FAST_FAIL_INVALID_ARG)
context_entry:
             save rax..r15, rflags, the original rsp, and the target as rip into a Context on the stack
             align the stack to 64 bytes and save the vector state below the Context with xsave
             reserve shadow space, clear the direction flag, call callback(&mut Context, user_data)
             if the callback changed rsp or rip: jump to fail
             restore the vector state, then rflags and rax..r15 from the Context, with the callback's changes
             fall through to the trampoline
trampoline:  <overwritten instructions, relocated>
             jmp target + patch length
```

The context entry writes below the interrupted code's stack pointer, which is safe on Windows x64 because it has no red zone.
A callback may change the general registers, the flags and the saved vector registers,
and those changes take effect when the interrupted code continues.
It may not change `rsp` or `rip` (Q29).
Continuing at another address with every register restored needs that address in memory.
The only memory private to the thread is the stack below `rsp`, and a special user-mode APC, which can arrive at any instruction, can overwrite it.
A `ret` avoids that race but fails in processes that enforce CET shadow stacks.
Fixed continuations, such as skipping the overwritten instructions, could be added later without either problem.

The entry saves every vector state component the OS enables, except the AMX tiles (Q30).
Under the x64 ABI, compiled code may change `xmm0` to `xmm5`, the upper halves of the `ymm` and `zmm` registers, and the AVX-512 registers,
and the interrupted code may hold live values in any of them.
Compiled code does not use the AMX tiles, whose data alone would take 8 KB of stack on every call.
A hook can opt out of saving vector state when its callback provably leaves it alone.
The vector state takes up to a few kilobytes,
so the entry touches the stack at most 2 KB apart while reserving it, which never skips the stack's guard page.

## Strategies

Each decision with side effects is a trait.
The library ships built-in implementations, and callers can write their own.
Rust callers pass trait objects; C and C++ callers pass a built-in by identifier, or their own implementation as a table of function pointers with a user-data pointer.
For now, the C interface offers only the built-ins (Q34).
Dispatch is dynamic, but it happens only while preparing and committing, never on the per-call path.

The patch shape and the memory strategy are chosen per hook.
A commit uses one thread-safety protocol for all its patches, because they are written together;
a caller who wants different protocols uses separate transactions.

### Patch Shape

| Built-in | Bytes overwritten | Jumps to | Notes |
|---|---|---|---|
| `Rel32` | 5 (`E9 rel32`) | stub within ±2 GB | The default. |
| `ShortJumpToPadding` | 2 (`EB rel8`) | a 5-byte `E9 rel32` in padding within reach of the short jump, which goes on to the stub | For targets whose first instruction is short. The caller may give the padding address; otherwise the shape searches for padding before the target. |
| `Absolute14` | 14 (`FF 25 00000000` and an 8-byte address) | stub anywhere | Needs no memory near the target, but overwrites the most bytes. |
| `IndirectSlot` | 6 (`FF 25 rel32`) | an 8-byte pointer slot within ±2 GB | The caller may give the slot's address, and the slot then holds the stub's address. Otherwise the slot is the hook's own switch, so calls skip the stub. |

The caller gives a shape its address with the install option `patch_shape_address`;
the C interface has the same field at the end of its option structures (Q50).
Shapes stay stateless `&'static` values, and a shape that takes no address refuses one when the transaction is prepared.

`ShortJumpToPadding` looks for padding with the instance's function table,
a strategy that answers where the functions around an address are (Q52, Q65).
`ImageUnwindTables` in `sidestep-windows`, the built-in table, reads the unwind table (`.pdata`) of the image that holds the target.
Each entry's end is where a function's last instruction ends.
The padding is the gap between the end of the nearest function before the target and the target itself (Q48).
That gap qualifies only if it decodes, from that end, as whole `int3` and `nop` instructions, and holds at least 5 bytes;
the shape then writes its jump over the last 5.
Decoding from a function's end means that every byte in the gap is part of a padding instruction,
never the last bytes of a jump's displacement.
A target in the middle of a function the table describes has no such gap,
and neither does code outside any image, such as JIT code.
ntdll's system-call stubs need no special case:
each stub's unwind entry ends before the 8-byte `nop` that pads it to 32 bytes, so the stub after it finds that `nop` as its padding.
On Windows 11 build 26300, the search found padding for 84% of ntdll's exported functions, 85% of kernelbase's, 59% of user32's and 48% of ucrtbase's.

The padding jump and a caller's pointer slot are the patch's extra area.
Commits write it before the patch at the target can lead there, and check its bytes as they check the target's.
Removal restores it (Q49).
Threads reach the extra area only through the patch at the target,
so the protocols treat it as bytes no thread may be on while it is written; see Thread Safety.

A patch shape may refuse a target, for example when no padding is in range.
The plan then reports why, and the caller can try another shape.

### Checking a Target's Branches

A branch that lands inside the bytes a patch overwrites, other than on the target itself, runs a fragment of the patch each time it is taken.
Planning therefore walks the code of the target's function,
and refuses the plan with `BranchIntoPatch` when it finds such a branch (Q51, Q60).
No option accepts it.

The function is what the instance's function table bounds.
For `ImageUnwindTables`, it is the unwind entry that holds the target, plus every entry chained to the same function:
optimised builds move rarely run blocks into entries of their own, and such a block can jump back to the start of the function.
A leaf function needs no unwind entry.
When the target lies in a gap between two entries, its function is the code in the gap after the padding at its start,
if the gap is shorter than 64 KB.
The bounds of the image section that holds the target end the gaps before the first entry and after the last.

The walk follows the code from the function's entry and from the target, through every branch, never byte by byte.
Data placed among the code is therefore never decoded, and code that no path reaches is left out.
A direct jump that leaves the function is a tail call: the walk notes it and does not follow it.
`jmp [rip+x]` counts as a tail call through a pointer.
Jump tables are read in the two forms MSVC emits for compiled `switch` statements:
a bound check (`cmp`, then `ja` past the table or `jbe` to the table code),
then `lea` of a base, a 32-bit load from the table, `add` and `jmp reg`.
Only register copies, loads, stores, comparisons and conditional branches may come between them,
and a table counts as unread if another branch lands between its bound check and its jump.
The walk stops at what it cannot follow:
another indirect jump, bytes that do not decode, or a target the function table cannot bound, such as JIT code.
Planning then refuses the target with `UncheckedBranches`, unless the hook sets `allow_unchecked_branches` (Q61).

On Windows 11 build 26300, the check ran on every exported function of three DLLs, with the bytes `Rel32` overwrites,
in about 50 µs per function.
The functions it refused for a branch loop back to their second or third byte, such as `RtlIsZeroMemory` and `StrCmpICA`;
a `Rel32` patch there would crash on the second pass through the loop.

| DLL | Exports | Too short for `Rel32` | Branch into the bytes | Not followed | Several unwind entries |
|---|---|---|---|---|---|
| ntdll | 2,513 | 45 | 2 | 0 | 112 |
| kernelbase | 1,931 | 9 | 1 | 4 | 250 |
| user32 | 1,044 | 8 | 0 | 1 | 51 |

### Thread Safety

A thread-safety protocol decides how patches are written while other threads may be running the target.
Removal uses the same protocols in reverse.

| Built-in | How it works | Cost and limits |
|---|---|---|
| `PlainWrite` | Writes the patches and does nothing about other threads. | The caller guarantees that no other thread runs the targets, for example before the process's other threads start. |
| `SuspendAndRelocate` | Suspends other threads until a full pass finds none left, moves any thread whose instruction pointer is inside overwritten bytes to the matching instruction in the trampoline, writes the patches, then resumes the threads. On removal, threads in the trampoline stay there, because it stays allocated, and a thread on a padding jump moves to the stub. | Suspends every other thread by default; the caller may name threads to suspend or to ignore. Touches every suspended thread's context. |
| `SpinGate` | Atomically writes a 2-byte jump to itself (`EB FE`) at the target, so arriving threads loop there. Waits until it has seen every thread outside the rest of the overwritten bytes, writes those bytes, then atomically replaces the gate with the start of the patch. | Suspends nothing and raises no exceptions. Needs a first instruction of at least 2 bytes, whose first 2 bytes lie in one cache line. Gives up after a timeout (1 second by default) and removes the gates. |
| `ExceptionGate` | The same steps as `SpinGate`, with a 1-byte `hlt` as the gate; a vectored exception handler sends threads that hit it to the trampoline. | Works on 1-byte first instructions, and gated threads do not spin. Needs a process-wide exception handler and a lock-free table of gates. Anti-cheat products may watch exceptions. |
| `AtomicWrite` | Writes each patch in one `lock cmpxchg` of 1 to 8 bytes, so a thread runs either the whole old first instruction or the whole patch. A padding jump or slot is written before the patch that leads to it; a removal restores it once every other thread has been seen off it. | Suspends nothing, gates nothing, and reads no thread's registers except for that wait. The patch may replace only the first instruction (Q76): every old byte after it must be `int3`. It must be at most 8 bytes within one cache line, so it suits `ShortJumpToPadding`, and `Rel32` on a first instruction of 5 bytes or more. |

Before a commit writes anything, it asks the protocol to check the writes, and a refusal gives the plan back (Q66).
`SpinGate` refuses to gate code that the system-call strategy runs, as `SystemCalls::runs_code_in` reports it (Q63):
the committing thread calls that code while its gates are in place, and would spin on its own gate.
For `NtdllExports`, that code is the 32-byte stub of each of the 15 ntdll functions it calls.
`ExceptionGate` has no such problem, because its handler sends the committing thread to the trampoline.
It refuses instead a target that ntdll runs while it dispatches an exception (Q62):
a thread that one gate sends into the dispatcher would hit another gate before it reached the handler,
again and again, until its stack ran out.
On its first commit, it walks every function reachable from `KiUserExceptionDispatcher`
through direct calls and jumps, and through the pointers that `[rip+x]` operands read, as they stand then.
Those include the function Control Flow Guard checks indirect calls with.
The set is larger than the code that runs before the vectored handlers,
because it includes the structured exception handling that runs only when they all decline.
On Windows 11 build 26300, it covers 218 of ntdll's 2,513 exported functions.
Calls through registers are not followed, so the code other vectored handlers run is not covered.
sidestep registers its own handler first, so another handler runs before it only if it registers later and also asks to be first.

`AtomicWrite` rests on the premise `SpinGate`'s gate already uses:
one store within a cache line is atomic, and a thread that starts an instruction sees all of its old bytes or all of its new ones.
Windows hot patching replaces a function's 2-byte first instruction the same way
([Raymond Chen](https://devblogs.microsoft.com/oldnewthing/20221109-00/?p=107373)).
Intel's manual asks the thread that runs modified code to execute a serializing instruction first,
and some Intel processors have errata about code modified without that step
([JDK-8223613](https://bugs.openjdk.org/browse/JDK-8223613) cites one).
`NtFlushInstructionCache`, which every protocol calls once its writes are done, runs only on the committing thread,
so the gates and `AtomicWrite` also call `NtFlushProcessWriteBuffers` (Q80).
Microsoft documents that its kernel32 wrapper interrupts every processor in the process's affinity,
and each one returns from the interrupt with `iret`, which Intel lists as serializing.
`SpinGate` and `ExceptionGate` call it after placing the gates, before swapping them, and at the end;
`AtomicWrite` calls it before each wait and at the end.
Linux's `text_poke_bp` puts the same round between its steps.
Only one moment is left unsynchronized: the instant after a store,
when a processor that has not serialized since may still run the bytes the store replaced.
A removal with a padding jump restores the first instruction, waits until it has seen every thread off the jump, then restores the padding (Q78);
if a thread stays past the timeout, it writes the patch back and fails.
The neighbouring bytes a store covers are rewritten with the values they hold, and the store retries if another writer changes them first.

The models in `verification/tla` check the four protocols other than `PlainWrite`, and the exception handler, and list what they assume.
These findings shaped the code:

- `SuspendAndRelocate` assumes no thread is created between its last enumeration pass and the end of the write.
  One more pass after writing narrows that gap: it moves any new thread it finds inside the overwritten bytes.
- A thread can hit the exception gate just before the gate is replaced and reach the handler afterwards.
  The kernel names a general-protection fault by decoding the faulting instruction,
  so if it decodes after the replacement, it reports an access violation with data address `0xFFFFFFFFFFFFFFFF` instead of a privileged instruction.
  For either report at a current or former gate address whose byte is no longer `hlt`, the handler re-runs the instruction now there.
  Before the handler recognised the access-violation form, the stress tests crashed this way.
- The same race can span two commits: the next commit can gate the address again before the handler runs,
  so the handler sees an access violation at an active gate.
  It therefore redirects any fault at an active gate whose byte is `hlt`, whichever form the kernel reported.
  In about 1 run in 26, the stress tests crashed this way, and `GateHandler.tla` finds the crash in the earlier handler.
- A removal restores a padding jump while a thread may be on it.
  The gates therefore wait until no thread is on the padding jump, and suspend-and-relocate moves such a thread to the stub, where the jump would have taken it.
  `Gate.tla`, `SuspendAndRelocate.tla` and `AtomicWrite.tla` check removals with a padding jump,
  and their `Broken` configurations, which skip that wait or move, run the restored `int3`.
  With the wait and the move removed from the code, the padding stress tests crashed with a breakpoint exception in 2 of 5 runs;
  with them in place, 40 runs passed.
  `AtomicWrite`'s padding stress test passes even without its wait, because the padding is restored within nanoseconds of the first store.
  A test that parks a thread on the padding jump fails without the wait, and passes with it.
- Every protocol but `PlainWrite` and `AtomicWrite` reads other threads' registers during the commit,
  and so does `AtomicWrite` when it restores a padding jump or slot; the read waits until the thread runs.
  A thread that is ready but preempted answers only when it next gets a processor.
  On a 20-processor machine, reading one busy thread's registers took 11 µs on average with 10 busy threads,
  and 3 ms on average, up to 29 ms, with 40.
  Commits therefore slow down sharply once busy threads outnumber processors, and the timeouts have to allow for it.

### Memory

The memory strategy provides executable memory for stubs and trampolines, and data memory for switches.
Its built-in implementation, `NearPool`, allocates whole pages within ±2 GB of each target and divides them among hooks, so most hooks cost tens of bytes, never 64 KB each.
Another thread can take a free block between the pool's search and its allocation, so a failed allocation searches again, up to 4 times.

### Memory Reclamation

The reclamation strategy decides when a removed hook's stub and trampoline can be freed.

- `Retain`, the default, never frees them.
  A removed hook keeps tens of bytes in a pooled page, and its `original` stays callable.
- `ScanThenFree` suspends threads, checks their instruction pointers and scans their stacks for addresses inside the stub or trampoline, and frees the memory once none is found.
  It gives up after a bounded number of attempts and retains the memory instead.

Whether the caller's own detour is still running is the caller's concern.
sidestep offers an opt-in guard that the detour holds while it runs, and a bounded wait on the number of guards held.

A commit that fails with `PartiallyApplied` leaks its plan, with everything the plan keeps alive, such as a context hook's closure:
a patch left in place may still jump into the plan's code.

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
sidestep decodes and encodes x64 with its own code (Q36).
iced-x86 did both until the C interface existed,
but a static library built with it had about 230 calls that can reach the panic handler,
most of them in iced-x86's decoder tables and encoder, which breaks the rule that sidestep never panics (Q32).

The decoder finds what the relocator needs and no more:
each instruction's length, its flow control, its branch target, its RIP-relative address, and whether it is `lea`.
Its tables come from `InstructionDefs.txt`, the description of every x86 encoding that iced-x86 publishes under the MIT licence.
`sidestep-x64-generator` reduces each encoding to the fields that decide those answers and whether the encoding is valid,
and writes them as Rust source, which is checked in (Q45).
Those tables cover legacy, VEX, EVEX, XOP and 3DNow! encodings (Q44).

The decoder accepts an instruction only if iced-x86 decodes it the same way (Q43).
It may reject more, and it does where matching iced-x86 would take extra rules for encodings that hooks do not meet:
a `66` prefix on a branch, whose length differs between Intel and AMD processors;
a REX prefix that is not right before the opcode;
`F2` or `F3` on an opcode whose other encodings use them as mandatory prefixes;
EVEX field combinations that compilers do not emit;
and encodings, such as `vgatherdps`, whose validity depends on register numbers.
Differential tests check the rule on random bytes and on every instruction in the code of six system libraries.
Two billion random instructions found no disagreement,
and the decoder accepts all but 25 of the 1.65 million instructions that iced-x86 decodes in those libraries.
Of those 25, 22 have a REX prefix before another prefix, and 3 put `66` on a branch;
they look like data inside the code sections, such as the byte sequence `42 43 44 … 4F 50`.

Encoding needs no tables.
The relocator writes the few branch forms in the table below and patches displacements in copied bytes.
For the entry code of context hooks, a small assembler writes the instructions,
and a test compares its output byte for byte with what iced-x86's assembler writes.
iced-x86 remains a dependency of the tests only.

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

sidestep's own code never panics (Q32).
It handles every failure or returns it as an error, including a failed allocation, which returns `NoMemory` (Q37).
The library crates deny the Clippy lints that catch the usual causes of a panic, such as `unwrap`, slice indexing and unchecked arithmetic (Q38).
Where a call could only panic on bad input, it returns an `Option` instead.
`Detour::original` returns `None` until the hook is first committed,
and `Context::xmm` returns `None` for a register number of 16 or more.

## Runtime

All library crates are `no_std` and use only `core` and `alloc`.
They call Windows only through the system-call strategy, never through `std` or kernel32.
The static library for C and C++ comes from the `sidestep-c` crate.
It adds two things to the C interface: a global allocator over a private heap (`PrivateHeap`), and a panic handler.
Nothing calls that handler, and a test checks that the linker drops it (see Verification);
if it ever ran, it would end the process with `__fastfail`, so nothing unwinds across the C ABI.
Rust callers who use the crates directly keep their own allocator and panic settings.

## Interfaces

These examples show the shape of each interface.

Rust:

```rust
static CREATE_FILE: Detour<CreateFileWFn> = Detour::new();

unsafe extern "system" fn my_create_file(name: PCWSTR, access: u32, /* ... */) -> HANDLE {
    let Some(original) = CREATE_FILE.original() else { return INVALID_HANDLE_VALUE };
    original(name, access, /* ... */)
}

let hooks = sidestep::new(NtdllExports::resolve()?, NearPool::new())?;
let mut tx = hooks.transaction();
tx.install(&CREATE_FILE, create_file_w, my_create_file)?
    .patch_shape(&ShortJumpToPadding);
static TAP: ContextHook = ContextHook::new();
tx.install_context_hook(&TAP, tap_site, |ctx: &mut Context| {
    let text = ctx.rbx as *const u8;
})?;
let plan = tx.prepare()?;             // nothing visible has changed yet
plan.commit(&SuspendAndRelocate::all_threads())?;

CREATE_FILE.pause()?;                 // one atomic write in the stub
```

C:

```c
static sidestep_detour g_create_file;           /* zero-initialised: not installed */
static HANDLE (WINAPI *g_original)(LPCWSTR, DWORD, /* ... */);

sidestep_instance_create(NULL, &instance, &error);
sidestep_transaction_create(instance, &tx, &error);
sidestep_install_detour(tx, &g_create_file, (void *)CreateFileW, (void *)my_create_file,
                        (void **)&g_original, NULL, &error);
if (sidestep_prepare(&tx, &plan, &error) != SIDESTEP_OK) { /* error says what failed and where */ }
sidestep_commit_options options = {.size = sizeof options, .protocol = SIDESTEP_PROTOCOL_SPIN_GATE};
sidestep_commit(&plan, &options, &error);       /* on failure, plan stays set if it can be retried */
```

C++:

```cpp
static sidestep::detour<decltype(&CreateFileW)> g_create_file;

HANDLE WINAPI my_create_file(LPCWSTR name, DWORD access, /* ... */) {
    return g_create_file.original()(name, access, /* ... */);
}

auto hooks = sidestep::instance::create();
auto tx = hooks->transaction();
tx->install(g_create_file, &CreateFileW, &my_create_file);
auto plan = tx->prepare();
if (!plan) { /* plan.error() says what failed and where */ }
plan->commit(sidestep::spin_gate{});
```

The C++ wrapper targets C++17, which the v142 toolset supports.
It moves to C++20 only if C++20 turns out to give a clear advantage, such as concepts producing much clearer errors for mismatched detour signatures.

## Crates

| Crate | Contents | Depends on |
|---|---|---|
| `sidestep-core` | Transactions, plans, strategy traits, the hook model and errors, plus the two built-in strategies that need nothing but the system-call strategy: `NearPool` and `PlainWrite`. No architecture or OS code. | `spin`, for locks that work without `std` |
| `sidestep-x64` | Decoding, relocation, stub generation, the patch shapes and the code walker for x64. | core; iced-x86 in tests |
| `sidestep-x64-generator` | Generates the x64 decoder's tables from iced-x86's instruction definitions, which it holds with their licence. Run by hand. | |
| `sidestep-windows` | Memory, threads, system calls, the thread-safety protocols, and the function table read from images' unwind tables. | core |
| `sidestep` | The public Rust crate: wires in the defaults for the current target. | all three above |
| `sidestep-ffi` | The C interface: the `extern "C"` functions and the types of the C header, which cbindgen generates as `include/sidestep.h`. | sidestep |
| `sidestep-c` | The static library that C and C++ programs link, `sidestep_c.lib`: the C interface, the global allocator and the panic handler. | sidestep, sidestep-ffi |
| `sidestep-c-tests` | Tests of the C interface and the C++ wrapper, written in C and C++ and run by `cargo test`. | sidestep-ffi |
| `include/` | The C header, and `sidestep.hpp`, the header-only C++17 wrapper. | |

ARM64 and 32-bit x86 will arrive as `sidestep-arm64` and `sidestep-x86`, next to `sidestep-x64`, with no change to the core.

## Verification and Testing

Formal verification targets the parts where a proof is cheap and a bug is costly:

- **Kani** proofs for:
  address and displacement arithmetic (reachability, overflow, overlapping ranges);
  patch-layout rules;
  relocation planning on sidestep's own instruction model, with the decoder trusted;
  and the absence of panics at the C ABI.
  Kani runs on Linux and macOS, so these proofs run in a Linux CI job and locally under WSL.
  For that to work, the pure crates (`sidestep-core`, and the planning parts of `sidestep-x64`) are kept free of OS code.
- **TLA+** models of the four thread-safety protocols other than `PlainWrite`, for installs and for removals that restore a padding jump, and of the pause switch, written before their code.
  The CPU's behaviour when one thread modifies code another thread runs is an assumption of these models, stated explicitly, never a result.
- **loom** for sidestep's own atomics, and **Miri** on the pure crates.

Testing covers what proofs cannot:

- Differential testing of the decoder against iced-x86's decoder:
  random bytes, every legacy opcode and ModRM byte under 16 prefix combinations, random VEX, EVEX and XOP fields,
  and the code of system libraries.
  Every instruction the decoder accepts must decode the same way in iced-x86,
  down to the operand fields that the jump-table reader uses.
- Tests of the checks: a loop into a function's first bytes, code without function bounds,
  and each gate's refusal of a target it cannot gate.
  A measurement, `cargo test --release -p sidestep --test checks -- --ignored --nocapture`,
  runs the branch check on every exported function of ntdll, kernelbase and user32.
- The hook-safety page (Q54 to Q59): a probe maps every x64 build of seven system DLLs since Windows 10 1507
  and runs the library's planning and protocol checks on each of their exported functions.
  It also checks every padding `ShortJumpToPadding` picks against the build's PDB symbols, and the regeneration fails on a hit (Q64).
  [tools/hook-safety](../tools/hook-safety/README.md) describes it.
- Differential testing of the relocator in the Unicorn CPU emulator: run each original instruction block and its relocated copy from many random register and memory states, and compare the results.
- A corpus of real prologues (ntdll, kernel32, vcruntime, and large third-party programs) run through the planner.
- In-process stress tests that install, pause, resume and remove hooks while other threads call the targets in tight loops,
  with every patch shape and every protocol that suits it.
- Builds of the C++ wrapper with the v142 and v143 toolsets.
- A link-map check that the static library has no path to the panic handler.
  A test in `sidestep-c-tests` builds the library in release, links it into a C program with `/OPT:REF /MAP`,
  which drops unreachable code, and fails if the map still contains `rust_begin_unwind`.
  `spin::Once` checks whether its initializer panicked, and that check alone kept the handler,
  so sidestep has its own `Once`.
  The check has to read the map because MSVC reports unresolved symbols even in code that `/OPT:REF` later drops.

## Open Questions

1. **Control Flow Guard.** Calling `original()` is an indirect call, which CFG checks in processes built with `/guard:cf`.
   Executable memory allocated without `PAGE_TARGETS_INVALID` is a valid call target by default; this needs a test in a CFG-enforced process.
2. **Workspace details.** Rust edition (2024) and the minimum supported Rust version.
3. **Faults a target raises itself.** Suppose the first instruction at a former gate's address raises a general-protection or privileged-instruction fault of its own,
   which the program expects to handle.
   The exception gate's handler re-runs that instruction instead of passing the fault on,
   so the thread loops until the table reuses the gate's entry.
   Retiring entries after a time limit would end the loop, but would turn a very late fault into a crash.

## Decision Log

| # | Decision |
|---|---|
| Q1 | Operations are grouped in transactions: prepare a plan, then commit it. |
| Q2 | Strategies are trait objects, chosen at run time; C and C++ pass built-in identifiers or function-pointer tables. |
| Q3 | The core is `no_std` + `alloc`. Critical paths do not allocate or call APIs, as far as safety allows. |
| Q4 | Licence: MIT OR Apache-2.0. |
| Q5 | x64 decoding and encoding: iced-x86. Superseded by Q36. |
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
| Q18 | Context hooks always save general-purpose registers and flags, and vector registers only on request. Superseded by Q30. |
| Q19 | The relocator is tested differentially in an emulator, on real prologues, and under stress. |
| Q20 | This document comes before any code. |
| Q21 | Targeted formal verification from the start: Kani, TLA+, loom and Miri. |
| Q22 | Shared state (the system-call strategy and the memory pool) lives in an explicit instance the caller creates; there is no process-wide default. |
| Q23 | A failed commit gives the plan back when it is still valid, so the caller can retry with another protocol without planning again. |
| Q24 | The exception gate's handler is registered on first use and never unregistered. The registered pointer is a stub in never-freed memory: while the library is loaded it forwards to the real handler, and at unload it is switched to return `EXCEPTION_CONTINUE_SEARCH`. The real handler redirects threads at active gates, and re-runs a late fault at a former gate whose byte is no longer `hlt`. |
| Q25 | A `call` inside the overwritten bytes, other than the last instruction, makes the plan fail unless the hook opts in: a thread inside the callee would return into the middle of the patch. |
| Q26 | The exception gate writes `hlt` (`F4`), which debuggers do not stop on by default. |
| Q28 | A context hook's callback is a C function pointer with a user-data pointer, both built into the hook's entry code. Rust also accepts a closure, which is kept for the life of the process once committed. |
| Q29 | The callback may change the general registers, the flags and the saved vector registers. It may not change `rsp` or `rip`; the entry code ends the process with `__fastfail` if it did. |
| Q30 | Context hooks save all vector state by default (every component the OS enables, except the AMX tiles), and a hook can opt out. Compiled code may change vector registers that the interrupted code still uses. |
| Q31 | The context is a public `#[repr(C)]` structure with named registers, shared with the C interface. |
| Q32 | sidestep never panics: it handles every failure, reports it, or returns it as an error. The C interface's crates are `no_std`. |
| Q33 | C hook handles are opaque 64-byte structures that the caller owns. Zero means "not installed", so a zero-initialised static needs no create call. |
| Q34 | The C interface offers the built-in strategies only, for now. |
| Q35 | C option structures start with their own size, so they can grow; a null pointer means the defaults. |
| Q36 | sidestep replaces iced-x86 with its own x64 decoder and encoder, generated from iced-x86's instruction table, in the step after the C interface. Until then the panic handler ends the process with `__fastfail`. |
| Q37 | Every allocation can fail, and a failed one returns `NoMemory`. |
| Q38 | Library code denies the Clippy lints `unwrap_used`, `expect_used`, `panic`, `unreachable`, `todo`, `unimplemented`, `indexing_slicing` and `arithmetic_side_effects`. |
| Q39 | In C option structures, zero means the default. A field whose zero is also a meaningful value, such as `max_jumps_followed`, counts only when its bit is set in `flags`. |
| Q40 | `sidestep_commit` with null or zeroed options uses suspend and relocate on every thread. |
| Q41 | `sidestep_prepare` and `sidestep_commit` take the address of the caller's pointer and set it to null when they free the object, so the variable always says whether the caller still owns it. |
| Q43 | The decoder accepts an instruction only if iced-x86 decodes it with the same length, flow control, branch target and RIP-relative address. It may reject more. Differential tests on random bytes and on system libraries check this. |
| Q44 | The decoder covers legacy, VEX, EVEX (with maps 5 and 6), XOP and 3DNow! encodings. It leaves out MVEX and the other Knights Corner encodings, and those iced-x86 decodes only with a decoder option. |
| Q45 | A generator crate, run by hand, writes the decoder's tables, which are checked in. A test fails when they are out of date. iced-x86's `InstructionDefs.txt` and its licence are kept next to the generator. |
| Q48 | Without a given address, `ShortJumpToPadding` uses the gap between the end of the nearest function before the target, from the unwind table, and the target, if that gap decodes as `int3` and `nop` instructions and holds at least 5 bytes. Targets are still hooked by address; the function table recovers the function from it. |
| Q49 | Removal restores the padding jump and a caller's pointer slot. The protocols treat them as bytes threads reach only through the patch at the target. |
| Q50 | A shape's address is the install option `patch_shape_address`, a field in the C option structures. Shapes stay stateless. |
| Q51 | A check that refuses targets whose function branches into the overwritten bytes comes in a later step. Built in step 10; see Q60 and Q61. |
| Q52 | A `FunctionTable` trait in the core; `ImageUnwindTables` in `sidestep-windows` implements it, and `ShortJumpToPadding` in `sidestep-x64` takes one. Since Q65, the instance holds the table. |
| Q54 | A page shows, for each Windows function, which patch shapes and protocols are safe. It lives in `tools/hook-safety/`, is generated into `docs/hook-safety.html`, and is published with GitHub Pages. |
| Q55 | The page's verdicts come from the library's own planning and checks, which a Rust probe runs on each DLL build. |
| Q56 | The page covers every x64 build of its DLLs, from Windows 10 1507 on, that Winbindex lists. |
| Q57 | The page keeps a reader's own list of functions in the browser; no generated file holds one. |
| Q58 | The library makes the checks the page needs itself (Q60 to Q63). |
| Q59 | The page shows all twelve pairs of shape and protocol, grouped by protocol, and a reader can hide a protocol. |
| Q60 | The branch check walks the target's unwind entry and every entry chained to the same function; for a target without one, the gap between its neighbours after the padding. A branch into the overwritten bytes always refuses the plan. |
| Q61 | The walk reads MSVC's jump tables and treats `jmp [rip+x]` as a tail call. Another jump it cannot follow, bytes it cannot decode, or a target without function bounds refuse the plan, unless the hook sets `allow_unchecked_branches`. |
| Q62 | `ExceptionGate` refuses targets in the functions reachable from `KiUserExceptionDispatcher` through direct calls and jumps and `[rip+x]` pointers, found on its first commit. |
| Q63 | `SystemCalls::runs_code_in` reports the code the strategy runs, and `SpinGate` refuses to gate it. |
| Q64 | The page's probe checks the padding `ShortJumpToPadding` picks against each build's symbols, and fails if a symbol lies inside it. |
| Q65 | The function table belongs to the instance: `Sidestep::new` takes it and patch shapes receive it, so `ShortJumpToPadding` is stateless. |
| Q66 | `ThreadSafety::check` runs before a commit writes anything, with the architecture, the system calls and the function table, and a refusal gives the plan back. `Architecture::walk` holds the code walker. |
| Q68 | On the hook-safety page, forwarded exports and stubs that jump through an import take the verdict of the function they reach, matched by Windows version. `resolve_target` is public, so the probe can see where a hook lands. |
| Q69 | The page also covers the functions `tools/hook-safety/pdb-functions.txt` lists, found by name in each build's PDB; it starts with the DXGI swap-chain methods. |
| Q71 | GitHub Pages serves the `docs/` folder of `main`, so the page goes live with the commit that regenerates it. |
| Q72 | In the page's dark theme, a verdict cell is a dark fill of its status hue with the glyph in the hue. |
| Q73 | The page's links take the text color with a faint underline. |
| Q74 | The page's function view shows a card per column: its version strip, then one line per reason with the versions it covers. |
| Q76 | A fifth protocol writes each patch in one store, and the hook-safety page shows it; it refuses a patch that goes beyond the target's first instruction. |
| Q77 | It is called `AtomicWrite`. |
| Q78 | `AtomicWrite` restores a padding jump or slot only once every other thread has been seen off it, and writes the patch back on a timeout. |
| Q80 | `SpinGate`, `ExceptionGate` and `AtomicWrite` make every processor of the process serialize between their steps and at the end of a commit, with `NtFlushProcessWriteBuffers`. |
| Open question | Reading a running thread's registers with `NtGetContextThread` gives consistent instruction starts: 20,000 reads of a thread in a three-instruction loop all landed on one of its three instructions (Windows 11 build 26300). `SpinGate`, `ExceptionGate` and `AtomicWrite`'s wait on removal depend on this. |
