# sidestep

A function-hooking library for Windows, with explicit control over every side effect.

sidestep's core is written in Rust, exposes a C ABI, and ships a header-only C++17 wrapper.
Every step that changes the process is a strategy the caller chooses:
where memory goes, which patch is written, how other threads are handled, and when memory is freed.
Changes are planned without side effects, then applied all at once or not at all.

**Status:** early development.
Detours and context hooks install, pause, resume and remove end to end.
They have four patch shapes to choose from: `Rel32`, `ShortJumpToPadding`, `Absolute14` and `IndirectSlot`.
Commits run under one of five thread-safety protocols: `PlainWrite`, `SuspendAndRelocate`, `SpinGate`, `ExceptionGate` and `AtomicWrite`.
Planning refuses a target if a branch in its function lands inside the bytes the patch overwrites,
and each protocol with limits refuses the targets it cannot write safely.
C and C++ programs can do all of this through the C interface and the C++ wrapper.
Not written yet: custom strategies from C and C++.
sidestep never panics: a test checks that its static library has no code that can reach the panic handler.
The design is in [docs/design.md](docs/design.md).

[Which hooks are safe for each Windows function](https://shailist.github.io/sidestep/hook-safety.html)
shows which patch shapes and protocols accept each exported function of seven system DLLs, in every x64 build since Windows 10 1507.
The library's own planning and checks produce it; [tools/hook-safety](tools/hook-safety/README.md) explains how.
A commit that changes what planning or a protocol check accepts regenerates the page.

| Crate | Contents | State |
|---|---|---|
| `sidestep-core` | Transactions, plans, the hook handles, strategy traits, `NearPool`, `PlainWrite`, errors | Detours and context hooks done |
| `sidestep-x64` | Decoding, relocation, stubs, context-hook entry code, patch shapes and the code walker for x64 | Decoder, the four patch shapes, context hooks and the code walker done |
| `sidestep-x64-generator` | Generates the decoder's tables from iced-x86's instruction definitions | Done |
| `sidestep-windows` | System calls, the thread-safety protocols that need the OS, and the unwind-table function table | `NtdllExports`, the four protocols that need the OS and `ImageUnwindTables` done |
| `sidestep` | The public Rust crate | Wiring and end-to-end tests done |
| `sidestep-ffi` | The C interface, from which cbindgen generates `include/sidestep.h` | Done, with the built-in strategies |
| `sidestep-c` | The static library for C and C++, with a private-heap allocator and a panic handler | Done |
| `sidestep-c-tests` | Tests of the C interface and the C++ wrapper, written in C and C++ | Done |

`include/sidestep.hpp` is the header-only C++17 wrapper, which needs no exceptions.

## Building

```
cargo test --workspace
```

The toolchain is pinned in `rust-toolchain.toml`.
Running the tests also compiles C and C++ files with the MSVC compiler, which the Rust MSVC toolchain already requires.
[verification/tla](verification/tla/README.md) holds the TLA+ models of the protocols.

C and C++ programs include `include/sidestep.h` or `include/sidestep.hpp`, and link the static library that this command builds as `target/release/sidestep_c.lib`:

```
cargo build -p sidestep-c --release
```

If `include/sidestep.h` is out of date, a test fails.
To regenerate it, run `cargo test -p sidestep-ffi --test header` with `SIDESTEP_UPDATE_HEADER=1`.
The decoder's tables, `crates/sidestep-x64/src/decode/tables.rs`, have such a test too;
regenerate them with `cargo run -p sidestep-x64-generator`.

The decoder's differential tests compare it with iced-x86's decoder on random bytes and on the code of system libraries.
They run 200,000 random instructions by default.
For more, set `SIDESTEP_DIFFERENTIAL_ITERATIONS` and run them in release:

```
cargo test -p sidestep-x64 --release --test differential -- --nocapture
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
