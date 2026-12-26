# sidestep

A function-hooking library for Windows, with explicit control over every side effect.

sidestep's core is written in Rust, exposes a C ABI, and ships a header-only C++17 wrapper.
Every step that changes the process is a strategy the caller chooses:
where memory goes, which patch is written, how other threads are handled, and when memory is freed.
Changes are planned without side effects, then applied all at once or not at all.

**Status:** early development.
Detours install, pause, resume and remove end to end, under all four thread-safety protocols:
`PlainWrite`, `SuspendAndRelocate`, `SpinGate` and `ExceptionGate`.
Not written yet: the other patch shapes, context hooks, and the C and C++ interfaces.
The design is in [docs/design.md](docs/design.md).

| Crate | Contents | State |
|---|---|---|
| `sidestep-core` | Transactions, plans, the detour handle, strategy traits, `NearPool`, `PlainWrite`, errors | Detours done |
| `sidestep-x64` | Decoding, relocation, stubs and patch shapes for x64 | `Rel32` done |
| `sidestep-windows` | System calls and the thread-safety protocols that need the OS | `NtdllExports` and the three coordinated protocols done |
| `sidestep` | The public Rust crate | Wiring and end-to-end tests done |
| `sidestep-ffi` | The C ABI and static library | Not started |

## Building

```
cargo test --workspace
```

The toolchain is pinned in `rust-toolchain.toml`.
[verification/tla](verification/tla/README.md) holds the TLA+ models of the protocols.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
