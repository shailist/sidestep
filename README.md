# sidestep

A function-hooking library for Windows, with explicit control over every side effect.

sidestep's core is written in Rust, exposes a C ABI, and ships a header-only C++17 wrapper.
Every step that changes the process is a strategy the caller chooses:
where memory goes, which patch is written, how other threads are handled, and when memory is freed.
Changes are planned without side effects, then applied all at once or not at all.

**Status:** early development; nothing is usable yet.
The design is in [docs/design.md](docs/design.md).

| Crate | Contents | State |
|---|---|---|
| `sidestep-core` | Address arithmetic, errors, the system-call trait, near-memory search; later transactions, plans and strategy traits | Foundations done |
| `sidestep-x64` | Decoding and relocation for x64 | Decoding and relocation done |
| `sidestep-windows` | Memory, threads, system calls, thread-safety protocols | ntdll resolution and the default system-call strategy done |
| `sidestep` | The public Rust crate | Not started |
| `sidestep-ffi` | The C ABI and static library | Not started |

## Building

```
cargo test --workspace
```

The toolchain is pinned in `rust-toolchain.toml`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
